import copy
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier

from canary import collect, configs
from evidence import discover, events, from_har, gate, normalize
from policy import Policy, hostname, read
from registry import Registry
from watch import dump, metrics

ROOT = Path(__file__).parent / "example"


class Fixture(unittest.TestCase):
    def setUp(self):
        self.contract = read(ROOT / "contract.json")
        self.before = read(ROOT / "before.json")
        self.after = read(ROOT / "after.json")
        self.old = Policy(read(ROOT / "initial.json"), self.before)
        self.new = Policy(self.contract, self.after)
        self.now = int(time.time())
        self.rows = self.batch(self.new)

    def batch(self, p, ticket="sample"):
        return [
            dict(
                service=service,
                step=step,
                host=host,
                cnames=[],
                platform=platform,
                network=network,
                run=f"run{i}-{platform}-{network}",
                via=via,
                ok=True,
                status=200,
                ts=self.now,
                revision=p.revision,
                ticket=ticket,
            )
            for platform, network in sorted(p.cells)
            for i in range(p.runs)
            for (service, step, host), via in p.cases.items()
        ]


class PolicyTest(Fixture):
    def test_exact(self):
        self.assertEqual(self.new.route("API.shop.test."), "direct")
        for host in ("x.api.shop.test", "fakeapi.shop.test", "api.shop.test.evil.test"):
            self.assertEqual(self.new.route(host), "tunnel")

    def test_domain(self):
        for host in ("ride.go.test", "x.ride.go.test"):
            self.assertEqual(self.new.route(host), "direct")
        self.assertEqual(self.new.route("override.go.test"), "tunnel")

    def test_contract(self):
        self.assertEqual(self.old.violations(), [])
        self.assertEqual(self.new.violations(), [])
        stale = Policy(self.contract, self.before)
        self.assertEqual(stale.violations(), [("shop", "payment", "pay.checkout.test")])

    def test_name(self):
        for host in (
            "",
            "host",
            "a..test",
            "a.test..",
            "::1",
            "10.1.1.1",
            "https://a.test",
            "ю.рф",
            "-s.test",
            "*.*",
            "x" * 64 + ".test",
        ):
            with self.subTest(host=host), self.assertRaises(ValueError):
                hostname(host)

    def test_forbidden(self):
        for match in (
            "domain:shop.test",
            "full:static.test",
            "full:assets.static.test",
            "full:a.go.test",
            "regexp:api.shop.test",
            "full:API.shop.test.",
        ):
            with self.subTest(match=match), self.assertRaises(ValueError):
                Policy(self.contract, self.after + [["shop", match]])

    def test_overlap(self):
        with self.assertRaises(ValueError):
            Policy(self.contract, [["ride", "full:x.ride.go.test"]] + self.after)
        with self.assertRaises(ValueError):
            Policy(dict(self.contract, protected=["img.shop.test"]), self.before)

    def test_digest(self):
        self.assertEqual(
            Policy(self.contract, self.after[::-1]).revision, self.new.revision
        )
        self.assertNotEqual(self.old.revision, self.new.revision)
        self.assertNotEqual(
            Policy(dict(self.contract, runs=4), self.after).revision, self.new.revision
        )

    def test_loopback(self):
        server, client = configs(self.new, 9001, 9002, 9003, 9004)
        self.assertEqual(client["routing"], self.new.routing())
        for cfg in server, client:
            self.assertEqual(cfg["inbounds"][0]["listen"], "127.0.0.1")
            sink = cfg["outbounds"][-1]["settings"]
            self.assertEqual(sink["finalRules"][1]["action"], "block")
            self.assertEqual(
                sink["redirect"], "127.0.0.1:" + str(sink["finalRules"][0]["port"])
            )


class EvidenceTest(Fixture):
    def test_har_privacy(self):
        raw = read(ROOT / "sample.har")
        item = raw["log"]["entries"][0]
        item["request"]["headers"] = [{"name": "Cookie", "value": "PRIVATE"}]
        item["request"]["url"] = "https://a:PRIVATE@api.shop.test/path?key=PRIVATE"
        rows = list(from_har(raw, "shop", "run1"))
        self.assertNotIn("PRIVATE", dump(rows))
        self.assertNotIn("path?", dump(rows))
        self.assertEqual(discover(self.old, rows)[0]["action"], "measure_exit")

    def test_cname_not_promoted(self):
        rows = [
            dict(r, via="tunnel", cnames=["assets.static.test"])
            for r in self.rows
            if r["step"] == "payment"
        ]
        result = discover(self.old, rows)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["action"], "review_exact_rule")
        self.assertEqual(result[0]["cnames"], ["assets.static.test"])
        self.assertEqual(self.old.route("assets.static.test"), "tunnel")
        self.assertEqual(discover(self.old, rows[:1] * 8)[0]["action"], "repeat")

    def test_shared(self):
        item = self.rows[1]
        rows = [item, dict(item, service="bank")]
        self.assertTrue(
            all(
                r["action"] == "review_shared_or_unowned"
                for r in discover(self.old, rows)
            )
        )

    def test_client_wrong(self):
        self.assertEqual(
            discover(self.old, [self.rows[1]])[0]["action"], "inspect_client_rule"
        )

    def test_reject_raw_fields(self):
        with self.assertRaises(ValueError):
            normalize(dict(self.rows[0], url="https://unsafe.test/"))

    def test_ndjson(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work, "batch.ndjson")
            path.write_text(dump(self.rows))
            self.assertEqual(list(events(path)), self.rows)
            path.write_text('{"url":"PRIVATE"}\n')
            with self.assertRaisesRegex(ValueError, "invalid event 1"):
                list(events(path))

    def test_low_cardinality(self):
        text = metrics(self.new, self.rows)
        self.assertIn("splitwatch_wrong_exit 0", text)
        self.assertNotIn(".test", text)
        self.assertNotIn(self.new.revision, text)

    def test_gate_faults(self):
        for patch in (
            {"revision": self.old.revision},
            {"ticket": "previous"},
            {"ts": self.now - 901},
            {"ts": self.now + 100},
            {"ok": False},
            {"via": "tunnel"},
            {"via": "unknown"},
            {"platform": "ios"},
            {"status": 403},
            {"status": 0},
            {"status": True},
        ):
            batch = [dict(self.rows[0], **patch)] + self.rows[1:]
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                gate(self.new, batch, self.now, "sample", 0)

    def test_missing_and_duplicate(self):
        for rows in ([], self.rows[:7], self.rows[:-1], self.rows + self.rows[:1]):
            with self.assertRaises(ValueError):
                gate(self.new, rows, self.now, "sample", 0)

    def test_ios_cannot_be_faked_by_runner(self):
        p = Policy(
            dict(self.contract, cells=[["ios", "cellular"], ["browser", "wifi"]]),
            self.after,
        )
        with self.assertRaisesRegex(ValueError, "remote cells"):
            collect(p)
        with self.assertRaisesRegex(ValueError, "missing coverage"):
            gate(p, self.batch(p)[:14], self.now, "sample", 0)
        self.assertEqual(gate(p, self.batch(p), self.now, "sample", 0), 4)


class StoreTest(Fixture):
    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name, "test.db")
        self.db = Registry(self.path)
        self.addCleanup(self.db.close)
        self.db.init(self.old, "ops")

    def stage(self):
        return self.db.stage(1, self.new, "ops", 5)

    def test_rollout(self):
        stage = self.stage()
        self.assertEqual(self.db.export()["revision"], self.old.revision)
        self.assertEqual(self.db.export(canary=True)["revision"], self.new.revision)
        self.now = int(time.time())
        batch = self.batch(self.new, stage["ticket"])
        self.db.promote(2, batch, "ops")
        self.assertEqual(self.db.export()["revision"], self.new.revision)
        self.db.rollback(3, 1, "ops")
        self.assertEqual(self.db.export()["revision"], self.old.revision)
        self.assertEqual(self.db.status()["generation"], 4)
        self.assertEqual(self.db.status(3)["runs"], 2)

    def test_failed_release_unchanged(self):
        stage = self.stage()
        with self.assertRaises(ValueError):
            self.db.promote(2, self.batch(self.new, stage["ticket"])[:-1], "ops")
        self.assertEqual(self.db.status(), stage)

    def test_replay(self):
        ticket = self.stage()["ticket"]
        self.db.rollback(2, 1, "ops")
        self.db.stage(3, self.new, "ops", 5)
        with self.assertRaisesRegex(ValueError, "wrong rollout"):
            self.db.promote(4, self.batch(self.new, ticket), "ops")

    def test_generation(self):
        self.stage()
        with self.assertRaisesRegex(ValueError, "generation changed"):
            self.db.rollback(1, 1, "ops")

    def test_concurrent(self):
        barrier = Barrier(2)

        def writer(actor):
            with closing(Registry(self.path)) as db:
                barrier.wait(timeout=5)
                try:
                    db.stage(1, self.new, actor, 5)
                    return True
                except ValueError as err:
                    self.assertEqual(str(err), "generation changed")
                    return False

        with ThreadPoolExecutor(2) as pool:
            self.assertEqual(sum(pool.map(writer, ("alice", "bob"))), 1)
        self.assertEqual(self.db.status()["generation"], 2)

    def test_rollout_limit(self):
        for percent in (0, -1, 11, True):
            with self.assertRaises(ValueError):
                self.db.stage(1, self.new, "ops", percent)

    def test_consistent_bucket(self):
        self.stage()
        for i in range(10):
            node = f"node{i}"
            self.assertEqual(self.db.export(node), self.db.export(node))

    def test_corruption(self):
        self.db.db.execute("UPDATE builds SET artifact='{}'")
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            self.db.export()

    def test_protect_cases(self):
        c = copy.deepcopy(self.contract)
        c["cases"].pop()
        with self.assertRaisesRegex(ValueError, "removed or changed"):
            self.db.stage(1, Policy(c, self.after), "ops", 5)

    def test_require_case(self):
        p = Policy(self.contract, self.after + [["shop", "full:foo.shop.test"]])
        with self.assertRaisesRegex(ValueError, "lacks a direct case"):
            self.db.stage(1, p, "ops", 5)

    def test_add_case(self):
        c = copy.deepcopy(self.contract)
        c["cases"].append(["shop", "login", "foo.shop.test", "direct"])
        p = Policy(c, self.after + [["shop", "full:foo.shop.test"]])
        self.assertEqual(self.db.stage(1, p, "ops", 5)["candidate"], p.revision)
