import argparse
import contextlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from canary import collect
from evidence import discover, events, from_har
from policy import Policy, canonical, read, require
from registry import Registry


def write(path, content, mode=0o600):
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as f:
        f.write(content)
        os.fchmod(f.fileno(), mode)
        f.flush()
        os.fsync(f.fileno())
    try:
        os.replace(f.name, path)
    finally:
        Path(f.name).unlink(missing_ok=True)


def dump(rows):
    return "".join(canonical(row) + "\n" for row in rows)


def summary(policy, rows):
    unclassified = wrong = 0
    for r in rows:
        wanted = policy.cases.get((r["service"], r["step"], r["host"]))
        if wanted is None:
            unclassified += 1
        elif wanted != r["via"]:
            wrong += 1
    return dict(
        scenario_failures=sum(not r["ok"] for r in rows),
        wrong_exit=wrong,
        unclassified=unclassified,
        requests=len(rows),
    )


def metrics(policy, rows):
    stats = summary(policy, rows)
    data = {
        "scenario_failures": (
            stats["scenario_failures"],
            "Failed application checks in the last batch.",
        ),
        "wrong_exit": (stats["wrong_exit"], "Wrong observed exits in the last batch."),
        "unclassified": (
            stats["unclassified"],
            "Checks without reviewed route expectations.",
        ),
        "requests": (len(rows), "Requests in the last batch."),
        "last_run_timestamp_seconds": (
            int(time.time()),
            "Unix time of the last completed probe.",
        ),
    }
    text = []
    for key, (value, help_text) in data.items():
        name = "splitwatch_" + key
        text.extend(
            [f"# HELP {name} {help_text}", f"# TYPE {name} gauge", f"{name} {value}"]
        )
    return "\n".join(text) + "\n"


def act(db, args):
    cmd = args.cmd
    if cmd in ("init", "stage"):
        p = Policy(read(args.contract), read(args.rules))
        if cmd == "init":
            return db.init(p, args.actor)
        return db.stage(args.generation, p, args.actor, args.percent)
    if cmd == "promote":
        return db.promote(args.generation, list(events(args.batch)), args.actor)
    if cmd == "rollback":
        return db.rollback(args.generation, args.target, args.actor)
    if cmd == "status":
        return db.status(args.generation)
    if cmd == "export":
        return db.export(args.node, args.canary)
    if cmd == "scan":
        return discover(db.get(db.status()["active"]), events(args.batch))
    if cmd == "probe":
        cfg = db.export(canary=args.canary)
        p = db.get(cfg["revision"])
        observations = events(args.observations) if args.observations else ()
        rows = collect(p, cfg["ticket"], observations)
        write(args.output, dump(rows))
        if args.metrics:
            write(args.metrics, metrics(p, rows), 0o644)
        return summary(p, rows)
    raise ValueError(cmd)


def demo(work):
    work.mkdir(parents=True, exist_ok=False)
    root = Path(__file__).parent / "example"
    contract = read(root / "contract.json")
    old = Policy(read(root / "initial.json"), read(root / "before.json"))
    new = Policy(contract, read(root / "after.json"))
    with contextlib.closing(Registry(work / "state.db")) as db:
        initial = db.init(old, "operator")
        observed = list(from_har(read(root / "sample.har"), "shop", "web1"))
        write(work / "observed.ndjson", dump(observed))
        print("discovered", canonical(discover(old, observed)))
        before = collect(old, observations=observed)
        report = discover(old, before)
        write(work / "before.ndjson", dump(before))
        write(work / "before.prom", metrics(old, before))
        print("before", canonical(report))
        require(
            len(report) == 1
            and report[0]["action"] == "review_exact_rule"
            and report[0]["host"] == "pay.checkout.test"
            and report[0]["failures"] == 2,
            "unexpected baseline",
        )
        stage = db.stage(initial["generation"], new, "reviewer", 5)
        batch = collect(new, stage["ticket"])
        write(work / "canary.ndjson", dump(batch))
        write(work / "canary.prom", metrics(new, batch))
        try:
            db.promote(stage["generation"], batch[:-1], "reviewer")
        except ValueError as err:
            require(str(err) == "incomplete run", "wrong rejection")
            print("rejected", str(err))
        else:
            raise RuntimeError("partial batch accepted")
        release = db.promote(stage["generation"], batch, "reviewer")
        print(
            "promoted", release["runs"], "runs", len(batch), "checks", release["active"]
        )
        write(work / "published.json", canonical(db.export()) + "\n")
        rolled = db.rollback(release["generation"], initial["generation"], "operator")
        require(db.export()["routing"] == old.routing(), "rollback mismatch")
        replay = collect(db.get(rolled["active"]), observations=observed)
        require(discover(old, replay) == report, "incident did not reproduce")
        print(
            "rollback verified, original failure reproduced, generation",
            rolled["generation"],
        )


def parser():
    top = argparse.ArgumentParser()
    top.add_argument("--db", type=Path, default=Path("state.db"))
    subs = top.add_subparsers(dest="cmd", required=True)
    for name in (
        "init",
        "stage",
        "promote",
        "rollback",
        "status",
        "probe",
        "export",
        "scan",
        "har",
        "demo",
    ):
        sub = subs.add_parser(name)
        if name in ("init", "stage"):
            sub.add_argument("contract", type=Path)
            sub.add_argument("rules", type=Path)
        if name in ("init", "stage", "promote", "rollback"):
            sub.add_argument("--actor", required=True)
        if name in ("stage", "promote", "rollback", "status"):
            sub.add_argument("--generation", type=int, required=name != "status")
        if name in ("scan", "promote"):
            sub.add_argument("batch", type=Path)
        if name == "stage":
            sub.add_argument("--percent", type=int, default=5)
        if name == "rollback":
            sub.add_argument("--target", type=int, required=True)
        if name == "probe":
            sub.add_argument("output", type=Path)
            sub.add_argument("--metrics", type=Path)
            sub.add_argument("--observations", type=Path)
            sub.add_argument("--canary", action="store_true")
        if name == "export":
            mode = sub.add_mutually_exclusive_group()
            mode.add_argument("--node")
            mode.add_argument("--canary", action="store_true")
        if name == "har":
            sub.add_argument("input", type=Path)
            sub.add_argument("--service", required=True)
            sub.add_argument("--run", required=True)
        if name == "demo":
            sub.add_argument("work", type=Path)
    return top


def main():
    os.umask(0o077)
    args = parser().parse_args()
    if args.cmd == "demo":
        demo(args.work)
        return 0
    if args.cmd == "har":
        sys.stdout.write(dump(from_har(read(args.input), args.service, args.run)))
        return 0
    if args.cmd != "init":
        require(args.db.is_file(), "initialize database first")
    if args.cmd == "probe":
        targets = [
            x.resolve()
            for x in (args.output, args.metrics, args.db, args.observations)
            if x
        ]
        require(len(targets) == len(set(targets)), "outputs must be distinct")
    with contextlib.closing(Registry(args.db)) as db:
        result = act(db, args)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return int(
            args.cmd == "probe"
            and bool(
                result["scenario_failures"]
                or result["wrong_exit"]
                or result["unclassified"]
            )
        )


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        OSError,
        RuntimeError,
        sqlite3.Error,
        subprocess.SubprocessError,
    ) as e:
        print(str(e), file=sys.stderr)
        raise SystemExit(2)
