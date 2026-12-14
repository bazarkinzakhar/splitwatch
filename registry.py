import contextlib
import json
import secrets
import sqlite3
import time

from evidence import gate
from policy import Policy, canonical, digest, require, slug

SCHEMA = """
CREATE TABLE IF NOT EXISTS builds (
  revision TEXT PRIMARY KEY, artifact TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS journal (
  generation INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  active TEXT NOT NULL REFERENCES builds(revision),
  candidate TEXT REFERENCES builds(revision),
  percent INTEGER NOT NULL CHECK(percent BETWEEN 0 AND 100),
  ticket TEXT NOT NULL,
  evidence_hash TEXT,
  runs INTEGER
);
"""


class Registry:
    def __init__(self, path):
        self.db = sqlite3.connect(path, timeout=5, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript(SCHEMA)

    def close(self):
        self.db.close()

    def status(self, generation=None):
        if generation is None:
            row = self.db.execute(
                "SELECT * FROM journal ORDER BY generation DESC LIMIT 1"
            ).fetchone()
        else:
            row = self.db.execute(
                "SELECT * FROM journal WHERE generation=?", (generation,)
            ).fetchone()
        require(row is not None, "generation not found")
        return dict(row)

    @contextlib.contextmanager
    def lock(self, expected):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            head = self.db.execute(
                "SELECT coalesce(max(generation),0) FROM journal"
            ).fetchone()[0]
            require(expected == head, "generation changed")
            yield self.status() if head else None
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def _save(self, policy):
        artifact = policy.artifact()
        require(digest(artifact) == policy.revision, "modified policy")
        self.db.execute(
            "INSERT OR IGNORE INTO builds VALUES (?, ?)",
            (policy.revision, canonical(artifact)),
        )
        self.get(policy.revision)

    def get(self, revision):
        row = self.db.execute(
            "SELECT artifact FROM builds WHERE revision=?", (revision,)
        ).fetchone()
        require(row is not None, "unknown revision")
        item = json.loads(row[0])
        require(digest(item) == revision, "artifact hash mismatch")
        policy = Policy(item["contract"], item["source"])
        require(policy.revision == revision, "compiler changed")
        return policy

    def _append(
        self,
        actor,
        action,
        active,
        candidate=None,
        percent=0,
        ticket="",
        evidence_hash=None,
        runs=None,
    ):
        cur = self.db.execute(
            """
          INSERT INTO journal(ts,actor,action,active,candidate,percent,ticket,evidence_hash,runs)
          VALUES(?,?,?,?,?,?,?,?,?)
        """,
            (
                int(time.time()),
                slug(actor),
                action,
                active,
                candidate,
                percent,
                ticket,
                evidence_hash,
                runs,
            ),
        )
        return self.status(cur.lastrowid)

    def init(self, policy, actor):
        with self.lock(0):
            self._save(policy)
            return self._append(actor, "import", policy.revision)

    def stage(self, expected, policy, actor, percent):
        require(type(percent) is int and 1 <= percent <= 10, "canary must be 1..10%")
        require(not policy.violations(), "candidate violates route contract")
        with self.lock(expected) as head:
            require(head and not head["candidate"], "already staged or uninitialized")
            require(head["active"] != policy.revision, "unchanged")
            old = self.get(head["active"])
            require(
                old.cases.items() <= policy.cases.items(), "removed or changed scenario"
            )
            require(
                old.cells <= policy.cells and old.runs <= policy.runs, "weaker coverage"
            )
            require(old.zones.items() <= policy.zones.items(), "changed ownership")
            require(old.baseline <= policy.baseline, "shrinking baseline")
            for rule in set(policy.rules) - set(old.rules):
                require(
                    any(
                        case[2] == rule.host and want == "direct"
                        for case, want in policy.cases.items()
                    ),
                    "new rule lacks a direct case",
                )
                if rule.suffix:
                    require(
                        any(
                            case[2].endswith("." + rule.host) and want == "direct"
                            for case, want in policy.cases.items()
                        ),
                        "suffix lacks a child case",
                    )
            self._save(policy)
            return self._append(
                actor,
                "stage",
                head["active"],
                policy.revision,
                percent,
                secrets.token_hex(16),
            )

    def promote(self, expected, batch, actor):
        head = self.status()
        require(head["candidate"], "no canary")
        policy = self.get(head["candidate"])
        count = gate(policy, batch, int(time.time()), head["ticket"], head["ts"])
        proof = digest(batch)
        with self.lock(expected) as current:
            require(current == head, "canary changed")
            return self._append(
                actor, "promote", policy.revision, evidence_hash=proof, runs=count
            )

    def rollback(self, expected, target, actor):
        with self.lock(expected) as head:
            require(head and 0 < target < expected, "rollback target")
            revision = self.status(target)["active"]
            self.get(revision)
            require(revision != head["active"] or head["candidate"], "already active")
            return self._append(actor, "rollback", revision)

    def export(self, node=None, canary=False):
        head = self.status()
        if node is not None and head["candidate"]:
            bucket = int(digest([head["ticket"], slug(node)])[:12], 16) % 100
            canary = bucket < head["percent"]
        key = "candidate" if canary else "active"
        revision = head[key]
        policy = self.get(revision)
        return dict(
            generation=head["generation"],
            revision=revision,
            channel=key,
            ticket=head["ticket"] if canary else "",
            routing=policy.routing(),
        )
