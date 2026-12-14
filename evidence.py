import json
import time
from collections import defaultdict
from urllib.parse import urlsplit

from policy import hostname, require, slug

FIELDS = {
    "service",
    "step",
    "host",
    "platform",
    "network",
    "run",
    "via",
    "status",
    "ok",
    "ts",
    "revision",
    "ticket",
    "cnames",
}


def normalize(data):
    require(set(data) == FIELDS, "event fields")
    row = {k: slug(data[k]) for k in ("service", "step", "platform", "network", "run")}
    row["host"] = hostname(data["host"])
    require(isinstance(data["cnames"], list) and len(data["cnames"]) <= 12, "cnames")
    row["cnames"] = [hostname(alias) for alias in data["cnames"]]
    require(data["via"] in ("unknown", "direct", "tunnel"), "via")
    require(
        type(data["status"]) is int
        and (data["status"] == 0 or 100 <= data["status"] <= 599),
        "status",
    )
    require(type(data["ok"]) is bool and type(data["ts"]) is int, "ok/ts")
    rev = data["revision"]
    require(
        isinstance(rev, str)
        and (not rev or len(rev) == 64 and set(rev) <= set("0123456789abcdef")),
        "revision",
    )
    row["ticket"] = slug(data["ticket"]) if data["ticket"] != "" else ""
    row.update({k: data[k] for k in ("via", "status", "ok", "ts", "revision")})
    return row


def events(path):
    with path.open("rb") as f:
        for i, line in enumerate(f, 1):
            require(len(line) <= 8192 and i <= 100000, "batch limit")
            try:
                yield normalize(json.loads(line))
            except (TypeError, ValueError, KeyError) as err:
                raise ValueError(f"invalid event {i}") from err


def from_har(har, service, run):
    for entry in har["log"]["entries"]:
        url = urlsplit(entry["request"]["url"])
        if url.scheme not in ("http", "https"):
            continue
        try:
            host = hostname(url.hostname)
        except ValueError:
            continue
        status = entry["response"].get("status", 0)
        yield normalize(
            dict(
                service=service,
                step="har",
                host=host,
                platform="browser",
                network="unknown",
                run=run,
                status=max(0, status),
                via="unknown",
                ok=False,
                cnames=[],
                revision="",
                ticket="",
                ts=int(time.time()),
            )
        )


def discover(policy, batch):
    groups = defaultdict(list)
    users = defaultdict(set)
    for data in batch:
        row = normalize(data)
        groups[row["service"], row["host"]].append(row)
        users[row["host"]].add(row["service"])
    results = []
    for (service, host), rows in sorted(groups.items()):
        planned = policy.route(host)
        observed = {r["via"] for r in rows} - {"unknown"}
        unexpected = observed - {planned}
        failed = {
            r["run"]
            for r in rows
            if r["status"] >= 400 or (r["via"] != "unknown" and not r["ok"])
        }
        if host in policy.baseline and not unexpected and not failed:
            continue
        runs = {r["run"] for r in rows}
        if len(users[host]) != 1 or policy.owner(host) != service:
            action = "review_shared_or_unowned"
        elif unexpected:
            action = "inspect_client_rule"
        elif planned == "direct":
            action = "inspect_application" if failed else "covered"
        elif not observed:
            action = "measure_exit"
        elif len({r["run"] for r in rows if r["via"] == "tunnel"}) < 2:
            action = "repeat"
        else:
            action = "review_exact_rule"
        results.append(
            dict(
                service=service,
                host=host,
                action=action,
                new=host not in policy.baseline,
                planned=planned,
                observed=sorted(observed),
                runs=len(runs),
                failures=len(failed),
                cells=sorted({(r["platform"], r["network"]) for r in rows}),
                cnames=sorted({v for r in rows for v in r["cnames"]}),
            )
        )
    return results


def gate(policy, batch, now, ticket, since):
    require(not policy.violations(), "candidate violates route contract")
    seen = defaultdict(set)
    runs = defaultdict(set)
    identities = {}
    for raw in batch:
        row = normalize(raw)
        cell = row["platform"], row["network"]
        case = row["service"], row["step"], row["host"]
        run = row["run"]
        require(ticket and row["ticket"] == ticket, "wrong rollout")
        require(row["revision"] == policy.revision, "wrong revision")
        require(
            max(now - 900, since) <= row["ts"] <= now + 10, "stale or future result"
        )
        require(
            cell in policy.cells and case in policy.cases, "unexpected cell or case"
        )
        require(identities.setdefault(run, cell) == cell, "reused run id")
        require(case not in seen[run], "duplicate result")
        require(row["via"] == policy.cases[case], "wrong observed exit")
        require(row["ok"] and 200 <= row["status"] < 300, "scenario failed")
        seen[run].add(case)
        runs[cell].add(run)
    require(all(v == set(policy.cases) for v in seen.values()), "incomplete run")
    require(
        all(len(runs[cell]) >= policy.runs for cell in policy.cells), "missing coverage"
    )
    return len(seen)
