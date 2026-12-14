import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def slug(value):
    require(
        isinstance(value, str) and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}", value),
        "bad label",
    )
    return value


def hostname(value):
    require(isinstance(value, str) and value.isascii(), "use ASCII or IDNA A-labels")
    name = value.lower().removesuffix(".")
    parts = name.split(".")
    require(
        len(parts) > 1 and len(name) <= 253 and not parts[-1].isdigit(), "invalid host"
    )
    for s in parts:
        require(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s),
            "invalid DNS label",
        )
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return name
    raise ValueError("IP instead of DNS name")


def under(host, zone):
    return host == zone or host.endswith("." + zone)


def canonical(obj):
    return json.dumps(
        obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False
    )


def digest(obj):
    return hashlib.sha256(canonical(obj).encode()).hexdigest()


def read(path):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "duplicate JSON key")
        return obj

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)


@dataclass(frozen=True, order=True)
class Rule:
    host: str
    suffix: bool
    owner: str

    @property
    def match(self):
        return ("domain:" if self.suffix else "full:") + self.host

    def covers(self, host):
        return under(host, self.host) if self.suffix else host == self.host


class Policy:
    def __init__(self, contract, rules):
        require(
            set(contract)
            == {"owners", "protected", "baseline", "cells", "runs", "cases"},
            "contract",
        )
        self.contract = contract
        self.zones = {}
        for owner, roots in contract["owners"].items():
            require(isinstance(roots, list) and roots, "empty roots")
            for root in roots:
                self._reserve(hostname(root), slug(owner))
        for zone in contract["protected"]:
            self._reserve(hostname(zone), None)
        self.baseline = {hostname(host) for host in contract["baseline"]}
        self.cells = {(slug(p), slug(n)) for p, n in contract["cells"]}
        require(self.cells and len(self.cells) == len(contract["cells"]), "cells")
        self.runs = contract["runs"]
        require(type(self.runs) is int and 1 <= self.runs <= 100, "runs")
        self.cases = {}
        for service, step, host, via in contract["cases"]:
            key = slug(service), slug(step), hostname(host)
            require(key not in self.cases and via in ("direct", "tunnel"), "case")
            if via == "direct":
                require(self.owner(key[2]) == service, "unowned direct case")
            self.cases[key] = via
        require(set(self.cases.values()) == {"direct", "tunnel"}, "need both exits")
        self.rules = []
        require(isinstance(rules, list), "rules")
        for owner, pattern in rules:
            kind, _, value = pattern.partition(":")
            require(kind in ("full", "domain"), "use full: or domain:")
            rule = Rule(hostname(value), kind == "domain", slug(owner))
            zone = self.zone(rule.host)
            require(self.owner(rule.host) == owner, "unowned or protected")
            require(not rule.suffix or rule.host != zone, "whole owner zone")
            self.rules.append(rule)
        self.rules.sort(key=lambda r: (r.host.count("."), r.host))
        self.exact, self.suffixes = set(), set()
        for rule in self.rules:
            require(self.route(rule.host) != "direct", "duplicate or overlapping rules")
            (self.suffixes if rule.suffix else self.exact).add(rule.host)
        self.source = [[r.owner, r.match] for r in self.rules]
        self.revision = digest(self.artifact())

    def _reserve(self, zone, owner):
        require(
            not any(under(zone, z) or under(z, zone) for z in self.zones),
            "overlapping owner zones",
        )
        self.zones[zone] = owner

    def zone(self, host):
        return next((z for z in self.zones if under(host, z)), None)

    def owner(self, host):
        return self.zones.get(self.zone(host))

    def route(self, host):
        name = hostname(host)
        if name in self.exact:
            return "direct"
        while "." in name:
            if name in self.suffixes:
                return "direct"
            name = name.split(".", 1)[1]
        return "tunnel"

    def routing(self):
        rules = []
        if self.rules:
            rules.append(
                {
                    "type": "field",
                    "domain": [r.match for r in self.rules],
                    "outboundTag": "direct",
                }
            )
        rules.append({"type": "field", "network": "tcp,udp", "outboundTag": "tunnel"})
        return {"domainStrategy": "AsIs", "rules": rules}

    def artifact(self):
        return {
            "contract": self.contract,
            "source": self.source,
            "routing": self.routing(),
        }

    def violations(self):
        return [
            case
            for case, expected in self.cases.items()
            if self.route(case[2]) != expected
        ]
