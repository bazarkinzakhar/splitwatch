#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
ctl() { python3 watch.py --db "$tmp/state.db" "$@"; }
ctl init example/initial.json example/before.json --actor ops
ctl har example/sample.har --service shop --run chrome1 > "$tmp/web.ndjson"
ctl scan "$tmp/web.ndjson"
code=0
ctl probe "$tmp/old.ndjson" --observations "$tmp/web.ndjson" --metrics "$tmp/old.prom" || code=$?
[[ $code == 1 ]]
ctl scan "$tmp/old.ndjson"
ctl stage example/contract.json example/after.json --generation 1 --actor release --percent 5
ctl export --canary
ctl probe "$tmp/new.ndjson" --canary --metrics "$tmp/new.prom"
ctl promote "$tmp/new.ndjson" --generation 2 --actor release
ctl export --node lab1
ctl rollback --generation 3 --target 1 --actor ops
ctl status
if command -v promtool >/dev/null; then
    promtool check metrics < "$tmp/old.prom"
    promtool check metrics < "$tmp/new.prom"
    (cd ops && promtool test rules alerts.test.yml)
fi
