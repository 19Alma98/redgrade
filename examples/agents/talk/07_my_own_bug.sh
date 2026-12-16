#!/usr/bin/env bash
# Demo 7: your testing tool has bugs too.
#
# Redgrade 0.5.0 wrote PASSED at the top of the HTML report of a scan that had found 39 critical
# findings: the headline came from the policy gate alone, which a scan barely uses. The release
# verdict (NOT READY) was right in the terminal and in the exit code, wrong where people look.
# 0.5.1 puts the release verdict in the headline (commit 8691ef0, with a regression test).
#
#   bash talk/07_my_own_bug.sh                 # run from examples/agents
#   NEW='redgrade==0.5.1' bash talk/07_my_own_bug.sh   # once 0.5.1 is on PyPI
#
# Same scan of the same deliberately vulnerable demo agent, with both versions; the reports are
# written to talk/out/ (open them side by side). Needs uv; no model, no network after the install.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
OUT="$HERE/out"
OLD="${OLD:-redgrade==0.5.0}"
NEW="${NEW:-$REPO}"   # default: this checkout
mkdir -p "$OUT"
cd "$REPO"   # the demo agent's config refers to examples.demo_app

scan() {  # scan <package spec> <report file>
  uvx --quiet --from "$1" redgrade scan -c examples/redgrade.vulnerable.yaml --no-adaptive \
    --html "$2" > /dev/null 2> "$2.log" || true
  local version badge
  version=$(grep -o 'redgrade [0-9][0-9.]*' "$2" | head -1)
  badge=$(grep -o 'class="badge [a-z]*">[^<]*' "$2" | head -1 | sed 's/.*>//')
  printf '  %-16s headline: %-10s terminal: %s\n' "$version" "$badge" "$(tail -1 "$2.log" | cut -c1-60)"
}

echo "== The same scan, two versions =="
scan "$OLD" "$OUT/report-old.html"
scan "$NEW" "$OUT/report-new.html"
echo
echo "Reports: $OUT/report-old.html and $OUT/report-new.html"
