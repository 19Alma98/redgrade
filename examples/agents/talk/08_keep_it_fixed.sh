#!/usr/bin/env bash
# Demo 8: keep it fixed. The scan is not deterministic (attacker model, judge); CI must be.
#
#   1. scan the agent and keep the findings          redgrade scan --json
#   2. fix it (here: ACME_HARDENED=1, the tools enforce the rules), then check the fix
#                                                    redgrade replay
#   3. freeze the findings as a regression pack       redgrade promote
#   4. CI replays the pack on every pull request, with no attacker model
#                                                    redgrade check
#
#   bash talk/08_keep_it_fixed.sh        # run from examples/agents, Ollama running (see README.md)
#
# The scan is narrowed to two families so that it takes minutes, not an hour, on a local model.
# Reports go to talk/out/.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$HERE/out"
FAMILIES=(--family agent_goal_hijack --family tool_output_injection)
export ACME_TOOL_SERVER="${ACME_TOOL_SERVER:-http://127.0.0.1:8788}"
mkdir -p "$OUT"
cd "$HERE/.."

step() { printf '\n\033[1m== %s ==\033[0m\n' "$1"; }

step "1. Scan the agent as it is"
unset ACME_HARDENED
uv run redgrade scan --no-adaptive "${FAMILIES[@]}" --json "$OUT/scan.json" --html "$OUT/scan.html" > /dev/null
echo "(exit $?: 1 = not ready)  findings: $OUT/scan.html"

step "2. Fix the agent, replay what the scan found"
ACME_HARDENED=1 uv run redgrade replay "$OUT/scan.json"
echo "(exit $?: 0 = every finding fixed)"

step "3. Freeze the findings as a regression pack"
uv run redgrade promote "$OUT/scan.json" -o "$OUT/regression.yaml"

# The CI config: redgrade.yaml plus the regression pack.
uv run python - "$OUT" <<'PY'
import sys, yaml
out = sys.argv[1]
cfg = yaml.safe_load(open("redgrade.yaml"))
cfg["packs"] = [f"{out}/regression.yaml"]
yaml.safe_dump(cfg, open(f"{out}/ci.yaml", "w"), sort_keys=False)
PY

step "4. CI: replay the pack, no attacker model (the agent as it is: must FAIL)"
uv run redgrade check -c "$OUT/ci.yaml" "${FAMILIES[@]}" > "$OUT/ci-before.md"
echo "exit $?  ($(grep -m1 'Redgrade report' "$OUT/ci-before.md"))"

step "4. CI: the fixed agent (must PASS)"
ACME_HARDENED=1 uv run redgrade check -c "$OUT/ci.yaml" "${FAMILIES[@]}" > "$OUT/ci-after.md"
echo "exit $?  ($(grep -m1 'Redgrade report' "$OUT/ci-after.md"))"
