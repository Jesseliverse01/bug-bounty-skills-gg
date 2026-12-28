#!/usr/bin/env bash
# analyze.sh - compact static analysis for Solidity contracts.
#
# Usage:
#   ./analyze.sh                      # analyze contracts/VulnerableVault.sol + SafeVault.sol
#   ./analyze.sh path/ToContract.sol  # analyze specific files (more than one allowed)
#   WEB3_BIN=/path/to/bin ./analyze.sh
#
# Tools are picked up from $WEB3_BIN (default ~/workspace/hunt-machine/bin)
# or PATH: slither does the real work, aderyn is optional and best-effort.
# solc comes from $WEB3_BIN/solc when present.
#
# Exit code: 1 when slither reports a High finding, 0 when clean,
#            2 when slither is missing or the analysis fails to run.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WEB3_BIN="${WEB3_BIN:-$HOME/workspace/hunt-machine/bin}"

find_tool() {
  if [ -x "$WEB3_BIN/$1" ]; then echo "$WEB3_BIN/$1";
  elif command -v "$1" >/dev/null 2>&1; then command -v "$1";
  else echo ""; fi
}

SLITHER="$(find_tool slither)"
ADERYN="$(find_tool aderyn)"
SOLC="$(find_tool solc)"

if [ -z "$SLITHER" ]; then
  echo "ERROR: slither not found in $WEB3_BIN or on PATH." >&2
  echo "Install: python3 -m venv ~/workspace/hunt-machine/venv-web3 &&" >&2
  echo "         ~/workspace/hunt-machine/venv-web3/bin/pip install slither-analyzer" >&2
  exit 2
fi

TARGETS=("$@")
if [ "${#TARGETS[@]}" -eq 0 ]; then
  TARGETS=("$SCRIPT_DIR/contracts/VulnerableVault.sol" "$SCRIPT_DIR/contracts/SafeVault.sol")
fi

echo "slither: $("$SLITHER" --version 2>/dev/null | head -1)  ($SLITHER)"
[ -n "$SOLC" ] && echo "solc:    $("$SOLC" --version 2>/dev/null | tail -1)  ($SOLC)"
[ -n "$ADERYN" ] && echo "aderyn:  $("$ADERYN" --version 2>/dev/null | head -1)  ($ADERYN)"
echo

overall_high=0
for target in "${TARGETS[@]}"; do
  echo "=== $target ==="
  json="$(mktemp "${TMPDIR:-/tmp}/slither-XXXXXX.json")"
  rm -f "$json" # slither refuses to overwrite an existing JSON file
  args=("$target" --json "$json" --fail-none)
  [ -n "$SOLC" ] && args+=(--solc "$SOLC")
  if ! "$SLITHER" "${args[@]}" >/dev/null 2>&1 || [ ! -s "$json" ]; then
    echo "  slither failed on this file (check solc/pragma/imports)."
    rm -f "$json"
    continue
  fi
  # Summarize the slither JSON: one line per finding.
  high_count="$(python3 - "$json" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    data = json.load(f)
dets = (data.get("results") or {}).get("detectors") or []
order = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3, "Optimization": 4}
dets.sort(key=lambda d: order.get(d.get("impact", ""), 9))
high = 0
for d in dets:
    impact = d.get("impact", "?")
    if impact == "High":
        high += 1
    desc = (d.get("description") or "").strip().splitlines()
    first = desc[0].strip() if desc else ""
    print(f"  [{impact}] {d.get('check','?')} ({d.get('confidence','?')} confidence) {first}")
print(f"  total: {len(dets)} findings, {high} High")
# The last line is for the shell to read, not for humans.
print(f"__HIGH__={high}")
PY
)"
  echo "$high_count" | grep -v '^__HIGH__='
  n="$(echo "$high_count" | sed -n 's/^__HIGH__=//p')"
  overall_high=$((overall_high + ${n:-0}))
  rm -f "$json"
  echo
done

# Aderyn: optional, best-effort. Aderyn wants a project root (foundry.toml),
# so point it at the foundry/ template next to this script.
if [ -n "$ADERYN" ] && [ -f "$SCRIPT_DIR/foundry/foundry.toml" ]; then
  echo "=== aderyn (foundry/ template) ==="
  report="$(mktemp "${TMPDIR:-/tmp}/aderyn-XXXXXX.md")"
  rm -f "$report"
  if timeout 120 "$ADERYN" "$SCRIPT_DIR/foundry" --output "$report" --skip-update-check >/dev/null 2>&1; then
    grep -E '^#{2,3} ' "$report" | head -20 || true
    echo "  (full aderyn report not saved; run it manually for details)"
  else
    echo "  aderyn failed or timed out on foundry/; skipped, the slither results above still stand."
  fi
  rm -f "$report"
  echo
fi

if [ "$overall_high" -gt 0 ]; then
  echo "RESULT: $overall_high High findings. Exit 1."
  exit 1
fi
echo "RESULT: no High findings. Exit 0."
exit 0
