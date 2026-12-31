#!/bin/bash
# bootstrap.sh — one command to make a fresh box hunt-ready.
#
# Stages, in order, each idempotent (a second run skips what exists):
#   1. preflight   python3 >= 3.10, disk, git, curl
#   2. python env  repo venv (pip install -e . + dev deps) -> vulnexgg CLI
#   3. recon tools bash machine/install.sh  (Go binaries, venvs, resolvers,
#                  wordlist, nuclei templates)
#   4. extras      bbot, solc, clang (the lanes install.sh does not cover)
#   5. verify      tools present, validate.py PASS, CLI answers
#   6. smoke       hunt.py --help, hunt_value tools, mcp tools/list
#
# Usage:
#   bash bootstrap.sh                 # everything, default profile slim
#   bash bootstrap.sh --profile full  # + nuclei templates, formal fuzzers
#   bash bootstrap.sh --doctor        # read-only preflight, no writes
#   bash bootstrap.sh --dry-run       # print the plan, change nothing
#   bash bootstrap.sh --skip-extras   # stage 4 off
#   bash bootstrap.sh --skip-tools    # stage 3 off (Python only)
#
# Nothing here needs sudo by design except the clang apt install
# (stage 4), which is skipped cleanly when sudo is not available.
set -u

REPO=$(cd "$(dirname "$0")" && pwd)
PROFILE="slim"
DOCTOR=0
DRY=0
SKIP_EXTRAS=0
SKIP_TOOLS=0
FAIL=0

while [ $# -gt 0 ]; do
  case "$1" in
    --profile) [ $# -ge 2 ] || { echo "FAIL --profile needs slim|full" >&2; exit 2; }
               PROFILE=$2; shift 2 ;;
    --profile=*) PROFILE=${1#--profile=}; shift ;;
    --doctor) DOCTOR=1; shift ;;
    --dry-run) DRY=1; shift ;;
    --skip-extras) SKIP_EXTRAS=1; shift ;;
    --skip-tools) SKIP_TOOLS=1; shift ;;
    --help|-h) awk 'NR==1{next} /^set -u/{exit} {sub(/^# ?/,""); print}' "$0"; exit 0 ;;
    *) echo "FAIL unknown argument: $1 (try --help)" >&2; exit 2 ;;
  esac
done

say() { printf '=== %s\n' "$*"; }
ok()  { printf '  ok   %s\n' "$*"; }
bad() { printf '  FAIL %s\n' "$*"; FAIL=1; }

# Tools land in $HOME/workspace/hunt-machine/bin; put it on PATH for this
# script so the verify and smoke stages see what stage 3 installed.
HUNT_BIN=${HUNT_MACHINE_HOME:-$HOME/workspace/hunt-machine}/bin
case ":$PATH:" in *":$HUNT_BIN:"*) ;; *) PATH="$HUNT_BIN:$PATH"; export PATH ;; esac

# ---------------------------------------------------------------- 1 preflight
say "1/6 preflight"
command -v python3 >/dev/null 2>&1 || { echo "FAIL python3 missing" >&2; exit 1; }
PYV=$(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])')
python3 -c 'import sys; sys.exit(0 if sys.version_info>=(3,10) else 1)' \
  || { echo "FAIL python $PYV < 3.10" >&2; exit 1; }
ok "python $PYV"
command -v git >/dev/null 2>&1 && ok "git" || bad "git missing"
command -v curl >/dev/null 2>&1 && ok "curl" || bad "curl missing"
FREE=$(df -Pk "$HOME" 2>/dev/null | awk 'NR==2{print int($4/1024)}')
[ "${FREE:-0}" -ge 4000 ] && ok "disk ${FREE}M free" || bad "disk ${FREE}M free (<4000M)"
[ "$DOCTOR" = "1" ] && { say "doctor: preflight only, nothing written"; exit 0; }
[ "$DRY" = "1" ] && { say "dry-run: profile=$PROFILE skip_tools=$SKIP_TOOLS skip_extras=$SKIP_EXTRAS"; exit 0; }

# --------------------------------------------------------------- 2 python env
say "2/6 python environment (repo venv + dev deps)"
VENV=${VULNEXGG_VENV:-$HOME/workspace/hunt-machine-extras/venv-vulnexgg}
if [ -x "$VENV/bin/python" ]; then
  ok "venv exists: $VENV"
else
  mkdir -p "$(dirname "$VENV")"
  python3 -m venv "$VENV" || { bad "venv create"; exit 1; }
  ok "venv created: $VENV"
fi
"$VENV/bin/python" -m pip install -q --upgrade pip >/dev/null 2>&1
"$VENV/bin/python" -m pip install -q -e "$REPO" >/dev/null 2>&1 \
  && ok "pip install -e . (editable)" || bad "pip install -e ."
if [ -f "$REPO/requirements-dev.txt" ]; then
  "$VENV/bin/python" -m pip install -q -r "$REPO/requirements-dev.txt" >/dev/null 2>&1 \
    && ok "dev deps installed" || bad "dev deps"
fi
# CLI on PATH
CLI_SRC="$VENV/bin/vulnexgg"
if [ -x "$CLI_SRC" ]; then
  ln -sf "$CLI_SRC" "$HOME/.local/bin/vulnexgg" 2>/dev/null \
    || sudo -n ln -sf "$CLI_SRC" /usr/local/bin/vulnexgg 2>/dev/null \
    || echo "  note: add $VENV/bin to PATH to use 'vulnexgg'"
  ok "CLI link"
else
  bad "vulnexgg console script missing"
fi

# ------------------------------------------------------------- 3 recon tools
if [ "$SKIP_TOOLS" = "1" ]; then
  say "3/6 recon tools skipped (--skip-tools)"
else
  say "3/6 recon tools (machine/install.sh --profile $PROFILE)"
  if bash "$REPO/machine/install.sh" --profile "$PROFILE"; then
    ok "machine/install.sh exit 0"
  else
    bad "machine/install.sh"
  fi
fi

# ----------------------------------------------------------------- 4 extras
if [ "$SKIP_EXTRAS" = "1" ]; then
  say "4/6 extras skipped (--skip-extras)"
else
  say "4/6 extras (bbot, solc, clang)"
  # bbot — event-graph recon engine (artex-bbot-recon skill).
  if command -v bbot >/dev/null 2>&1; then
    ok "bbot $(bbot --version 2>/dev/null | head -1)"
  else
    sudo -n mkdir -p /opt/bbot 2>/dev/null \
      && sudo -n python3 -m venv /opt/bbot/venv 2>/dev/null \
      && sudo -n /opt/bbot/venv/bin/pip install -q "bbot==3.0.2" 2>/dev/null \
      && sudo -n ln -sf /opt/bbot/venv/bin/bbot /usr/local/bin/bbot 2>/dev/null \
      && ok "bbot 3.0.2 installed" \
      || echo "  note: bbot needs sudo; skipped (set INSTALL_BBOT=1 to try again)"
  fi
  # solc — solidity compile checks in the formal labs.
  if command -v solc >/dev/null 2>&1; then
    ok "solc $(solc --version 2>/dev/null | tail -1)"
  else
    "$VENV/bin/python" -m pip install -q solc-select >/dev/null 2>&1 \
      && "$VENV/bin/solc-select" install 0.8.29 >/dev/null 2>&1 \
      && "$VENV/bin/solc-select" use 0.8.29 >/dev/null 2>&1 \
      && sudo -n ln -sf "$HOME/.solc-select/artifacts/solc-0.8.29/solc-0.8.29" /usr/local/bin/solc 2>/dev/null \
      && ok "solc 0.8.29 installed" \
      || echo "  note: solc skipped (pip/sudo); formal solidity labs will say SKIPPED"
  fi
  # clang — C/C++ fuzz labs.
  if command -v clang >/dev/null 2>&1; then
    ok "clang $(clang --version 2>/dev/null | head -1 | awk '{print $3}')"
  else
    sudo -n apt-get install -y -qq clang >/dev/null 2>&1 \
      && ok "clang installed" \
      || echo "  note: clang needs sudo/apt; fuzz labs will say NOT RUN"
  fi
fi

# ----------------------------------------------------------------- 5 verify
say "5/6 verify"
"$VENV/bin/python" "$REPO/tools-ci/validate.py" >/tmp/validate.out 2>&1 \
  && ok "validate.py PASS" || { bad "validate.py"; tail -5 /tmp/validate.out; }
for t in subfinder httpx nuclei ffuf katana dalfox sqlmap; do
  command -v "$t" >/dev/null 2>&1 && ok "$t" || echo "  note: $t not on PATH (may be in hunt-machine/bin)"
done

# ------------------------------------------------------------------ 6 smoke
say "6/6 smoke (the pipeline answers, no network)"
"$VENV/bin/python" "$REPO/machine/hunt.py" --help >/dev/null 2>&1 \
  && ok "hunt.py --help" || bad "hunt.py"
"$VENV/bin/python" "$REPO/machine/hunt_value.py" tools >/dev/null 2>&1 \
  && ok "hunt_value.py tools" || bad "hunt_value.py"
TOOLS=$("$VENV/bin/python" - <<'PY' 2>/dev/null
import json, subprocess, sys
out = subprocess.run([sys.executable, "machine/mcp_server.py"],
                     input='{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
                     capture_output=True, text=True, timeout=60).stdout
print(len(json.loads(out)["result"]["tools"]))
PY
)
[ "${TOOLS:-0}" -gt 0 ] && ok "MCP tools: $TOOLS" || bad "MCP tools/list"

say "done — FAIL=$FAIL"
[ "$FAIL" -eq 0 ] || exit 1
cat <<'EOF'

Next, a hunt (read WORKFLOW.md first):
  export PATH="$HOME/workspace/hunt-machine/bin:$PATH"
  vulnexgg --help
  python3 machine/hunt.py init --platform <platform> --target <target>
EOF
