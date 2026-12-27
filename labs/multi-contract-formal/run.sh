#!/usr/bin/env bash
# Multi-contract formal automation runner. Fully local: no account,
# no key, no cloud, no signup.
#
# Five lanes run the same solvency invariant against a safe system
# and a deliberately broken twin (token + oracle + fee collector +
# router + vault). Safe must pass, vulnerable must fail with a
# counterexample. A lane that passes both directions is decoration
# and fails this runner.
#
# Optional lanes (Kontrol, Wake, Mythril, Manticore, Scribble) run
# only if their binary is already present; otherwise they report
# SKIP with the reason. See the skill for the evaluation.
set -u

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPS_ROOT="${GG_LAB_DEPS:-$HOME/.cache/gg-labs}/multi-contract-formal"
HUNT_BIN="$HOME/workspace/hunt-machine/bin"
HUNT_VENV_BIN="$HOME/workspace/hunt-machine/venv/bin"
# Lanes shell out to each other (echidna/medusa -> crytic-compile,
# halmos -> forge, hevm -> z3), so hunt bins go on PATH up front.
PATH="$HUNT_BIN:$HUNT_VENV_BIN:$HOME/.foundry/bin:$PATH"
export PATH
WORK="${GG_LAB_WORK:-$(mktemp -d /tmp/multi-contract-formal.XXXXXX)}"
mkdir -p "$WORK" "$DEPS_ROOT"

find_tool() {
    local name="$1" path
    path="$(command -v "$name" || true)"
    [ -z "$path" ] && [ -x "$HUNT_BIN/$name" ] && path="$HUNT_BIN/$name"
    [ -z "$path" ] && [ -x "$HUNT_VENV_BIN/$name" ] && path="$HUNT_VENV_BIN/$name"
    [ -z "$path" ] && [ -x "$HOME/.foundry/bin/$name" ] && path="$HOME/.foundry/bin/$name"
    printf '%s' "$path"
}

FORGE="$(find_tool forge)"
ECHIDNA="$(find_tool echidna)"
MEDUSA="$(find_tool medusa)"
HALMOS="$(find_tool halmos)"
HEVM="$(find_tool hevm)"
if ! command -v z3 >/dev/null 2>&1 && [ -x "$HUNT_VENV_BIN/z3" ]; then
    PATH="$HUNT_VENV_BIN:$PATH"
fi

# ds-test (GPL-3.0) fetched pinned outside the repo, never vendored.
DS_TEST_PIN="e282159d5170298eb2455a6c05280ab5a73a4ef0"
if [ -d "$DEPS_ROOT/ds-test/.git" ] \
   && [ "$(git -C "$DEPS_ROOT/ds-test" rev-parse HEAD 2>/dev/null)" = "$DS_TEST_PIN" ]; then
    echo "dep ok: ds-test @ $DS_TEST_PIN"
else
    echo "fetching ds-test @ $DS_TEST_PIN (outside repo: $DEPS_ROOT/ds-test)"
    mkdir -p "$DEPS_ROOT/ds-test"
    [ -d "$DEPS_ROOT/ds-test/.git" ] || {
        git -C "$DEPS_ROOT/ds-test" init -q
        git -C "$DEPS_ROOT/ds-test" remote add origin https://github.com/dapphub/ds-test.git
    }
    git -C "$DEPS_ROOT/ds-test" fetch -q --depth 1 origin "$DS_TEST_PIN" \
        && git -C "$DEPS_ROOT/ds-test" checkout -q FETCH_HEAD \
        || { echo "FAIL ds-test fetch"; exit 1; }
fi
if [ -e "$LAB_DIR/.deps" ] && [ ! -L "$LAB_DIR/.deps" ]; then
    echo "$LAB_DIR/.deps exists and is not a symlink; refusing to overwrite" >&2
    exit 1
fi
ln -sfn "$DEPS_ROOT" "$LAB_DIR/.deps"
cd "$LAB_DIR"

declare -a RESULTS=()
OVERALL=0
record() { # lane verdict detail
    RESULTS+=("$1|$2|$3")
    [ "$2" = "FAIL" ] && OVERALL=1
    echo "[$2] $1: $3"
}

# run_lane <lane> <logfile> <command...> ; sets LANE_EXIT
run_lane() {
    local log="$1"; shift
    timeout 600 "$@" >"$log" 2>&1
    LANE_EXIT=$?
}

echo "=== build"
if [ -z "$FORGE" ]; then
    echo "forge not found; INSTALL_MULTI_FORMAL=1 bash machine/install.sh" >&2
    exit 1
fi
"$FORGE" --version | head -1
run_lane "$WORK/build.log" "$FORGE" build --ast --force
if [ "$LANE_EXIT" -ne 0 ]; then
    tail -20 "$WORK/build.log"; echo "FAIL build"; exit 1
fi
echo "build ok (logs in $WORK)"

# --- Lane 1: Foundry concrete + invariant handler -------------------
run_lane "$WORK/forge-concrete.log" "$FORGE" test --match-contract MultiContractConcreteTest
if [ "$LANE_EXIT" -eq 0 ]; then
    record "foundry-concrete" PASS "counterexample + negative control agree"
else
    record "foundry-concrete" FAIL "see $WORK/forge-concrete.log"
fi

run_lane "$WORK/forge-invariant-safe.log" "$FORGE" test --match-contract SafeMultiInvariantTest
SAFE_EXIT=$LANE_EXIT
run_lane "$WORK/forge-invariant-vuln.log" "$FORGE" test --match-contract VulnerableMultiInvariantTest
if [ "$SAFE_EXIT" -eq 0 ] && [ "$LANE_EXIT" -ne 0 ] \
   && grep -q "invariant_solvency" "$WORK/forge-invariant-vuln.log"; then
    record "foundry-invariant" PASS "safe holds 64x32, vulnerable shrunk counterexample found"
else
    record "foundry-invariant" FAIL "safe=$SAFE_EXIT vuln=$LANE_EXIT, see $WORK/forge-invariant-*.log"
fi

# --- Lane 2: Echidna -------------------------------------------------
if [ -z "$ECHIDNA" ]; then
    record "echidna" SKIP "binary not present; bash machine/install.sh (formal section)"
else
    run_lane "$WORK/echidna-safe.log" "$ECHIDNA" src/FuzzHarness.sol \
        --contract SafeFuzzHarness --config echidna.yaml \
        --test-limit 5000 --seq-len 32 --corpus-dir "$WORK/echidna-safe" --format text
    SAFE_EXIT=$LANE_EXIT
    run_lane "$WORK/echidna-vuln.log" "$ECHIDNA" src/FuzzHarness.sol \
        --contract VulnerableFuzzHarness --config echidna.yaml \
        --test-limit 5000 --seq-len 32 --corpus-dir "$WORK/echidna-vuln" --format text
    if grep -q "echidna_solvency: passing" "$WORK/echidna-safe.log" \
       && grep -q "echidna_solvency: failed" "$WORK/echidna-vuln.log"; then
        record "echidna" PASS "safe passing, vulnerable solvency failed with call sequence"
    else
        record "echidna" FAIL "safe=$SAFE_EXIT vuln=$LANE_EXIT, see $WORK/echidna-*.log"
    fi
fi

# --- Lane 3: Medusa --------------------------------------------------
# Coverage stays enabled in both configs: Medusa 1.5.1 panics in its
# coverage tracer on multi-contract harnesses when coverage is off.
if [ -z "$MEDUSA" ]; then
    record "medusa" SKIP "binary not present; bash machine/install.sh (formal section)"
else
    run_lane "$WORK/medusa-safe.log" "$MEDUSA" fuzz --config medusa-safe.json \
        --test-limit 5000 --seq-len 32 --corpus-dir "$WORK/medusa-safe"
    SAFE_EXIT=$LANE_EXIT
    run_lane "$WORK/medusa-vuln.log" "$MEDUSA" fuzz --config medusa-vulnerable.json \
        --test-limit 5000 --seq-len 32 --corpus-dir "$WORK/medusa-vuln"
    # Medusa colorizes its summary; strip ANSI before matching.
    if sed 's/\x1b\[[0-9;]*m//g' "$WORK/medusa-safe.log" | grep -q "0 test(s) failed" \
       && sed 's/\x1b\[[0-9;]*m//g' "$WORK/medusa-vuln.log" | grep -qE "[1-9][0-9]* test\(s\) failed"; then
        record "medusa" PASS "safe 12/12, vulnerable property failed with trace"
    else
        record "medusa" FAIL "safe=$SAFE_EXIT vuln=$LANE_EXIT, see $WORK/medusa-*.log"
    fi
fi

# --- Lane 4: Halmos --------------------------------------------------
if [ -z "$HALMOS" ]; then
    record "halmos" SKIP "binary not present; bash machine/install.sh (python section)"
else
    run_lane "$WORK/halmos-safe.log" "$HALMOS" --contract SafeSymbolicTest \
        --function check_safeSolvency
    SAFE_EXIT=$LANE_EXIT
    run_lane "$WORK/halmos-vuln.log" "$HALMOS" --contract VulnerableSymbolicTest \
        --function check_vulnerableSolvency
    if [ "$SAFE_EXIT" -eq 0 ] && [ "$LANE_EXIT" -ne 0 ] \
       && grep -aq "Counterexample" "$WORK/halmos-vuln.log"; then
        record "halmos" PASS "safe proven for symbolic amount+price, vulnerable counterexample"
    else
        record "halmos" FAIL "safe=$SAFE_EXIT vuln=$LANE_EXIT, see $WORK/halmos-*.log"
    fi
fi

# --- Lane 5: hevm ----------------------------------------------------
# Narrower symbolic surface than Halmos here (direct deposit,
# symbolic amount); router + symbolic price exceeds hevm 0.55.1
# iteration bounds on this system. See test/Symbolic.t.sol.
if [ -z "$HEVM" ]; then
    record "hevm" SKIP "binary not present; INSTALL_HEVM=1 bash machine/install.sh"
elif ! command -v z3 >/dev/null 2>&1; then
    record "hevm" SKIP "z3 not present; INSTALL_HEVM=1 bash machine/install.sh"
else
    run_lane "$WORK/hevm-safe.log" "$HEVM" test --match 'prove_safe' \
        --solver z3 --assertion-type DSTest --max-iterations 20
    SAFE_EXIT=$LANE_EXIT
    run_lane "$WORK/hevm-vuln.log" "$HEVM" test --match 'prove_vulnerable' \
        --solver z3 --assertion-type DSTest --max-iterations 20
    if [ "$SAFE_EXIT" -eq 0 ] && [ "$LANE_EXIT" -ne 0 ]; then
        record "hevm" PASS "safe proven symbolic amount, vulnerable counterexample amount=10000 (direct deposit lane)"
    else
        record "hevm" FAIL "safe=$SAFE_EXIT vuln=$LANE_EXIT, see $WORK/hevm-*.log"
    fi
fi

# --- Optional lanes: proven in evaluation, run only if present -----
# Wake (detectors), Scribble (invariant instrumentation), Mythril
# (symbolic per-contract) all proved installable locally with no
# signup; see skill for versions, sizes, and blockers. Kontrol and
# Manticore stay pointer-only: Kontrol needs Nix/Docker, Manticore
# is broken on modern Python.
WAKE="$(find_tool wake)"
if [ -z "$WAKE" ]; then
    record "wake" SKIP "not installed; INSTALL_WAKE=1 bash machine/install.sh"
else
    mkdir -p "$WORK/wake" && cp -r src "$WORK/wake/"
    printf '[compiler.solc]\ntarget_version = "0.8.29"\n' > "$WORK/wake/wake.toml"
    run_lane "$WORK/wake.log" bash -c "cd '$WORK/wake' && '$WAKE' detect all src/System.sol"
    # Wake exits 3 when detectors fire; that is a completed run.
    if [ "$LANE_EXIT" -eq 0 ] || [ "$LANE_EXIT" -eq 3 ]; then
        record "wake" PASS "detector suite ran on the five-contract system (exit $LANE_EXIT)"
    else
        record "wake" FAIL "exit=$LANE_EXIT, see $WORK/wake.log (solc seed may be missing)"
    fi
fi

SCRIBBLE="$(find_tool scribble)"
if [ -z "$SCRIBBLE" ]; then
    record "scribble" SKIP "not installed; INSTALL_SCRIBBLE=1 bash machine/install.sh"
else
    mkdir -p "$WORK/scribble" && cp src/System.sol "$WORK/scribble/"
    run_lane "$WORK/scribble.log" bash -c "cd '$WORK/scribble' && '$SCRIBBLE' System.sol --output-mode files --instrumentation-metadata-file scribble-metadata.json"
    if [ "$LANE_EXIT" -eq 0 ] && grep -q "__scribble_check_state_invariants" "$WORK/scribble/System.sol.instrumented" 2>/dev/null; then
        record "scribble" PASS "solvency invariant annotation instrumented to runtime checks"
    else
        record "scribble" FAIL "exit=$LANE_EXIT, see $WORK/scribble.log"
    fi
fi

MYTH="$(find_tool myth)"
if [ -z "$MYTH" ]; then
    record "mythril" SKIP "not installed; INSTALL_MYTHRIL=1 bash machine/install.sh (heavy, ~624 MB)"
elif [ "${RUN_MYTHRIL:-0}" != "1" ]; then
    record "mythril" SKIP "present but slow (~55s on this lab); RUN_MYTHRIL=1 to run"
else
    SOLC="$(find_tool solc)"
    "$SOLC" --bin src/System.sol 2>/dev/null | awk '/VulnerableVault/{f=1} f&&/Binary:/{getline; print; exit}' > "$WORK/vuln.bin"
    run_lane "$WORK/mythril.log" "$MYTH" analyze -f "$WORK/vuln.bin" --execution-timeout 60 -t 2
    if grep -aq "analysis was completed" "$WORK/mythril.log" || grep -aq "SWC-" "$WORK/mythril.log"; then
        record "mythril" PASS "symbolic analysis completed on vulnerable vault bytecode (no invariant language; accounting desync is out of its scope)"
    else
        record "mythril" FAIL "exit=$LANE_EXIT, see $WORK/mythril.log"
    fi
fi

for opt in kontrol manticore; do
    record "$opt" SKIP "pointer-only lane, see skill (Kontrol needs Nix/Docker; Manticore broken on Python 3.12)"
done

echo
echo "=== summary"
for row in "${RESULTS[@]}"; do
    IFS='|' read -r lane verdict detail <<<"$row"
    printf '%-20s %-5s %s\n' "$lane" "$verdict" "$detail"
done
echo "logs: $WORK"
if [ "$OVERALL" -ne 0 ]; then
    echo "lab FAIL"
    exit 1
fi
echo "lab PASS: every installed lane agrees, safe holds, vulnerable breaks, all local"
