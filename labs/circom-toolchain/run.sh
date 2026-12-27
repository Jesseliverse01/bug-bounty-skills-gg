#!/usr/bin/env bash
# Circom toolchain lab: compile an under-constrained circuit and a safe
# version, then run real Groth16 proving with snarkjs.
#
# Tools live outside the repo so nothing large gets committed:
#   TOOLCHAIN_DIR  default ~/workspace/hunt-machine/toolchains/circom
#   CIRCOM_BIN     default $TOOLCHAIN_DIR/bin/circom
#   SNARKJS_BIN    default $TOOLCHAIN_DIR/node_modules/.bin/snarkjs
# If the pinned tools are missing and no override was given, this script
# installs them into TOOLCHAIN_DIR (Linux x86_64 only for the circom
# binary; on anything else, install circom yourself and set CIRCOM_BIN).
#
# The powers of tau here is a throwaway local setup with fixed entropy.
# It is not a production ceremony and must never be used as one.
#
# Build artifacts land in ./build and are deleted at the end unless
# KEEP_BUILD=1 is set.
set -u
export NO_COLOR=1

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="$LAB_DIR/build"
TOOLCHAIN_DIR="${TOOLCHAIN_DIR:-$HOME/workspace/hunt-machine/toolchains/circom}"
CIRCOM_BIN="${CIRCOM_BIN:-$TOOLCHAIN_DIR/bin/circom}"
SNARKJS_BIN="${SNARKJS_BIN:-$TOOLCHAIN_DIR/node_modules/.bin/snarkjs}"

CIRCOM_VERSION="2.2.3"
CIRCOM_SHA256="85342c7ff332d948df7c0c50ecf201e6129349aef550ce873f3c811b79fe53a3"
SNARKJS_VERSION="0.8.1"

FAILURES=0
pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; FAILURES=$((FAILURES + 1)); }
die() { echo "ERROR: $1" >&2; exit 1; }

install_tools() {
    if [ ! -x "$CIRCOM_BIN" ]; then
        [ "$(uname -s)-$(uname -m)" = "Linux-x86_64" ] || \
            die "circom not found at $CIRCOM_BIN and auto-install only supports Linux x86_64; set CIRCOM_BIN"
        echo "Installing circom $CIRCOM_VERSION into $TOOLCHAIN_DIR/bin"
        mkdir -p "$(dirname "$CIRCOM_BIN")"
        curl -fL -o "$CIRCOM_BIN" \
            "https://github.com/iden3/circom/releases/download/v$CIRCOM_VERSION/circom-linux-amd64" \
            || die "circom download failed"
        echo "$CIRCOM_SHA256  $CIRCOM_BIN" | sha256sum -c - \
            || die "circom sha256 mismatch, refusing to use it"
        chmod +x "$CIRCOM_BIN"
    fi
    if [ ! -x "$SNARKJS_BIN" ]; then
        command -v npm >/dev/null || die "snarkjs not found at $SNARKJS_BIN and npm is missing; set SNARKJS_BIN"
        echo "Installing snarkjs $SNARKJS_VERSION into $TOOLCHAIN_DIR"
        mkdir -p "$TOOLCHAIN_DIR"
        if [ ! -f "$TOOLCHAIN_DIR/package.json" ]; then
            printf '{\n  "name": "circom-toolchain-lab",\n  "private": true,\n  "version": "1.0.0",\n  "dependencies": { "snarkjs": "%s" }\n}\n' \
                "$SNARKJS_VERSION" > "$TOOLCHAIN_DIR/package.json"
        fi
        (cd "$TOOLCHAIN_DIR" && npm install --no-audit --no-fund) \
            || die "npm install failed"
    fi
}

# Prove one case and check the public signals match exactly.
# Args: circuit, input file, expected public signals as "a,b,c", label
prove_and_verify() {
    local circuit="$1" input="$2" expected="$3" label="$4"
    local wtns="$BUILD_DIR/${circuit}_case.wtns"
    local proof="$BUILD_DIR/${circuit}_proof.json"
    local public="$BUILD_DIR/${circuit}_public.json"

    if ! "$SNARKJS_BIN" wtns calculate \
            "$BUILD_DIR/${circuit}_js/${circuit}.wasm" "$input" "$wtns" \
            >"$BUILD_DIR/${circuit}_wtns.log" 2>&1; then
        fail "$label: witness generation failed (see build/${circuit}_wtns.log)"
        return
    fi
    if ! "$SNARKJS_BIN" groth16 prove \
            "$BUILD_DIR/${circuit}_final.zkey" "$wtns" "$proof" "$public" \
            >"$BUILD_DIR/${circuit}_prove.log" 2>&1; then
        fail "$label: proving failed (see build/${circuit}_prove.log)"
        return
    fi
    local got
    got="$(python3 -c 'import json,sys; print(",".join(json.load(open(sys.argv[1]))))' "$public")"
    if [ "$got" != "$expected" ]; then
        fail "$label: public signals [$got], expected [$expected]"
        return
    fi
    if "$SNARKJS_BIN" groth16 verify \
            "$BUILD_DIR/${circuit}_verification_key.json" "$public" "$proof" \
            >"$BUILD_DIR/${circuit}_verify.log" 2>&1 \
            && grep -q "OK!" "$BUILD_DIR/${circuit}_verify.log"; then
        pass "$label: proof verifies, public signals [$got] (accepted,balance,amount)"
    else
        fail "$label: proof did not verify (see build/${circuit}_verify.log)"
    fi
}

install_tools
command -v python3 >/dev/null || die "python3 is required to check public signals"

echo "circom:  $("$CIRCOM_BIN" --version 2>&1 | head -1)  ($CIRCOM_BIN)"
echo "snarkjs: $SNARKJS_VERSION pinned  ($SNARKJS_BIN)"
echo "node:    $(node --version 2>/dev/null || echo missing)"

rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"

for circuit in vulnerable safe; do
    if "$CIRCOM_BIN" "$LAB_DIR/$circuit.circom" --r1cs --wasm --sym \
            -o "$BUILD_DIR" >"$BUILD_DIR/${circuit}_compile.log" 2>&1; then
        constraints="$(grep -E 'non-linear constraints|linear constraints' \
            "$BUILD_DIR/${circuit}_compile.log" | tr '\n' ' ')"
        pass "compile $circuit.circom ($constraints)"
    else
        cat "$BUILD_DIR/${circuit}_compile.log"
        die "compiling $circuit.circom failed"
    fi
    "$SNARKJS_BIN" r1cs info "$BUILD_DIR/$circuit.r1cs" 2>&1 \
        | sed 's/\x1b\[[0-9;]*m//g' | grep -E "Constraints|Public|Outputs" \
        | sed "s/^/  $circuit /"
done

# Throwaway local setup. Fixed entropy on purpose: anyone can reproduce
# this, which is exactly why it proves nothing about production security.
echo "Running local powers of tau (lab only, not a production ceremony)..."
"$SNARKJS_BIN" powersoftau new bn128 11 "$BUILD_DIR/pot_0000.ptau" \
    >"$BUILD_DIR/ptau.log" 2>&1 || die "powersoftau new failed"
"$SNARKJS_BIN" powersoftau contribute "$BUILD_DIR/pot_0000.ptau" \
    "$BUILD_DIR/pot_0001.ptau" --name="lab only" \
    -e="lab-only-fixed-entropy-not-a-ceremony" >>"$BUILD_DIR/ptau.log" 2>&1 \
    || die "powersoftau contribute failed"
"$SNARKJS_BIN" powersoftau prepare phase2 "$BUILD_DIR/pot_0001.ptau" \
    "$BUILD_DIR/pot_final.ptau" >>"$BUILD_DIR/ptau.log" 2>&1 \
    || die "powersoftau prepare phase2 failed"

for circuit in vulnerable safe; do
    "$SNARKJS_BIN" groth16 setup "$BUILD_DIR/$circuit.r1cs" \
        "$BUILD_DIR/pot_final.ptau" "$BUILD_DIR/${circuit}_0000.zkey" \
        >"$BUILD_DIR/${circuit}_setup.log" 2>&1 \
        || die "groth16 setup failed for $circuit"
    "$SNARKJS_BIN" zkey contribute "$BUILD_DIR/${circuit}_0000.zkey" \
        "$BUILD_DIR/${circuit}_final.zkey" --name="lab only" \
        -e="lab-only-fixed-entropy-$circuit" \
        >>"$BUILD_DIR/${circuit}_setup.log" 2>&1 \
        || die "zkey contribute failed for $circuit"
    "$SNARKJS_BIN" zkey export verificationkey \
        "$BUILD_DIR/${circuit}_final.zkey" \
        "$BUILD_DIR/${circuit}_verification_key.json" \
        >>"$BUILD_DIR/${circuit}_setup.log" 2>&1 \
        || die "verification key export failed for $circuit"
done
pass "groth16 setup for both circuits"

# The attack: withdraw 1000 against a balance of 10, valid hint set to 1.
prove_and_verify vulnerable "$LAB_DIR/inputs/attack.json" "1,10,1000" \
    "vulnerable + attack (amount 1000 > balance 10)"

# The same input against the safe circuit must not even produce a witness.
if "$SNARKJS_BIN" wtns calculate "$BUILD_DIR/safe_js/safe.wasm" \
        "$LAB_DIR/inputs/attack.json" "$BUILD_DIR/safe_attack.wtns" \
        >"$BUILD_DIR/safe_attack.log" 2>&1; then
    fail "safe + attack: witness generation succeeded, it must not"
else
    reason="$(grep -o 'Assert Failed[^"]*' "$BUILD_DIR/safe_attack.log" | head -1)"
    pass "safe + attack: witness generation rejected ($reason)"
fi

# Negative control: an honest withdrawal still proves and verifies.
prove_and_verify safe "$LAB_DIR/inputs/honest.json" "1,1000,10" \
    "safe + honest (amount 10 <= balance 1000)"

if [ "${KEEP_BUILD:-0}" != "1" ]; then
    rm -rf "$BUILD_DIR"
    echo "Cleaned build/ (set KEEP_BUILD=1 to keep artifacts)"
fi

if [ "$FAILURES" -eq 0 ]; then
    echo "RESULT: PASS (all checks)"
    exit 0
fi
echo "RESULT: FAIL ($FAILURES check(s) failed)"
exit 1
