# Circom toolchain lab: under-constrained withdrawal

This lab compiles two small Circom circuits with the real toolchain and
runs actual Groth16 proving with snarkjs. It is the compiled counterpart
to `labs/zk-proof`, which only models the same bug shape in Python.

Both circuits share one interface. `balance` and `amount` are public
inputs, `valid` is a private hint from the prover, and `accepted` is the
public output. A verifier that trusts this statement checks the public
signals `[accepted, balance, amount]`.

The vulnerable circuit sets `accepted <== valid` and constrains nothing
else. The public inputs are in the statement, but no constraint ties
them to the output, so the prover asserts validity instead of the
circuit deriving it. It compiles to zero constraints, which is the
whole bug in one number.

The safe circuit adds the missing check. It range-checks `balance`,
`amount`, and `balance - amount` to 32 bits each with a hand-written
bit decomposition, so `amount > balance` wraps around the field prime
and no witness exists. `valid` is also forced to be a boolean. That
comes to 101 constraints.

## Run it

```bash
bash labs/circom-toolchain/run.sh
```

The script uses tools from `~/workspace/hunt-machine/toolchains/circom`
by default and installs the pinned versions there if they are missing,
so a fresh machine reproduces the lab end to end. Point it elsewhere
with `TOOLCHAIN_DIR`, or set `CIRCOM_BIN` / `SNARKJS_BIN` directly.
Auto-install of the circom binary covers Linux x86_64; on other
platforms, install circom yourself and set `CIRCOM_BIN`. Node and npm
are required for snarkjs, and python3 checks the public signals.

Build artifacts (r1cs, wasm, ptau, zkey, proofs) go to
`labs/circom-toolchain/build/` and are deleted when the script ends.
Set `KEEP_BUILD=1` to keep them for inspection. Nothing generated is
committed; the lab `.gitignore` covers the artifact types.

## Pinned versions

| Tool | Version | Source |
|---|---|---|
| circom | 2.2.3 | `iden3/circom` release binary `circom-linux-amd64`, sha256 `85342c7ff332d948df7c0c50ecf201e6129349aef550ce873f3c811b79fe53a3` |
| snarkjs | 0.8.1 | npm, installed locally in the toolchain dir |
| node | v24.22.1 | version used for the recorded run |

The toolchain install is about 68 MB total: roughly 13 MB for the
circom binary and the rest for snarkjs and its dependencies.

## What the script checks

1. Both circuits compile, and their constraint counts are printed.
2. A local powers of tau (bn128, power 11) and Groth16 setup run for
   both circuits.
3. Attack input (`balance=10`, `amount=1000`, `valid=1`) against the
   vulnerable circuit: witness, proof, and verification must succeed
   with public signals `[1, 10, 1000]`. A withdrawal ten times the
   balance verifies.
4. The same attack input against the safe circuit: witness generation
   must fail.
5. Honest input (`balance=1000`, `amount=10`, `valid=1`) against the
   safe circuit: proof must verify with public signals `[1, 1000, 10]`.
   This is the negative control, so a safe circuit that rejects
   everything would still fail the lab.

## Recorded result

Run on 2026-12-27 22:57 WIB, about 40 seconds with tools already
installed. A second run with an empty `TOOLCHAIN_DIR` also passed,
including the download, checksum check, and npm install.

```text
circom:  circom compiler 2.2.3
snarkjs: 0.8.1 pinned
node:    v24.22.1
PASS: compile vulnerable.circom (non-linear constraints: 0 linear constraints: 0)
  vulnerable # of Constraints: 0, Public Inputs: 2, Outputs: 1
PASS: compile safe.circom (non-linear constraints: 97 linear constraints: 4)
  safe # of Constraints: 101, Public Inputs: 2, Outputs: 1
PASS: groth16 setup for both circuits
PASS: vulnerable + attack (amount 1000 > balance 10): proof verifies, public signals [1,10,1000]
PASS: safe + attack: witness generation rejected (Assert Failed, Withdraw line 41)
PASS: safe + honest (amount 10 <= balance 1000): proof verifies, public signals [1,1000,10]
RESULT: PASS (all checks)
```

## What this proves, and what it does not

It proves the under-constrained shape with the real compiler and
prover: a public statement the verifier accepts can carry an
`accepted=1` that no constraint earned, and adding the range check
kills that exact counterexample while keeping the honest path working.

It does not prove anything about a production system. The powers of
tau is a throwaway local setup with fixed, published entropy. Anyone
can reproduce that toxic waste, so these keys must never be used
outside the lab. There is no verifier contract here, no nullifier or
commitment binding the balance to real state, and the 32-bit range
check is sized for this toy. On a real circuit, the same review means
listing every signal that decides validity, confirming each one is
constrained into the public statement, and attacking witness
generation directly instead of trusting the template names.
