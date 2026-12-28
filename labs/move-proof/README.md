# Move capability proof lab

This original fixture compares a shared vault withdrawal that anyone can
call with a version gated by an admin capability. The Python harness models
the state transition and statically checks the Move-shaped source for the
capability parameter.

Run it with:

```bash
python3 labs/move-proof/run_lab.py
```

The vulnerable model lets a stranger drain the vault. The safe model
rejects the same call and accepts the capability holder. This is a local
logic and static-pattern proof, not a Sui compiler run. The Sui CLI was not
installed for this lab, so package compilation, object ownership, and
programmable transaction behavior still need the real toolchain on a real
target.

On a real package, trace every shared object mutation back to the
capability, witness, or sender check that authorizes it. A public function
that moves shared value without one of those is the finding shape.

Added cases: a capability type with `copy, drop` abilities, which a
holder can duplicate to a stranger, and a flash-loan receipt with the
`drop` ability, which breaks the hot-potato pattern and lets the
borrower keep the loan. Each runs the attack on the vulnerable model,
the same attack on the safe model, and a legitimate call on the safe
model as a negative control, with static checks on the fixtures.

What this proves: the ability and capability shapes in a local model.
What it does not prove: package behavior under the real Sui or Aptos
toolchain. No Move compiler ran here. Ability rules, object ownership,
and transaction-level hot-potato enforcement need the real compiler
and a local network.
