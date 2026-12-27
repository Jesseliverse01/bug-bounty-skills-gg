# ZK constraint proof lab

This small original lab shows the shape of two circuit failures without
pretending a toy model is a production prover. The vulnerable model leaves
the validity signal under-constrained and never binds the public amount to
the private balance. The safe model constrains both.

Run it with:

```bash
python3 labs/zk-proof/run_lab.py
```

The runner searches a bounded witness space. It must find an accepted
withdrawal above balance in the vulnerable model and no accepted
counterexample in the safe model. The Circom-shaped files are reading
fixtures for the same constraints. They are not compiled here, and no
zkbugs case is claimed as reproduced.

Use the pattern on a real circuit by listing every signal that decides
validity, then checking that public inputs, nullifiers, amounts, and
recipient data are constrained into the statement the verifier accepts.

Added cases: nullifier reuse (the verifier never records the spent
nullifier, so one proof withdraws twice), recipient not bound into
the statement (a seen proof can be resubmitted paying someone else),
and a missing range check where `balance - amount` wraps in the field
and still passes. Each runs the attack on the vulnerable model, the
same attack on the safe model, and a legitimate withdrawal on the
safe model as a negative control.

What this proves: the constraint and verifier-bookkeeping shapes in a
bounded toy model. What it does not prove: soundness of any real
circuit. No Circom compiler, prover, or verifier ran here, and the
toy field prime is not a production curve. Real checks need the
circuit compiled, witness generation attacked directly, and the
verifier contract read for nullifier and public-input handling.
