# Solana / Anchor account validation proof lab

An original Python model of the account checks that decide most Solana
program bugs. Six cases, each run three ways: the attacker call against
a vulnerable model, the same call against a safe model, and a legitimate
call against the safe model as a negative control.

Cases: missing signer check, missing owner check (account substitution),
non-canonical PDA bump, CPI to a caller-supplied program id, unvalidated
remaining accounts, and Token-2022 transfer hook substitution with the
hook's extra account metas dropped.

Run it with:

```bash
python3 labs/solana-anchor-proof/run_lab.py
```

What this proves: the shape of each missing check, and that adding the
check rejects the attack while keeping the honest path working, in a
small deterministic model.

What this does not prove: anything about a real Anchor program. The
`.rs` files are reading fixtures that show the Anchor-shaped version of
each check. They are not compiled here, no Solana or Anchor toolchain
ran, no cluster was touched, and the toy PDA derivation skips the
ed25519 off-curve requirement. On a real program, map every account in
the instruction context to its signer, owner, seeds and bump, and
discriminator checks, then confirm with the real toolchain and a local
validator.
