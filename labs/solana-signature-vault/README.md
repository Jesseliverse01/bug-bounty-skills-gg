# Solana signature vault mutation lab

An original Python model of the failure shapes in
`skills/curated/solana-signature-vault-audit/`: dual-signature
vaults where an Ed25519 signature pairs with ML-DSA-44, verified
inside a pinocchio-style program with hand-written account checks.

Ten cases, each run three ways: the attacker call against a
vulnerable model, the same call against a safe model, and a
legitimate call against the safe model as a negative control.
Cases: truncated ML-DSA signature, ML-DSA context replay across
protocols, amount swapped after signing, instructions sysvar
substitution (planted Ed25519 instruction), PDA account
substitution, order replay, expired order, close-reopen with an
old order, token program substitution in the burn CPI, and
amount-plus-fee u64 overflow. A mutation sweep then flips bytes
across the 2,420-byte signature and every signed order field; the
safe model must reject all of them and accept the honest seed.

Run it with:

```bash
python3 labs/solana-signature-vault/run_lab.py
```

What this proves: the shape of each missing check, and that adding
the check rejects the attack while keeping the honest path working,
in a small deterministic model.

What this does not prove: anything about a real program. The
signatures here are keyed hashes standing in for Ed25519 and
ML-DSA-44, no Solana toolchain or LiteSVM ran, and no cluster,
account, or key was touched. On a real target, the same cases run
against the compiled program in LiteSVM with known test keys
before any claim is made, exactly as the skill describes.
