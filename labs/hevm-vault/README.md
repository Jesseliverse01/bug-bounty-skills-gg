# hevm vault lab

Local symbolic proof, no account, no key, no cloud. This lab is the
formal-verification lane's runnable shape: one invariant set against a
safe vault and a deliberately broken twin, proven with hevm.

`SafeVault` prices shares off the live asset/supply ratio and keeps
fee config owner-only. `VulnerableVault` credits full shares while
booking half the assets, prices claims 1:1 anyway, and lets anyone
set the fee. Two invariants cover both bugs:

- Solvency: `convertToAssets(totalSupply) <= totalAssets` after any
  deposit.
- Access control: a non-owner can never move `feeBps`.

Run it:

```bash
INSTALL_HEVM=1 bash machine/install.sh   # once: hevm + z3, local only
bash labs/hevm-vault/run.sh
```

`run.sh` fetches ds-test pinned into a cache directory outside the
repo, builds with `forge build --ast`, then runs hevm both ways: the
safe twin must prove, the vulnerable twin must fail with
counterexamples. If the vulnerable twin ever proves, the runner
exits nonzero, because a property suite that cannot fail is
decoration.

Verified locally with hevm 0.55.1, z3 4.12.6 and 5.5.0, Forge 1.11.0: safe
solvency and access control PASS for all symbolic inputs inside the
stated bounds; vulnerable solvency fails with counterexample
`amount = 2` and vulnerable access control fails with a concrete fee
value. hevm 0.58.0 crashes on this lab with an internal
symbolic-caller storage error, so the pin stays at 0.55.1 until a
newer release passes both directions.

Honest limits against a cloud prover: hevm proves the paths it can
explore inside loop and branching bounds, on one contract surface at
a time. Multi-contract parametric rules, ghost-variable summaries,
and very deep state spaces are where it runs out of road; Halmos,
Echidna, and Medusa cover the neighboring ground locally, and the
`formal-verification` skill routes between them. What hevm gives back
is zero signup friction: the whole lane runs offline on the hunting
machine.
