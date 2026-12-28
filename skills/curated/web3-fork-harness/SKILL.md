---
name: web3-fork-harness
description: Prove Web3 findings with the local harness — Slither static analysis plus Foundry fork and invariant-fuzz templates in machine/web3. Use when a contract suspicion needs a runnable PoC before it counts as a finding.
---

# Web3 Fork Harness

Harness lives in `machine/web3/`. Static analysis finds smoke; a fork PoC
is the fire. No mainnet keys, no live transactions, Jesse submits.

## Flow

1. `machine/web3/analyze.sh <contract>` — Slither pass. High findings are
   leads, not verdicts. Slither has no generic missing-access-control
   detector; read access control by hand.
2. Pick the invariant the bug breaks (solvency, accounting sum, ownership).
   Write it before the exploit.
3. Adapt `machine/web3/foundry/` templates: fork test pinned to a block via
   RPC env var, invariant test with handler plus ghost variables.
4. PoC must fail on vulnerable code and pass after the mental patch. A PoC
   that only shows a revert proves nothing.
5. Record block number, addresses, and exact commands in the report draft.

## Honest limits

Aderyn is retired upstream; Slither is the static engine here. Fork tests
need an RPC the operator supplies. Local proof in
`machine/web3/ANALYSIS-PROOF.md`.
