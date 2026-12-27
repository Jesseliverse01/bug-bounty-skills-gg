---
name: l2-rollup-security
description: L2 rollup security lane — sequencer and batcher trust, proposer and prover bonds, fraud and validity proof binding, forced inclusion, withdrawal paths, data availability, and upgrade keys. Use when the target is a rollup, an L2 bridge, or a protocol whose safety depends on L2 finality assumptions.
---

# L2 Rollup Security

Rollup bugs pay at bridge scale. The contracts are only half the
system; the other half is who can sequence, propose, prove, and
finalize, what bond they posted, and what happens when they stop
or turn hostile. Audit the operator set with the same suspicion as
the code.

## Map the operator set

- Sequencer: who orders transactions, can it censor, reorder for
  MEV, or halt? What is the forced-inclusion path when it does,
  and how long until L1 inclusion is guaranteed?
- Batcher and data availability: where batch data lands, L1
  calldata, blobs, or an external DA layer with its own committee.
  Data withheld means state cannot be reconstructed and challenges
  cannot be built.
- Proposer and prover: bond size versus value secured, who may
  propose, permissioned whitelist or open, proof generation
  centralization.
- Finalization: challenge window length, who can challenge, cost
  to challenge, and whether one honest challenger actually exists
  and is incentivized.
- Upgrade keys: security council multisig, threshold, timelock,
  and whether upgrades can bypass the challenge window entirely.
  A council that can upgrade instantly can steal instantly; price
  that honestly in the report.

## Proof binding

Every proof must bind every domain field: chain id, rollup id,
batch number, previous state root, new state root, withdrawal
root. A proof valid on a testnet, a sibling rollup, or an earlier
batch is a replay with bridge money attached. Check:

- Fraud proof games: bisection honesty, timeout handling, bond
  slashing actually reachable, clock manipulation by the sequencer.
- Validity proofs: verifier contract correctness, trusted setup
  provenance, circuit under-constraining (see `zk-circuit-audit`),
  aggregation proofs that skip a batch.
- Withdrawal proofs: Merkle root binding, nullifier or nonce
  replay, withdrawal delay enforced on L1, not just in the UI.

## Protocol-on-L2 traps

Protocols deployed on an L2 inherit its failure modes:

- Sequencer downtime: oracle heartbeat and liquidation logic that
  assumes blocks keep coming. Check sequencer-uptime feeds and
  grace periods after restart.
- Reorg and finality: L2 soft confirmation treated as final by a
  bridge or exchange integration.
- Gas and fee market differences: refund assumptions, precompiles
  that behave differently, block number and timestamp semantics.
- Cross-domain messengers: aliased L1 addresses, replay across
  domains, message sender checks that trust the wrong bridge.

## Negative control and kill criteria

The lane is clean when a halted sequencer cannot censor past the
forced-inclusion window, withheld data cannot finalize state,
proofs bind every domain field, withdrawals need a finalized
valid state, and upgrade keys sit behind a timelock longer than
the exit window. If the design is a permissioned sequencer with
instant council upgrades, that is a trust assumption to state
plainly, not automatically a payable finding.

## Lab

`labs/l2-rollup-forge/` runs the real Scroll `L1ScrollMessenger`
(MIT, fetched pinned outside the repo) behind a proxy, next to a
stripped relay with the same shape and no checks. The stripped
relay accepts a forged withdrawal message claiming a trusted L2
sender and pays it twice. The real messenger rejects the forgery on
the Merkle proof against the finalized batch's withdraw root,
rejects a valid proof before finalization, binds the claimed
sender into the leaf, and records execution so the honest message
relays exactly once. Run it with `bash labs/l2-rollup-forge/run.sh`.
Know the limit before citing it: the rollup behind the messenger
is a mock that answers finalization and withdraw-root queries, so
the lab proves the relay checks, not batch commitment or ZK
verification. The older `labs/l2-rollup-proof/` Python model covers
sequencer censorship, DA withholding, proof binding, and upgrade
timelocks in miniature.
