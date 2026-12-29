---
name: l1-node-consensus-audit
description: Audit a Bitcoin-style L1 node and its fork surfaces: UTXO state transitions, script and Taproot verification, issuance and reorg, P2P message parsing and mempool policy, Plonky2/STARK proof-of-work binding, XMSS stateful signatures, SPV compact filters, and wallet key handling, with differential-versus-upstream triage and a regtest reproduction harness. Use when scope is a full node, light client, wallet, or proof-gated mining chain rather than a smart contract.
---

# L1 node consensus audit

An L1 node pays for state-transition bugs, not for style. The
question is always the same shape: can an unauthenticated peer or
miner make honest nodes accept a state they should reject, reject
a state they should accept, or crash trying. Everything in this
lane is graded against that question, and nothing is a finding
until it reproduces on a private regtest or simnet with a
negative control. Mainnet exploitation voids most L1 bounties and
is never the proof path.

## Machine lane

`machine/l1_node_audit.py audit spec.json` grades an
observed-configuration spec across 26 checks in ten lanes.
`scan <path>` flags surface signals in Go, Rust, and C source.
`diff upstream.json fork.json` classifies fork files against
upstream by content hash. `harness` emits the regtest and P2P
fuzz plan, `fuzz` emits deterministic malformed peer-message
seed cases as data, and `auto` folds all four stages into one
verdict with a NOT RUN denominator. The machine opens no
sockets and proves nothing by itself; it decides where eyes go
first and keeps unobserved checks labelled NOT RUN.

## Differential first on a fork

Most L1 targets are forks. The node descends from a Bitcoin
implementation, the wallet from its wallet sibling, the light
client from a neutrino-style library, the proof system from a
STARK framework. That lineage decides value before any code
reading:

- Inherited files are upstream-dupe risk. A bug there may
  already be public, and fork programs commonly cut or zero
  the reward for known upstream issues. Check the upstream
  issue tracker and release notes before investing.
- New and modified consensus-path files are the payable
  surface. The fork's own issuance, proof binding, signature
  scheme, and peer extensions are where its authors wrote
  fresh state-transition code.
- Hash equality is not semantic equality after a rebase.
  A file that differs only by renamed identifiers is still
  inherited logic; read the diff, not just the classification.

## UTXO, issuance, and reorg

- The spent-output check and UTXO removal must be one atomic
  transition. Any path that validates against a snapshot and
  commits later is a double-spend candidate, especially
  across block connection, mempool acceptance, and wallet
  coin selection running concurrently.
- Value sums need checked arithmetic against the supply
  bound on every path, including fee calculation and any
  secondary reward leg a proof-of-work certificate adds.
  Overflow that only triggers near the bound is still
  consensus-critical.
- Coinbase maturity, subsidy schedule by height, and any
  halving or emission curve change must bind to the block
  being validated, not to the node's current tip. Off-by-one
  at a schedule boundary is the classic fork bug.
- Reorg must restore the exact prior UTXO set: spent outputs
  back, created outputs gone, coinbase state exact. Test
  disconnect and reconnect across a maturity boundary and
  across a schedule boundary, not just at the tip.
- Unbounded reorg work is a denial-of-service surface. A peer
  that can pin the node in repeated deep validation wins
  without breaking consensus.

## Script and Taproot

- The signature hash must bind everything the fork's
  transaction format adds: amounts, script, sequence, annex,
  and any extension fields. An unbound field is a replay or
  malleability candidate.
- Key-path Taproot spends verify the tweaked output key.
  Verifying the internal key, or skipping the tweak when a
  script tree is present, is a spend-anyone bug.
- Script-path spends verify the tapleaf merkle proof and
  control-block parity. Check leaf version handling: unknown
  leaf versions must follow the upgrade rules, not fall
  through to accept.
- Resource limits are consensus-adjacent: script size,
  opcode count, sigops, and stack depth keep validation cost
  bounded. A limit enforced in mempool policy but not in
  block validation is a miner-only denial-of-service.

## P2P parsing and mempool policy

- Message length is capped before allocation, never trusted
  from the header. Inventory counts, header counts, and
  filter sizes get the same treatment: count first, allocate
  after the cap.
- Checksum and network magic verify before the payload
  reaches a handler. Handlers validate before indexing and
  contain panics; one malformed message must not kill the
  daemon. The fuzz seed cases in the machine lane cover
  lying length, truncation, bad checksum, oversized counts,
  and unknown commands.
- Mempool policy and consensus validity are different
  verdicts. A transaction that is policy-rejected but
  consensus-valid is fine; code that treats policy rejection
  as invalidity in block validation splits the network.
- Mempool bounds and eviction are the unauthenticated
  memory surface. Orphan handling, package limits, and
  replacement rules each deserve a bound and a test.

## Proof-of-work proof systems

When work is proven with a STARK or Plonky2-style circuit
instead of hash grinding, the verifier is consensus:

- Public inputs must bind the block header, the work or
  target claim, and the miner or payout identity. An unbound
  proof replays across blocks, heights, or miners, and
  mining without work is the canonical critical in these
  programs.
- Verifier failure rejects. Error, timeout, missing cache,
  malformed proof bytes, and FFI panic all end in rejection,
  never in a fall-through accept. Read the error path, not
  just the happy path.
- The FFI boundary between the node language and the proof
  library is a memory-safety surface: lengths, ownership,
  and who frees what, on both sides. Unsafe blocks and cgo
  calls near proof bytes get read line by line.
- Soundness parameters are pinned by consensus, not
  negotiated by the prover: FRI blowup factor, query count,
  grinding bits, and field choice. A parameter the prover
  can lower is a soundness dial.
- Constraint completeness is the circuit question: every
  public input constrained, no witness value free to choose
  the result. Route deep circuit work to `zk-circuit-audit`
  and keep the binding checks here.

## Stateful hash signatures

XMSS and its relatives are stateful, and state is the bug:

- An index must never repeat. Crash, restore from backup,
  cloned wallet, concurrent signers, and virtual-machine
  snapshot rollback are all reuse paths. Reuse is key
  compromise, graded critical.
- The next index persists durably before the signature is
  released. Persist-after-sign loses the race against a
  crash between signing and writing.
- Parameter sets match exactly between signer and verifier:
  tree height, hash function, Winternitz parameter, and
  address encoding. A mismatch that still verifies is a
  forgery surface.
- Multi-device and threshold setups multiply the state
  problem. Any design where two processes can sign from one
  tree needs a locking or partitioning proof, not a comment.
- Route parameter-set and hybrid questions to
  `quantum-security-hunting`; this lane owns the state
  lifecycle.

## Light client and wallet

- Compact block filters need an omission check. A lying
  peer that hides wallet-relevant outputs must be detectable,
  usually by cross-checking filter headers against peers or
  commitments.
- The light client verifies header proof-of-work and
  difficulty transitions itself. Trusting a peer's chain
  work claim is a balance-forgery surface.
- Wallet change outputs, fee calculation, and coin
  selection leak funds without any consensus bug. Verify
  change goes to a wallet-controlled script on every path,
  including replacement and batching.
- Wallet RPC binds locally and authenticates by default.
  Grade reachability honestly: some programs exclude
  findings that need authenticated RPC, so an unauthenticated
  path or a key-handling flaw is the payable shape.

## Go and native audit notes

- Goroutine-shared chain state without a lock discipline is
  the fork's most likely fresh bug. Map which goroutines
  touch the UTXO set, mempool, and peer state, and check
  the lock ordering between them.
- Deferred unlocks, channel closes, and context cancellation
  on peer disconnect are where nodes wedge or double-process.
- Native proof and signature code reached through cgo or
  Rust FFI inherits C memory rules. Length checks belong on
  both sides of the boundary, and error codes must not be
  ignorable by the caller.

## Proof standard

A candidate becomes a finding only with all of these:

- Reproduction on regtest, simnet, or a private network
  from the exact release in scope, commit recorded.
- Pre and post state captured: tip hash, UTXO set delta,
  balances, and the peer messages or block that caused it.
- A negative control: the same input rejected with the
  guard intact, or against upstream, so the fork delta is
  isolated.
- Deterministic replay: seed, corpus, and commands recorded
  so a triager reproduces byte-for-byte.
- Severity in the program's own language, with the
  mainnet-affecting argument explicit. Code not yet active
  on mainnet and theory without a proof are commonly
  ineligible; say which release activates the path.

## Rating

Critical is coin theft, issuance beyond schedule, proof
acceptance without work, signature-index reuse, or a
consensus split an unauthenticated peer can trigger. High is
reorg corruption, light-client balance forgery, wallet fund
leak, or a remote daemon crash. Medium is bounded
denial-of-service and policy confusion with a miner or peer
prerequisite. Anything inherited unchanged from upstream is
graded with its dupe risk stated first, before severity.
