---
name: consensus-crypto-implementation
description: Consensus client and cryptographic implementation lane — BLS subgroup and rogue-key checks, threshold signatures, ECDSA nonce misuse, hash-to-curve and domain separation, gossip and mempool divergence, and differential fuzzing across client implementations. Use on validator, bridge, IBC, MPC, or crypto-library targets.
---

# Consensus and Crypto Implementation

This is the emptiest lane in most bounty loadouts and some of the
largest payouts in the industry: one missing subgroup check or one
client divergence is a chain-level Critical. The work is reading
spec against code and fuzzing implementations against each other.

## BLS and aggregate signatures

- Subgroup checks on public keys and signatures, every entry
  point, including keys loaded from state rather than submitted.
- Rogue-key attacks: aggregate verification without proof of
  possession lets an attacker cancel honest keys. Check PoP at
  registration, not just at use.
- Aggregate-only verification traps: batch verification that
  accepts when individual signatures fail in compensating ways.
- Hash-to-curve suite and DST strings: wrong domain separation
  tag means signatures replay across protocols or versions.
- Zero keys, identity elements, and small-order points accepted
  anywhere in the path.

## Threshold and MPC signing

- Share validation on receipt: a malicious share that passes
  verification and poisons the combined signature or leaks the key
  across sessions.
- Abort handling: identifiable abort versus silent restart loops
  an attacker uses to bias nonce generation.
- Nonce generation: reuse, recurrence, or biased randomness in
  ECDSA and Schnorr. One reused nonce is the private key. Check
  deterministic nonce derivation and its domain separation.
- Secret zeroization, constant-time comparison, and randomness
  sources in JS/TS and Rust libraries alike. Timing and memory
  bugs in wallet crypto pay like logic bugs.

## Consensus and networking

- Equivocation and double-sign evidence: can it be forged against
  an honest validator, or suppressed for a dishonest one?
- Proposer and committee manipulation: randomness beacon bias,
  committee selection grinding, commitment schemes that open early.
- IBC and light-client paths: timeout reentrancy, proof height
  confusion, client state rollback, misbehavior evidence handling.
- Gossip and mempool: parser edge cases in block and transaction
  decoding, resource exhaustion through crafted messages, peer
  scoring that can eclipse honest nodes.
- ELF and sBPF loader style parsers wherever bytecode is loaded:
  length fields, relocation, and verifier bypasses.

## Differential fuzzing

Run two implementations of the same spec on the same inputs:
block decoding, signature verification, state transition, gossip
message handling. Divergence is the finding, even before you know
which side is wrong, because consensus splits on divergence.
Commonware-style continuous fuzzing across many targets is the
model; a weekend version is a corpus, a harness per parser, and a
diff oracle. Record spec-versus-code divergences separately from
code bugs; judges pay differently for each.

## Kill criteria

Park it when key and signature validation is complete at every
entry point, PoP is enforced, nonce generation is deterministic
and domain-separated, differential fuzzing shows no divergence,
and gossip parsers survive malformed input without resource
exhaustion. Anything less on a validator or bridge target stays
open.
