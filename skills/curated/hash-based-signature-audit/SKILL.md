---
name: hash-based-signature-audit
description: Audit hash-based signature schemes (XMSS, WOTS+, LMS, SPHINCS+/SLH-DSA, leanXMSS) for one-time key reuse, state management failures, Merkle path verification bugs, and parameter set mismatches. Use on post-quantum signature targets, validator key schemes, and any stateful hash-based signer.
---

# Hash-Based Signature Audit

Hash-based signatures trade algebra for state. The math is
simple, which is exactly why the bugs live in bookkeeping: an
index reused once, a state file rolled back, a parameter set
that does not match the spec. One reused one-time key can be
enough to forge.

## The one-time rule

- Every WOTS+ key signs exactly one message. Trace where the
  leaf index comes from, who increments it, and what happens
  on crash, restart, backup restore, and VM snapshot rollback.
  State that lives in memory, or is written after signing
  instead of before, is the classic break.
- Two signers sharing one key: hot standby, failover, cloned
  validator. If both can sign, both will eventually pick the
  same index.
- Index exhaustion: what does the signer do at the last leaf?
  Wrapping around silently is reuse with extra steps.
- Record signature records and run them through
  `machine/crypto_proof.py reuse`. Same index, two distinct
  message hashes is the confirmed shape.

## WOTS+ and chains

- Chain length and checksum: a missing or truncated checksum
  lets an attacker walk chains forward to forge. Check the
  checksum is computed over the full message digest and
  encoded with the same base-w as the message chains.
- Hash function domain separation: chain steps, tree nodes,
  and message hashing must not share an undifferentiated hash
  input. Look for the address or tweak structure the spec
  defines and check every call site uses it.
- Randomization and message digest truncation: a shortened
  digest lowers the forgery cost below the claimed security
  level.

## Merkle tree and hypertree

- Authentication path verification: sibling order, index bits
  consumed in the right direction, root compared in constant
  time and against the registered root, not a supplied one.
- Leaf encoding: the leaf hash must commit to the full WOTS+
  public key. A leaf that commits to a prefix invites
  second-preimage games.
- Hypertree layering: each layer signs the root below it.
  Check layer heights sum to the claimed total and no layer
  can be skipped by a crafted signature length.
- Signature parsing: length fields, truncated paths, extra
  trailing bytes accepted. Parsers that accept more than the
  spec defines are verification bypasses waiting for a proof.

## Parameter sets

- Compare the implementation's constants against the spec
  table one by one: tree height, Winternitz parameter, hash
  output length, number of layers. A single off-by-one in
  height halves or doubles the key space.
- Security level claims: the parameter set in code is the
  truth, the README claim is marketing. Report the gap when
  they differ.
- Test vectors are the fastest mismatch detector. Run the
  spec's known answers through `machine/crypto_proof.py
  vectors`; divergence is the lead whichever side is wrong.

## Proof shape

A finding here proves one of three things, locally, in two
rounds with an inert control: a forged signature the verifier
accepts, a one-time index reused across distinct messages, or
an invalid signature verification lets through. Grade it with
`machine/crypto_proof.py grade`. No record means NOT RUN, and
severity is claimed against the program's own criteria,
verbatim, or deferred to the panel.
