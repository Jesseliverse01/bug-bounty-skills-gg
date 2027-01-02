---
name: vrf-audit
description: Audit verifiable random functions (leanVRF, ECVRF, BLS-based VRF) for proof generation and verification bugs, output bias, malleability, and uniqueness failures. Use on leader election, committee selection, randomness beacons, and post-quantum VRF targets.
---

# VRF Audit

A VRF makes two promises: the output is unpredictable before
the proof is published, and there is exactly one output the
key holder can prove for a given input. Break either promise
and leader election, committee selection, or a randomness
beacon becomes grindable by whoever holds the key.

## Uniqueness

- Can the same key and input produce two different outputs
  with two valid proofs? That is the whole game. Look at
  every degree of freedom in proof generation: nonce choices,
  cofactor handling, point encoding variants, and any
  parameter the prover supplies that verification does not
  pin down.
- Small-order and identity points: a public key or proof
  element in a small subgroup can collapse the output space.
  Check subgroup validation on keys at registration and on
  proof elements at verification, both entry points.
- Encoding malleability: non-canonical encodings of the same
  point accepted as distinct proofs, or the same proof
  accepted under two encodings, breaks deduplication
  downstream.

## Bias and grinding

- Input binding: the VRF input must commit to everything the
  output decides. If the prover can vary any input field
  after seeing outputs, they are grinding, not drawing.
- Domain separation: the same key used in two protocols, or
  two versions of one protocol, without distinct domain tags
  lets outputs replay across contexts.
- Output derivation: the output must be a hash of the proof
  element with its own domain tag. Truncated output, or
  output taken from a malleable proof component, is bias.
- Abort and retry: if a prover can withhold an unfavorable
  output and force a redraw at no cost, the distribution the
  protocol sees is the one the prover chose.

## Verification path

- Every check the spec lists, in code, in order: key
  validation, proof element validation, challenge
  recomputation, equation check. A skipped check that only
  matters for crafted proofs is the finding.
- Challenge computation: the Fiat-Shamir challenge must hash
  the full transcript. A challenge that omits the public key
  or the input lets proofs transplant between keys and
  inputs.
- Batch verification: aggregate checks that accept when
  individual proofs fail in compensating ways.
- Error handling: verification that returns success on a
  parse error, a timeout, or an unsupported version.

## Post-quantum VRF notes

Hash-based VRF constructions lean on the same one-time and
state machinery as hash-based signatures. Audit them together:
index reuse in the underlying signer is output forgery in the
VRF. Check how the VRF output commits to the signature, and
whether two different signatures can prove two outputs for
one input.

## Proof shape

Prove it locally in two rounds: two valid proofs with
different outputs for one key and input, an invalid proof
verification accepts, or a spec test vector the implementation
diverges from. `machine/crypto_proof.py` grades all three
shapes. Bias claims need a distribution argument with numbers,
not adjectives.
