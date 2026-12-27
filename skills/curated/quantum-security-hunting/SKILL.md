---
name: quantum-security-hunting
description: Post-quantum cryptography audit lane — ML-KEM, ML-DSA, and SLH-DSA implementation bugs, hybrid key exchange downgrade, harvest-now-decrypt-later exposure, RNG and seed handling, side channels, and wallet or chain migration to quantum-safe keys. Use when a target ships PQC, advertises quantum resistance, or is migrating keys, signatures, or TLS.
---

# Quantum Security Hunting

Most quantum claims in production code fail in ordinary places: a
hybrid handshake that quietly falls back to classical-only, a seed
expanded twice, a decapsulation error that leaks through timing, a
migration path that leaves the old key able to spend. The lattice
math is rarely the bug. The integration around it is.

Start by naming what the target actually runs. ML-KEM (FIPS 203)
is key encapsulation, ML-DSA (FIPS 204) is signatures, SLH-DSA
(FIPS 205) is hash-based signatures. Pre-standard Kyber and
Dilithium are close relatives, not the same algorithms: parameter
sets, encodings, and domain separation changed during
standardization, so a Kyber768 key or ciphertext fed to an ML-KEM
implementation is a compatibility bug waiting for a test vector to
expose it. Ask which standard, which parameter set, and which
library version, then check the code agrees with the answer.

## ML-KEM implementation audit

- Key and ciphertext validation. Encoded keys must be checked for
  canonical form: coefficients outside the modulus range, truncated
  or overlong encodings, and non-canonical compression must be
  rejected or handled exactly as the spec says, not silently
  reduced. Parsers for keys and ciphertexts are fuzzing targets.
- Implicit rejection. Decapsulation of a tampered ciphertext must
  return a pseudorandom secret derived from the rejection value,
  never an error the caller can distinguish. An explicit failure, a
  distinguishable status code, or a timing gap between valid and
  invalid ciphertexts turns the KEM into a decryption oracle.
- The Fujisaki-Okamoto re-encryption check must run in constant
  time and compare the full ciphertext. A short-circuit comparison
  or a skipped check on some error path breaks the IND-CCA argument
  the whole construction rests on.
- Randomness. Key generation and encapsulation need fresh,
  domain-separated randomness or the specified seed expansion.
  Reused encapsulation randomness, a seed derived from a counter or
  timestamp, or the same seed expanded for two keys are key-recovery
  bugs. Check where the seed is stored, whether it is zeroized, and
  whether a backup or export path leaks it alongside the public key.
- NTT and sampling code. Rejection sampling that loops a
  data-dependent number of times, table lookups indexed by secret
  coefficients, and branches on secret values are side-channel
  surface. Hand-rolled NTT or compression code deserves a
  differential test against a reference implementation, not a read.

## ML-DSA and SLH-DSA implementation audit

- Signing randomness and hedged signing. ML-DSA signing must use
  the specified randomized or hedged derivation. Deterministic
  signing with a broken or repeated nonce source, or randomness
  that an attacker can influence through the message or context
  string, leaks the key across signatures. Check the context string
  handling too: it is length-prefixed and domain-separating, and
  dropping it lets signatures replay across protocols.
- Verification strictness. Signature and public-key encodings must
  be canonical, hint bits and coefficient ranges validated, and
  malleable encodings rejected. A verifier that accepts two
  encodings of the same signature breaks anything downstream that
  treats the signature bytes as a unique identifier.
- SLH-DSA state. Hash-based schemes punish key reuse and state
  rollback. If the target uses a stateful variant or derives
  one-time keys from a counter, check what happens after a restore
  from backup, a VM snapshot rollback, or two signers sharing one
  key. Reused one-time keys are forgery, not degradation.
- Signature size as a denial-of-service surface. ML-DSA signatures
  are kilobytes, not 65 bytes. Check mempool, block, and API limits,
  batch verification paths, and fee or gas accounting that assumed
  ECDSA sizes. A migration that makes verification free to request
  and expensive to run is a spam vector.

## Hybrid key exchange and downgrade

Hybrid constructions combine a classical exchange with ML-KEM so
the result holds if either survives. The audit is mostly about
whether the combination can be negotiated away.

- Transcript binding. Both shared secrets, both public keys, and
  the negotiated algorithm identifiers must enter the key schedule.
  A combiner that hashes only the secrets lets a middlebox strip
  the PQC half and leave both sides believing hybrid happened.
- Downgrade paths. Retry logic that falls back to classical-only
  after a failed hybrid handshake, version negotiation an attacker
  can influence, and error handling that continues without the KEM
  share are the classic breaks. Test the failure path, not just the
  success path: send a malformed ML-KEM share and watch what the
  connection does next.
- Group and parameter confusion. ML-KEM-512, 768, and 1024 are
  different security levels. Check the negotiated set against the
  policy, and check that a peer cannot substitute a smaller set
  than the configuration promises. The same applies to ML-DSA-44
  where 65 or 87 was intended.
- Key reuse across sessions. Ephemeral KEM keys must be ephemeral.
  A static or long-lived decapsulation key turns one compromise
  into decryption of every recorded session, which is exactly the
  exposure PQC migration was supposed to remove.

## Harvest now, decrypt later

Traffic recorded today can be decrypted when a capable quantum
computer exists, so confidentiality has a shelf-life question that
authentication does not. Map what the target encrypts, how long it
must stay secret, and whether the key exchange protecting it is
hybrid yet. Long-lived secrets under classical-only exchange,
backups encrypted to a static RSA or ECDH key, and session keys
wrapped for later recovery are the findings. Rate them honestly:
HNDL is a confidentiality horizon, not a live exploit, and a report
that claims immediate breakage for recorded traffic overclaims.
The strong report names the data, its required secrecy lifetime,
and the exact exchange that leaves it exposed.

## Wallet and chain migration

- Address and account formats. New key types mean new address
  derivation. Check that the quantum-safe address commits to the
  full public key or a collision-resistant hash of it, that old and
  new addresses cannot be confused, and that a classical signature
  cannot authorize spending from a migrated account.
- Migration authorization. The move itself is usually signed by the
  old classical key, so the window before migration is the attack
  window. Look for migration transactions that can be front-run,
  replayed on another chain, or applied to an account the signer
  does not own. Check whether migration is reversible, and by whom.
- Multisig and threshold schemes. Replacing ECDSA with ML-DSA in a
  multisig changes signature sizes, aggregation options, and
  verification cost per signer. Threshold variants of lattice
  signatures are research-grade; a target claiming threshold ML-DSA
  deserves extra scrutiny of the share generation and partial
  signature leakage.
- Validator and consensus keys. BLS aggregation has no drop-in
  post-quantum replacement at comparable size. A chain claiming
  quantum-safe consensus should be asked what replaced aggregation,
  what the block size and verification time became, and whether
  the old BLS path still verifies anything.
- Hash-based fallback keys. Some designs park a hash-based key as
  an emergency signer. Check its state management, how often it
  has signed, and whether the emergency path can be triggered by
  anyone other than the owner.

## Method

Run the known-answer tests first: ACVP vectors for the exact
parameter set catch encoding and domain-separation drift faster
than reading. Fuzz every parser that touches a key, ciphertext, or
signature. Differential-test against a second implementation on
random and malformed inputs. Measure decapsulation and verification
timing on valid versus tampered inputs before claiming a side
channel, and report the measurement, not the suspicion. For
downgrade claims, show the transcript: the stripped or failed
handshake completing at classical strength is the finding, and a
configuration line saying hybrid is required is not a defense if
the retry path disagrees.
