---
name: post-quantum-migration-audit
description: Audit post-quantum migration surfaces: PQ key registration contracts (EIP-8483 pattern), hybrid classical-plus-PQ signatures, downgrade paths, and key commitment handling. Use on any chain or protocol registering post-quantum keys beside classical ones.
---

# Post-Quantum Migration Audit

Migration is where post-quantum security goes to die. The new
scheme can be sound and the registration contract still lets
an attacker bind the wrong key, replay an old registration,
or quietly downgrade verification to the classical signature
the migration was supposed to retire. Audit the seams, not
just the scheme.

## Key registration

- Binding: the registration must commit the PQ public key to
  the classical identity with a proof of possession, signed
  by both keys where the design allows. A registration anyone
  can submit for anyone else's account is a takeover waiting
  for the activation block.
- Commitment versus key: pre-registration often stores a
  hash commitment now and reveals the key later. Check the
  commitment binds the full key and the account, and that
  the reveal cannot substitute a different key with the same
  prefix or a colliding encoding.
- Replay: registrations replayed across chains, forks,
  contract versions, or validator and builder roles. Domain
  separation must name the chain, the contract, and the role.
- Front-running: a pending registration observed in the
  mempool and copied with the attacker's key substituted, or
  the victim's registration blocked until a deadline passes.
- Update and revocation: who can rotate or revoke a
  registered PQ key, what proof that takes, and whether a
  revoked key still verifies anywhere downstream.

## Hybrid signatures

- Both-required versus either-accepted: hybrid verification
  that accepts when either signature passes is classical
  security with extra bytes. The migration claim only holds
  when the PQ signature is required, or the acceptance rule
  is explicit and priced into the severity claim.
- Downgrade paths: version fields, algorithm identifiers, or
  missing-key fallbacks that route verification back to
  classical only. Every fallback is a downgrade an attacker
  can trigger by omission.
- Transcript binding: both signatures must sign the same
  message with the same domain. Signatures over different
  encodings of the message invite mix-and-match across
  contexts.
- Size and gas limits: PQ signatures are large. Truncation,
  length caps, or calldata limits that silently drop part of
  the PQ signature turn verification into a prefix check.

## State and activation

- Activation timing: keys registered before a deadline
  activate at a fork. Check what happens to registrations
  in the same block as activation, and whether an attacker
  can register after seeing which keys activated.
- State root and proof handling: registered keys read from
  state by other contracts must be the keys that were
  registered, with no stale-cache or uninitialized-slot path
  returning a default key.
- Sys-asm and precompile surfaces: hand-written assembly
  registration contracts skip the compiler's safety nets.
  Read them instruction by instruction for length checks,
  memory bounds, and return-value handling.

## Proof shape

Prove it locally in two rounds: a registration bound to the
wrong identity, a replayed registration accepted, a hybrid
signature accepted with the PQ half invalid or absent, each
with an honest control that behaves. `machine/crypto_proof.py`
grades the verification-bypass shape; registration logic
proves on a local fork or fixture with the control inert.
Severity cites the program's criteria verbatim. This lane
travels: every chain migrating to post-quantum keys will
grow the same seams.
