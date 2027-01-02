---
name: e2ee-protocol-audit
description: Audit end-to-end encryption protocols generically - Signal-style session and group protocols, multi-device sync, key transparency, private processing and confidential compute surfaces, metadata leakage. Use on messaging, calling, backup, and private-compute targets.
---

# E2EE Protocol Audit

End-to-end encryption fails at the edges more often than at
the cipher: device enrollment, group membership changes,
backups, key directory trust, and the metadata the server
still sees. Audit the promises the product makes, then check
each mechanism that is supposed to keep them.

## Session protocol

- Key agreement: identity key binding, prekey handling,
  one-time prekey exhaustion and reuse, downgrade to weaker
  suites or older protocol versions.
- Ratcheting: forward secrecy after compromise, post-compromise
  recovery, skipped-message key storage and deletion, replay
  across sessions and devices.
- Transcript binding: every negotiated parameter inside the
  authenticated transcript, or an attacker edits the
  negotiation. Version, suite, and identity fields first.

## Groups and membership

- Sender-key or MLS-style group state: what a removed member
  can still read, what a new member can read backwards,
  membership change authentication, forked group views where
  two members see different rosters.
- Admin actions: add, remove, and promote signed by whom,
  verified where, replayable across groups?
- Metadata inside the group protocol: who sent, when, and how
  much, visible to the server even when content is sealed.

## Multi-device and backup

- Device enrollment: who authorizes a new device, what the
  primary device actually verifies, QR and code flows an
  attacker can relay.
- History sync and backup: backup encryption key custody,
  password-derived keys and their guessing cost, restore onto
  a fresh device without the old one, plaintext fallbacks.
- Linked-device revocation: does removal rotate the keys the
  removed device held, everywhere, including groups?

## Key transparency and directory trust

- The server usually runs the key directory. What stops it
  handing you an attacker's key for your contact? Safety
  numbers nobody checks are not a control; look for key
  transparency logs, gossip, or client-side pinning with
  change alerts that actually fire.
- Registration: account recovery that silently resets identity
  keys, number recycling, re-registration races.

## Private processing and confidential compute

- When content leaves the device for server-side processing,
  the boundary is the product: attestation of the enclave or
  VM image, what code is measured, who can update it, and
  whether the client verifies before sending.
- Data minimization in practice: prompts, embeddings, logs,
  and abuse-detection pipelines that retain what the design
  says is ephemeral.
- Side channels and output leakage: responses that reveal
  other users' content through caching, ranking, or model
  memory.

## Proof discipline

- Protocol claims grade with `machine/crypto_proof.py`:
  verification bypass, key reuse, and spec test-vector
  divergence, attack and control, two rounds, local fixtures.
- Spec against code with the spec-vs-code-differential skill:
  constants, error paths, and boundary conditions are where
  implementations quietly diverge.
- Own accounts and own devices only. Intercepting or reading
  anyone else's messages is never the proof; two own accounts
  and a canary message prove the same point.
