---
name: solana-anchor-deep
description: Deep Solana audit lane for Anchor and native programs — account constraints, PDA derivation, CPI trust, remaining accounts, sysvar and Token-2022 traps, verified builds, and sequence fuzzing with Trident or Crucible. Use when a target is a Solana program, where EVM habits actively mislead.
---

# Solana Anchor Deep

Solana pays auditors who think in accounts. There is no contract
storage to trust; every instruction receives a bag of accounts from
the caller, and the program's job is to prove each one is the right
account, owned by the right program, signed by the right key.
Missing one check is the whole bug class.

## Account constraint census

For every instruction, list every account and its proof:

- Owner check: the account is owned by the expected program.
  Anchor `Account<T>` checks owner and discriminator; raw
  `AccountInfo` and `UncheckedAccount` check nothing. Every
  unchecked account needs a written reason.
- Signer check: authority accounts actually sign. A stored pubkey
  compared against a non-signer account is decoration.
- Discriminator and type: account substitution and type cosplay,
  where one account type is passed where another is expected and
  the byte layouts overlap enough to parse.
- PDA seeds and bump: canonical bump stored and reused, seeds
  cannot collide across users or vaults, no seed derived from
  attacker-controlled strings without a separator.
- `init_if_needed`: reinit attacks that reset state on an existing
  account, especially authority and balance fields.
- Close and revive: closed accounts resurrected in the same
  transaction, rent lamports drained to the wrong recipient,
  discriminator not zeroed on close.

Native programs get the same census by hand: owner, discriminator,
signer, and writable flags are all manual there, and all forgotten
somewhere.

## CPI trust

- Arbitrary CPI: the target program id comes from an account the
  caller supplies. Pin it, or the caller brings their own program
  and your signer seeds sign for it.
- Confused deputy: your PDA signs a CPI that moves funds the
  caller could not move alone. Trace signer propagation through
  every invoke_signed.
- Remaining accounts: injected accounts consumed by loops that
  assume ordering or uniqueness. Duplicate accounts in one
  instruction are a classic double-count.
- Sysvar spoofing: sysvar accounts passed by the caller instead of
  read from the real sysvar address, in native code especially.

## Token and Token-2022

- Mint and token account substitution: wrong mint, wrong decimals,
  token account owned by the attacker credited as vault balance.
- Token-2022 extensions: transfer hooks that reenter or revert
  selectively, transfer fees that break amount accounting,
  permanent delegate, frozen accounts, confidential transfers.
  Code written for classic SPL Token breaks quietly here.
- Delegate and approve paths left open after the flow ends.

## Fuzzing and proof

Sequence fuzzing beats unit tests on Solana because state lives
across accounts. Trident (Ackee, MIT) guides flows by hand;
Crucible (Asymmetric Research, MIT) is coverage-guided over typed
instruction sequences on LiteSVM. Either way, encode invariants
first: solvency, share price monotonicity, no free mint, no
withdraw above deposit plus earned yield. Shrink and replay the
failing sequence on LiteSVM before reporting; a fuzz crash without
a replay is a lead, not a finding.

Check the verified build too. Deployed bytecode that does not
match the published source, checked with solana-verify style
tooling, is its own finding class: users are trusting code nobody
reviewed.

## Kill criteria

Park it when every account carries owner, signer, discriminator,
and seed proofs, CPI targets are pinned, remaining accounts are
validated for uniqueness, Token-2022 extensions are handled or
explicitly rejected, and invariants hold under sequence fuzzing.

Real toolchain lab: `labs/anchor-toolchain/` builds vulnerable and safe Anchor programs with Anchor 1.2.2 and Solana Agave 4.1.2, then runs LiteSVM tests for the drain and the rejection.
