---
name: solana-signature-vault-audit
description: Audit Solana signature-gated vaults, especially dual-signature designs pairing Ed25519 with ML-DSA-44 (FIPS 204) in pinocchio or other non-Anchor programs. Covers ML-DSA verification at crate level, instructions sysvar introspection, PDA derivation binding, replay and close-reopen, token burn CPI, and overflow or rent edges, with a LiteSVM mutation harness. Use when a Solana vault moves funds only after one or more signatures verify, or when the program parses signatures itself instead of trusting the runtime.
---

# Solana Signature Vault Audit

A signature vault makes one promise: funds move only when the right
keys signed the right order. Everything else is decoration. The bugs
that break the promise rarely live in the signature math. They live
in the glue around it: a parser that accepts a truncated signature,
an introspection check that reads the wrong instruction, a PDA
derived from seeds the attacker controls, a close that leaves a
record behind for the reopen to inherit.

This lane is for vaults that verify signatures inside the program.
That includes dual-signature designs where a classical Ed25519
signature pairs with a post-quantum one such as ML-DSA-44, and
programs written in pinocchio or raw Rust where every account check
Anchor would normally generate is written by hand. Hand-written
checks are where the missing one hides.

Start by writing the promise down as an invariant ledger. Which
keys must sign. What exact bytes they sign. Which account holds the
funds, and how its address binds to those keys. What state makes an
order single-use. Every later test is an attempt to move funds
while breaking one line of that ledger.

## ML-DSA-44 verification, crate level

ML-DSA is FIPS 204. ML-DSA-44 is the smallest parameter set: public
keys around 1,312 bytes, signatures around 2,420 bytes. Those sizes
shape the whole transaction, so check how the program receives
them. A signature that arrives split across instruction data,
account data, or multiple instructions has a reassembly step, and
reassembly is a parser.

- Exact length first. The verifier must reject truncated and
  overlong signatures and public keys before any math runs. A
  parser that pads, truncates, or reads a length prefix the
  attacker controls is the first place to mutate.
- Canonical encoding. ML-DSA encodings pack polynomial
  coefficients with hint and challenge components that must be in
  canonical form. Non-canonical hints, out-of-range coefficients,
  or a challenge with the wrong weight must reject, not normalize.
  If the crate exposes a lax parse mode, confirm the program does
  not use it.
- Context string and domain separation. FIPS 204 verification
  takes a context string, length-prefixed, that separates
  signatures across protocols. A vault that verifies with an empty
  or missing context accepts signatures made for any other purpose
  with the same key. Check the context names this program, this
  vault, and ideally this chain or deployment.
- Message binding. The signed message must cover every field that
  moves value: amount, fee, destination, token mint, order
  number or nonce, expiry, and the vault identity. Any field the
  executor can change after signing is a field the signature does
  not protect. Diff the order struct against the signed bytes
  field by field.
- Which key verifies. The public key must come from vault state
  written at initialization, never from instruction data or an
  account the caller supplies. A caller-supplied key verifies
  perfectly against a caller-made signature.
- Crate provenance and version. Note the exact crate and version,
  whether it is audited, and whether verification is constant
  time where it matters. Run the crate against FIPS 204 test
  vectors, including negative vectors, before trusting a read.
  Differential-test against a reference implementation when the
  crate is young or hand-rolled.
- Compute budget. ML-DSA verification is heavy. Check what happens
  when the transaction runs out of compute mid-verification, and
  whether any fallback path treats an aborted verify as a pass.
  There must be no such path.

## Pinocchio and hand-written account checks

Anchor generates signer, owner, discriminator, and seeds checks
from attributes. Pinocchio generates none of them. Audit the
program as a list of manual obligations and tick each one in code.

- Every account: owner program checked, signer flag checked where
  authority is claimed, writable flag checked where state changes,
  discriminator or account type checked where the same program
  owns several layouts.
- Account order and count. Extra accounts, missing accounts, and
  duplicated accounts (the same account passed twice in two roles)
  are classic substitutions. A vault passed as both source and
  destination, or the fee account aliased to the vault, deserves
  a direct test.
- Data length and layout. Hand-rolled deserialization reads fixed
  offsets. An account shorter than the layout, or a layout version
  byte nobody checks, turns reads into attacker-chosen bytes.
- Borrow discipline. Pinocchio account borrows that outlive a CPI,
  or state read before a CPI and trusted after it, are the
  reentrancy shape on Solana. Re-read state after every CPI that
  could touch it.
- Error paths. A check that returns an error the caller can
  swallow in a surrounding instruction bundle is not a check.
  Confirm failures abort the whole transaction.

## Instructions sysvar introspection

Programs that need an Ed25519 signature often read it from the
instructions sysvar, verifying that a native Ed25519 instruction
ran earlier in the same transaction with the expected key, message,
and signature. This is the most characteristic surface of a
dual-signature vault, and it is fiddly.

- Which instruction. The program must load a specific index,
  usually the one immediately before the execute instruction, and
  confirm it is the Ed25519 program. Reading "any earlier
  instruction" lets an attacker plant a valid signature for a
  different order earlier in the bundle.
- Offset fields. The Ed25519 instruction data carries offsets for
  the signature, public key, and message, plus instruction index
  fields where 0xFFFF means "this instruction". A program that
  trusts offsets without bounds-checking them reads bytes from
  wherever the attacker points, including from a different
  instruction whose contents the attacker fully controls.
- Cross-instruction references. If the index fields point at
  another instruction, that instruction's data becomes the signed
  message source. Confirm the program either requires 0xFFFF or
  validates the referenced instruction as strictly as its own.
- Message equality. The message inside the Ed25519 instruction
  must equal the order being executed, byte for byte, not a hash
  prefix, not a parsed subset. Compare lengths first, then bytes.
- Key equality. The public key in the Ed25519 instruction must
  equal the wallet key bound to the vault, not merely be a key
  that signed something.
- Transaction shape attacks. Test the execute instruction placed
  first with no preceding signature instruction, the signature
  instruction after execute, two signature instructions where the
  second is the attacker's, and a bundle where a later instruction
  reuses the same signature for a second execute.

## PDA derivation binding

The vault address usually derives from seeds that bind it to the
signing keys, for example a domain tag plus a hash of the
post-quantum public key and the wallet key. The derivation is the
identity of the vault. Attack it as identity.

- Seed completeness. Every key that must sign should appear in
  the seeds, directly or through a collision-resistant hash of the
  full key bytes. A seed built from a truncated key, a key
  fingerprint, or only one of two required keys lets a second
  vault exist that shares the address logic with weaker keys.
- Hash input framing. Concatenated variable-length fields without
  length prefixes or separators can collide across field
  boundaries. Two different key pairs must never hash to the same
  seed material.
- Canonical bump. The program must store the bump at
  initialization or derive with the canonical bump and compare
  addresses. Accepting a caller-supplied bump with a
  caller-supplied account invites a lookalike vault at a
  non-canonical address.
- Address comparison. Derive inside the program and compare to
  the passed account. Trusting an address stored in account data
  the caller can write is not derivation.
- Initialization front-running. If anyone can initialize the
  vault PDA first with their own keys, the real owner's vault is
  either blocked or, worse, shared. Check who may initialize and
  whether initialization is atomic with funding.

## Replay, expiry, and close-reopen

- Single use. Each order carries a nonce, order number, or record
  account that execution consumes. Confirm consumption happens
  before value moves, and that a failed execution does not leave
  the order spendable twice through a partial state write.
- Expiry. Orders should expire by slot or timestamp. Check the
  comparison direction, the clock source, and whether expiry is
  inside the signed bytes. An unsigned expiry is a suggestion.
- Close semantics. Closing a vault or an order record returns
  rent and zeroes or deletes state. What survives close decides
  reopen safety: a residual record account, a lamport balance
  that keeps the account alive, or data that is not wiped.
- Reopen inheritance. Close then reopen with different keys and
  replay an order signed for the old vault. If the reopened vault
  inherits order numbers, consumed flags, or key bindings from
  the closed one, old signatures spend new funds.
- Cross-vault replay. The same order and signatures presented to
  a second vault with the same keys must fail on vault identity
  inside the signed bytes or the PDA binding. Test it directly.

## Token burn and CPI surfaces

Some vaults burn tokens, pay fees in tokens, or move SPL and
Token-2022 assets beside SOL. Every CPI is a substitution chance.

- Program id pinning. The token program account must equal the
  real SPL Token or Token-2022 program. A caller-supplied program
  id is a fake token program that reports success and moves
  nothing, or moves the wrong thing.
- Mint and authority binding. The mint, source account, and
  authority in the burn or transfer CPI must be the vault's, with
  the vault PDA signing through seeds the program derives itself.
- Token-2022 extensions. Transfer hooks, confidential transfers,
  and permanent delegates change what a transfer does. A vault
  that assumes plain SPL behavior on a Token-2022 mint inherits
  hook accounts an attacker can shape.
- Close-account sweeps. Closing a token account sends remaining
  lamports to a destination. Confirm the destination is pinned
  and the account is actually empty of tokens first, so a close
  cannot sweep value the order never mentioned.

## Overflow, rent, and destination edges

- Amount plus fee arithmetic in u64 must be checked. An order
  where amount plus fee wraps passes a balance check it should
  fail. Test the boundary values directly.
- Rent-exempt minimums. A withdrawal that leaves the vault below
  rent-exempt, or a close that strands lamports in a record
  account, changes who can reopen and at what cost.
- Destination equals vault or executor. Self-payment, fee paid to
  the executor from the vault beyond the signed fee, and
  destination aliasing the record account all deserve one test
  each.
- Dust and zero orders. Zero-amount orders that still consume a
  nonce, or dust that rounds fees to zero, probe accounting
  assumptions cheaply.

## LiteSVM mutation harness

Proof runs locally. LiteSVM executes the real program bytecode
without a cluster, which makes it the right place to mutate
orders and signatures thousands of times. The shape that works:

1. Build the program and load it into LiteSVM with a funded vault
   fixture and known test keys for both signature schemes.
2. Record one honest execute transaction as the seed. It must
   succeed, and it is the negative control for every mutation.
3. Mutate one thing at a time: flip bytes in the post-quantum
   signature at the start, middle, and end; truncate and extend
   it; swap amount, fee, destination, nonce, and expiry after
   signing; substitute the vault, record, mint, and token program
   accounts; move the Ed25519 instruction within the bundle;
   replay the seed transaction; close, reopen, replay again.
4. Assert rejection for every mutation and success for the seed.
   A mutation that succeeds is a finding candidate. A mutation
   that fails for the wrong reason, such as compute exhaustion
   before verification, is a note, not a pass.
5. Keep the harness deterministic. Fixed keys, fixed seeds, no
   cluster, no real funds. The same run must produce the same
   verdict on a clean machine.

`labs/solana-signature-vault/` in this repo is a small Python
model of that harness shape: order and signature mutation, sysvar
substitution, PDA substitution, replay, close-reopen, token CPI
substitution, and overflow, each against a vulnerable model, a safe
model, and an honest control. It proves the test shapes, not any
real program. On a real target, the same cases run against the
compiled program in LiteSVM before any claim is made.

## Rating and reporting

A signature vault finding rates by one question: can funds move
without a required signature over the executed order. Yes with a
local proof is Critical class. A parser laxity that no mutation
turned into movement is a hardening note until proven otherwise.
Report the invariant line that broke, the mutation that broke it,
the honest control that still passes, and the exact program
version or bytecode hash tested. First-mover on-chain bounties
need no duplicate check theatre; the chain is the queue. Everywhere
else, dupe check and peer review run as usual, and submit stays
the owner's call.
