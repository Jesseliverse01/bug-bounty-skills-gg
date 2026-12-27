---
name: sui-move-security
description: >-
  Audit and harden Move packages on Sui: capability/access control, struct
  abilities, object lifecycle, shared objects and PTB composability, dynamic
  fields, coin/arithmetic safety, init/OTW and UpgradeCap governance,
  hot-potato receipts, Clock and on-chain randomness, and test-only leakage.
  Use when reviewing or hunting vulnerabilities in Sui Move source (.move) or
  disassembled on-chain bytecode, when a package uses AdminCap/TreasuryCap/
  UpgradeCap, shared objects, dynamic fields, Random, or when asked whether a
  Sui package is safe. Adapted from Mysten Labs' official Move security skills
  (Apache-2.0); see Attribution at the end.
---

# Sui Move Security Review

Offensive counterpart to constructive Sui Move skills: every rule below is an
invariant whose **violation** is an exploitable bug. Rule IDs `SM-*` follow the
upstream Mysten catalog so findings stay cross-referenceable with upstream.

## How to run a review

1. **Map the attack surface first.** List every `public`/`entry` function (the
   only externally reachable entrypoints), every `*Cap`/witness/OTW type,
   every shared object, and every struct's ability set. A PTB caller controls
   argument order, supplies arbitrary owned/shared inputs of the right type,
   and sequences commands freely — treat all entrypoints as adversarial.
2. **Walk the catalog by category.** A grep hit is a *candidate*, not a
   finding; confirm the invariant is actually broken. A grep miss is not proof
   of safety: many rules detect the *absence* of a guard. For those, name the
   candidate set (e.g. all `&mut SharedT`-mutating entrypoints for SM-A2, all
   cap-gated functions for SM-A3, all `dynamic_field::borrow*` sites for
   SM-E4, all `object::delete` sites for SM-C1) and check each candidate for
   the required guard by dataflow, not by "an `assert!` exists somewhere".
3. **Re-derive, don't trust naming.** A struct named `AdminCap` may be safe; an
   unnamed struct may be the real authority. Reason from abilities and from
   who can construct or obtain a value.
4. **Report by rule ID** with severity, `file:line`, the broken invariant, and
   a concrete exploit sketch. Separate *exploitable* from *defense-in-depth*.
   Do not claim a finding from a pattern alone; do not clear a category from
   an empty grep alone.

Severity: **Critical** = direct loss/theft, unlimited mint, authority seizure,
permanent lock. **High** = privilege escalation, invariant bypass, core DoS
under realistic conditions. **Medium** = conditional/limited impact, info
disclosure, griefing, contention DoS.

System objects: `0x1` std · `0x2` Sui framework · `0x6` Clock · `0x8` Random ·
`0x403` coin DenyList.

## A — Access control & capabilities

- **SM-A1 Capability ability hygiene [Critical].** `*Cap`/authority structs
  must not have `copy` (duplicable authority) or `drop` (silently destroyable
  → lockout); `store` only when transfer is genuinely intended. Detect:
  `struct \w*Cap … has … (copy|drop)`, plus any authority struct by use, not name.
- **SM-A2 Missing authorization on privileged entrypoint [Critical].** Every
  `public`/`entry` fn taking `&mut SharedObject` is callable by anyone.
  Each must take a capability, assert `ctx.sender()` against a stored
  address/allowlist, or be intentionally permissionless *and* safe as such.
  Prefer capabilities over sender checks: sender-only auth binds the fn to one
  signer and breaks composability (no contract can act for a user; a Sui tx
  has exactly one sender). Put the cap second, after the object acted on, to
  keep method associativity.
- **SM-A3 Cap not bound to its resource [Critical].** A cap governing a
  specific pool/vault/treasury must store that object's `ID` and the fn must
  assert `cap.id_field == object::id(target)`. A bare `&AdminCap` gating any
  instance of a type is a confused deputy: a cap for pool A drains pool B.
- **SM-A4 One-step authority handoff [High].** Cap transfer needs
  propose→accept, with `accept` checking `ctx.sender() == proposed`. Direct
  `transfer(cap, addr)` to a typo'd/dead address bricks or gifts authority.
- **SM-A5 Forgeable witness [High].** A witness/authority type must be
  constructible only by its owning module (module-private fields or a real
  OTW). `public struct W has drop {}` can be built by anyone.
- **SM-A6 Missing object-state guard [High].** Privileged release/unlock/
  redeem/finalize paths must assert object state (`!revoked`, `finalized`,
  deadline passed) before acting — distinct from caller identity (SM-A2) and
  caller-supplied bounds (SM-D1). This is a *self-state* guard.
- **SM-G1-custody Cap custody/routing [Critical].** `TreasuryCap`, `DenyCap`,
  `UpgradeCap`, bespoke admin caps: transferred to publisher/multisig or
  locked behind explicit checks; never `public_transfer` to a caller-supplied
  address, never left reachable. Custody: multisig/hardware/dedicated, never a
  single hot wallet; separate deploy/admin/ops keys; testnet ≠ mainnet keys.
- **Revocation (design before publish).** Packages are immutable; a leaked cap
  with no revocation is valid for the life of the package. Options: on-chain
  registry of valid cap IDs (no holder cooperation), version/epoch field
  bumped to invalidate older caps (no cooperation), destruction fn (needs
  cooperation). Pair with a rotation path and emit an event on every change.
- **Allowlists (escape hatch only).** If the authorized set must be mutable:
  store it in a well-defined object, restrict who updates it, emit events,
  consider a timelock. Sharing never restricts access by itself.

## B — Struct abilities & type safety

- **SM-B1 Wrong object shape [High].** `key` struct needs `id: UID`;
  value/authority objects must not have `drop` (absence forces explicit
  handling and preserves accounting).
- **SM-B2 Irreversible `store` [Critical].** Non-transferable/locked/custom-
  transfer objects must not have `store`: it globally enables
  `transfer::public_*` from any module, bypassing your transfer rules forever.
- **SM-B3 Secrets in events/Display [Medium].** Events are `copy, drop` and
  publicly indexed; Display templates are publicly rendered. No secrets, keys,
  or PII in either.
- **SM-B4 Type confusion / fake-object injection [Critical].** A fn accepting
  `&Pool`/`&mut Vault` for accounting or auth must verify it is the canonical
  instance (registry/shared object, recorded ID). Anyone can construct or
  supply a look-alike of a type they can instantiate; type ≠ identity.
- **SM-B5 Generic substitution [Critical].** A generic fn relying on `T`
  being a specific type must constrain `T` in the signature or verify it
  in-body. Caller-chosen `Coin<T>`/witness types are attacker-chosen.

## C/D — Object lifecycle, ownership, shared objects

- **SM-C1 Orphaned dynamic fields / leaked UID [Critical].** Before
  `object::delete`/unpacking, remove every DF/DOF and `destroy_empty` every
  collection; consume the UID via `object::delete`. Orphans leak state/value.
- **SM-C2 Accidental sharing [High].** `share_object` is irreversible.
  Owner-private or sensitive state must not be shared.
- **SM-C3 Ungated by-value shared deletion [High].** A fn taking a shared
  object *by value* (the only form that can delete it) must be cap/sender gated.
- **SM-C4 Unvalidated `Receiving<T>` [Medium].** Validate type/sender before
  `transfer::receive`; no blind receive loops.
- **SM-D1 Caller-trusted invariants [Critical].** Slippage/min-out/deadline/
  price bounds are asserted in Move, not assumed from the SDK/PTB. Everything
  in a PTB is attacker-controlled.
- **SM-D2 Shared-object congestion DoS [Medium].** A single hot shared object
  mutated by every user action gates throughput; shard or make contention-aware.

## E — Dynamic fields & collections

- **SM-E1 Predictable/attacker-controlled keys [High].** DF and derived-object
  keys must not let an attacker overwrite entries or squat/prefund future
  addresses. Adding an existing (name,type) DF aborts — that abort itself can
  be weaponized against a victim's expected flow.
- **SM-E2 DF vs DOF mismatch [Medium].** `dynamic_object_field` when the child
  keeps its own ID and is independently queryable/transferable;
  `dynamic_field` when it should be wrapped/hidden.
- **SM-E3 Unbounded inline collections [High].** `VecMap`/`VecSet`/inline
  `vector` are O(n) and bounded by object size (~256 KB); use `Table`/`Bag`
  for unbounded growth.
- **SM-E4 Missing existence check [Medium].** DF/Bag/Table `borrow*`/`remove*`
  abort when the key is absent. Where presence depends on caller-influenced
  state, check existence first or the abort becomes a griefing/DoS lever.

## F/G — Arithmetic & coins

- **SM-F1 Silent truncation via `as` [High].** No `as` casts between integer
  widths on amounts/prices/indices/supply; use checked `try_into`/`try_from`.
  Move arithmetic is checked, but `as` narrowing truncates silently, and
  checked-arithmetic aborts are themselves a DoS surface at zero/overflow edges.
- **SM-F2 Rounding & zero amounts [High].** Division rounds against the user
  (protocol never loses); multiply before divide; reject zero/empty amounts
  and empty vector inputs. Rounding direction is a protocol decision — state it.
- **SM-G1 Mint/burn gating [Critical].** `coin::mint`/`burn` reachable only
  through an authorized path holding `TreasuryCap`; trace the cap from each
  mint/burn site back to its source.
- **SM-G2 Deny list not enforced [High].** Regulated coins:
  `create_regulated_currency` + system DenyList (`0x403`). A custom deny/allow
  list that no entrypoint checks is decoration.
- **Events.** Emit on every privileged action: admin/allowlist change,
  mint/burn, denylist, config, oracle update, pause/unpause. No event =
  invisible misuse.

## H/I — Init, OTW, upgrades

- **SM-H1 Malformed OTW [High].** OTW struct: named `MODULE_NAME` in ALL CAPS,
  only `drop`, no fields, consumed once in `init`.
- **SM-H2 Unsafe `init` cap routing [Critical].** `init` routes caps to the
  publisher/multisig or locks them; never drops, sends to `@0x0`/hardcoded
  foreign address, or shares without checks.
- **SM-I1 UpgradeCap custody/policy [Critical].** Multisig, policy-restricted
  (`only_additive_upgrades`/`only_dep_upgrades`), timelock, or
  `package::make_immutable` (irreversible). Not a live cap in the publishing
  EOA under default Compatible policy. Treat UpgradeCap like an admin cap:
  its holder rewrites package behavior. Verify on-chain package IDs, never
  `Move.toml` names (arbitrary strings) or frontend constants; an upgrade is a
  new package at a new address. Re-verify upgradeable dependencies after audits.
- **SM-I2 Versioning/migration gap [Critical].** Long-lived objects carry a
  version field asserted in every public fn; upgrades ship a gated migrator
  that bumps it and migrates state in the same tx. `init` does not re-run on
  upgrade — new singletons need their own gated initializer.
- **Emergency controls.** Pause/rate-limit value-moving paths behind a
  dedicated `PauseCap` in multisig custody; paused fns abort early; emit events.

## J/K — Composability, hot potato, PTB

- **SM-J1 Weakened hot potato [Critical].** Receipts enforcing same-tx
  resolution (flash-loan, borrow, oracle ticket) have **zero abilities**.
  Adding `drop`/`store`/`copy` destroys the enforcement.
- **SM-J2 Internal transfer / leaky `_mut` getter [High].** Composable public
  fns return assets; the caller picks the destination. Accessors returning
  `&mut` into invariant-bearing internals are package-scoped, `_mut`-named, or absent.
- **SM-K1 PTB-orchestration unsafe [High].** Correctness must not depend on
  call order or "the frontend calls these in sequence". Enforce multi-step
  flows on-chain (hot potato / recorded state). Assume arbitrary ordering,
  repeated calls, and interleaving with other protocols in one PTB.
- **SM-K2 Gas-coin/sponsored tx [Medium].** `GasCoin` by value only to
  `TransferObjects` (split first otherwise); sponsored flows: both parties
  sign full `TransactionData` incl. `GasData`, sponsor validates the PTB does
  not divert the gas coin into app logic. Frontend: show human-readable intent,
  dry-run/simulate, pin and verify package IDs at runtime; no blind signing.

## L — Time & randomness

- **SM-L1 Imprecise time [High].** Deadlines/auctions/vesting read `Clock`
  (`0x6`, `timestamp_ms()`), not `ctx.epoch_timestamp_ms()` (epoch start,
  identical for every tx in the epoch).
- **SM-L2 Randomness test-and-abort [Critical].** Randomness-consuming fns are
  private `entry`, never `public`; `RandomGenerator` is never a parameter —
  create it inside via `r.new_generator(ctx)`, pass only to `public(package)`/
  private helpers. Return no randomness-derived value that lets a caller abort
  on a bad draw; balance gas paths (favorable outcome costs ≥ unfavorable);
  Sui restricts commands after a Random-consuming MoveCall in a PTB. High
  stakes: commit-reveal over single-tx draw.
- **Oracles/off-chain data.** Validate freshness, bounds, source, signatures,
  replay protection; define failure behavior for missing/stale/invalid data.

## M — Test-only leakage & off-chain

- **SM-M1 Ungated test helper [Critical].** `init_for_testing`,
  `*_for_testing`, `mint_for_testing`, debug setters: `#[test_only]` or in a
  `#[test_only]` module, compiled out of published bytecode.
- Off-chain (flag if seen, scope is on-chain): private keys never in repos/
  frontends; separate deploy/admin/ops and testnet/mainnet keys; documented
  recovery/rotation before launch.

## Auditing deployed bytecode (no source)

Same catalog, disassembly representation. Map entrypoints and caps from
signatures; trace values forward/backward (e.g. `&mut TreasuryCap<T>` from
mint sites, caps from `Pack` in `init` to disposition, random values from
`generate_*` to use sites). Absence-of-guard rules become: walk the candidate
set and check for the guard shape (cap-binding compare, version compare,
existence check, auth assert) on each path. Cite findings as
`SM-A3 · module.asm:B<block>@i<index>`. Upstream detail:
`crates/sui-prompt/src/skills/sui-move-security-review/auditing-bytecode.md`
in MystenLabs/sui — fetch it for a full bytecode audit instead of improvising.

## Worked example (shape of a finding)

Shared `Vault` with `admin: address`, `withdraw` checks
`ctx.sender() == vault.admin`, no events, no revocation:

> **High (SM-A2)** sender-only authorization breaks composability; the vault is
> shared so anyone can reference it and the internal check is the only barrier.
> **Medium** no events on privileged actions. **Medium** no revocation path for
> a leaked admin key for the life of the immutable package.

Fix shape: `AdminCap { id, vault_id }` as second parameter, assert
`cap.vault_id == object::id(vault)` (SM-A3), emit `Withdrawn` event, registry
or version field for revocation.

## Attribution

Adapted 2026-12-27 for gg from Mysten Labs' official skills, Apache-2.0
(full text: `LICENSE-APACHE-2.0.txt` beside this file):

- `MystenLabs/skills` → `move-security/` (SKILL.md, access-control.md,
  best-practices.md): capability patterns, revocation, randomness, upgrades,
  emergency controls, custody.
- `MystenLabs/sui` → `crates/sui-prompt/src/skills/sui-move-security-review/`:
  the SM-A…SM-M invariant catalog, severity legend, bytecode-audit approach.

Changes vs upstream: merged both sources into one self-contained skill,
condensed per-rule detection heuristics, dropped the `sui prompt` self-bootstrap
instructions, and added the worked-example/reporting shape. Rule IDs and
severities kept aligned with upstream. Verify on-chain facts against
docs.sui.io / move-book.com / framework source before reporting.
