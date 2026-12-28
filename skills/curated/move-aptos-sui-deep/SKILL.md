---
name: move-aptos-sui-deep
description: Deep Move lane for Aptos and Sui beyond the general Move checklist — capability and witness flow, resource accounts, object ownership and transfer policy, fungible asset versus legacy coin paths, LST epoch accounting, and Move Prover spec adequacy. Use on Aptos or Sui targets with value at stake.
---

# Move Aptos Sui Deep

Move's resource model kills whole EVM bug classes and invents its
own. Assets cannot be copied or dropped by accident, so the bugs
move to who holds capabilities, which objects are shared, and
whether two asset paths conserve the same value. This lane sits on
top of `move-language-audit` and `sui-move-security`.

## Capability and witness flow

- Trace every capability type: who can mint it, who holds it, can
  it be stored, copied through a struct field, or dropped into a
  shared object where anyone picks it up.
- Witness pattern: the one-time witness must be consumed at init
  and never reconstructible. A witness that can be minted again is
  an admin key with extra steps.
- Publisher and upgrade capability: who holds it, is it locked,
  burned, or sitting in an EOA-equivalent account. Package upgrade
  policy (immutable, additive, compatible) versus what users were
  told.

## Aptos specifics

- Resource accounts: signer capability stored where, seed
  collisions between protocols, resource account funds reachable
  through a public entry function that forgets the check.
- Fungible asset versus legacy coin: the same value exposed
  through both standards, conversion paths that mint on one side
  without burning on the other, metadata object substitution.
- Object ownership: transfer policy bypass, object refs leaked
  through return values, delete refs that destroy objects still
  referenced by accounting.
- Aggregators and table scaling: overflow behavior, parallel
  execution assumptions broken by shared counters.

## Sui specifics

- Shared objects: every entry function on a shared object is a
  public entry point. Authorization must come from capabilities
  or sender checks inside, not from object ownership.
- Owned versus shared confusion: an object meant to be owned
  shared at creation, or a kiosk transfer policy with a rule that
  can be satisfied by the buyer alone.
- Dynamic fields: field name collisions, orphaned fields holding
  value after the parent is destroyed, type confusion through
  dynamic object fields.
- Programmable transaction blocks: multi-call sequences that
  compose your entry functions in orders the single-call tests
  never tried, flash-loan style borrow and repay inside one PTB.

## LST and vault accounting

- Epoch boundaries: unstake requested in one epoch, priced in
  another; repeated reward claims across epoch rollover.
- Share rounding: mint and redeem rounding direction, dust
  extraction loops, exchange rate moved by direct donation.
- Stake-unlock imbalance: liquid stake minted against locked
  stake that can be withdrawn through a second path.

## Prover and kill criteria

Move Prover specs get the `formal-spec-adequacy` treatment: a spec
that proves the wrong property is worse than none, because it
stops people looking. Analyzer-clean is not safe. Park the lane
when capability flow is closed, both asset paths conserve value,
shared-object entry points authorize internally, epoch accounting
is single-claim, and upgrade capability is locked or timelocked.

Real toolchain lab: `labs/move-toolchain/` compiles and unit-tests vulnerable and safe Move vaults with Aptos CLI 9.7.0. The stranger drains the vulnerable vault and aborts on the safe one.
