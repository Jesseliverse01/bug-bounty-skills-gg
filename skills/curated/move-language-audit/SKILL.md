---
name: move-language-audit
description: Audit Move smart contracts on Aptos and Sui for Critical/High bugs — resource/ability model, object ownership, witness/capability patterns, shared objects, package upgrades. Use when scope includes .move packages, Move.toml, Aptos modules, or Sui packages/objects.
---

# Move Language Audit Hunter

Move kills whole Solidity bug classes (no reentrancy in the EVM sense, linear
resources cannot be copied or silently dropped) and replaces them with its
own: ability misconfiguration, capability leaks, object-ownership confusion,
and upgrade-policy mistakes. Auditors who port a Solidity checklist verbatim
find nothing; the money bugs here are type-system and ownership bugs.

Companions in this repo: `trailofbits/entry-point-analyzer`
(`references/move-aptos.md`, `move-sui.md` — entry-point enumeration),
`auditors/forefy-.context` `move-checks.md` (checklist reference),
`cbh-web3-audit` (one-line Move pointer only — this skill is the deep pass),
`dupe-check` before submitting.

## When to use / target signals

- Repo has `Move.toml`, `sources/*.move`, `aptos` / `sui` CLI config, or a
  published package address (`0x...::module::function` in docs/frontend).
- DeFi on Aptos (DEX, lending, liquid staking) or Sui (CLMM, lending, NFT
  marketplaces, kiosk, deepbook-style order books).
- Keywords: `struct ... has key, store`, `public entry fun`, `#[view]`,
  `Coin<T>`, `Balance<T>`, `TreasuryCap`, `UpgradeCap`, `AdminCap`,
  `shared_object`, `transfer::share_object`, `dynamic_field`, `Table`,
  `ObjectTable`, witness `struct X has drop {}`, `one_time_witness`.
- Package upgrade policy mentioned in docs, or an `UpgradeCap` held by a
  single address.
- Frontend builds programmable transaction blocks (PTBs) chaining Move calls —
  composability surface is larger than the entry functions suggest.

First map: every `public` / `public entry` / `public(package)` function,
every struct's abilities, every capability type and who can mint/transfer it,
every shared object, and the upgrade policy. That map is the audit.

## Hunting checklist

### Resource and ability model

- [ ] List every struct with abilities. `copy` on a value-bearing struct
      (receipt, share, vote, claim ticket) = duplication bug. `drop` on a
      must-consume struct (flash-loan receipt, obligation) = free money.
- [ ] `key` without `store`: object can exist top-level but not be nested —
      check code that assumes it can be wrapped/transferred and fails open.
- [ ] `store` on capability/admin structs: can be wrapped inside another
      object and transferred/sold, bypassing "non-transferable admin" intent.
- [ ] Phantom type parameters: `Coin<FAKE>` vs `Coin<REAL>` confusion where a
      generic function accepts any `T` but prices/credits as the real asset.
      Generic pool functions that never constrain `T` to the registered type.
- [ ] Ability constraints on generics too weak: `fun f<T: store>` accepting
      types the caller invents in their own package to satisfy the bound.
- [ ] Resources stored in `Table`/`Bag`/dynamic fields with caller-chosen
      keys: key collision, overwrite of another user's entry, type confusion
      on `borrow_mut` with a mismatched value type (aborts vs corrupts?).
- [ ] `destroy` / unpack functions: who can destroy a resource and where do
      the inner balances go — caller, or the rightful owner?

### Sui object ownership

- [ ] Owned vs shared vs immutable: a vault/pool that should be shared but is
      owned (DoS, single-writer) or should be owned but is shared (anyone can
      pass it to any public function — the classic Sui drain).
- [ ] Shared object passed to a function that assumes caller owns it: no
      `ctx.sender()` check because "only the owner would pass it" — on Sui
      anyone can reference a shared object in a PTB.
- [ ] `transfer::public_transfer` vs `transfer::transfer`: public variant
      requires `store`; using it on caps/receipts makes them freely tradable.
- [ ] Receiving objects: `Receiving<T>` / `transfer::receive` — can a child
      object be received by the wrong parent, or received twice?
- [ ] Object versioning / lamport timestamps: stale object references in PTBs,
      `Clock` object (`0x6`) misuse — caller-supplied fake clock where the
      real shared Clock is not enforced by address.
- [ ] Dynamic fields on shared objects: anyone can add fields? Field name
      collisions with protocol fields; removing fields that hold balances.
- [ ] Kiosk / transfer policy: royalty/policy bypass via wrapping, `lock`
      vs `place`, purchase cap reuse, policy rule witness forgery.
- [ ] PTB composability: flash loan + swap + deposit chained atomically;
      functions safe standalone but exploitable when composed (price read
      after own swap in same PTB, receipt consumed in unexpected order).

### Aptos specifics

- [ ] Account resources: `move_to` / `borrow_global_mut` on `@signer` vs
      arbitrary address parameters — function takes `addr: address` and
      mutates that account's resource without a signer proof.
- [ ] `acquires` annotations lying about actual access; resource group
      confusion letting one module's resource shadow another's.
- [ ] Fungible Asset (FA) vs legacy `Coin`: migration seams where balance is
      read from one standard and debited from the other; `primary_fungible_store`
      vs secondary stores double-counted.
- [ ] Object model (Aptos objects): `Object<T>` ownership vs resource inside;
      transfer of object does not move inner resource assumptions.
- [ ] Signer capability stored in a resource (`SignerCapability` leak = full
      account takeover of the resource account).
- [ ] `#[randomness]` / on-chain randomness: entry function callable in a way
      that lets the caller abort-and-retry until favorable (under-gasing /
      abort-based reroll), randomness used in a public function composable
      inside a larger transaction.

### Witness and capability patterns

- [ ] One-time witness (OTW): struct named after module, `has drop` only,
      checked via `types::is_one_time_witness`. If any other struct can be
      passed, or OTW check missing, anyone mints `TreasuryCap` / publisher.
- [ ] Witness struct with `copy`/`store` abilities, or witness constructible
      outside its module (public constructor) — pattern void.
- [ ] Capability minting: `AdminCap`/`TreasuryCap`/`UpgradeCap` created in
      `init` and transferred — to deployer, to a shared object, or left
      claimable via a public function?
- [ ] Capability check by type only vs by identity: function accepts any
      `AdminCap` instance, but multiple were minted (test cap, old cap after
      rotation) and old ones were never revoked. Cap rotation without
      revocation is a standing backdoor.
- [ ] Hot-potato pattern: struct with no abilities must be consumed in same
      PTB. Check the consume function actually enforces repayment amount /
      invariant, not just that the potato is returned.
- [ ] `Publisher` / display objects: fake display metadata impersonating a
      real collection (phishing-grade, usually Medium — do not overclaim).

### Package upgrade and init

- [ ] Sui upgrade policy: `UpgradeCap` policy byte — additive only, dep
      upgrade, or unrestricted? Unrestricted + single holder = rug surface;
      report only if program scope includes upgrade authority.
- [ ] Aptos upgrade policy in `Move.toml` / package metadata: compatible vs
      arbitrary; struct field evolution breaking existing resources (added
      field with no default, reordered fields, changed abilities).
- [ ] `init` / `init_module` callable twice, or not called on upgrade:
      new module version expects initialized state that old objects lack —
      migration function permissionless and re-runnable (reset accounting).
- [ ] Versioned shared object pattern: `version` field checked in every entry
      function? One function missing the version check = old-code path live
      after upgrade, often the vulnerable one.
- [ ] Dependency upgrade: protocol depends on a package whose `UpgradeCap`
      is held by a third party; type identity (`0xADDR::coin::COIN`) changes
      after their upgrade, pools strand or accept the wrong type.

### Arithmetic, oracle, and logic (Move-flavored)

- [ ] Integer overflow aborts in Move — so hunt truncation: `u128` to `u64`
      casts (`as u64`) silently wrapping share/price math, division before
      multiplication precision loss in LP/share calculations.
- [ ] First-depositor / empty-pool share inflation, same as ERC4626 but with
      `Balance<T>` joins/splits — check minimum liquidity / dead shares.
- [ ] Oracle: Pyth/Switchboard price feed id not pinned, stale price accepted,
      confidence interval ignored, expo sign mishandled.
- [ ] Liquidation/health checks using caller-supplied object ids: pass a
      healthy position's collateral object with your own debt object.
- [ ] Events as accounting: off-chain indexer credits based on events a user
      can emit without the corresponding state change (fake deposit event).

## Critical / High bug patterns

1. **Shared-object drain.** Pool/vault is shared; a public function moves
   funds out assuming caller is owner/admin, with no cap or sender check.
   Anyone references the shared object in a PTB and empties it. Critical.
2. **Capability leak / forgery.** `TreasuryCap` or `AdminCap` mintable by
   anyone (missing OTW check), transferable via `store`, or old cap never
   revoked. Infinite mint or full protocol control. Critical.
3. **Ability bug on value struct.** Receipt/share/claim with `copy` or
   obligation with `drop`. Duplicate claims or vanish debt. Critical.
4. **Generic type confusion.** Pool credits `Coin<ATTACKER_FAKE>` at the real
   asset's price because `T` is unconstrained or type name checked by string
   instead of full type identity. Critical.
5. **Hot-potato repayment not enforced.** Flash loan receipt consumed without
   verifying amount/asset returned; PTB keeps the funds. Critical.
6. **Upgrade/migration reset.** Permissionless migration re-initializes pool
   accounting, or unrestricted upgrade cap in a single EOA against docs
   claiming immutability. Critical/High depending on scope.
7. **Aptos signer confusion.** Function mutates `borrow_global_mut<T>(addr)`
   for a caller-supplied address with no signer — move anyone's position.
   Critical.
8. **Randomness reroll.** Abort-if-unfavorable pattern against on-chain
   randomness in games/lotteries/mints. High where value is at stake.

## Proving it (PoC / lab steps)

1. Clone the package; build with `sui move build` / `aptos move compile`.
   No mainnet transactions — localnet/devnet or unit tests only.
2. Write the exploit as a Move unit test (`#[test]`) or a PTB script against
   a local validator (`sui start` / Aptos localnet). For shared-object and
   PTB-composition bugs, a PTB script is the honest proof; a unit test that
   calls internal functions proves less.
3. Show balances before/after for attacker and pool in the test output.
   Assert the invariant break, do not just print it.
4. For ability/cap bugs, the PoC is often three lines: construct/copy/drop
   the struct from a *different* module in the test package — proving the
   pattern fails across package boundaries, which is how an attacker calls it.
5. For upgrade bugs, publish v1 locally, create state, upgrade to a hostile
   v2 under the actual policy byte, show state drained or accounting reset.
6. Run `move-prover` specs if the package ships them; a violated spec the
   team wrote is the strongest possible report opener.
## Dupe & false-positive traps

- "No reentrancy guard" is not a finding in Move. Neither is missing
  `onlyOwner` where a capability parameter already gates the call — check
  who can obtain the cap before claiming missing access control.
- Shared object + public function is the normal Sui pattern. The bug is a
  missing sender/cap check on a fund-moving path, not sharing itself.
- Overflow claims: Move arithmetic aborts on overflow. Only cast truncation
  and precision loss count; show the exact cast.
- Admin/UpgradeCap centralization is usually acknowledged design. Report
  only contradiction with documented policy, or a bypass of it.
- Aptos/Sui framework bugs are duped fast and often out of scope for the
  dApp program; check whether scope is the package or the chain.
- Test-only caps/functions behind `#[test_only]` are not reachable on-chain;
  verify the attribute before reporting a mint function.
## Tools

- `sui move build/test`, `aptos move compile/test`, local validators.
- Move Prover (`move-prover`) for spec violations; `sui move disassemble`
  for published-package bytecode when source is unavailable.
- Sui explorer / Aptos explorer: object ownership, shared status, package
  upgrade history, cap holders — verify deployment matches repo source.
- `trailofbits/entry-point-analyzer` move references for entry-point lists;
  forefy `move-checks.md` as a second checklist pass.
- PTB builders (Sui TS SDK) for composition PoCs on localnet.
