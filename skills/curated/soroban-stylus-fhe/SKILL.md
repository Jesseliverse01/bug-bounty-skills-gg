---
name: soroban-stylus-fhe
description: Soroban, Stylus, and FHE confidential-contract lane — require_auth argument binding, storage TTL and archival griefing, SEP-41 and confidential token wrappers, fhEVM ACL and silent overflow, and Rust/WASM entrypoint traps. Use on Stellar Soroban, Arbitrum Stylus, or fully homomorphic encryption targets, where EVM and Solana habits both mislead.
---

# Soroban, Stylus, and FHE

These lanes are young, thinly audited compared with EVM, and full
of authorization models that look familiar until they are not.
OpenZeppelin and Guardian material points at the same
empty lane. Original synthesis only; upstream libraries keep their
own licenses.

## Soroban authorization

- `require_auth` versus `require_auth_for_args`: plain require_auth
  authorizes the invocation, not the arguments. If amounts,
  recipients, or deadlines are not bound into the authorized args,
  a relayer or bundler can change them after signing.
- Auth tree scope: sub-invocations inherit authorization in ways
  that surprise. Trace which contract calls the user's signature
  actually covers, including token transfers nested two levels
  down.
- Account and contract identity confusion: classic Stellar
  accounts, contract accounts, and muxed addresses treated as
  interchangeable in allowlists or fee logic.

## Soroban storage and TTL

- Instance versus persistent versus temporary storage: value or
  authority state in temporary storage expires; persistent entries
  archive and need restoration, and restoration cost can be
  griefed or priced into a denial of service.
- Expired-entry revival: an archived entry restored with stale
  authority, price, or balance assumptions. Check every restore
  path for revalidation.
- Rent and archival griefing: attacker inflates storage footprint
  or lets critical entries lapse before a liquidation or claim.
- SEP-41 token interface versus custom token logic: allowance,
  clawback, and authorization flags (auth required, revocable,
  clawback enabled) checked on every transfer path, including
  contract-to-contract.

## Confidential tokens and FHE

- Wrapper binding: Pedersen commitments and proofs must bind
  sender, recipient, amount, and nonce. A proof valid for one
  transfer replayed for another is the whole bug.
- fhEVM ACL: who holds decrypt permission after transfer, mint,
  burn, and admin operations. Permission that follows the token
  to the wrong holder leaks balances; permission that never
  grants locks funds.
- Silent overflow: encrypted integer arithmetic wraps without
  reverting in some libraries. Balance checks must be proven,
  not assumed from plaintext habits.
- FHE operation cost: homomorphic ops are expensive; loops over
  attacker-controlled counts are a gas denial of service, and
  decryption oracle access patterns leak through timing and
  selective failure.
- Allowlist and registry bypass around confidential wrappers:
  the wrapper is only as strong as the registry deciding which
  contracts may hold or move the confidential asset.

## Stylus Rust and WASM

- Panic semantics: Rust panics revert, but partial state writes
  before the panic and ink or memory assumptions differ from
  Solidity. Test failure paths, not just success paths.
- Storage slot collision between the Rust side and any Solidity
  side of a hybrid contract. Layout is a shared contract; audit
  it as one.
- `msg::value` and payable entrypoints in WASM, caller identity
  through delegatecall-style paths, and reentrancy assumptions
  imported from Solidity that the WASM host does not guarantee.
- Dependency surface: cargo audit on the full tree, unsafe blocks,
  and serialization code parsing attacker bytes.

## Kill criteria

Park it when authorization binds arguments, storage TTL cannot
expire authority or value into a griefable state, confidential
proofs bind every field, ACL follows ownership exactly, overflow
is proven impossible or checked, and Stylus failure paths revert
cleanly with no partial state.

Real toolchain lab: `labs/soroban-toolchain/` builds vulnerable and safe Soroban contracts to Wasm with Stellar CLI 30.1.0. The only code difference is one `require_auth` line.
