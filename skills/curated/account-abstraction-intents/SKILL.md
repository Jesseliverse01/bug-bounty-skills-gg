---
name: account-abstraction-intents
description: Hunt Critical/High bugs in ERC-4337 account abstraction (smart accounts, bundlers, paymasters, session keys, ERC-7579 modules) and intent-based systems (ERC-7683 cross-chain intents, solvers, fillers) — sponsorship drain, validation bypass, replay across chains/domains, solver theft. Use when a target ships a smart wallet, gas sponsorship, session keys, or an intent/bridge filler network.
---

# Account Abstraction & Intents Hunter

AA and intents move the trust boundary: a bundler, paymaster, session
key, or solver now acts for the user, and every "acts for" is an
authorization surface. The payable bugs are rarely in the EntryPoint
itself (battle-tested) — they are in the account's validation logic,
the paymaster's sponsorship policy, module/session-key scoping, and
the intent settlement rules that decide whether a solver really filled.

Companion skills in this repo: `quillshield-signature-replay-analysis`
(replay/domain-separation thinking), `web3-cross-chain-bridge`
(settlement side of cross-chain intents), `cbh-web3-audit` (its one
4337 line — paymaster sponsorship abuse — is expanded here),
`formal-verification` (spec "only owner/session scope can move funds"),
`web3-poc-foundry` (fork PoC with real EntryPoint).

## When to use / target signals

- Smart wallet / smart account product: ERC-4337 accounts, ERC-7579
  modular accounts, passkey/WebAuthn validation, social recovery.
- Paymaster: gas sponsorship, ERC-20 gas payment, "gasless" UX,
  sponsored onboarding campaigns with a funded deposit in EntryPoint.
- Session keys: gaming, trading bots, delegated keys with scope/expiry,
  "approve once, trade for a week" flows.
- Intents: ERC-7683 cross-chain orders, intent-based DEX/bridge,
  solver/filler network, RFQ with on-chain settlement, limit orders
  filled by third parties.
- Bundler infrastructure in scope: mempool, reputation/staking,
  `handleOps` simulation endpoints, RPC `eth_sendUserOperation`.
- Skip when: AA is only a marketing wrapper over a plain EOA flow with
  no custom validation/paymaster/module code in scope.

## Hunting checklist

### Account validation (ERC-4337)

1. `validateUserOp` returns success only for the intended signer(s)?
   Check signature aggregation, multisig threshold counting (same signer
   counted twice), and fallback validators reachable by crafted
   `signature` length/format.
2. Validation binds the full `userOpHash`: sender, nonce, callData,
   gas fields, paymaster, chain id, EntryPoint address. A validator
   that hashes only callData lets anyone re-price gas/paymaster or
   replay on another chain/EntryPoint version (v0.6 vs v0.7 vs v0.8
   hash formats differ — cross-version replay is real).
3. Nonce handling: 2D nonce keys — can parallel nonce lanes bypass a
   session-key or spending limit that assumes sequential nonces?
4. `initCode` / factory: counterfactual address prediction matches
   deployed account; factory lets anyone deploy with attacker-chosen
   owner for a victim's predicted address (address squatting /
   pre-funding theft).
5. Execution entry points besides EntryPoint: `execute`, `executeBatch`,
   module hooks, fallback handlers callable directly, bypassing
   validation entirely. Delegatecall in execute = full takeover if
   target/calldata unscoped.
6. Upgradeability of the account implementation and who can trigger it;
   storage collision between account, modules, and proxy.

### Paymaster and bundler

7. Paymaster `validatePaymasterUserOp`: who is sponsored, for what
   callData, up to what gas? Allowlist by sender only, with arbitrary
   callData, means sponsored arbitrary execution — drain via expensive
   ops, or use sponsorship to fund attacker contract deployment.
8. ERC-20 paymaster pricing: token price oracle, exchange-rate math,
   postOp refund/charge correctness. Undercharge = paymaster bleeds;
   overcharge with manipulated price = user bleeds. Check `postOp`
   failure modes: if postOp reverts, who pays?
9. Sponsorship policy off-chain (API key, campaign budget) vs on-chain
   enforcement: if the contract sponsors anyone and only the API checks
   eligibility, call the contract directly and skip the API.
10. Bundler griefing / simulation mismatch: ops that pass simulation
    but revert or consume max gas on-chain, storage-access violations
    (ERC-4337 validation rules: banned opcodes, unstaked entity storage)
    that get bundlers penalized or ops dropped. In scope only if the
    program covers bundler DoS.
11. Paymaster deposit/stake withdrawal: who can withdraw the EntryPoint
    deposit, unstake delay respected, owner key separation.

### Session keys and modules (ERC-7579)

12. Session key scope: target contracts, function selectors, value cap,
    token spend cap, expiry, chain. Scope checked in validation AND
    execution, or only one? A cap checked per-op but not cumulatively
    is no cap.
13. Session key can call the account itself (install module, add owner,
    change validator)? Self-call must be excluded from session scope —
    classic privilege escalation to full owner.
14. Module install/uninstall: who authorizes, hook ordering
    (pre/post execution hooks), a malicious or buggy hook that can
    block uninstall = permanent lock, or approve its own actions.
15. Recovery/guardians: threshold, timelock, guardian can also spend?
    Recovery that resets owner without delay defeats session scoping.

### Intents and solvers (ERC-7683 and kin)

16. Intent binds: input token/amount, output token/amount (minimum),
    recipient, origin/destination chain, deadline, filler exclusivity
    window, nonce/order id. Anything unbound is solver profit.
17. Fill verification: settlement checks the fill actually happened
    (amount, recipient, token) before releasing escrowed input funds.
    Partial fills, fee-on-transfer output tokens, and fills to the
    wrong recipient credited as complete = solver theft.
18. Replay: same intent filled twice (two solvers, same chain), filled
    on destination but refunded on origin after deadline race, or
    replayed across chains where order ids collide. Deadline/expiry
    semantics at boundary timestamps.
19. Solver exclusivity and auction fairness: exclusive filler window
    enforced on-chain or only by the relayer API? Direct contract call
    bypassing exclusivity can still be a finding if it steals solver
    economics the program protects — check scope.
20. Price/oracle inside settlement: Dutch auction decay, limit price
    checks against manipulable spot price in the same block.
21. Cross-domain signature replay: EIP-712 domain separator includes
    chain id and verifying contract; Permit2 witness transfers bind the
    intent hash. Signature valid on origin must not authorize a
    different order on destination.

## Critical/High bug patterns

- **Paymaster drain**: sponsorship validates sender allowlist but not
  callData/gas cap; attacker burns the deposit with max-gas ops or
  sponsored deployments until the campaign wallet is empty.
- **Validation bypass**: signature check accepts empty signature,
  `ecrecover` returns address(0) matched against unset owner, WebAuthn
  challenge not bound to userOpHash, passkey assertion replayed across
  ops.
- **Session-key escalation**: session key calls account management
  functions (add owner/install module) or exceeds cumulative spend cap
  via parallel nonce lanes / batch execution splitting.
- **Cross-chain / cross-version replay**: userOp or intent signature
  valid on chain A executed on chain B (same account address, same
  owner) because chain id / EntryPoint / domain not bound.
- **Counterfactual theft**: funds sent to a predicted smart-account
  address; attacker deploys via factory with different init params
  they control, or front-runs deployment with attacker owner.
- **Solver double-claim**: fill proven once, escrow released twice;
  or fill on destination, then origin refund after deadline because
  settlement and refund paths do not share a nullifier/order state.
- **Unbound output**: intent specifies output amount but settlement
  accepts any fill amount (or a different token with same symbol on
  destination), solver pockets the difference.
- **postOp accounting bug**: ERC-20 paymaster charges based on actual
  gas but refund math rounds in user favor loopably, or charges a
  token the user never approved via allowance left over from setup.
- **Module hook takeover**: installed validator/hook with upgradeable
  implementation; module owner upgrades to drain every account that
  installed it.
- **Bundler/mempool extraction**: pending userOps with profitable
  callData (liquidations, arbitrage) visible pre-inclusion; bundler or
  searcher copies callData into their own op. Usually design-accepted
  unless the system promises private submission.

## Proving it (PoC/lab steps)

1. Fork the chain with the real EntryPoint (v0.6/v0.7/v0.8 as deployed)
   and the target account/paymaster. Build userOps with a local bundler
   simulation or call `EntryPoint.handleOps` directly from a test
   contract acting as bundler.
2. Validation tests: submit ops with empty signature, wrong signer,
   mutated gas fields, mutated paymaster, other chain id in hash.
   Each acceptance is a finding candidate; record which field was not
   bound.
3. Paymaster drain test: from a fresh EOA account, submit sponsored ops
   with max gas limits and junk callData; measure paymaster deposit
   before/after over N ops. Extrapolate to full drain cost/profit.
4. Session-key test: create session key with stated scope, then attempt
   out-of-scope calls: other target, self-call to add owner, value
   above cap, split batch above cumulative cap, after expiry.
5. Replay test: capture one valid signed op/intent; replay on a fork
   of another chain (same addresses), another EntryPoint version, and
   after nonce consumption via a different nonce lane.
6. Intent settlement test: act as solver, fill with less than the
   minimum output / wrong recipient / fee-on-transfer token, then claim
   escrow. Also fill correctly and claim twice; fill after deadline
   and claim refund+escrow both.
7. Report with balances: paymaster deposit drained, account funds moved
   by session key beyond scope, escrow released without valid fill.
   State the broken authorization in one sentence.

## Dupe & false-positive traps

- **EntryPoint itself**: canonical EntryPoint bugs are known/audited to
  death; your bug must be in account, paymaster, module, or settlement
  code. Name the layer.
- **Sponsorship by design**: some paymasters sponsor everyone up to a
  budget as marketing. Drain is a finding only past the intended
  policy — show callData/gas beyond what the policy allows, or budget
  exhaustion far faster than intended usage.
- **Session key = owner by design**: if docs say session key has full
  access until expiry, escalation within that is not a bug. Scope must
  come from the target's own claims.
- **Solver profit within intent terms**: filling at exactly the limit
  price and keeping surplus is the design. Theft is below-minimum fill
  credited as complete, or double-claim.
- **Bundler DoS / griefing**: often out of scope or Low unless it
  causes fund loss or sustained network halt. Check program rules
  before building the PoC.
- **Testnet/fork-only replay**: cross-chain replay needs the same
  account/owner state on both chains in production. Verify deployment
  addresses and owners on both sides before claiming.
- **Centralization**: paymaster owner can withdraw deposit, module
  owner can upgrade — informational unless a non-owner can trigger it
  or the program explicitly scopes admin abuse.

## Tools

- Foundry fork tests + real EntryPoint deployments (v0.6/v0.7/v0.8)
- `eth-infinitism/account-abstraction` reference contracts and tests
- ERC-7579 module SDK / Rhinestone module examples for hook semantics
- ERC-7683 reference settlement contracts for intent fill verification
- Local bundler (alto / stackup bundler) for mempool/simulation behavior
- `formal-verification` skill — spec authorization invariants
- `quillshield-signature-replay-analysis` — domain separation checklist
