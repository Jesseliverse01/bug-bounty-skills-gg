---
name: restaking-avs
description: Hunt Critical/High bugs in restaking and AVS protocols (EigenLayer, Symbiotic, Karak, Babylon-style, LRTs, operator sets). Use when a target has delegated stake, slashing, withdrawal queues/delays, operator registration, or off-chain task validation secured by restaked collateral.
---

# Restaking / AVS Hunter

Restaking rehypothecates the same collateral across many services. That
multiplies both yield and failure modes: one accounting desync, one gameable
slashing condition, or one colluding operator set can drain stake that also
backs five other AVSs. Generic staking checklists miss this because the bug
is rarely "stake/unstake math" — it is the seam between delegation, slashing,
withdrawal timing, and off-chain task truth.

Companions in this repo: `lending-accounting-desync` (ledger-pair method),
`web3-fork-harness` (fork PoC), `web3-audit-kill-signals` (triage),
`cbh-web3-audit` / `web3-hunt-foundation` (only one-line restaking mentions —
this skill is the deep pass they point at).

## When to use / target signals

- Contracts named `DelegationManager`, `StrategyManager`, `AllocationManager`,
  `Slasher`, `AVSDirectory`, `OperatorSet`, `Vault` (Symbiotic), `Core`
  (Karak), or any `queueWithdrawals` / `completeQueuedWithdrawal` flow.
- LRT/LST wrappers (ezETH, rsETH, puETH-style) minting shares against
  restaked positions, especially with instant-withdraw / liquidity-buffer paths.
- AVS middleware: task manager, BLS signature checker, quorum/threshold
  registry, challenger, `respondToTask`, dispute window.
- Operator registration with stake snapshots, churn limits, ejection, or
  minimum-stake gates.
- Rewards distribution tied to operator sets, shares, or task completion.
- Docs saying "slashable", "unique stake", "operator set", "allocation
  magnitude", "deallocation delay", "withdrawal delay" — each phrase is a
  state machine to break.

First map, on paper, before reading code line by line:

1. Who can slash whom, for what provable fault, decided by whom, within what
   window, capped at what magnitude?
2. What is the exact timeline: delegate -> allocate -> task -> fault ->
   slash -> queue withdrawal -> complete? Where do delays overlap?
3. Which number is authoritative for "slashable stake": live balance,
   snapshot, allocated magnitude, shares x exchange rate?
4. What does an operator earn, and can they earn without doing the task?

## Hunting checklist

### Delegation and shares accounting

- [ ] Delegate/undelegate/redelegate: are shares burned/minted at the same
      exchange rate on every path, including forced undelegation and
      operator-initiated ejection?
- [ ] Strategy share rate: donation / first-depositor inflation on the
      underlying strategy vault (see lending-accounting-desync invariants).
- [ ] Negative or decreasing shares after a slash: does every consumer
      (rewards, quorum weight, withdrawal) handle shares going down mid-epoch?
- [ ] Delegation to an operator who is not registered for the AVS, or
      deregistered mid-task: does stake still count toward quorum?
- [ ] `stakerOptOutWindow` / delegation approver signature: replay across
      operators, chains, or after expiry; signature malleability; approver
      can be bypassed by calling the no-approval overload.

### Slashing conditions

- [ ] Is the fault objectively provable on-chain (double-sign, equivocation,
      invalid state root) or subjective (committee vote, challenger assertion)?
      Subjective + permissionless trigger = griefing/extortion surface.
- [ ] Slash amount: fixed, proportional to allocation, or caller-supplied?
      Caller-supplied magnitude with a weak cap is a drain.
- [ ] Double-slash: same fault, same operator, slashed twice via two AVSs,
      two operator sets, or replayed proof. Is there a fault nullifier?
- [ ] Slash after withdrawal queued: can an operator queue, wait out the
      delay, and exit before a pending slash lands? Compare withdrawal delay
      vs slashing/dispute window — if withdrawal < dispute, slashing is theater.
- [ ] Slash during deallocation: stake deallocated but still slashable for
      tasks performed while allocated? Retroactive slashing window must cover
      the last task, not just current allocation.
- [ ] Who receives slashed funds: burn, AVS treasury, challenger bounty?
      Challenger bounty > cost of manufacturing a fault = self-slash farming.
- [ ] Veto committee / slashing veto window: can veto be front-run, expired,
      or exercised by the operator being slashed?
- [ ] Slashing a strategy whose underlying token depegged: slash valued at
      par while market price collapsed — who eats the difference?

### Operator collusion and quorum gaming

- [ ] Quorum threshold computed on registered stake vs actually-signing stake.
      If threshold is % of total and colluders hold > threshold, they can
      finalize false tasks and slash honest dissenters.
- [ ] BLS aggregate signature: rogue-key attack (no proof of possession on
      operator BLS pubkey registration), duplicate pubkeys, same operator
      counted in two quorums, signer bitmap index confusion.
- [ ] Stake snapshot timing: operator registers, borrows/flash-stakes to pass
      minimum or weight a vote, deregisters. Snapshot block vs task block.
- [ ] Churn: operator set replacement (churnLimit) ejecting honest operators
      to install colluders right before a high-value task.
- [ ] One entity, many operators (sybil): per-operator caps that are trivially
      bypassed, rewards or quorum weight linear in operator count.
- [ ] Operator key separation: signing key vs withdrawal key vs admin key.
      Compromised hot signing key should only be slashable, never able to
      withdraw or redelegate the stake.

### Withdrawal queue and delay accounting

- [ ] Queue -> complete: shares recorded at queue time vs token amount paid
      at completion. Slash or depeg between the two — who bears it? If payout
      uses queue-time amount, queue-then-slash escapes the slash.
- [ ] Partial withdrawals, split withdrawals, multiple queued roots: can the
      same shares be completed twice via root collision or index reuse?
- [ ] Withdrawal root / hash includes staker, operator, strategy, shares,
      nonce, start block? Missing field = replay or cross-staker completion.
- [ ] `receiveAsTokens` vs shares path asymmetry: one path skips a fee,
      delay, or slash check the other enforces.
- [ ] Forced withdrawal / migration paths (contract upgrade, strategy
      migration) that bypass the delay entirely.
- [ ] Delay measured in blocks vs seconds; `block.number` vs `block.timestamp`
      confusion across L2s with different block times.
- [ ] LRT instant withdraw: buffer drained first-come-first-served, remaining
      holders stuck in queue while share price still marks at par — bank-run
      accounting, oracle still reporting 1:1.

### AVS task validation

- [ ] Task creation: who can create, is there a fee/deposit, can tasks be
      spammed to exhaust operator/challenger attention or gas?
- [ ] Response validation: signature checked against the operator set *at task
      creation* or *at response*? Set changes between the two are the bug.
- [ ] Task hash binds all inputs (task id, payload, deadline, AVS address,
      chain id)? Unbound fields allow response replay across tasks/AVSs.
- [ ] Deadline handling: late response accepted, early challenge rejected,
      response after dispute window still finalizes rewards.
- [ ] Challenger game: challenge bond, who can challenge, what proof is
      checked on-chain vs merely asserted. Assertion-only challenge that
      slashes = anyone can slash anyone.
- [ ] Off-chain truth, on-chain payout: oracle/aggregator result accepted
      without quorum proof, or quorum proof verified against stale registry.
- [ ] Rewards paid per task regardless of correctness until challenged, with
      no clawback after the window — farm wrong answers, exit before dispute.

## Critical / High bug patterns

1. **Slash escape via withdrawal timing.** Withdrawal delay shorter than
   dispute/slashing window, or payout fixed at queue time. Operator faults,
   queues, exits whole. Impact: slashing guarantee void — Critical for an AVS
   whose security model is the slash.
2. **Queue accounting desync.** Queued shares not deducted from slashable /
   quorum weight, or deducted twice. Double-counted stake inflates quorum
   and rewards; under-counted stake lets an operator be slashed below zero
   into other stakers' funds.
3. **Colluding quorum finalizes false task + slashes honest operators.**
   Threshold on paper, sybil/collusion in practice, dissent treated as fault.
   Impact: theft of honest stake plus false AVS output consumed downstream
   (bridge release, oracle price, rollup state root).
4. **Rogue BLS key / bitmap confusion.** Aggregate signature verifies for a
   quorum that never signed. Every downstream consumer of the AVS result is
   compromised — Critical.
5. **Manufactured-fault slash farming.** Challenger bounty or slashed-fund
   recipient makes it profitable to create a slashable fault against your
   own (or a victim's) operator. Griefing with positive EV.
6. **LRT share-price desync after slash/depeg.** Wrapper marks shares at par,
   instant-withdraw buffer pays early exiters in full, late holders eat the
   entire loss; or lending markets accept the LRT at oracle par and get
   drained against depegged collateral.
7. **Redelegation / approver signature replay.** Stake moved to attacker
   operator without consent, then slashed or used for quorum weight.
8. **Allocation magnitude overflow / cross-AVS double allocation.** Same
   stake allocated at 100% to N operator sets where docs promise unique
   stake; one fault cascades, or total slashable exceeds actual balance and
   later AVSs get nothing.

## Proving it (PoC / lab steps)

1. Fork the target chain (`web3-fork-harness`); never test slashing or
   withdrawal timing on mainnet. Use the protocol's own testnet/devnet
   deployment if fork state lacks operators.
2. Build the timeline as a Foundry test with explicit `vm.roll` / `vm.warp`
   steps: delegate, allocate, create task, commit fault, queue withdrawal,
   attempt slash at each block offset. The finding is the offset where the
   slash should land but does not (or lands twice).
3. For quorum bugs: register N operators from one key set, show threshold
   met by one entity; for BLS, register a rogue pubkey (`pk' = pk_attacker -
   pk_victim` style) if proof-of-possession is absent, and verify an
   aggregate the victim never signed.
4. For accounting desync: assert the invariant pair before/after
   (sum of staker shares vs strategy total; allocated vs slashable vs queued).
   Print all three numbers; desync must be visible in one table.
5. Quantify in stake terms: % of operator set slashable-escaped, % of quorum
   controlled, LRT loss socialized to remaining holders. Triage cares about
   fraction of secured value, not raw token count.
6. Check the same pattern in sibling operator sets / strategies — one
   report, all instances, or triage closes the rest as dupes of each other.
## Dupe & false-positive traps

- "Operator can be slashed unfairly by committee" is design, not a bug, if
  docs disclose subjective slashing with a veto window. Report only when the
  mechanism contradicts the documented guarantee.
- Withdrawal delay shorter than dispute window may be compensated by
  slashable-until-complete logic — verify payout actually escapes before
  claiming escape.
- Known EigenLayer/Symbiotic audit findings (allocation, churn, veto) are
  heavily duped. Search the program's prior reports and the protocol's audit
  PDFs for your exact function before writing.
- LRT depeg alone is market risk. The bug is oracle/accounting still marking
  par inside a lending or mint path, not the price moving.
- Centralization (multisig can slash/pause) is usually out of scope unless
  a single EOA or a bypass of the multisig/timelock is shown.
- Testnet-only operator sets with no real stake: impact must be argued on
  mainnet parameters, or it triages as informational.
## Tools

- Foundry fork tests with `vm.roll`/`vm.warp` for delay-window proofs.
- Protocol ABIs + `cast call` to read allocation magnitudes, operator sets,
  withdrawal roots, and slash history on the fork.
- BLS verification helpers from the AVS middleware repo to forge aggregate
  signatures in the lab.
- Dune / explorer queries for real operator concentration: top-N operators'
  share of quorum is the collusion feasibility proof.
- `lending-accounting-desync` invariant table for share/queue ledgers;
  `dupe-check` before submitting.
