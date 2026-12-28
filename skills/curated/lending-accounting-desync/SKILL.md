---
name: lending-accounting-desync
description: Hunt and prevent EVAA-style lending accounting desync bugs — faulty rollback, fake debt, sub-account/pool ledger mismatch, interest-index and utilization blowups, collateral inflation. Use for lending, vault, staking, and any protocol where user balances and pool totals must stay in sync, including async-message chains like TON.
---

# Lending Accounting Desync Hunter

Case study: EVAA Protocol, TON Main Pool, 19 Dec 2026. A faulty rollback on a
failed deposit/withdraw created fake tsTON debt on a sub-account. Repeated
about 390 times, the pool's recorded tsTON deposits fell near zero while the
tokens never left. With no utilization cap, the interest index exploded and
100 tsTON (~$90) was valued at about 2.2M tsTON, letting the attacker borrow
about $1.21M in 72 seconds. Oracle and admin keys were fine. The bug was
pure ledger desync between user sub-accounts and pool totals.

## Core question

For every state variable, ask: who else stores a copy of this number, and
which code path updates one copy but not the other?

Map these pairs first:
- sum(user supply principal) vs pool total supply principal
- sum(user debt principal) vs pool total borrow principal
- recorded pool balance vs actual token balance held
- user collateral value vs deposit amount x price x index
- utilization = total borrow / total supply
- interest index vs elapsed time and rate

## Invariants that must never break

1. Sum of all user supply principals == pool total supply principal, per asset.
2. Sum of all user debt principals == pool total borrow principal, per asset.
3. No principal, total, or index ever goes negative or wraps.
4. Utilization stays within [0, 100%]. Any formula dividing by total supply
   must cap utilization and handle near-zero supply safely.
5. Interest index is monotonic and bounded: it cannot jump faster than
   max_rate x elapsed_time allows.
6. Collateral value cannot increase without a real deposit, a real price
   move, or bounded interest accrual.
7. Borrow amount <= collateral value x LTV, computed from actual balances,
   not only from recorded principals.
8. A failed operation is a perfect inverse: state after failure == state
   before the attempt. Rollback must undo exactly what was applied, once.
9. A rejected update must reject the whole operation. Silent partial
   updates are the bug.
10. Sub-accounts aggregate: splitting one position across N sub-accounts
    must not change totals, health factor, or borrow power.

## Where to hunt

- Failure and bounce handlers: `*_fail_process`, rollback, refund, cancel,
  timeout, liquidation-failed paths. Compare each against the success path
  line by line. EVAA's bug lived in `supply_withdraw_fail_process`.
- Async message chains (TON, Cosmos IBC, bridges): deposit credited in one
  message, confirmed or bounced in another. What if the second message
  fails, arrives twice, or arrives out of order?
- Repay paths where debt can be repaid that was never borrowed, or repaid
  twice across sub-accounts.
- Early returns and fast paths that skip a totals update.
- Interest accrual triggered by user actions: can a user force accrual
  repeatedly or at a manipulated utilization?
- First-depositor and near-zero-supply states: empty pool, one wei supply,
  supply drained to dust while debt remains.
- Rounding: principal <-> amount conversions that round in the user's favor
  on deposit and again on withdraw.

## Test recipe

1. Write the invariants above as property tests before reading all the code.
2. Stateful fuzz with multiple actors and multiple sub-accounts per actor.
   Actions: supply, withdraw, borrow, repay, liquidate, fail/bounce each of
   them, warp time. Track ghost variables for cumulative in/out per asset.
3. Specifically fuzz failure injection: force every operation to fail at
   every step and assert state is unchanged.
4. Repeat-loop test: run the same small operation 100-1000 times and assert
   totals move only by the real amount. EVAA needed ~390 loops; a loop test
   catches slow ledger drift that single-shot tests miss.
5. Tools: Foundry invariant tests, Echidna, Medusa for EVM; TON Sandbox
   with Blueprint for FunC/Tact async message flows.

## Prevention checklist for builders

- Single source of truth: derive pool totals from user principals, or update
  both in one atomic step with an assertion after.
- Idempotency keys on async operations; a bounce or retry must not apply
  twice or undo something never applied.
- Cap utilization at 100% in the rate model and bound index growth per
  update.
- Sanity bounds: reject any update that would make a total negative, make
  utilization exceed 100%, or move an index beyond rate x time.
- Circuit breaker: pause borrows when recorded totals and actual token
  balances diverge beyond a small tolerance.
- Monitoring alerts: total supply dropping without matching withdraws,
  utilization above 100%, index jumps, repeated failed supply/withdraw from
  one wallet or many sub-accounts, borrow bursts against fresh collateral.

## Reporting

Prove impact with a local fork or sandbox PoC: start balance, loop count,
ledger before/after, inflated collateral, amount borrowable. State the
broken invariant in one sentence. Test only in-scope programs, local forks,
or your own contracts.
