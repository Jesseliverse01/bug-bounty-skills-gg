---
name: formal-spec-adequacy
description: Judging whether a formal specification proves the property that matters — vacuous rules, missing invariants, wrong abstraction, harness assumptions, and counterexample triage for Halmos, hevm, Kontrol, and Move Prover. Use alongside formal-verification when a target advertises proofs, or when writing properties that must not prove the wrong thing.
---

# Formal Spec Adequacy

A proof is only as good as the property. Protocols ship verified
badges over specs that are vacuous, scoped to one function, or
abstract away the exact mechanism that loses money. This skill
audits the spec before trusting the prover, and writes properties
that can actually fail.

## Vacuity checks

- Rule antecedent never satisfiable: the precondition excludes
  every real state, so the rule proves nothing. Demand a sanity
  rule showing the precondition is reachable, or a mutation that
  makes the rule fail.
- Ghost variables and summaries that assume the conclusion:
  summarizing an external call as always honest, havocing the
  balance you meant to constrain.
- Parametric rules that quantify over methods but skip the
  fallback, receive, or the one function that moves funds.
- Invariants proven only from the constructor state, never shown
  preserved by the state-changing functions that matter.
- Bounds so tight the interesting case is excluded: amounts capped
  below the exploit size, actor count fixed at one, time frozen.

## Property classes worth proving

Write these before tool-specific syntax:

1. Conservation: total claims never exceed total assets, across
   deposit, withdraw, donate, fee, and liquidation paths.
2. Monotonicity: share price, exchange rate, and debt index move
   only in the documented direction for passive holders.
3. Authorization: only the named role can move each privileged
   value, and role changes themselves are guarded.
4. State machine legality: no transition skips a required state,
   terminal states stay terminal, paused means paused everywhere.
5. Solvency under adversarial ordering: same-block sequences,
   callbacks, and price moves inside stated bounds cannot extract
   more than deposited plus earned.
6. Liveness where it pays: withdrawals eventually succeed for an
   honest user; a proof of safety over a frozen protocol is a
   lockup with extra steps.

## Harness and abstraction traps

- Mock tokens with honest transfer behavior hide fee-on-transfer,
  rebasing, and callback tokens. Prove against the token classes
  the protocol actually accepts, or state the exclusion.
- Oracle summarized as a constant proves the accounting, not the
  liquidation. Bound the oracle instead of fixing it.
- Loop unrolling limits and solver timeouts reported as passes.
  A timeout is an unknown, and unknowns get recorded as gaps.
- Halmos, hevm, and Kontrol pitfalls: symbolic bounds, cheatcode
  assumptions, summaries that miss the real callee, fork state that
  quietly differs from production config.

## Counterexample triage

A counterexample is a candidate finding, not a verdict. Replay it
as a concrete test on a fork or local deployment. If it reproduces
with realistic capital and reachable state, it is a finding with
the proof artifact attached. If it needs impossible state, the
spec or harness is wrong; fix that and rerun, because the next
counterexample might be real.

## Kill criteria

Trust the badge when every money-moving function is inside some
rule's scope, sanity rules show preconditions reachable, mutations
make rules fail, timeouts are listed as unknowns, and the
abstractions match production config. Otherwise the proof is
marketing, and the unaudited remainder is the hunt surface.
