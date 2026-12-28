---
name: hunt-orchestrator
description: Run a bug bounty hunt as an enforced state machine with phase gates, budgets, coverage, evidence, peer review, reporting, and retest. Use at the start of every serious Critical or High hunt and whenever work resumes.
---

# Hunt Orchestrator

A hunt drifts when the agent can jump from a scanner hit to a report. Keep
the work in `machine/hunt.py`, where each phase has to earn the next one.

The order is scope, recon, hypothesis, hunt, validate, peer review, report,
then retest. State lives in JSON, so a paused hunt resumes from the last
recorded fact instead of from memory. Every advance needs the artifacts for
that phase. Missing evidence blocks the move. An override is possible, but
the reason becomes part of the record.

Use the coverage ledger as the phase checklist. A surface can be tested,
blocked, or skipped with a reason. It cannot quietly disappear. Link facts
and findings into the attack graph as they appear, and pin the target
version before testing starts. A later retest then compares the same target,
not whatever happens to be deployed that day.

Budgets matter as much as gates. Each phase gets a loop and time budget.
When the budget ends without signal, record the miss and move to the next
ranked hypothesis. Chasing a dead surface for another day rarely turns it
into a Critical.

The orchestrator prepares the record. Jesse still decides what gets
submitted, parked, or closed.
