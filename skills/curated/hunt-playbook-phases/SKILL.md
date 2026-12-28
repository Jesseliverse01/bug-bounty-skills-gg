---
name: hunt-playbook-phases
description: Run a bug-bounty hunt as a phased playbook with an objective, technique list, exit criteria, and a loop budget per phase, instead of wandering. Use when starting a hunt on a new target, when a hunt stalls, or when handing a hunt to another agent. Adapted from the playbook structure in GH05TCREW/pentestagent (MIT).
---

# Hunt Playbook Phases

A playbook is a contract for one hunt: named phases, each with one
objective, a short technique list, exit criteria, and a loop budget.
The structure is adapted from `pentestagent/playbooks/` in
GH05TCREW/pentestagent (MIT, see LICENSES.md). The upstream playbooks
themselves are generic checklists, so the phases below are rewritten
for bug bounty. What transfers is the discipline, not the content.

## The shape

```
playbook: <name>            mode: solo | crew
max_loops: <per phase>      scope: <program + assets, verbatim>
phases:
  - name / objective / techniques[] / exit_criteria / evidence_out
```

Rules that make it work:

- One objective per phase. If a phase needs two objectives, split it.
- Techniques are verbs with a tool or skill attached, never bare class
  names. "Run dalfox on parameterized URLs from urls.txt" beats "XSS".
- Exit criteria are checkable: a file exists, a count is known, a
  decision is recorded. "Recon done" is not checkable.
- Every phase has a loop budget. Budget spent with no signal means
  record the negative result and move on or replan. Endless loops on
  one surface is how hunts die.
- Mark each step complete, skipped (with reason), or failed. A failure
  that invalidates the plan triggers a replan, not a retry. A skipped
  step stays visible in the final summary.

## Web2 playbook (default)

1. **Scope and target scoring.** Objective: know exactly what may be
   touched and whether it is worth touching. Techniques: read program
   rules and asset list, run `agent-scope-safety` checks, score with
   `critical-target-hunter`. Exit: scope file written, go/no-go
   recorded. No-go is a valid exit.
2. **Discovery.** Objective: map the attack surface. Techniques:
   machine recon pipeline, JS mining, auth surface mapping with
   attacker and victim accounts. Exit: live hosts ranked, endpoint and
   parameter inventory exists, interesting hosts named.
3. **Hunting.** Objective: test the classes that pay, in preset order.
   Techniques: load phase skills from `bug-bounty-preset-gacor`,
   access-control matrix first, then auth, business logic, server-side
   classes. Exit: every priority class marked tested, skipped, or
   blocked, with notes.
4. **Validation.** Objective: kill false positives before they cost
   reputation. Techniques: reproduce clean, `dupe-check` root-cause
   fingerprint, impact in numbers, minimal evidence. Exit: finding is
   submit-ready or parked with a reason.
5. **Reporting.** Objective: a draft Jesse can review in minutes.
   Techniques: report generator output as raw material, humanize prose,
   code and hashes verbatim. Exit: draft handed over. Jesse submits.

## Recon-only playbook

Passive first (certificate transparency, passive DNS, public code and
asset search), active second (resolve, probe, fingerprint), and only
inside scope. Exit when the ranked host list stops changing between
two passes. Social-media and email harvesting from upstream recon
playbooks does not belong in bug bounty; skip it.

## When a phase fails

Distinguish tactical failure (tool error, host down, rate limited:
handle it inside the phase) from strategic failure (surface does not
exist, class is out of scope, target is a parked page: replan). For a
strategic failure, write 2-3 candidate next moves, pick by expected
payoff, and record why. That replan step is the whole point; see
`crew-hunt-orchestration` for the crew version.
