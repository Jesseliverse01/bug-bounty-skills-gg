---
name: crew-hunt-orchestration
description: Orchestrate parallel hunt workers, one scoped task each, with structured shared notes, explicit replanning when an approach dies, and a token budget. Use when a target has several independent surfaces (subdomains, API areas, contract groups) or when one agent would take too long serially. Adapted from the crew mode in GH05TCREW/pentestagent (MIT).
---

# Crew Hunt Orchestration

One orchestrator, 2-4 workers in parallel, each with a single scoped
task. Adapted from the crew mode in GH05TCREW/pentestagent (MIT, see
LICENSES.md): the orchestrator/worker split, shared structured notes,
and course-of-action replanning. Rewritten for how Jesse's agent hunts:
the orchestrator decides, workers execute, Jesse keeps submit, spend,
and announcement calls.

## Splitting the work

Split by surface, never by vague theme. Good splits: one worker per
subdomain group, per API area, per contract group, or per phase
(recon / auth / logic) when surfaces are small. Bad split: "everyone
look for bugs".

Each worker brief is self-contained and explicit:

- Target and scope, verbatim from the program. Out-of-scope is named.
- The exact skills to load and tools to run. Workers do not guess
  which scanner; the brief says dalfox, sqlmap, nuclei, or manual.
- What done looks like: output files, counts, a verdict per class.
- Budget: loop count, time, and token ceiling. Workers stop at the
  budget and report, they do not quietly extend it.
- Hard stops: no live-funds transactions, no submitting, no contacting
  the program, no testing accounts that are not Jesse's.

Verify tool availability before spawning. A worker briefed to run a
tool that is not installed wastes the whole slot.

## Shared notes

Workers write findings to one shared note store as they go, structured
so the orchestrator can merge without re-reading transcripts:

- `finding`: target, endpoint or contract, class, evidence path.
- `vulnerability`: root cause in one sentence, impact in numbers,
  reproduction steps, dupe-check status.
- `info`: fingerprint, versions, interesting behavior, negative
  results. Negative results are notes too; they stop duplicate work.
- Secrets never go in notes. A found credential is recorded as
  "credential exposed at <location>, redacted" and handled per program
  rules. Session cookies and tokens are never shared between workers
  in plain text; each worker that needs auth gets its own session file.

A claim without a tool result behind it is not a finding. Workers
report what output actually said, including empty output.

## Replanning

Workers absorb tactical failures themselves: a closed port, a timeout,
a tool flag error. Strategic failures come back to the orchestrator:
the approach is invalid, the surface is not what recon suggested, the
class is patched everywhere. The orchestrator then writes the problem,
lists 2-3 candidate courses of action, picks one by expected payoff
and risk, and only then spawns new work. Retrying the same task
unchanged is banned; it burns budget to learn nothing.

## Cost discipline

Crew mode multiplies token burn by worker count. Default to solo.
Go crew only when surfaces are genuinely independent and the target
scored high in `critical-target-hunter`. Cap workers at 4, cap each
worker's loops, and have the orchestrator summarize worker output
instead of forwarding transcripts. If two workers converge on the same
surface, cancel one immediately.

## Finish

The orchestrator waits for all workers, merges notes, runs
`dupe-check` on anything that looks real, and hands Jesse one summary:
what was tested, what was found, what was skipped and why, what it
cost. Jesse decides submit or park.

## Who may write what

Write access is asymmetric on purpose, a pattern adapted from
Monesgoda/AgntX-Hunter (MIT). The hunter role writes findings and
evidence. The reviewer role writes verdicts only, never edits the
finding it is judging. The orchestrator writes scope, briefs, and
the merged summary, and does not write evidence. Nobody approves
their own work: an approval carries the approver role, the
requester role, and a hash of the exact thing approved, whether
that is a mutating request through `machine/probe.py` or a finding
whose evidence hash is recorded in the validation gate. Change the
evidence or the request body and the approval stops matching.
That is not bureaucracy. It is what stops a reviewed artifact
from quietly becoming a different artifact after review.
