---
name: whitebox-coverage-run
description: Run a source-guided whitebox audit as a file-backed state machine with enforced coverage decisions. Every routing unit and expert pair needs a scenario or a written skip reason before the run advances. Use when target source is legitimately in hand and the audit must prove what was covered, not just what was found.
---

# Whitebox coverage run

Most source audits fail quietly: a module nobody opened, an
expert lane nobody ran, and a clean report that really means
unexamined. This lane makes coverage a decision on record.
Pattern adapted from hadriansecurity/openhack (MIT); the state
machine is `machine/whitebox_run.py`, original code.

Pair it with `greybox-source-review` for what to look for and
`autocve-source-audit` when the source is public with a
security policy. This skill governs the run itself.

## The state machine

One JSON file holds the run: recon items, routing units,
scenarios, results, candidates, triage, and the approval for
every phase transition. Resume reads the file, never chat
memory. Phases move in order: recon, routing, scenarios,
results, candidates, triage, done.

1. Recon: list what exists. Entry points, trust boundaries,
   money and state paths, auth surfaces, parsers, queues.
2. Routing: group recon into units an expert can own. A unit
   is a module, a route family, or a contract system. Assign
   experts per unit: auth, injection, business logic, crypto,
   accounting, whatever the surface demands.
3. Scenarios: for every unit and expert pair, write a scenario
   or a skip reason. "No parser here, injection expert skips"
   is a decision. Silence is a hole, and the validator blocks
   the run from advancing while holes exist.
4. Results: each scenario ends clean, candidate, or blocked.
   Blocked needs the blocker named, not a shrug.
5. Candidates and triage: one candidate at a time, verdict
   finding, rejected, or needs-proof. Needs-proof goes back
   with the exact proof it is missing.

## Rules that keep it honest

- A skip reason must say why the lane cannot pay on that unit.
  "Looked fine" is not a reason.
- Clean means the scenario ran and the negative control held.
  Record what was actually exercised.
- Human approval is recorded per phase transition. The owner
  approves scope and RoE before scenarios run; sign the OPPLAN
  with `machine/opplan.py` sign_roe so later edits block.
- Attack paths out of triage carry a label from
  `machine/attack_path.py`: possible until every step has
  recorded evidence, evidence-backed only then.
- Before any of this text reaches a cloud model, run it
  through `machine/privacy_gateway.py`. Hosts, IPs, emails,
  and credentials become tokens; the map stays local.

## Severity and reporting

Coverage holes are process findings, not vulnerabilities.
Report them as scope limits. A candidate becomes a finding
only through the normal gates: validation, negative control,
second reproduction, dupe check, and a severity_basis citing
the program clause. No firm or platform caps; calibrate on
impact and likelihood for the program in front of you.
