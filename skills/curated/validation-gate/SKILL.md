---
name: validation-gate
description: Pre-report validation gate for bug-bounty findings. A scan hit is a hypothesis; a finding enters REPORT.md only after in-scope target, concrete reproduction steps, inert negative control, existing evidence files, dupe-check, demonstrated impact, and kill-list screening. Runs machine/validation_gate.py offline before any report draft is treated as submittable.
---

# Validation gate

Adapted from the Blitz Strike doctrine (shinthink/blitzstrike, MIT):
nothing is reported until validation confirms it, and a marker that
reflects means little if the negative control reflects too. The gate
here is original gg code and runs offline. It checks the finding
record; it never touches the target.

## Run it

```bash
python3 machine/validation_gate.py check findings.json --scope scope.txt
python3 machine/validation_gate.py self-test
```

Exit 0 means every finding passed. Exit 1 lists what blocks each
one. No scope file, no report: `--scope` is required and the target
must pass `machine/scopeguard.py`, exclusions included.

## What a finding must carry

- `title`, `target`, `impact`: demonstrated impact, not observation.
  A bare 200, a reflected marker, a version banner, or a key merely
  existing is not impact.
- `reproduction`: at least two concrete steps another hunter could
  replay. "Just try it" fails.
- `negative_control`: what was tried that stayed inert. Own-account
  request, logged-out request, patched parameter, wrong tenant. If
  the control also fires, the finding is not proven.
- `evidence`: at least one existing non-empty local file, ideally a
  vault capture. Session and cookie files are refused as evidence.
- `dupe_checked: true` plus `dupe_note` naming where it was checked
  (dupe-index, disclosed reports, program known issues).
- `severity`: leave it as defer to triage, or state
  `severity_basis`. A claimed Critical with no basis is blocked.

## Kill-list

Standalone, these are blocked: missing security headers, self-XSS,
open redirect alone, SSRF DNS callback only, GraphQL introspection
alone, version banner alone. They pass only with `chained_impact`
naming the demonstrated next step, for example an open redirect
chained into OAuth code theft. Claiming a chain is not proving one;
the evidence still has to show it.

## Where it sits

Recon and scanners produce hypotheses. IDOR/race/apimap testers and
manual replay produce proof. Evidence goes to the vault, facts and
findings to the attack graph, then this gate, then `report.py`.
Jesse still decides what gets submitted and submits it himself.

## Validation labels

Two tiers, earned rather than claimed. `poc_verified` is the
default: the PoC ran once, the negative control stayed inert,
evidence is on disk. `replay_stable` needs a replay record with
`count` of at least 2 and an `evidence_sha256` that matches an
evidence file. The gate blocks the stronger label without the
record behind it, because triage reads "stable" as a promise.
