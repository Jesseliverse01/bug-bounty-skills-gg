---
name: hunt-coverage-ledger
description: Keep a coverage ledger for a live hunt — which surfaces and bug classes were actually tested, which scans failed or were rate-limited, and which findings got an independent second-opinion verdict — so "clean" means tested, not untested. Use during and at the end of a hunt, before claiming a target is exhausted, and before promoting any candidate to submit-ready.
---

# Hunt Coverage Ledger

Most hunts do not fail because the bug was unfindable. They fail
because a scan silently errored, a class was skipped without a note,
or a candidate was promoted on one unverified run. The ledger is the
record that separates tested-clean from never-tested.

Companions, do not duplicate them: `hunt-playbook-phases` (phase
objectives and loop budgets), `sandbox-vuln-coverage` (lab proof a
class can be found at all), `crew-hunt-orchestration` (worker split
and shared notes), `cbh-evidence-hygiene` (redaction of PoC material).
This skill is the accounting layer over a live hunt.

## When to use

- Any hunt longer than one sitting, any crew hunt, any target Jesse
  may return to later.
- Before saying "target is clean / exhausted / parked" — the ledger
  is the evidence for that sentence.
- Before a candidate becomes submit-ready: it needs a verdict record,
  not just a screenshot.
- When a tool run looks wrong: empty inventory from a live host,
  instant finish, all-403 output. Classify it, do not file it as
  coverage.

## The ledger

One row per surface x class, kept in the hunt notes:

```
surface | class | method/tool | result | evidence | date
api.example.com | BOLA | two-account diff | tested-clean | notes#12 | 2026-12-27
api.example.com | SSRF | callback probe | blocked: egress filtered | cb log | ...
admin.example.com | auth bypass | - | skipped: out of scope per rules | scope file
```

Result vocabulary is closed: `finding`, `tested-clean`, `blocked`
(with blocker), `skipped` (with reason), `failed` (tool/run error).
There is no blank. A blank row at hunt end is an untested claim.

### Coverage profiles per surface type
Define the minimum class set before hunting, by surface, so coverage
is measured against a list written in advance:
- Web app: access control, auth/session, business logic, injection,
  upload, SSRF, XSS-to-admin, config/exposure.
- API: object/function-level authz, mass assignment, excessive data,
  rate limit, injection, spec-vs-shadow endpoints.
- Contract group: access control, accounting, oracle/price, signature
  replay, upgrade/init, external-call handling.
Adapt the list to the program; the point is it exists before results
arrive, so gaps are visible rather than rationalised afterwards.

### Scan quality gate
- [ ] Every automated run is classified: completed, partial
      (rate-limited / WAF / timeout), or failed (argv, auth, DNS).
      Partial and failed runs are not coverage.
- [ ] A failed run gets exactly one repaired rerun (fixed argv, lower
      rate, fresh session) or is recorded as a gap with the reason.
      Rerunning unchanged is banned; so is quietly dropping it.
- [ ] Sanity checks per run: host count plausible vs recon, response
      codes not uniformly 403/429, runtime plausible for the surface
      size. An API inventory of zero endpoints from a live API is a
      failed run, not a finding of "no API".
- [ ] Rate-limit/WAF symptoms trigger a slower rerun, and the ledger
      notes the rate that actually completed.

### Second-opinion verdict
A candidate is promoted only with an independent verdict record:
- [ ] Reviewer is not the finder: another worker, a fresh session, or
      Jesse. Same agent re-reading its own notes is not independent.
- [ ] Verdict record fields: reviewer, date, evidence used (request/
      response, tx, screenshot paths), alternative explanations
      checked (by-design, own-account-only, cached/stale data,
      intended public data), verdict: confirmed / rejected / needs-
      more-proof.
- [ ] Reproduction is from clean state: fresh accounts or fork, steps
      as written in the draft, no finder-only setup.
- [ ] Rejected candidates stay in the ledger with the rejection
      reason. They are dupe-check gold for the next hunt.

### Evidence integrity
- [ ] Each evidence file gets a SHA-256 and timestamp (WIB) recorded
      in the ledger when captured, so a later report can prove the
      artifact was not edited after the fact.
- [ ] Evidence links to exactly one finding row; orphan screenshots
      with no row are deleted or filed, never left ambiguous.
- [ ] Secrets are redacted before hashing the shareable copy
      (`cbh-evidence-hygiene`); the ledger records redaction, never
      the secret value.

### Completion gate
A hunt closes only when every ledger row is in a terminal state
(finding / tested-clean / blocked / skipped-with-reason) and every
finding has a verdict. "Stopped because time ran out" is recorded as
exactly that, with the untested rows named — that list is the resume
point, and it is what Jesse sees in the summary.

## Critical/High patterns this catches

1. **The silently dead scan.** Nuclei/ffuf run that errored on auth
   and returned nothing, filed as clean. The quality gate turns it
   into a rerun — often where the Critical was sitting.
2. **Class never tested on the money surface.** Ledger shows logic/
   race tested on marketing site, blank on payments API. Coverage
   measured per surface exposes it; a global checklist hides it.
3. **One-run wonder.** Candidate reproduced once by the finder, never
   independently; triager cannot reproduce, report dies. Verdict
   record forces clean-state repro first.
4. **Shadow surface gap.** Recon found a legacy/mobile API, ledger
   has no rows for it. Untested sibling surfaces are where
   Critical/High duplicates of patched bugs live.

## Proving it

1. End-of-hunt summary quotes ledger counts: surfaces, rows by
   result, gaps named. No counts, no "exhausted" claim.
2. Each submit-ready finding points to its verdict record and hashed
   evidence.
3. Resume test: a different agent can restart the hunt from the
   ledger alone without re-testing clean rows or trusting blanks.

## Dupe & false-positive traps

- Coverage theatre: rows marked tested-clean with no method or
  evidence pointer. A row without a method is a blank.
- Counting scanner output as testing: templates ran is not the class
  tested, especially authz/logic classes scanners cannot judge.
- Verdict by the finder, or verdict recorded as prose with no
  evidence list — unverifiable later.
- Hashing evidence after editing it, or hashing the unredacted copy
  and sharing the hash of a file nobody may see.
- Ledger drift: updating rows from memory at hunt end instead of as
  runs complete. Write rows when the run finishes.

## Source

Concepts adapted from sm0k3net/dsh-redteam (MIT): scan-coverage
profiles with completion criteria, the scan-rerun quality gate,
second-opinion verifier records as the only path to a verified
finding, evidence vault hashing, and the engagement completion gate
(every phase done or skipped-with-reason). Rewritten for bug-bounty
hunts; no upstream text or code copied.
