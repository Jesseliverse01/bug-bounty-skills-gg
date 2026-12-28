---
name: methodology-mapping-report
description: Map a confirmed bounty finding to OWASP WSTG, CWE, and (only where it fits) MITRE ATT&CK / PTES phase, verified against the source instead of recalled from memory, so the report reads engineer-to-engineer and survives triage. Use when drafting a Web2/API report, when a program asks for CWE/CVSS fields, or when classifying a finding for dupe-check. Skip for pure Web3 contract bugs where the mapping would be decoration.
---

# Methodology Mapping for Reports

A correct standard reference does three jobs: it tells the triager
exactly which control failed, it makes the report searchable against
the program's known-issue list, and it stops the same root cause being
filed twice under two titles. A wrong or recalled-from-memory ID does
the opposite — it signals AI slop and invites a downgrade.

Companions, do not duplicate them: `wstg-mapping` (the WSTG
v4.2 category-to-lane coverage map and citation format),
`threat-modeling-severity` (impact
numbers and tier defence), `dupe-check` (known-issue search),
`cbh-report-writing` / `bugcrowd-reporting` (report format),
trailofbits `cvss-scoring` (CVSS vector mechanics). This skill only
covers picking and verifying the taxonomy labels.

## When to use

- Drafting any Web2/API report; one mapping pass before handing the
  draft to Jesse.
- The submission form has CWE / OWASP / CVSS fields — fill them from
  the root cause, not from the payload.
- Classifying a candidate for `dupe-check`: search by CWE + component,
  not only by headline words.
- A chain finding: map each link separately, then name the link that
  carries the severity.

Do not use as a hunting checklist. Hunting order comes from
`bug-bounty-preset-gacor` and `critical-target-hunter`; WSTG is a
taxonomy, not a priority list.

## The mapping pass

### 1. Name the root cause first
- [ ] One sentence: which check is missing or wrong, on which
      component, reachable by whom. "Missing object-level authorization
      on `GET /api/orders/{id}`" maps cleanly. "IDOR vulnerability
      found" does not.
- [ ] Separate root cause from payload and from impact. SQLi is the
      class, `' OR 1=1` is a payload, database dump is impact. Map the
      class.
- [ ] If two root causes are present, it is two findings or one chain.
      Never average them into one CWE.

### 2. CWE — pick the most specific true one
- [ ] Prefer the specific weakness over its parent: CWE-639
      (authorization bypass through user-controlled key) over CWE-862
      (missing authorization) when the endpoint checks login but not
      ownership; CWE-862 when there is no check at all.
- [ ] Common anchors, verify before use: 89 SQLi, 79 XSS, 352 CSRF,
      434 unrestricted upload, 798 hard-coded credentials, 918 SSRF,
      863 incorrect authorization, 200 information exposure.
- [ ] One primary CWE per finding. A second CWE is allowed only for a
      proven chain link, labelled as such.
- [ ] If no CWE fits without stretching (most business-logic and
      Web3 accounting bugs), say so and describe the broken invariant
      instead. A forced CWE is worse than none.

### 3. WSTG — cite the test, not just the category
- [ ] Use the full test ID (e.g. WSTG-ATHZ-04 for IDOR, WSTG-BUSL-01
      for business-logic data validation, WSTG-ATHN-03 for lockout),
      and confirm the ID against the current WSTG version — IDs shift
      between versions and recalled IDs are often one off.
- [ ] Quote the test objective in one line and show the finding is an
      instance of it. If that sentence cannot be written, the ID is
      decoration; drop it.
- [ ] API findings: check whether the program prefers OWASP API
      Security Top 10 labels (BOLA/BFLA) over WSTG; match the program.

### 4. ATT&CK and PTES — only where they earn their place
- [ ] ATT&CK describes adversary behaviour after access (T1078 valid
      accounts, T1190 exploit public-facing application, T1110 brute
      force). Most bounty reports gain nothing from it. Include it
      only when the program asks, the finding is a chain into internal
      access, or the asset is infrastructure rather than an app.
- [ ] PTES phase (recon / enumeration / vulnerability analysis /
      exploitation / reporting) is useful in hunt notes to show where
      a finding was produced and what was never reached. It does not
      belong in the submitted report unless the program is a pentest-
      style engagement.
- [ ] Never stack all four taxonomies on one finding to look thorough.
      CWE + WSTG is the default ceiling for Web2; CWE alone for API
      forms that ask for it.

### 5. Verify, do not recall
- [ ] Every ID in the draft was checked against the live standard
      (cwe.mitre.org, owasp.org WSTG, attack.mitre.org) in this
      session, or it is removed. Model memory of IDs is unreliable.
- [ ] Record version where it matters: "WSTG v4.2" beats a bare ID
      when the program's own docs cite a version.
- [ ] Cross-check the mapping against the program's severity table
      wording (`threat-modeling-severity`); taxonomy never overrides
      the program's own definitions.

## Critical/High patterns this catches

1. **Same root cause, two titles.** "Broken access control on export"
   and "IDOR in reports" with the same CWE-639 + component are one
   finding. Mapping before writing prevents a self-dupe.
2. **Severity carried by the second link.** SSRF (CWE-918) alone is
   often Medium; SSRF to cloud metadata with credential use is the
   Critical. Map both links, claim the tier on the proven second one.
3. **Authn vs authz confusion.** A finding mapped to authentication
   when the session was valid and only ownership was unchecked gets
   triaged as "needs account, lower tier". Correct CWE-639/863
   framing keeps the tier honest.
4. **Upload class split.** CWE-434 with stored-file execution is a
   different tier from upload with only content-type spoofing. The
   mapping forces stating which one was proven.

## Proving it

1. Draft contains: root-cause sentence, primary CWE (verified),
   WSTG test ID + one-line objective match, chain links mapped
   separately if any.
2. Negative check: search the program's disclosed reports by that CWE
   + component before submitting (`dupe-check`).
3. If a triager re-maps the finding, reply on root cause evidence,
   not on label preference.

## Dupe & false-positive traps

- Recalled WSTG/CWE IDs that are off by one or from an old version.
  Verify or delete; never ship a guessed ID.
- Parent-CWE laziness (CWE-200 for everything) — unsearchable, reads
  as filler, and hides the actual control failure.
- ATT&CK stuffing on a plain web bug; triagers read it as padding.
- Mapping the payload instead of the weakness (XSS payload in a
  stored field whose root cause is missing output encoding is still
  CWE-79; the same payload via a markdown renderer may be a logic
  bug with no clean CWE).
- Web3 findings forced into CWE/WSTG. Contract accounting, oracle,
  and signature bugs map to the broken invariant and the program's
  own impact table, not to web taxonomy.

## Source

Concept adapted from the methodology knowledge base in
sm0k3net/dsh-redteam (MIT) — PTES / OWASP WSTG / CWE / MITRE ATT&CK
as a queryable reference instead of recalled standards, and its
31-playbook taxonomy carrying WSTG/ATT&CK IDs per skill. Rewritten
for bug-bounty reporting; no upstream text or code copied.
