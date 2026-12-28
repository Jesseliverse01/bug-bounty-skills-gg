---
name: asset-relatedness-triage
description: Grade every recon asset by relatedness to the program (T0 direct, T1 strong, T2 weak clue, T3 unrelated) with ownership evidence, and route effort by expected payout over cost, so agents never test a neighbour's asset or burn hours on weak clues. Use during recon on wildcard/large-scope programs, when an asset's ownership is ambiguous, and when prioritising a long host list.
---

# Asset Relatedness Triage

Wildcard scope does not make every discovered host the program's
host. Shared hosting, CDN neighbours, acquired companies, legacy
domains, and lookalike registrations all surface in recon. Testing
the wrong owner's asset is the fastest way to lose a program
relationship; ignoring a genuinely owned forgotten asset is how
Criticals get missed. Grade first, test second.

Companions, do not duplicate them: `agent-scope-safety` (scope-string
matching rules and fail-closed guards), `critical-target-hunter`
(which programs and classes pay), `subdomain-permutation-recon` and
`shuffledns` (finding hosts). This skill grades what recon found.

## When to use

- Wildcard or large asset-list programs where recon returns hosts
  beyond the named scope.
- Any host whose ownership is not obvious: different brand, different
  registrant, parked page, third-party SaaS tenant.
- Prioritising a host list longer than the hunt budget.
- Before active testing of anything not literally listed in scope.

## Relatedness grades

| Grade | Meaning | Action |
|---|---|---|
| T0 direct | Named in scope, or ownership proven: program domain suffix, cert SAN/CN under program domain, official app backend, footer/legal entity matching the program | Test in priority order |
| T1 strong | Subsidiary/brand/acquisition with evidence: same legal entity, same registrant, linked from official site, program confirms | Test; record the evidence in notes |
| T2 weak clue | Same IP /24, same ASN, same favicon, same page title, shared hosting, CDN neighbour, historical DNS, vendor-operated host | Clue only. No active testing until upgraded with ownership evidence or Jesse/program confirmation |
| T3 unrelated | Another organisation's asset, public infrastructure, personal sites | Do not touch; note and drop |

Rules:
- [ ] No ownership evidence means T2 by default, never T0 by vibes.
- [ ] One weak signal never upgrades a grade. Same favicon plus same
      title is still weak; a cert SAN or legal-entity match is strong.
- [ ] Grade and evidence are written per asset (`relatedness=T1,
      evidence: linked from example.com footer, same registrant`).
      A grade without evidence is an opinion.
- [ ] Downgrade fast: a T0-looking host that resolves to a SaaS
      tenant of another customer, or a domain that changed hands,
      drops to T2/T3 immediately and testing stops.
- [ ] Vendor/supplier hosts (support portals, status pages, payment
      processors) are T2 unless the program names them. "Operated
      for the program" is not "in scope".

## Ownership evidence, strongest first

1. Listed verbatim in program scope.
2. Subdomain of a scoped domain (subject to wildcard wording in
   `agent-scope-safety`).
3. TLS cert SAN/CN tying the host to a scoped domain; cert
   transparency history under the same organisation.
4. Legal entity match: footer copyright, privacy policy entity,
   app-store developer name, WHOIS registrant organisation.
5. Official linkage: linked from the program's site/app, same
   analytics/tag IDs, same mobile app backend config.
6. Weak only: favicon hash, title, /24 or ASN proximity, similar
   naming. Clues for investigation, never proof.

Cross-check two independent signals for T1. One signal can be
spoofed, stale, or shared (analytics IDs get copied; footers survive
acquisitions).

## Routing effort: payout over cost

Grade decides whether an asset may be tested; expected value decides
order:
- [ ] Score each T0/T1 asset roughly: value behind auth (money, mass
      data, admin) x freshness/forgotten-ness x state complexity,
      divided by testing cost (auth needed, WAF, surface size).
      `critical-target-hunter` gives the class ranking; apply it per
      asset, not per program.
- [ ] Forgotten T0 beats polished T0: legacy API, staging host with
      prod data shape, acquired-brand app still running old code.
- [ ] Cap effort per asset before starting (loop/time budget from
      `hunt-playbook-phases`); a capped asset returns to the queue
      with notes instead of eating the hunt.
- [ ] Re-grade and re-rank when new facts land: a T2 upgraded by a
      cert, a T0 found to be a honeypot/parked page, a login wall
      where open data was expected.

## Critical/High patterns this catches

1. **Acquired-brand forgotten app.** T1 by legal entity, running
   pre-acquisition code with old authz. Often the softest Critical
   in the estate — and invisible if recon only follows the main brand.
2. **Mobile/legacy backend.** T0 by app config, absent from web
   recon, missing the web app's access-control fixes.
3. **Staging with prod shape.** T0 subdomain, weaker auth, real data
   patterns; IDOR there proves the prod bug class without touching
   prod data.
4. **The neighbour trap in reverse.** A juicy vulnerable host on the
   same /24 that is T3. Grading stops the hunt from producing an
   unsubmittable, relationship-ending finding.

## Proving it

1. Host list handed over with grade + evidence per asset; T2 list
   separated as clues with what would upgrade each.
2. Any finding on a T1 asset cites the ownership evidence in the
   report's scope section, so triage does not bounce it as
   out-of-scope.
3. Negative record: T3 assets dropped are listed with reason, so the
   next hunt does not re-investigate them.

## Dupe & false-positive traps

- Favicon/title twins: default framework favicons and login-page
  titles match thousands of unrelated hosts.
- CDN/shared-IP proximity: same IP means same CDN, not same owner.
  Never grade by IP alone.
- Stale WHOIS/cert data after a domain sale or brand spin-off;
  check dates, not just names.
- Analytics/tag ID reuse by agencies and white-label platforms.
- Assuming a vendor subdomain (`program.vendor.com`) is in scope
  because it carries the brand. It is the vendor's asset until the
  program says otherwise.
- Grading once and never revisiting: ownership changes mid-hunt
  (DNS moves, cert reissue) invalidate the grade.

## Source

Concepts adapted from Jueze-2019/dsh-redteam-mode (MIT) —
T0-T3 asset relatedness grading, ownership-proof requirements, and
score-over-effort routing in its asset-correlation / score-coverage /
campaign-planning skills — and SeaOf0/dsh-redteam-model (MIT)
asset-mapping attribution priority (explicit exceptions over suffix
match over registry match, unknown means out). Rewritten for bug
bounty; the upstream red-team scoring tables and internal-network
paths were not carried over.
