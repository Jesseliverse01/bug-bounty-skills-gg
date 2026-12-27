---
name: threat-modeling-severity
description: Threat-model a bounty target to find where Critical/High bugs can exist, then calibrate and write severity so triagers do not downgrade it. Use at hunt start to pick lanes by trust boundary and impact ceiling, and again before submitting to quantify impact with numbers and defend the claimed severity.
---

# Threat Modeling & Severity Calibration (Bounty Edition)

Two jobs, one skill. Before the hunt: model the target so effort goes to
lanes where a Critical/High is *possible*, not just where bugs are easy.
Before submit: turn the finding into numbers a triager cannot wave down.
A real bug with a vague impact section gets downgraded; a medium bug with
honest quantification keeps its tier.

Companions, do not duplicate them: auditors `threat-modeling` (design-time
STRIDE for builders), trailofbits `cvss-scoring` (CVSS v4 vector mechanics),
`report-writing` / `triage-validation` / `web3-triage-report` (report format),
`dupe-check` (known-issue search), `critical-target-hunter` (target picking),
`web3-audit-kill-signals` (program policy kill signals).

## When to use / target signals

- New target, scope page open, deciding where the first hours go.
- Target is big (many contracts, many roles, web + API + mobile + contracts)
  and "read everything" is not a plan.
- A finding exists but its tier is arguable: chain incomplete, impact
  indirect, prerequisites unclear, or the program's severity table is custom.
- Triager pushed back ("informational", "by design", "needs privileged role")
  and the reply needs evidence, not adjectives.
- Signals the model will pay off: money movement, custody, admin roles,
  cross-chain messages, price dependence, multi-tenancy, PII at scale,
  upgradeability, off-chain actors (see `offchain-keeper-relayer`).

## Hunting checklist

### 1. Draw the system in 15 minutes
- [ ] Assets: what is worth stealing or breaking? Funds, keys, PII, admin
      sessions, reputation-bearing state, availability of a paid service.
      Put a rough dollar or record count next to each.
- [ ] Actors: anon, user, privileged user, tenant admin, protocol admin,
      keeper/relayer, external protocol, the chain itself (MEV searcher).
- [ ] Entry points: every function/endpoint an actor can reach, including
      callbacks, webhooks, message receivers, and admin panels.
- [ ] Trust boundaries: lines where data changes privilege level — user input
      into server logic, off-chain price into on-chain accounting, one
      tenant's data into another's view, L1 message into L2 mint.
- [ ] Data flows across each boundary: what is validated, what is trusted,
      what is merely assumed ("the frontend sends sane values").

### 2. STRIDE per boundary, bounty-flavored
For each boundary crossing, ask the six questions and write the concrete
bug class each one suggests. Skip categories that cannot reach High.

| Threat | Web2 translation | Web3 translation |
|---|---|---|
| Spoofing | Auth bypass, session fixation, JWT confusion | Signature replay/malleability, `tx.origin`, fake callback sender |
| Tampering | Mass assignment, IDOR write, race on balance | Accounting desync, price manipulation, storage collision |
| Repudiation | Missing audit log on admin action | Off-chain order not bound to on-chain settlement |
| Info disclosure | IDOR read, verbose errors, tenant leak | Private state via events/view fns, mempool intent leak |
| Denial of service | Resource exhaustion, lock contention | Batch revert DoS, keeper liveness, gas griefing |
| Elevation | Role check missing on sibling endpoint | Unprotected initializer, role bundling, proxy admin |

- [ ] Mark each cell: reachable by whom, at what cost, ceiling impact.
- [ ] Rank lanes by ceiling impact x reachability, not by familiarity.
- [ ] Kill lanes whose ceiling is Low even if the bug is certain; note them
      as excluded-negatives so later rounds do not re-hunt them.

### 3. Impact ceiling per lane (before hunting it)
- [ ] Worst realistic outcome if this boundary fails completely: all funds,
      one user's funds, all tenants' PII, one record, downtime minutes.
- [ ] Blast radius multiplier: repeatable per victim? Automatable? One tx
      drains all, or one tx per victim with rate limits?
- [ ] Prerequisites priced in: capital needed (flash-loanable counts as
      ~zero), role needed, victim interaction needed, time window.
- [ ] Compare ceiling against the program's severity table now, not after
      finding the bug. If ceiling < High and the program pays High+, move on.

### 4. Quantify the actual finding
- [ ] Victims: count from real state (holders, tenants, records) — explorer,
      API enumeration on own accounts, public stats. State the source.
- [ ] Value: TVL in the affected pool, max withdrawable, PII fields x records,
      downtime cost per hour. Use current numbers, dated.
- [ ] Exploit cost: gas, capital, accounts, requests, time. Net profit or
      net damage = impact minus cost; show both.
- [ ] Repeatability: loop count before detection/rate-limit, whether the
      state resets (new victims deposit) or is one-shot.
- [ ] Preconditions honestly: "any unauthenticated user", "any depositor",
      "requires victim to click" — triagers downgrade hidden prerequisites
      harder than stated ones.

### 5. Calibrate against the program, not your feelings
- [ ] Read the program's own severity definitions and reward table; map the
      finding to their words first ("direct loss of user funds" etc.).
- [ ] Critical usually needs direct, quantifiable loss of funds or
      protocol insolvency; High is loss with constraints, frozen
      funds, or major griefing. Check the exact table of the
      program Jesse chooses.
- [ ] Web2 programs: map to their P1-P5 or CVSS bands; a CVSS 9 with
      unrealistic prerequisites scores below an honest 7.5 with none.
- [ ] If CVSS is required, build the vector metric by metric (companion
      `cvss-scoring`), then sanity-check the band against the impact numbers.
      Never inflate Attack Vector/Privileges to reach a band.
- [ ] Severity you cannot defend in one paragraph with numbers is severity
      you do not have. Claim the defensible tier; note the upgrade path.
- [ ] Score Impact x Likelihood as generic reasoning. High impact
      with low likelihood is Medium. Then run the not-fixed test:
      what happens if this is never fixed, and does the
      recommended fix fit the design or fight it? Record
      impact_level and likelihood_level so peer_review.py checks
      the claim against the matrix.

## Critical/High bug patterns

Patterns where threat modeling predicts the tier before the code confirms it:

1. **Boundary with money on both sides.** Price in, borrow out; deposit in,
   shares out; message in, mint out. Any validation gap here is Critical
   until proven bounded.
2. **Asymmetric trust.** System trusts A completely (keeper price, webhook
   payload, tenant-supplied ID) but A is reachable or impersonable by B.
3. **Sibling inconsistency.** One endpoint/function enforces the check, its
   sibling (legacy route, batch variant, callback path) does not. The model
   finds siblings; grep finds the missing check.
4. **State that two components both own.** Ledger copies, cached balances,
   off-chain order vs on-chain fill. Desync bugs live at ownership seams
   (see `lending-accounting-desync`).
5. **Privilege that bundles.** One role/key/session holding liveness +
   config + custody powers; compromise impact is the sum, claim the sum.
6. **Availability as custody.** No fallback path means a liveness failure is
   a fund freeze; model downtime as impact, not inconvenience.
7. **Bulk by design.** Enumeration-friendly IDs + no rate limit turns a
   single-record IDOR into mass PII disclosure; the multiplier is the tier.
8. **Chainable mediums.** Two mediums on the same boundary (info leak +
   auth weakness) compose into account takeover; model the composition,
   report the chain, prove each link.

## Proving it (PoC/lab steps)

1. Write the one-paragraph threat statement before the PoC: actor, boundary,
   broken invariant, asset, quantified loss. If it cannot be written, the
   finding is not understood yet.
2. PoC proves the ceiling claim, not just existence: drain the fork pool,
   enumerate N records, freeze the withdrawal — at the scale claimed.
3. Scale test: run the exploit loop in the lab (fork, own test accounts)
   until it stops working; report the real stopping point (rate limit,
   liquidity, per-victim cap) instead of extrapolating past it.
4. Negative controls: show the same call failing when the precondition is
   absent (patched check, fresh price, correct role). This kills
   "by design" replies.
5. Cost accounting in the PoC output: gas used, capital required, tx count,
   elapsed time. Print them; paste them into the report.
6. Impact section template that survives triage:
   - Who loses what, how much, how many of them (sourced numbers).
   - Attacker prerequisite and cost, stated plainly.
   - Why existing mitigations do not stop it (name each, show the bypass).
   - Severity mapping: quote the program's own tier definition, then the
     sentence showing the finding meets it.
   - What is NOT claimed: bounds, one-shot limits, detection chances.
     Volunteering limits buys credibility for the claimed part.
7. Downgrade defense prep: list the three most likely triager objections
   ("needs role X", "users can exit", "rate limited") and attach the
   counter-evidence (role is permissionless, exit reverts in PoC, limit
   measured at N/min) before submitting.

## Dupe & false-positive traps

- Threat model says Critical, program scope says excluded: privileged-role
  observations, known centralization, and "issues requiring a compromised
  key" are excluded on many programs. Model against scope, not just code.
- Ceiling math double-counts: TVL of the whole protocol claimed for a bug
  bounded to one pool, one asset, or one epoch. Claim the reachable slice.
- CVSS band shopping: picking metrics to hit 9.0+ while the narrative admits
  prerequisites. Triagers rescore and discount the whole report.
- "Could lead to" chains with an unproven middle link. Each link needs its
  own proof or the chain claim collapses to the weakest proven link.
- Impact numbers from stale TVL, testnet balances, or marketing pages.
  Date every number and source it from chain/API state.
- Severity anchored on effort ("took three days to find") or novelty.
  Programs pay for impact; effort is invisible to the table.
- Duplicate by root cause: same broken boundary reported before under a
  different title. Run `dupe-check` on the invariant, not the headline.
- Honest-tier trap in reverse: underclaiming a proven drain as High to seem
  modest leaves money on the table. Quantification cuts both ways.

## Tools

- Modeling: plain-text boundary table in the hunt notes; draw.io/Excalidraw
  only if the system genuinely needs a picture.
- Numbers: block explorer + `cast` for TVL/holders, program severity table,
  FIRST.org CVSS calculator (vector from companion `cvss-scoring`).
- Proof: Foundry fork PoC with printed cost/impact (see `web3-fork-harness`),
  two-account diffing for web, request-rate measurement for enumeration.
- Cross-checks: `dupe-check` before writing, `triage-validation` gate
  questions, disclosed-report search for how this program tiered similar bugs.
