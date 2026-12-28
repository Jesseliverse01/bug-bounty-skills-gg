---
name: critical-target-hunter
description: Critical-target selection layer mined from Jesse's old bug-bounty-skills INDEX.md (939 skills). Picks which target types and bug classes actually produce Critical/High non-duplicate findings in Web2 and Web3, which old-repo skills to pull in per signal, and which to ignore. Use when choosing a program/target or deciding where to spend hunt time.
---

# Critical Target Hunter

Mined 2026-12-27 from `Jesseliverse01/bug-bounty-skills` INDEX.md.
The old repo is the training/dupe-check corpus; the gacor repo is the
hunting set. This skill is the bridge: it says which old-repo material is
worth pulling into a live hunt, and which targets deserve time at all.

## Target selection first (before any skill)

Criticals come from targets with three properties:
1. **Value moves or mass data sits behind auth** — payments, balances,
   withdrawals, admin panels, multi-tenant data, signing keys.
2. **Fresh or forgotten surface** — new feature, mobile/legacy API,
   staging/dev host, recently migrated stack, third-party integration.
3. **Complex state** — multi-step workflows, roles, quotas, refunds,
   approvals, async jobs, webhooks. Simple CRUD rarely hides Criticals.

Score fast, skip fast: no money, no mass data, no roles, no state =
no Critical. Move on. Free-submission programs only (Jesse's filter).

## Web2 Critical classes, ranked

Pull from gacor first, old repo second for depth:
1. **Broken access control / IDOR / BOLA** — mass data, admin actions.
   Gacor: `cbh-hunt-idor`, `idor-critical-chain`. Old: `exploiting-idor-vulnerabilities`,
   `testing-api-for-broken-object-level-authorization`, `testing-for-broken-access-control`.
2. **Account takeover** — reset poisoning, OAuth flaws, JWT confusion,
   MFA gaps, SAML wrapping. Gacor: `cbh-hunt-ato`, `cbh-hunt-oauth`,
   `cbh-hunt-jwt-crypto`, `cbh-hunt-mfa-bypass`, `cbh-hunt-saml`,
   `cbh-hunt-forgot-password`. Old: `exploiting-oauth-misconfiguration`,
   `exploiting-jwt-algorithm-confusion-attack`, `performing-jwt-none-algorithm-attack`,
   `testing-oauth2-implementation-flaws`, `cbh-hunt-host-header` (reset
   poisoning), `cbh-hunt-brute-force` (OTP keyspace).
3. **Business logic + race** — price/quantity/refund/coupon/double-spend.
   Gacor: `cbh-hunt-business-logic`, `cbh-hunt-race-condition`,
   `wooyun-business-logic`. Old: `testing-for-business-logic-vulnerabilities`,
   `exploiting-race-condition-vulnerabilities`.
4. **SSRF to internal/metadata** — cloud credentials, internal admin.
   Gacor: `cbh-hunt-ssrf`. Old: `exploiting-server-side-request-forgery`,
   `performing-blind-ssrf-exploitation`.
5. **RCE paths** — upload, SSTI, deserialization, prototype pollution,
   XXE. Gacor: `cbh-hunt-file-upload`, `cbh-hunt-ssti`,
   `cbh-hunt-deserialization`, `cbh-hunt-xxe`, `cbh-hunt-rce`,
   `cbh-hunt-nodejs`. Old: `exploiting-insecure-deserialization`,
   `exploiting-template-injection-vulnerabilities`,
   `exploiting-prototype-pollution-in-javascript`,
   `testing-for-xxe-injection-vulnerabilities`, `cbh-hunt-aspnet`
   (ViewState/machineKey when ASP.NET).
6. **API abuse** — mass assignment, GraphQL money mutations, shadow APIs.
   Gacor: `cbh-hunt-api-misconfig`, `cbh-hunt-graphql`,
   `cbh-hunt-fintech-graphql`, `cbh-hunt-shadow-api`. Old:
   `testing-api-for-mass-assignment-vulnerability`, `graphql-audit`,
   `performing-graphql-introspection-attack`, `conducting-api-security-testing`.
7. **Secrets and exposure** — leaked keys, exposed logs/source, CI secrets.
   Gacor: `cbh-hunt-source-leak`, `johnwick`, `jsmax`. Old:
   `testing-for-sensitive-data-exposure`, `cicd-security` (Actions
   injection, secret exfiltration), `cbh-hunt-cicd`, `cbh-hunt-cloud-misconfig`.
8. **Subdomain takeover + hidden hosts** — Gacor: `cbh-hunt-subdomain`,
   `subdomain-permutation-recon`, `shuffledns`.

Conditional pulls: `client-reverse` when requests carry signatures or
anti-bot tokens; `cloud-pentest` only after credentials are obtained
in scope; `credential-attack` only where program rules allow it.

## Web3 Critical classes, ranked

1. **Accounting desync** — ledger vs balance drift, faulty rollback,
   phantom yield. Gacor: `lending-accounting-desync`, `web3-bug-classes`,
   `quillshield-state-invariant-detection`.
2. **Missing access control on value paths** — sibling functions without
   modifiers. Gacor: `cbh-web3-audit`, `web3-case-study-role-misconfig`,
   `quillshield-semantic-guard-analysis`.
3. **Oracle / price manipulation** — stale, manipulable, wrong decimals.
   Gacor: `web3-oracle-data-feeds`, `quillshield-oracle-flashloan-analysis`.
4. **Reentrancy / callback** — Gacor: `quillshield-reentrancy-pattern-analysis`,
   `quillshield-external-call-safety`.
5. **Signature replay / malleability** — Gacor: `quillshield-signature-replay-analysis`.
6. **Proxy/upgrade takeover** — Gacor: `quillshield-proxy-upgrade-safety`.
7. **Bridge / cross-chain message validation** — Gacor: `web3-cross-chain-bridge`.
8. **Governance capture** — Gacor: `web3-dao-governance`.
9. **Arithmetic/rounding** — Gacor: `quillshield-input-arithmetic-safety`.

Old-repo depth: `analyzing-ethereum-smart-contract-vulnerabilities`
(static/symbolic), `agentic-bug-hunter/web3-audit` (same 10 classes,
second opinion), `web3-audit-corpus` for dupe patterns before hunting.
Target scoring: `web3-hunt-foundation`, `sc-audit-orchestrator`,
`web3-audit-kill-signals`.

## Ignore list (from the old index)

Forensics, malware analysis, SOC/detection, compliance, AD/Windows
enterprise, mobile red-team, LLM red-team, and generic OWASP checklists.
Useful knowledge, wrong hunt. They stay in the old repo for training
data and dupe checks; they do not enter the gacor set.

## Hunt loop

Pick target by value+freshness+state -> load preset phase skills ->
map trust boundaries -> test the ranked classes for that surface ->
chain to mass/financial impact -> dupe-check against old repo corpus ->
validate -> Jesse decides submit or park.
