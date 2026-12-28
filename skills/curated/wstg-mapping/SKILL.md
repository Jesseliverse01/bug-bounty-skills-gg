---
name: wstg-mapping
description: Map this repo's Web2 skills and hunt lanes to OWASP Web Security Testing Guide (WSTG) v4.2 categories and test IDs, and cite them correctly in reports. Use when a program, client, or submission form speaks WSTG, when checking hunt coverage against a standard checklist, or when classifying a finding for dupe-check. IDs and category names are facts; no guide text is reproduced.
---

# WSTG mapping

WSTG is a taxonomy, not a hunting order. This skill is the
padanan table: each WSTG v4.2 category, the skills in this repo
that cover it, and how to cite the test ID in a report so a
triager or audit client reads it without translation.

Companions: `methodology-mapping-report` picks and verifies the
labels on a finished finding (CWE, WSTG, CVSS). This skill is
the coverage map behind it. Hunting order still comes from
`bug-bounty-preset-gacor` and `critical-target-hunter`.

Attribution: category codes and test IDs are from the OWASP Web
Security Testing Guide v4.2, published by the OWASP Foundation
under CC-BY-SA-4.0. Only the identifiers and short category
names are used here, as facts. No guide prose is copied, and
the mapping, gap notes, and citation rules are original to
this repo. Source: https://github.com/OWASP/wstg

## Citation format

Cite the versioned ID, because scenarios move between
releases and an unversioned ID silently changes meaning:

```
WSTG-v42-ATHZ-04
```

That reads as: WSTG version 4.2, Authorization category, test
04. In a report, one line is enough:

```
Methodology: OWASP WSTG v4.2, WSTG-v42-ATHZ-04 (insecure direct
object references). CWE-639.
```

Rules:

- One ID per root cause. A chain gets one ID per link, and the
  link carrying the severity is named first.
- Verify the number against the v4.2 release before citing a
  specific test. Category codes below are stable; individual
  numbers near the end of a category are where releases differ,
  and a wrong ID reads as AI slop.
- Never cite WSTG as severity evidence. It names the test that
  failed, not the impact. Impact still needs its own proof,
  a negative control, and `severity_basis` from the program.
- Skip the citation when the program does not use it and the
  finding is pure Web3. Decoration costs credibility.

## The map

### INFO, information gathering

Fingerprinting, entry points, architecture mapping, metafiles.
Covered by `cbh-web2-recon`, `web2-recon`,
`recon-accuracy-quality`, `subdomain-permutation-recon`,
`api-route-discovery`, and the recon stages of
`machine/recon.sh`. Strong coverage; this is where every hunt
already starts.

### CONF, configuration and deployment management

Platform config, admin interfaces, HTTP methods, backup and
unreferenced files, subdomain takeover, cloud storage.
Covered by `deployment-config-audit`, `cbh-hunt-subdomain`,
`cbh-hunt-cloud-misconfig`, `cbh-hunt-api-misconfig`, and
`secret-scanning`. Strong on takeover and exposed files.
Thinner on formal HTTP method and header hardening checks,
which rarely pay on their own and usually ride along as
supporting evidence.

### IDNT, identity management

Role definitions, registration, account provisioning, account
enumeration, username policy. Covered by
`test-account-provisioner`, `cbh-hunt-forgot-password`, and
the account-lifecycle parts of `cloud-companion-service-audit`.
Partial: enumeration and registration abuse are covered as
attack steps, not as a standalone identity audit. That matches
bounty reality, where IDNT findings pay when they chain into
account takeover.

### ATHN, authentication

Credential transport, default credentials, lockout, auth
schema bypass, password policy and reset, weaker alternative
channels, MFA. Covered by `cbh-hunt-auth-bypass`,
`cbh-hunt-mfa-bypass`, `cbh-hunt-forgot-password`,
`cbh-hunt-oauth`, `auth-session-manager`, and
`authorized-credential-exposure`. Strong coverage. Browser
cache and remember-me checks are the thin end, again because
they seldom pay alone.

### ATHZ, authorization

Directory traversal, auth schema bypass, privilege
escalation, insecure direct object references. Covered by
`idor-critical-chain`, `cbh-hunt-idor`,
`testing-for-broken-access-control`,
`exploiting-broken-function-level-authorization`, and
`testing-api-for-broken-object-level-authorization`. This is
the repo's deepest Web2 lane, with attacker and victim
accounts provisioned by `test-account-provisioner` and judged
by the IDOR tester in the machine.

### SESS, session management

Session schema, cookie attributes, fixation, exposed session
variables, CSRF, logout, timeout, puzzling, hijacking, JWT.
Covered by `cbh-hunt-session`, `cbh-hunt-csrf`,
`cbh-hunt-jwt-crypto`, `auth-session-manager`, and
`exploiting-jwt-algorithm-confusion-attack`. Strong on JWT
and CSRF. Session puzzling and timeout behaviour are covered
only inside broader session work, an honest gap if a client
asks for the full SESS checklist.

### INPV, input validation

Reflected and stored XSS, SQL, NoSQL, LDAP, XML, XPath, code
and command injection, format string, HTTP splitting and
smuggling, host header, template injection, SSRF, mass
assignment. Covered by `cbh-hunt-xss`, `cbh-hunt-ssrf`,
`cbh-hunt-host-header`, `exploiting-api-injection-vulnerabilities`,
`exploiting-sql-injection-vulnerabilities`,
`exploiting-nosql-injection-vulnerabilities`,
`exploiting-template-injection-vulnerabilities`,
`exploiting-mass-assignment-in-rest-apis`, and the dalfox and
sqlmap stages of the hunt machine. Deepest category in the
guide and well covered here. LDAP, XPath, and SSI injection
are the thin end; they exist in the wider skill groups, not
as curated lanes, because modern bounty surface rarely
exposes them.

### ERRH, error handling

Improper error handling and stack traces. Covered as a
by-product of `greybox-source-review`, `security-logging-audit`,
and recon error-page fingerprinting. No dedicated lane, on
purpose: ERRH findings are informational in almost every
program unless the trace leaks a secret or a path that chains.
Cite WSTG-v42-ERRH-01 or ERRH-02 as supporting evidence, not
as the headline.

### CRYP, weak cryptography

Weak TLS, padding oracle, sensitive data sent unencrypted,
weak encryption. Covered by `cbh-hunt-crypto`,
`consensus-crypto-implementation` on the Web3 side, and the
TLS checks inside recon. Partial for Web2: padding oracle
and custom-crypto review live in the auditor groups rather
than a curated lane. Honest gap for a client who wants a
formal CRYP pass on a web app.

### BUSL, business logic

Data validation, forged requests, integrity checks, process
timing, function-use limits, workflow circumvention, file
type and upload abuse. Covered by `wooyun-business-logic`,
`cbh-hunt-business-logic`, `cbh-hunt-race-condition`,
`cbh-hunt-file-upload`, and `testing-for-business-logic-vulnerabilities`.
Strong coverage, and the race tester in the machine covers
the timing tests with barrier and single-packet modes.

### CLNT, client-side

DOM XSS, JavaScript execution, HTML and CSS injection, client
redirect, CORS, clickjacking, WebSockets, web messaging,
browser storage. Covered by `cbh-hunt-xss`, `cbh-hunt-cors`,
`cbh-hunt-clickjacking`, `cbh-hunt-html-injection`,
`performing-csrf-attack-simulation`, and
`electron-desktop-audit` for the desktop edge. WebSockets
and web messaging are partial: covered inside API and XSS
work, no dedicated curated lane. That is the clearest CLNT
gap if a target is WebSocket-heavy.

### APIT, API testing

GraphQL and API-specific testing. Covered by
`graphql-deep-audit`, `cbh-hunt-graphql`,
`cbh-hunt-shadow-api`, `cbh-hunt-spa-api`,
`api-route-discovery`, `conducting-api-security-testing`, and
the kiterunner and clairvoyance tools in the machine. Strong
coverage; APIT is small in WSTG v4.2 and this repo goes well
past it.

## Coverage gaps, stated plainly

- No dedicated lane for SESS puzzling and timeout, ERRH as a
  headline, Web2 CRYP padding oracle, or CLNT WebSockets and
  web messaging. Each is covered partially inside a broader
  lane.
- IDNT is attack-step coverage, not a formal identity audit.
- CONF header and method hardening is supporting evidence,
  not a hunt lane.
- Everything else maps to at least one curated or
  claude-bughunter skill, and ATHZ, INPV, BUSL, and APIT map
  deep.

A gap here is a routing note, not a promise. If a program's
scope is WebSocket-heavy or a client asks for the full SESS
checklist, say which parts are partial before the hunt, the
same way `whitebox-coverage-run` forces a written skip
reason instead of a silent hole.

## Using the map in a hunt

1. At scope time, mark which WSTG categories the surface
   actually exposes. A static marketing site has no ATHN.
2. Route each marked category to its lane above and let
   `machine/hypothesis.py` rank by value at risk, not by
   category order.
3. At report time, cite the versioned ID for the root cause,
   verified against the v4.2 release, next to the CWE from
   `methodology-mapping-report`.
4. At dupe-check time, search the program's known issues by
   category and component, not only by headline words.
