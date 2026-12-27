---
name: secret-scanning
description: Secret scanning with gitleaks (MIT, external binary) over repos/dirs/JS bundles you are authorized to inspect. Always --redact. TruffleHog-style LIVE credential verification is Jesse's explicit decision only — never run it, never test a found credential against a live service without his per-case go.
---

# Secret scanning (gitleaks)

Tool: `gitleaks` 8.30.1 (gitleaks/gitleaks, **MIT**), official release
binary in `~/workspace/hunt-machine/bin/gitleaks`, checksum-verified.
Not vendored. Attribution: © Zachary Rice / gitleaks contributors, MIT.

## Hard rules
- **Always `--redact`.** Reports, evidence, chat: rule id + file + line only,
  never the secret value, not even partially.
- **No live verification.** TruffleHog `--only-verified` / testing a found
  key against its provider = using someone's credential against a live
  service. That is **Jesse's explicit per-case decision**, never a default
  step, never run unasked. Same for gitleaks hits: report, don't authenticate.
- Scan only code you may inspect: own repos, program scope, public JS
  bundles of an in-scope target. A hit in a third-party repo is a
  disclosure decision for Jesse, not a login attempt.
- Dummy/planted test secrets live in /tmp only and are deleted after the test.

## Commands
```bash
gitleaks dir  <path> --redact --no-banner -v \
  --report-format json --report-path report.json   # exit 1 = leaks found
gitleaks git  <repo> --redact --no-banner          # history scan
gitleaks stdin --redact < bundle.js                # JS bundle from jsmine
```
Triage: generic-api-key + high entropy in shipped JS/config = candidate;
test fixtures, examples, and revoked-looking placeholders = noise. Check
context (is it shipped to prod? paired with a real endpoint?) before
writing anything up. Severity per program criteria, never self-claimed.

## Lab proof (2026-12-27, local only)
Dummy high-entropy `API_KEY` planted in `/tmp/gitleaks-lab/config.py`
(value never printed, dir deleted after): gitleaks exit 1,
`RuleID: generic-api-key, File: config.py, Line: 2, Secret: <redacted>`,
JSON report `Secret: REDACTED`. Evidence: `evidence/gitleaks-lab.txt`
(staging slice-b).
