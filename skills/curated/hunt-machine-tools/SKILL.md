---
name: hunt-machine-tools
description: Run the repo hunt machine's active testers — two-account IDOR/BOLA diff, race condition, OpenAPI/GraphQL mapping, blind callback polling, and evidence packaging. Use after recon when a target is in scope and you hold test accounts.
---

# Hunt Machine Tools

Engines live in `machine/` at repo root. Recon finds doors; these knock.
In-scope targets only, accounts you own only, Jesse submits.

## Order of use

1. `machine/apimap.py` — OpenAPI/GraphQL spec to endpoint matrix plus IDOR
   candidates (id-like params). Feed candidates to the IDOR tester.
2. `machine/idor.py` — replay each URL as attacker, victim, and no-auth;
   flags candidates where attacker reads victim-like data. A flag is a
   candidate, not a finding: verify manually with fresh IDs before reporting.
3. `machine/race.py` — parallel burst at one explicit URL for coupon, limit,
   and double-spend logic. Refuses to run without `--i-confirm-scope`, caps
   at 50 requests. Thread jitter means a clean run does not prove safety.
4. `machine/interactsh-poll.py` — blind SSRF/XSS callback domain plus
   interaction polling to a file. Put the domain in payloads, watch the file.
5. `machine/evidence.py` — run folder to per-finding evidence package,
   secrets redacted, timestamps WIB. Eyeball before sharing; redaction is
   pattern-based.

## Rules

- Sessions come from `auth-session-manager`; cookie values never go in logs,
  notes, or reports.
- Rate and scope come from the program rules, not tool defaults.
- Sandbox proof for each tool is recorded in `machine/SANDBOX-COVERAGE.md`
  and `machine/SANDBOX-FFUF-ARJUN.md`.
