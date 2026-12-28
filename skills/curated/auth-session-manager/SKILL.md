---
name: auth-session-manager
description: Persistent attacker/victim auth sessions for bug bounty — login once with Playwright, save storageState per role, reuse across hunts, detect expiry and re-login. Use before IDOR/BOLA/business-logic testing that needs two accounts.
---

# Auth Session Manager

Critical Web2 bugs live behind auth and need two roles. This keeps
attacker and victim sessions alive across a hunt instead of logging in
by hand every run.

## Setup per target
1. Create two accounts you control: attacker and victim. Use program
   test accounts when provided, or `test-account-provisioner` with
   `machine/provision_accounts.py` when the program allows hunter
   test accounts and email aliases you control are configured.
2. Login once in a real browser (Playwright), save storageState to
   `~/workspace/hunt-machine/sessions/<target>-attacker.json` and
   `<target>-victim.json`. Session files are secrets: mode 600, never
   commit, never paste in chat or reports.
3. Extract cookies/tokens for curl/httpx/ffuf from storageState when a
   tool needs headers instead of a browser.

## During the hunt
- Every IDOR/BOLA test runs the same request as attacker, victim, and
  no-auth. Three responses, one verdict.
- Check expiry before each phase: hit a known authenticated endpoint;
  401/302 to login means re-login and refresh storageState.
- Rotate passwords after the hunt if the program allows it.

## Rules
Only accounts you own, only in-scope targets. Never use another
user's session, even one found exposed; report it, do not ride it.
