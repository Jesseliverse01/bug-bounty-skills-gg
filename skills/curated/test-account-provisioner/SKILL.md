---
name: test-account-provisioner
description: Lawful attacker/victim test-account provisioning for bug bounty hunts. Detects signup forms and APIs, creates two accounts from email aliases the hunter controls, verifies email, saves Playwright storageState, refreshes sessions, and creates throwaway EVM/Solana sign-in wallets. Covers password signup, magic-link-only signup, and OAuth-only signup that stops at the provider consent screen for one human approval. Reads verification mail over IMAP with the password from an environment variable only. When security testing is allowed, probes broken CAPTCHA implementations with cbh-hunt-captcha-bypass patterns before stopping for a human at a sound CAPTCHA, phone, KYC, payment, or terms barrier.
---

# Test Account Provisioner

Authenticated Critical and High bugs need two roles. This skill gets the
agent through the front door as a normal test user, then hands the
sessions to `auth-session-manager` and the IDOR testers. It does not
bypass authentication. Finding an auth bypass is the hunt itself.

## Gate before signup

Provision only when all three are true:

1. The target is in the pinned scope file.
2. The program allows hunter-created test accounts.
3. The accounts use email aliases the hunter controls.

The tool refuses without `--i-confirm-scope-and-test-accounts`, caps the
run at two accounts, rate-limits signup attempts, and rejects disposable
email domains. Phone verification, KYC, payment details, and terms that
prohibit automated accounts stop the run for a human decision. No
external CAPTCHA solver, OCR or audio bypass, anti-bot evasion,
credential stuffing, fake identity, mass registration, or another
person's account.

## CAPTCHA barrier

Load `cbh-hunt-captcha-bypass` with this skill. When the config sets
`program_allows_security_testing: true`, the provisioner tests whether
the CAPTCHA implementation itself is broken before it stops:

1. Omit the CAPTCHA field. Acceptance means client-side-only validation.
2. Send empty, null, zero, `"null"`, and `"undefined"` values.
3. Try the configured alternate API or mobile signup endpoint with no
   CAPTCHA field.
4. If the hunter solved one challenge lawfully and supplied the token
   through the configured environment variable, check replay across the
   two roles and cross-endpoint binding when the token came from another
   action. The token is never printed, stored, or written to evidence.
5. If CAPTCHA appears only after the two lawful signups, record the
   threshold-after-N pattern.

Attempts are capped per role and rate-limited. A pattern that creates an
account is recorded in `captcha_finding` with redacted attempt evidence
and a mode-600 `captcha-finding.json` in the state directory, then
provisioning continues. Treat it as a finding candidate: Medium
standalone, High when CAPTCHA is the only gate on login, registration,
or payment, with severity deferred to program triage. If every probe is
refused, the CAPTCHA is doing its job and the tool stops for the hunter
to solve it manually once.

## Config outside the repo

Copy `machine/provision-accounts.example.json` to a private path such as
`~/workspace/hunt-machine/accounts/<target>.json`. Fill in the base URL,
scope file, and aliases such as `you+attacker@example.com` and
`you+victim@example.com`. Set `auth_mode` to `password`, `magic_link`,
or `oauth` to match how the target signs people up. `detect` reports
which shapes a signup page advertises.

Passwords, wallet keys, and storageState files land in the configured
state directory with mode 600. They are never printed, committed, pasted
in chat, or copied into reports.

## Inbox over IMAP

Verification and magic-link mail can come from a mailbox the hunter
controls. The config names the host, username, and the environment
variable that holds the password, for example `GG_INBOX_PASSWORD`. The
password itself never goes in the config file, and the tool refuses a
config that tries. TLS is the default. Plain IMAP exists only for the
local lab fixture. The tool searches for mail addressed to each alias,
reads the newest messages, and pulls the link or code out. Use an app
password or a dedicated test mailbox, not a personal one, when the
provider offers that choice.

## Magic-link-only signup

With `auth_mode: "magic_link"` there is no password at all. The tool
posts each alias to the configured magic-link endpoint, waits for the
mail, opens the newest sign-in link, checks the authenticated endpoint,
and saves storageState per role. Refresh asks for a fresh link and does
the same again. The link token never appears in output or evidence. If
the inbox cannot be read automatically, pass the link per role with
`--attacker-verification` and `--victim-verification`.

## OAuth-only signup

With `auth_mode: "oauth"` the tool follows the configured authorize URL
and stops cleanly when it lands on the provider login or consent
screen. It writes a mode-600 pending file per role, prints the authorize
URL and the next step, and exits with code 4. That stop is the design,
not a failure. The hunter opens the URL, signs in to the provider, and
approves consent once per role. The tool never submits the consent
form, never asks for the provider password, and refuses a config that
tries to store one.

After approval, export the browser storageState for the target and hand
it over:

```bash
python3 machine/provision_accounts.py oauth-complete --config ~/workspace/hunt-machine/accounts/target.json --role attacker --storage-state-file ~/workspace/hunt-machine/accounts/attacker-export.json
```

The export is checked against the authenticated endpoint before it is
saved into the state directory. Refresh reuses the saved cookies. When
the app session has expired but consent was already granted, the
provider usually redirects straight back and the session is renewed
with no human step. When a login or consent screen shows up again,
refresh stops the same clean way and waits for another approval.

## Run

```bash
python3 machine/provision_accounts.py detect --html-file signup.html --base-url https://target.example
python3 machine/provision_accounts.py provision --config ~/workspace/hunt-machine/accounts/target.json --i-confirm-scope-and-test-accounts
python3 machine/provision_accounts.py refresh --config ~/workspace/hunt-machine/accounts/target.json
python3 machine/provision_accounts.py wallets --config ~/workspace/hunt-machine/accounts/target.json
python3 machine/provision_accounts.py sign --config ~/workspace/hunt-machine/accounts/target.json --role attacker --chain evm --message "sign-in challenge"
```

Detection reads signup HTML and OpenAPI documents and reports the auth
shapes it finds. Provisioning posts to the configured signup endpoint,
follows the email verification link or token, logs in, checks the
authenticated endpoint, and writes one Playwright storageState per
role. Refresh logs in again when a session expires, asks for a new
magic link, or re-runs the OAuth authorize step, depending on
`auth_mode`.

## Web3 sign-in

`wallets` creates one throwaway EVM wallet and one Solana wallet per
role, stored mode 600 outside the repo. `sign` signs a login challenge
locally. No funds move and no mainnet transaction is sent. If a program
needs funded testnet accounts, funding stays a separate human decision.

## Handoff to the hunt

Use the attacker session, victim session, and no-auth as three verdicts
on every object and workflow. A provisioned account proves access as a
test user, nothing more. Severity still needs impact on another user,
tenant, role, or funds, proven through the validation and peer-review
gates.
