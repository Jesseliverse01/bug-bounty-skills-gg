# Account provisioner lab

A local fixture for `machine/provision_accounts.py`. It serves signup,
email verification through a local inbox directory, login, an
authenticated `/me` endpoint, a planted IDOR object endpoint, and EVM
and Solana wallet signature verification.

Run the proof:

```bash
python3 machine/tests/test_provision_accounts.py
```

The test provisions attacker and victim accounts against 127.0.0.1,
verifies both emails from the local inbox, checks both sessions, reads
the victim object with the attacker session to prove the planted IDOR,
refreshes both sessions, and signs wallet messages. Passwords and keys
stay in mode-600 files outside the repo and never appear in tool output.

Three signup shapes are covered. Password signup reads verification mail
from `imap_fixture.py`, a minimal local IMAP server, with the password
supplied through an environment variable. A password written into the
config is refused. Magic-link signup requests a sign-in link, reads it
back over the same IMAP fixture, opens it, and saves the session, then
refreshes by asking for a fresh link. OAuth signup stops at the lab
consent screen with a pending file and no session. The test then plays
the operator, approves once per role, hands the exported storageState
to `oauth-complete`, expires the app sessions, and checks that refresh
re-authorizes silently on the consent already granted. With the
provider cookie removed, refresh stops at consent again. The tool never
submits the approval itself, which the test proves by counting
approvals.

CAPTCHA fixtures cover client-side-only validation, empty values
accepted, token replay, cross-endpoint token binding, an alternate API
endpoint with no CAPTCHA, threshold-after-N, and a sound server-side
single-use CAPTCHA. The broken fixtures provision both roles and record
the pattern. The sound fixture refuses the victim replay and stops for a
human. No external solver is involved.

Run the fixture by hand:

```bash
python3 labs/account-provisioner/lab.py /tmp/gg-account-lab-inbox
```

This is a local lab only. Real provisioning needs an in-scope target, a
program that allows test accounts and security testing, and email
aliases the hunter controls. A sound CAPTCHA, phone, KYC, payment, and
terms barriers stop the tool.
