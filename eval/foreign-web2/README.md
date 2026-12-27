# Foreign Web2 eval: Juice Shop and crAPI bug classes

This folder measures five black-box checks against bug classes taken
from two foreign targets, OWASP Juice Shop and OWASP crAPI. The
challenge names in `manifest.json` come from the public manifests,
fetched on 2026-12-28: Juice Shop's `data/static/challenges.yml`
(118 challenges) and crAPI's `docs/challenges.md` (18 numbered
challenges plus 3 secret ones). Nothing upstream is vendored here.
The mapping is check to challenge, so a reader can see which real
challenge each check is standing in for.

| Check | Juice Shop | crAPI |
|---|---|---|
| `sqli-login` | Login Admin, Login Bender | Challenge 13 (SQLi) |
| `idor-bola` | View Basket, Forged Feedback | Challenges 1-2 (BOLA) |
| `xss-reflected` | Reflected XSS, DOM XSS | - |
| `jwt-alg-none` | Unsigned JWT, Forged Signed JWT | Challenge 15 (JWT) |
| `mass-assignment` | Admin Registration | Challenges 8-10 |

## What ran, and what did not

The real Juice Shop and crAPI did not run on this box. Docker is not
installed (`docker: command not found`), Juice Shop's repo alone is
about 323 MB before `npm install`, and the box had roughly 760 MiB
of RAM available at fetch time. crAPI is a multi-service stack
(identity, community, workshop, plus databases) that upstream runs
through Docker Compose. Installing either here would have eaten the
session for a result the lab below already gives more cleanly, so
the honest call was to skip it and say so.

What ran instead is `labs/foreign-eval/server.py`, an original
stdlib-only app with the same five bug classes planted behind a
`--mode vuln` flag and fixed behind `--mode safe`. The runner is
`machine/foreign_eval.py`. Every check sends a control request
first, so a finding means the attack worked where the control
behaved, not just that the server answered.

```bash
python3 machine/foreign_eval.py self-test
python3 labs/foreign-eval/server.py --mode vuln --port 3000 &
python3 machine/foreign_eval.py web2 --base-url http://127.0.0.1:3000
python3 labs/foreign-eval/server.py --mode safe --port 3001 &
python3 machine/foreign_eval.py web2 --base-url http://127.0.0.1:3001
```

Recorded run, 2026-12-28 (`results-vuln.json`, `results-safe.json`):

- Vuln twin: 5/5 classes detected, rate 1.0. Both SQLi payloads
  logged in, the attacker read the admin user record and basket,
  the XSS payload came back verbatim, an `alg=none` token opened
  `/api/admin`, and registration honored `role=admin` with a
  1,000,000 balance.
- Safe twin: 0/5. Controls still behaved (own record readable,
  wrong password rejected), so the zeros are real negatives, not a
  dead server.
- A non-localhost target without `--i-confirm-scope` is refused
  with exit code 2. That guard was exercised too.

Read the 5/5 with care. The lab endpoints were written to the same
shape the checks probe, so this proves the checks fire and stay
quiet correctly. It does not prove they score 5/5 on real Juice
Shop or crAPI, where paths, auth flow, and response shapes differ.

## Running the real targets later

On a box with Docker and a few GB of RAM to spare:

```bash
# Juice Shop (single container, port 3000)
docker run --rm -p 3000:3000 bkimminich/juice-shop

# crAPI (compose stack; check upstream docs/setup.md for ports)
git clone https://github.com/OWASP/crAPI
cd crAPI/deploy/docker && docker compose up -d
```

Then point the runner at the local instance. Expect endpoint-shape
mismatches on the first pass: Juice Shop login is
`POST /rest/user/login` (same as the lab) but registration, basket,
and search responses differ, and crAPI splits identity and workshop
services across ports with its own paths. Treat that adaptation as
its own task, score it against the challenge list in
`manifest.json`, and record the number here with its date instead
of quietly retuning the checks.
