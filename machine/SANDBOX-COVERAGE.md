# Sandbox Coverage

Date: 2026-12-27 16:22 WIB. Score: 6/6.

Lab: `machine/sandbox/lab.py`, a local Python stdlib lab bound to 127.0.0.1. It is home-grown, so Juice Shop and every external target stay untouched. Lab secrets are obvious dummies, and lab SSRF is restricted to loopback.

| Class | Result | Method | Evidence (short) |
|---|---|---|---|
| XSS (reflected) | PASS | dalfox pipe to /xss?q=test | [POC][V][GET][inHTML-URL] http://127.0.0.1:40627/xss?q=test%3E%3Clink+rel%3Dprefetch+href%3D%2F%2Fevil.com+onload%3Dalert%281%29+class%3Ddalfox%3E |
| SQLi | PASS | sqlmap batch level=1 risk=1 against /sqli?id=1 | heuristic (XSS) test shows that GET parameter 'id' might be vulnerable to cross-site scripting (XSS) attacks [09:18:16] [INFO] testing for SQL injection on GET parameter 'id' [09:18:16] [INFO] testing 'AND boolean-based blind - WHERE or HAVING clause' [09:18:16] [WARNING] reflective value(s) found and filtering out [09:18:16] [INFO] GET parameter 'id' appear |
| IDOR/BOLA | PASS | urllib GET /api/users/2 with no auth + /api/users/3 with X-User-Id: 2 (ignored by the lab) | {"id": 2, "name": "Bob Dummy", "email": "bob@example.invalid", "role": "user"} |
| SSRF | PASS | urllib GET /ssrf?url=http://127.0.0.1:<port>/.env | # dummy lab config - NOT REAL APP_ENV=lab DB_HOST=127.0.0.1 DB_PASSWORD=dummy-not-real API_KEY=dummy-lab-key-not-real \| non-loopback rejected by lab: HTTP 403 |
| Exposed config/log | PASS | nuclei -tags exposure,config (templates http/exposures) + direct HTTP check of /.env | nuclei: [laravel-env] [http] [high] http://127.0.0.1:40627/.env [paths="/.env"] [codeigniter-env] [http] [high] http://127.0.0.1:40627/.env [paths="/.env"] \| manual /.env HTTP 200 |
| False-positive check (safe /search) | PASS | dalfox pipe to /search?q=test must NOT flag | no finding (empty output/silence) |

Rerun with `python3 machine/sandbox/run_eval.py`. It starts the lab on a free port, shuts it down itself, and rewrites this file. Exit 0 when everything passes, 1 on any FAIL.
