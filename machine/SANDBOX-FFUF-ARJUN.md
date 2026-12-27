# Sandbox proof: ffuf + arjun against a local lab

Date: 2026-12-27, about 16:33 WIB (Asia/Jakarta). Binaries from
`~/workspace/hunt-machine/bin` (ffuf 2.1.0-dev, arjun 2.2.7).
Everything below ran against a throwaway Python lab on `127.0.0.1:18099`
only; no external target was touched. Proxy env vars were unset for the
lab commands so localhost traffic stayed local. The lab process was
killed afterwards and the port verified closed (curl exit 7).

## Lab (planted ground truth)

`python3 /tmp/worker-b/lab.py` (ThreadingHTTPServer, 127.0.0.1:18099):

| Path | Behaviour |
|---|---|
| `/` | 200 `lab home` |
| `/admin` | 403 |
| `/admin-backup` | 200, planted dump body (149 bytes) |
| `/api/internal` | 200, planted JSON (137 bytes) |
| `/api/users` | 200 JSON |
| `/item` | 200 generic; hidden params `?debug=` and `?user_id=` change body/length |
| `/search` | 200, echoes `q` |
| anything else | 404 fixed body |

## ffuf

Wordlist `/tmp/worker-b/paths.txt`, 16 entries: the 6 planted paths above
(minus `/`) plus 10 decoys (`backup`, `config`, `debug`, `health`,
`internal`, `login`, `profile`, `robots.txt`, `.env`, `wp-admin`).

```bash
~/workspace/hunt-machine/bin/ffuf -u http://127.0.0.1:18099/FUZZ \
  -w /tmp/worker-b/paths.txt -mc 200,403 \
  -of json -o /tmp/worker-b/ffuf.json -t 10
```

Result (exit 0, 16/16 requests, 0 errors): all 6 planted paths found,
no decoy reported:

```
200 149 http://127.0.0.1:18099/admin-backup
403  10 http://127.0.0.1:18099/admin
200  28 http://127.0.0.1:18099/api/users
200 137 http://127.0.0.1:18099/api/internal
200  18 http://127.0.0.1:18099/item
200  22 http://127.0.0.1:18099/search
```

Not found / not tested: decoys correctly absent (they 404 and `-mc
200,403` filters them. That proves matching, and says nothing about 404-detection on a
soft-404 target). No recursion, no vhost/header fuzzing, no calibration
(`-ac`) was exercised; the wordlist was tiny and hand-made, so this says
nothing about coverage against a real target.

## arjun

Wordlist `/tmp/worker-b/params.txt`, 12 entries: `debug`, `user_id` plus
10 decoys (`foo`, `page`, `sort`, `q`, `id`, `token`, `lang`, `format`,
`admin`, `test`).

```bash
~/workspace/hunt-machine/bin/arjun -u http://127.0.0.1:18099/item \
  -w /tmp/worker-b/params.txt -oJ /tmp/worker-b/arjun.json -t 5
```

Result (exit 0, under a second):

```
[✓] parameter detected: user_id, based on: body length
[✓] parameter detected: debug, based on: body length
[+] Parameters found: user_id, debug
```

`arjun.json` params: `["user_id", "debug"]`, exactly the two planted
hidden parameters, zero false positives from the 10 decoys. (Arjun also
logged "Extracted 3 parameters from response for testing"; whatever those
were, they did not end up in the result.)

Not found / not tested: only GET query parameters on one endpoint, with
a tiny custom wordlist. POST/JSON/XML modes, header parameters, and
arjun's large default wordlist were not exercised. Detection here relied
on body-length change; a parameter that changes nothing observable would
be missed, in this lab and in general.

## Verdict

Both tools run from `~/workspace/hunt-machine/bin` and find planted
paths/parameters in a local lab with small custom wordlists. That is a
smoke proof of the binaries and flags above, not a measure of real-target
coverage.
