---
name: api-route-discovery
description: API route discovery with kiterunner (assetnote, AGPL-3.0, external binary only — never vendored). Method/body-aware brute force that finds POST/PUT JSON routes plain path fuzzers miss. Use after JS mining/apimap when an API surface is suspected but routes are undocumented. Scopeguard-gated; no live target without Jesse's go + verified scope.
---

# API route discovery (kiterunner)

Tool: `kr` v1.0.2 (assetnote/kiterunner, **AGPL-3.0**). Installed as an
official release binary in `~/workspace/hunt-machine/bin/kr` — the code and
the big Assetnote datasets are **not** vendored into this repo (AGPL +
size). Attribution: © Assetnote, AGPL-3.0, https://github.com/assetnote/kiterunner

## Why not ffuf/dirsearch
Path fuzzers send GETs. Real APIs hide behind `POST /api/v2/internal/export`
with a JSON body — GET returns 405/404 and the route looks dead.
Kiterunner's kitebuilder wordlists carry method + headers + body schema per
route, so the probe looks like a real API call.

## Gate first
1. Target host must pass `machine/scopeguard.py check <host> --scope <file>`.
2. Rate: `-x 3` max connections/host default; keep `--delay` on fragile
   targets. Wildcard/quarantine detection stays ON.
3. Auth header only from Jesse's own test account; never credential-stuff.

## Commands
```bash
# Small/custom wordlist (JSON schema -> .kite), full scan, text output
kr kb compile routes.json routes.kite
kr scan https://HOST -w routes.kite --kitebuilder-full-scan -o text --progress=false

# Plain path list, dirsearch-style (GET; --force-method POST if needed)
kr brute https://HOST -w paths.txt --force-method POST -H 'content-type: application/json'

# Assetnote dataset, capped (downloads on demand, cached outside repo)
kr scan https://HOST -A=apiroutes-210228:20000
```
Wordlist JSON shape (one API object; `kb convert in.txt out.json` shows it):
```json
[{"ksuid":"<id>","url":"lab","securityDefinitions":{},"paths":{
  "/api/v2/internal/export":{"POST":{"consumes":["application/json"],
    "parameters":[{"name":"body","in":"body","schema":{"type":"object",
      "properties":{"format":{"type":"string","example":"csv"}}}}]}}}}]
```
Dataset download (small cap first) is in the install notes, not the repo:
`kr wordlist list` / `kr wordlist save <name>` caches under `~/.cache/kiterunner`.

## Reading results
- `POST 200 [len, words, lines] URL -> ksuid` = live route; replay with
  `kr kb replay -w routes.kite "<line>"` (add `--proxy` to capture).
- 401/403 on a route = exists, auth-gated — often the interesting one.
  Record it; do not hammer auth.
- Feed hits into apimap/idor testing; a found route is surface, not a bug.
  Severity is the program's call, never self-claimed.

## Lab proof (2026-12-27, local only)
Python lab (`tests/lab_server.py`) planted `POST /api/v2/internal/export`
(JSON; GET→405). Custom 4-route kitebuilder list found it:
`POST 200 http://127.0.0.1:18099/api/v2/internal/export`, server log shows
`ct=application/json body={"body":{"format":"17791850"}}` — body generated
from schema. Decoy POST route correctly absent. Evidence:
`evidence/kiterunner-lab.txt` (staging slice-b).
