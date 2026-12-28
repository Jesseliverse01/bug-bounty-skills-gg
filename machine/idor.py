#!/usr/bin/env python3
"""IDOR candidate checker: replay URLs as attacker / victim / no-auth.

For each URL (one per line) and each method in --methods (default GET;
GET/POST/PUT/PATCH/DELETE supported) this sends three requests:
  1. with no session at all
  2. with the attacker session
  3. with the victim session (last, so a mutating attacker request
     cannot be masked by the victim going first)

Mutating methods (POST/PUT/PATCH/DELETE) change state, so they refuse
to run without --i-confirm-scope, and total requests are capped.
Use disposable objects: a DELETE candidate is flagged when the
attacker gets 2xx, no-auth is blocked, and the victim then sees
404/410 (the object is already gone) or still gets a similar 2xx.
The {id} placeholder in a URL or --body-template is replaced with
--id, e.g. --body-template '{"note": "x-{id}"}' --id 42.

A URL is flagged as an IDOR *candidate* when the attacker gets a 2xx
response whose body is identical/similar to the victim's body, while the
no-auth response is different (different status, or a dissimilar body).
That pattern means "any logged-in user can read this other user's data".
It is a candidate, not a proof: verify manually that the URL really
belongs to the victim and that the body really contains victim data
(shared templates / generic pages can look similar).

Sessions are read from a file in either format:
  * Playwright storageState JSON ({"cookies": [{"name": ..., "value": ...}]})
  * plain cookie file:  name=value; name2=value2
    (an optional leading "Cookie:" is stripped)

Cookie values are never printed, logged, or written to the output.
Response bodies are not stored either; only status, length, SHA-256 and
similarity ratios are reported.

Only test targets you are authorized to test.

Examples:
  python3 idor.py --urls urls.txt --attacker attacker.json --victim victim.json
  python3 idor.py --urls urls.txt --attacker a.txt --victim v.txt --out result.json
  python3 idor.py --urls urls.txt --attacker a.txt --victim v.txt --json

Exit codes: 0 = ran (candidates or not), 2 = bad arguments / input.
"""

import argparse
import difflib
import hashlib
import json
import sys
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

sys.path.insert(0, str(Path(__file__).resolve().parent))
import auth_hardening  # noqa: E402

LIMITER = auth_hardening.AdaptiveRateLimiter(rate_per_sec=5.0, burst=3)

MAX_URLS = 500
MAX_REQUESTS = 1500  # urls x methods x 3 roles
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
MUTATING = {"POST", "PUT", "PATCH", "DELETE"}
MAX_BODY_BYTES = 2_000_000       # cap read per response
SIMILARITY_SAMPLE = 200_000      # chars fed to difflib (keeps it fast)
USER_AGENT = "idor-check/1.0 (authorized testing)"


# ---------------------------------------------------------------- sessions

def load_session(path):
    """Return a Cookie header value from a session file, or raise ValueError.

    The returned value is a secret: callers must never print it.
    """
    try:
        raw = Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError as exc:
        raise ValueError(f"cannot read session file {path}: {exc.strerror or exc}")
    if not raw:
        raise ValueError(f"session file is empty: {path}")

    # Playwright storageState JSON (or any JSON with a cookies list).
    if raw.startswith("{"):
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            raise ValueError(f"session file looks like JSON but does not parse: {path}")
        cookies = data.get("cookies") if isinstance(data, dict) else None
        if not isinstance(cookies, list) or not cookies:
            raise ValueError(f"no cookies list found in session JSON: {path}")
        pairs = []
        for c in cookies:
            if isinstance(c, dict) and c.get("name") and c.get("value") is not None:
                pairs.append(f"{c['name']}={c['value']}")
        if not pairs:
            raise ValueError(f"cookies list has no name/value pairs: {path}")
        return "; ".join(pairs)

    # Plain cookie file: "name=value; name2=value2" (maybe multi-line,
    # maybe with a leading "Cookie:"). Join lines, keep only name=value bits.
    text = " ".join(raw.splitlines()).strip()
    if text.lower().startswith("cookie:"):
        text = text[len("cookie:"):].strip()
    pairs = [p.strip() for p in text.split(";") if "=" in p and p.strip()]
    if not pairs:
        raise ValueError(
            f"session file is neither storageState JSON nor 'name=value; ...': {path}")
    return "; ".join(pairs)


# ---------------------------------------------------------------- http

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Do not follow redirects: a 302-to-login vs 200 difference is signal."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def fetch(url, cookie, timeout, method="GET", body=None, content_type=None):
    """Request url once. Returns dict(status, length, sha256, body_text, error).

    body_text is for similarity only and must not be written to output.
    """
    headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if cookie:
        headers["Cookie"] = cookie
    if content_type and body is not None:
        headers["Content-Type"] = content_type
    def send():
        req = urllib.request.Request(url, data=body, headers=headers,
                                     method=method)
        try:
            with _OPENER.open(req, timeout=timeout) as resp:
                return resp.status, dict(resp.headers), \
                    resp.read(MAX_BODY_BYTES)
        except urllib.error.HTTPError as exc:
            try:
                payload = exc.read(MAX_BODY_BYTES)
            except Exception:
                payload = b""
            return exc.code, dict(exc.headers or {}), payload
    try:
        status, _headers, body, _event = \
            auth_hardening.request_with_limiter(LIMITER, send)
    except Exception as exc:  # DNS, connect, TLS, timeout, bad URL, ...
        return {"status": None, "length": 0, "sha256": None,
                "body_text": "", "error": f"{type(exc).__name__}: {exc}",
                "rate_limited": False}
    return {
        "status": status,
        "length": len(body),
        "sha256": hashlib.sha256(body).hexdigest(),
        "body_text": body.decode("utf-8", errors="replace"),
        "error": None,
        "rate_limited": status == 429,
    }


def similarity(a, b):
    """0.0-1.0 body similarity. Identical hashes short-circuit to 1.0."""
    if a["sha256"] is not None and a["sha256"] == b["sha256"]:
        return 1.0
    ta, tb = a["body_text"][:SIMILARITY_SAMPLE], b["body_text"][:SIMILARITY_SAMPLE]
    if not ta and not tb:
        return 1.0
    if not ta or not tb:
        return 0.0
    return round(difflib.SequenceMatcher(None, ta, tb).ratio(), 4)


def public_view(resp):
    """Response summary safe to print/store (no body, no secrets)."""
    return {"status": resp["status"], "length": resp["length"],
            "sha256": resp["sha256"], "error": resp["error"]}


def judge(attacker, victim, no_auth, threshold, min_body, method="GET"):
    """Return (candidate: bool, reason: str, sims: dict)."""
    sim_av = similarity(attacker, victim)
    sim_an = similarity(attacker, no_auth)
    sim_vn = similarity(victim, no_auth)
    sims = {"attacker_victim": sim_av, "attacker_no_auth": sim_an,
            "victim_no_auth": sim_vn}

    def is_2xx(r):
        return r["status"] is not None and 200 <= r["status"] < 300

    if attacker["error"] or victim["error"]:
        return False, "request error for attacker/victim, inconclusive", sims
    if not is_2xx(attacker):
        return False, f"attacker blocked (status={attacker['status']})", sims
    if is_2xx(no_auth) and sim_an >= threshold:
        return False, "no-auth gets the same body too: public content, not IDOR", sims
    if method == "DELETE" and victim["status"] in (404, 410) \
            and not is_2xx(no_auth):
        return True, ("attacker DELETE succeeded (2xx) while no-auth was "
                      f"blocked (status={no_auth['status']}) and the victim "
                      f"then saw {victim['status']}: the object was already "
                      "gone"), sims
    if not is_2xx(victim):
        return False, f"victim did not get 2xx (status={victim['status']}), inconclusive", sims
    if method in MUTATING and not is_2xx(no_auth) \
            and attacker["status"] == victim["status"] \
            and attacker["length"] < min_body and victim["length"] < min_body:
        return True, (f"attacker {method} got the same {attacker['status']} "
                      "as the victim with a small/empty body, while no-auth "
                      f"was blocked (status={no_auth['status']})"), sims
    if victim["length"] < min_body:
        return False, f"victim body too small ({victim['length']}B < {min_body}B), inconclusive", sims
    if sim_av < threshold:
        return False, f"attacker body differs from victim (similarity {sim_av} < {threshold})", sims
    return True, ("attacker reads a body identical/similar to victim's "
                  f"(similarity {sim_av}) while no-auth differs "
                  f"(status={no_auth['status']}, similarity {sim_an})"), sims


# ---------------------------------------------------------------- main

def parse_args(argv):
    p = argparse.ArgumentParser(
        prog="idor.py",
        description="Replay GET URLs as attacker/victim/no-auth and flag "
                    "IDOR candidates. Cookie values are never printed.",
        epilog="Only test targets you are authorized to test. "
               "A candidate still needs manual verification.")
    p.add_argument("--urls", required=True,
                   help="file with one URL per line (# comments and blank lines ignored)")
    p.add_argument("--attacker", required=True,
                   help="attacker session file (Playwright storageState JSON or cookie file)")
    p.add_argument("--victim", required=True,
                   help="victim session file (Playwright storageState JSON or cookie file)")
    p.add_argument("--out", default="idor-results.json",
                   help="where to write JSON results (default: %(default)s)")
    p.add_argument("--json", action="store_true",
                   help="print JSON to stdout instead of the text summary "
                        "(still writes --out unless --out - is given)")
    p.add_argument("--timeout", type=float, default=10.0,
                   help="per-request timeout in seconds (default: %(default)s)")
    p.add_argument("--similarity", type=float, default=0.85,
                   help="body similarity threshold 0..1 (default: %(default)s)")
    p.add_argument("--methods", default="GET",
                   help="comma list from GET,POST,PUT,PATCH,DELETE "
                        "(default: %(default)s). Mutating methods "
                        "require --i-confirm-scope")
    p.add_argument("--i-confirm-scope", action="store_true",
                   help="REQUIRED for mutating methods: confirm these "
                        "URLs are in scope and state changes are OK")
    p.add_argument("--body-template", default=None,
                   help="request body for POST/PUT/PATCH; {id} is "
                        "replaced with --id")
    p.add_argument("--id", default=None, dest="object_id",
                   help="object id substituted for {id} in URLs and "
                        "--body-template")
    p.add_argument("--content-type", default="application/json",
                   help="Content-Type for --body-template "
                        "(default: %(default)s)")
    p.add_argument("--min-body", type=int, default=1,
                   help="minimum victim body length in bytes to judge (default: %(default)s)")
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    if not 0.0 <= args.similarity <= 1.0:
        print("error: --similarity must be between 0 and 1", file=sys.stderr)
        return 2
    if args.timeout <= 0:
        print("error: --timeout must be > 0", file=sys.stderr)
        return 2
    methods = [m.strip().upper() for m in args.methods.split(",") if m.strip()]
    if not methods or any(m not in METHODS for m in methods):
        print(f"error: --methods must be a comma list from {','.join(METHODS)}",
              file=sys.stderr)
        return 2
    if len(set(methods)) != len(methods):
        print("error: --methods has duplicates", file=sys.stderr)
        return 2
    if MUTATING & set(methods) and not args.i_confirm_scope:
        print("refusing to run: mutating methods "
              f"({','.join(sorted(MUTATING & set(methods)))}) change state "
              "and require --i-confirm-scope. Pass it only if these exact "
              "URLs are in scope and disposable.", file=sys.stderr)
        return 2

    try:
        attacker_cookie = load_session(args.attacker)
        victim_cookie = load_session(args.victim)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if attacker_cookie == victim_cookie:
        print("error: attacker and victim sessions are identical; "
              "use two different accounts", file=sys.stderr)
        return 2

    try:
        lines = Path(args.urls).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        print(f"error: cannot read urls file {args.urls}: {exc.strerror or exc}",
              file=sys.stderr)
        return 2
    urls = [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]
    bad = [u for u in urls if not u.lower().startswith(("http://", "https://"))]
    if bad:
        print(f"error: only http:// and https:// URLs allowed, got: {bad[0]}",
              file=sys.stderr)
        return 2
    if not urls:
        print("error: no URLs in file", file=sys.stderr)
        return 2
    if len(urls) > MAX_URLS:
        print(f"error: {len(urls)} URLs exceeds cap of {MAX_URLS}; split the list",
              file=sys.stderr)
        return 2
    total_requests = len(urls) * len(methods) * 3
    if total_requests > MAX_REQUESTS:
        print(f"error: {len(urls)} URLs x {len(methods)} methods x 3 roles "
              f"= {total_requests} requests exceeds cap of {MAX_REQUESTS}; "
              "split the list", file=sys.stderr)
        return 2
    if args.object_id is not None:
        urls = [u.replace("{id}", args.object_id) for u in urls]
    body = None
    if args.body_template is not None:
        text = args.body_template
        if args.object_id is not None:
            text = text.replace("{id}", args.object_id)
        body = text.encode("utf-8")

    results = []
    for url in urls:
      for method in methods:
        req_body = body if method in ("POST", "PUT", "PATCH") else None
        no_auth = fetch(url, None, args.timeout, method, req_body,
                        args.content_type)
        attacker = fetch(url, attacker_cookie, args.timeout, method,
                         req_body, args.content_type)
        victim = fetch(url, victim_cookie, args.timeout, method,
                       req_body, args.content_type)
        candidate, reason, sims = judge(attacker, victim, no_auth,
                                        args.similarity, args.min_body,
                                        method)
        results.append({
            "url": url,
            "method": method,
            "candidate": candidate,
            "reason": reason,
            "similarity": sims,
            "attacker": public_view(attacker),
            "victim": public_view(victim),
            "no_auth": public_view(no_auth),
        })

    try:
        now = datetime.now(ZoneInfo("Asia/Jakarta")).isoformat(timespec="seconds")
    except Exception:
        now = datetime.now().astimezone().isoformat(timespec="seconds")
    candidates = [r for r in results if r["candidate"]]
    payload = {
        "tool": "idor.py",
        "generated_at_wib": now,
        "similarity_threshold": args.similarity,
        "methods": methods,
        "total_urls": len(urls),
        "total_checks": len(results),
        "candidate_count": len(candidates),
        "results": results,
    }

    if args.out != "-":
        try:
            Path(args.out).write_text(json.dumps(payload, indent=2) + "\n",
                                      encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write {args.out}: {exc.strerror or exc}",
                  file=sys.stderr)
            return 2

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"IDOR check: {len(results)} check(s) "
              f"({len(urls)} URL(s) x {','.join(methods)}), "
              f"{len(candidates)} candidate(s)  [{now}]")
        for r in results:
            mark = "CANDIDATE" if r["candidate"] else "ok       "
            print(f"[{mark}] {r['method']} {r['url']}")
            print(f"    attacker={r['attacker']['status']}/{r['attacker']['length']}B "
                  f"victim={r['victim']['status']}/{r['victim']['length']}B "
                  f"no_auth={r['no_auth']['status']}/{r['no_auth']['length']}B "
                  f"sim(a,v)={r['similarity']['attacker_victim']} "
                  f"sim(a,none)={r['similarity']['attacker_no_auth']}")
            print(f"    {r['reason']}")
        if args.out != "-":
            print(f"JSON written to {args.out}")
        if candidates:
            print("Candidates need manual verification before reporting.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
