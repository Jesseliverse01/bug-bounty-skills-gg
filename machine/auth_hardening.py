#!/usr/bin/env python3
"""Auth-lane hardening: adaptive rate limiting + session health.

Authenticated testing fails two quiet ways. First, the client hammers
an auth endpoint, eats 429s (or a lockout), and the results after
that are noise. Second, the session cookie expires mid-run and every
"200" after that is really a login page, or every finding is a false
negative. This module guards both:

  AdaptiveRateLimiter  token bucket with 429/Retry-After backoff,
                       latency-based slowdown, and slow recovery
  check_session_health storageState cookie expiry + an auth probe,
                       verdict ok / warn / expired / unknown
  load_sso_storage_state
                       Playwright storageState loader that separates
                       IdP (SSO) cookies from app cookies, so a dead
                       IdP session is not mistaken for a dead app one

Cookie values are secrets. Nothing here prints or returns them in
reports; cookie_header() is the one function that hands a value back,
to the caller that will put it on the wire.

Usage:
    auth_hardening.py session-check STATE.json [--probe-url URL]
                      [--domain HOST] [--json]
    auth_hardening.py self-test

Exit codes for session-check: 0 ok, 1 warn/unknown, 2 expired/invalid.
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import urlparse

# Hostname fragments that usually mark an identity provider rather
# than the target app itself.
IDP_MARKERS = ("login.", "sso.", "auth.", "accounts.", "idp.",
               "okta.", "auth0.", "onelogin.", "pingone.",
               "microsoftonline.", "google.com")


# ------------------------------------------------------------ rate limiter

def parse_retry_after(value, now=None):
    """Retry-After header -> seconds to wait, or None if unparseable.

    Accepts delta-seconds and HTTP-date forms (RFC 9110). A date in
    the past means 0, not a negative wait.
    """
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        return max(0.0, float(text))
    except ValueError:
        pass
    try:
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError):
        return None
    if when is None:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    current = now if now is not None else time.time()
    return max(0.0, when.timestamp() - current)


class AdaptiveRateLimiter:
    """Token bucket that backs off when the server pushes back.

    acquire() blocks until a token is available (and any 429
    cooldown has passed), then returns how long it waited.
    observe(status, headers, latency) feeds the result back:

      429           cooldown for Retry-After (or a default), rate halved
      503           rate cut by a quarter, short cooldown
      slow response latency over slow_latency_s, or over
                    latency_factor x the EWMA baseline: rate cut
      fast success  rate recovers additively toward max_rate

    Rate never drops below min_rate and never rises above max_rate,
    so a hostile or broken endpoint slows the lane down instead of
    stalling it forever. Clock and sleep are injectable for tests.
    """

    def __init__(self, rate_per_sec=2.0, burst=1, min_rate=0.1,
                 max_rate=None, slow_latency_s=2.0, latency_factor=3.0,
                 default_cooldown_s=5.0, clock=None, sleep=None):
        if rate_per_sec <= 0:
            raise ValueError("rate_per_sec must be positive")
        if burst < 1:
            raise ValueError("burst must be at least 1")
        if min_rate <= 0 or min_rate > rate_per_sec:
            raise ValueError("min_rate must be in (0, rate_per_sec]")
        self.max_rate = float(max_rate) if max_rate else float(rate_per_sec)
        if self.max_rate < rate_per_sec:
            raise ValueError("max_rate must be >= rate_per_sec")
        self.rate = float(rate_per_sec)
        self.burst = float(burst)
        self.min_rate = float(min_rate)
        self.slow_latency_s = float(slow_latency_s)
        self.latency_factor = float(latency_factor)
        self.default_cooldown_s = float(default_cooldown_s)
        self._clock = clock or time.monotonic
        self._sleep = sleep or time.sleep
        self._tokens = float(burst)
        self._last_refill = self._clock()
        self._cooldown_until = 0.0
        self._latency_ewma = None
        self._lock = threading.Lock()
        self.stats = {"acquired": 0, "waited_s": 0.0, "rate_limited": 0,
                      "slowdowns": 0, "recoveries": 0}

    @property
    def current_rate(self):
        with self._lock:
            return self.rate

    def cooldown_remaining(self):
        with self._lock:
            return max(0.0, self._cooldown_until - self._clock())

    def _refill_locked(self, now):
        elapsed = max(0.0, now - self._last_refill)
        self._tokens = min(self.burst, self._tokens + elapsed * self.rate)
        self._last_refill = now

    def acquire(self, timeout=None):
        """Block for one token. Returns seconds waited.

        Raises TimeoutError if `timeout` would be exceeded; the
        token is not consumed in that case.
        """
        start = self._clock()
        while True:
            with self._lock:
                now = self._clock()
                self._refill_locked(now)
                cooldown = max(0.0, self._cooldown_until - now)
                if cooldown == 0 and self._tokens >= 1.0:
                    self._tokens -= 1.0
                    waited = now - start
                    self.stats["acquired"] += 1
                    self.stats["waited_s"] += waited
                    return waited
                token_wait = (0.0 if self._tokens >= 1.0
                              else (1.0 - self._tokens) / self.rate)
                wait = max(cooldown, token_wait)
            if timeout is not None and (now - start) + wait > timeout:
                raise TimeoutError(
                    f"rate limiter wait {wait:.2f}s exceeds timeout "
                    f"{timeout}s (rate {self.rate:.3g}/s, cooldown "
                    f"{cooldown:.2f}s)")
            self._sleep(wait)

    def observe(self, status, headers=None, latency_s=None):
        """Feed one response back into the limiter. Returns an event
        string: rate-limited, server-error, slow, recovered, or ok."""
        headers = headers or {}
        retry_after = None
        for key, value in headers.items():
            if key.lower() == "retry-after":
                retry_after = parse_retry_after(value)
                break
        with self._lock:
            now = self._clock()
            if status == 429:
                cooldown = (retry_after if retry_after is not None
                            else self.default_cooldown_s)
                self._cooldown_until = max(self._cooldown_until,
                                           now + cooldown)
                self._tokens = 0.0
                self.rate = max(self.min_rate, self.rate * 0.5)
                self.stats["rate_limited"] += 1
                return "rate-limited"
            if status == 503:
                cooldown = retry_after if retry_after is not None else 1.0
                self._cooldown_until = max(self._cooldown_until,
                                           now + cooldown)
                self.rate = max(self.min_rate, self.rate * 0.75)
                self.stats["slowdowns"] += 1
                return "server-error"
            slow = False
            if latency_s is not None:
                if latency_s > self.slow_latency_s:
                    slow = True
                elif (self._latency_ewma is not None
                      and self._latency_ewma > 0
                      and latency_s > self.latency_factor
                      * self._latency_ewma):
                    slow = True
                self._latency_ewma = (
                    latency_s if self._latency_ewma is None
                    else 0.8 * self._latency_ewma + 0.2 * latency_s)
            if slow:
                self.rate = max(self.min_rate, self.rate * 0.7)
                self.stats["slowdowns"] += 1
                return "slow"
            if status is not None and 200 <= status < 400 \
                    and self.rate < self.max_rate:
                # Additive recovery: 10% of max per good response,
                # so one lucky fast reply does not undo a 429.
                self.rate = min(self.max_rate,
                                self.rate + 0.1 * self.max_rate)
                self.stats["recoveries"] += 1
                return "recovered"
            return "ok"


def request_with_limiter(limiter, send, max_retries=3):
    """Run send() under the limiter, retrying on 429.

    send() returns (status, headers, body). Latency is measured
    around the call. Returns (status, headers, body, last_event);
    a 429 that survives max_retries is returned, not hidden.
    """
    attempt = 0
    while True:
        limiter.acquire()
        started = time.monotonic()
        status, headers, body = send()
        latency = time.monotonic() - started
        event = limiter.observe(status, headers, latency)
        if status == 429 and attempt < max_retries:
            attempt += 1
            continue
        return status, headers, body, event


# ------------------------------------------------------------ storageState

def _validate_state(data, source):
    if not isinstance(data, dict):
        raise ValueError(f"storageState in {source} is not a JSON object")
    cookies = data.get("cookies")
    if not isinstance(cookies, list):
        raise ValueError(f"storageState in {source} has no cookies list")
    origins = data.get("origins") or []
    if not isinstance(origins, list):
        raise ValueError(f"storageState origins in {source} is not a list")
    clean = []
    for cookie in cookies:
        if not isinstance(cookie, dict) or not cookie.get("name"):
            raise ValueError(f"storageState in {source} has a cookie "
                             f"without a name")
        clean.append({
            "name": str(cookie["name"]),
            "value": str(cookie.get("value", "")),
            "domain": str(cookie.get("domain", "")).lower(),
            "path": str(cookie.get("path", "/")),
            # Playwright: -1 (or missing) = session cookie.
            "expires": cookie.get("expires", -1),
            "httpOnly": bool(cookie.get("httpOnly", False)),
            "secure": bool(cookie.get("secure", False)),
            "sameSite": cookie.get("sameSite"),
        })
    return {"cookies": clean, "origins": origins}


def load_storage_state(path):
    """Load and validate a Playwright storageState JSON file."""
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read storageState {path}: "
                         f"{exc.strerror or exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"storageState {path} is not valid JSON: "
                         f"{exc}") from exc
    return _validate_state(data, str(path))


def _is_idp_domain(domain):
    host = domain.lstrip(".")
    return any(marker in host for marker in IDP_MARKERS)


def load_sso_storage_state(path, app_domains=None):
    """Load a storageState and split IdP cookies from app cookies.

    SSO exports carry both: the identity provider's cookies (login.*,
    *.okta.com, ...) and the target app's. They expire on different
    clocks, and which one died decides the fix (re-login at the IdP
    vs refresh the app session). Returns the state plus a summary
    with cookie names/domains only, never values. app_domains, when
    given, forces those domains (and subdomains) to count as app.
    """
    state = load_storage_state(path)
    app_domains = [d.lower().lstrip(".") for d in (app_domains or [])]
    idp, app = [], []
    for cookie in state["cookies"]:
        domain = cookie["domain"].lstrip(".")
        forced_app = any(domain == d or domain.endswith("." + d)
                         for d in app_domains)
        bucket = app if forced_app or not _is_idp_domain(domain) else idp
        bucket.append({"name": cookie["name"], "domain": cookie["domain"],
                       "expires": cookie["expires"]})
    state["sso"] = {
        "idp_cookies": idp,
        "app_cookies": app,
        "idp_domains": sorted({c["domain"] for c in idp}),
        "app_domains": sorted({c["domain"] for c in app}),
        "looks_like_sso": bool(idp and app),
    }
    return state


def cookie_header(state, domain=None):
    """Cookie header value for a domain. The return value is secret:
    put it on the wire, never in a log or report."""
    pairs = []
    for cookie in state["cookies"]:
        cdomain = cookie["domain"].lstrip(".")
        if domain:
            host = domain.lower().lstrip(".")
            if cdomain and not (host == cdomain
                                or host.endswith("." + cdomain)):
                continue
        if cookie["value"]:
            pairs.append(f"{cookie['name']}={cookie['value']}")
    return "; ".join(pairs)


# ------------------------------------------------------------ session health

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _default_probe(url, cookie, timeout):
    headers = {"User-Agent": "vulnexgg-auth-hardening/1.0",
               "Accept": "*/*"}
    if cookie:
        headers["Cookie"] = cookie
    req = urllib.request.Request(url, headers=headers)
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {})


def check_session_health(state, probe_url=None, domain=None, now=None,
                         warn_within_s=3600, timeout=10.0, fetcher=None):
    """Judge a session before trusting authenticated results.

    state is a loaded storageState dict (load_storage_state /
    load_sso_storage_state) or a path to one. Cookie expiry is
    checked locally; probe_url, when given, is fetched once with the
    session cookies and no redirect following, because a 302 to a
    login page is the classic silent-expiry shape.

    Verdict: ok, warn (expiring soon / session cookies only),
    expired (cookie past expiry, or probe says 401/403/login
    redirect), unknown (probe failed in a way that proves nothing).
    The report contains names and domains only, never values.
    """
    if isinstance(state, (str, Path)):
        state = load_sso_storage_state(state)
    now = time.time() if now is None else now
    expired, expiring, session_only, live = [], [], [], []
    for cookie in state["cookies"]:
        entry = {"name": cookie["name"], "domain": cookie["domain"]}
        expires = cookie.get("expires", -1)
        if not isinstance(expires, (int, float)) or expires <= 0:
            session_only.append(entry)
        elif expires <= now:
            expired.append({**entry, "expired_s_ago": round(now - expires)})
        elif expires - now <= warn_within_s:
            expiring.append({**entry,
                             "expires_in_s": round(expires - now)})
        else:
            live.append(entry)

    probe = None
    probe_verdict = None
    if probe_url:
        host = domain or urlparse(probe_url).hostname
        fetch = fetcher or _default_probe
        try:
            status, headers = fetch(probe_url,
                                    cookie_header(state, host), timeout)
        except Exception as exc:  # network failure proves nothing
            probe = {"url": probe_url, "status": None, "error": str(exc)}
            probe_verdict = "unknown"
        else:
            location = ""
            for key, value in (headers or {}).items():
                if key.lower() == "location":
                    location = value
                    break
            probe = {"url": probe_url, "status": status,
                     "location": location or None}
            if status in (401, 403):
                probe_verdict = "expired"
            elif 300 <= status < 400 and any(
                    marker in location.lower()
                    for marker in ("login", "signin", "sign-in", "sso",
                                   "auth")):
                probe_verdict = "expired"
            elif 200 <= status < 300:
                probe_verdict = "ok"
            else:
                probe_verdict = "unknown"

    actions = []
    if probe_verdict == "expired" or (expired and not live
                                      and not session_only):
        verdict = "expired"
        actions.append("Session is dead. Re-login and re-export the "
                       "storageState before trusting any authenticated "
                       "result from this run.")
    elif probe_verdict == "unknown":
        verdict = "unknown"
        actions.append("Auth probe proved nothing (network error or "
                       "unexpected status). Verify the session by hand "
                       "before the run.")
    elif expiring or expired:
        verdict = "warn"
        if expiring:
            actions.append(
                f"{len(expiring)} cookie(s) expire within "
                f"{warn_within_s}s; a long run may outlive the session.")
        if expired:
            actions.append(
                f"{len(expired)} cookie(s) already expired while "
                f"others live; check whether the expired ones carry "
                f"the auth.")
    elif not live and session_only:
        verdict = "warn"
        actions.append("Only session cookies present (no expiry "
                       "recorded); health depends entirely on the "
                       "probe. Pass --probe-url to verify.")
    elif not state["cookies"]:
        verdict = "expired"
        actions.append("storageState has no cookies at all.")
    else:
        verdict = "ok"
    return {"verdict": verdict, "checked_at": datetime.fromtimestamp(
                now, timezone.utc).isoformat(),
            "cookies": {"live": live, "expiring_soon": expiring,
                        "expired": expired,
                        "session_only": session_only},
            "sso": state.get("sso"), "probe": probe,
            "actions": actions}


def format_session_report(report):
    lines = [f"Session health: {report['verdict'].upper()}"]
    counts = {k: len(v) for k, v in report["cookies"].items()}
    lines.append(f"  cookies: {counts['live']} live, "
                 f"{counts['expiring_soon']} expiring soon, "
                 f"{counts['expired']} expired, "
                 f"{counts['session_only']} session-only")
    for entry in report["cookies"]["expired"]:
        lines.append(f"  EXPIRED {entry['name']} @ {entry['domain']} "
                     f"({entry['expired_s_ago']}s ago)")
    for entry in report["cookies"]["expiring_soon"]:
        lines.append(f"  EXPIRING {entry['name']} @ {entry['domain']} "
                     f"(in {entry['expires_in_s']}s)")
    if report.get("sso"):
        sso = report["sso"]
        lines.append(f"  sso: idp={sso['idp_domains'] or 'none'} "
                     f"app={sso['app_domains'] or 'none'}")
    if report.get("probe"):
        probe = report["probe"]
        lines.append(f"  probe {probe['url']}: status={probe['status']}"
                     + (f" location={probe['location']}"
                        if probe.get("location") else "")
                     + (f" error={probe['error']}"
                        if probe.get("error") else ""))
    for action in report["actions"]:
        lines.append(f"  ACTION: {action}")
    return "\n".join(lines)


# ------------------------------------------------------------ CLI

def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Adaptive rate limiter + session health checks")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_check = sub.add_parser("session-check",
                             help="check a storageState session")
    p_check.add_argument("state_file")
    p_check.add_argument("--probe-url")
    p_check.add_argument("--domain")
    p_check.add_argument("--warn-within", type=float, default=3600)
    p_check.add_argument("--json", action="store_true")
    sub.add_parser("self-test", help="offline logic check, no network")
    args = parser.parse_args(argv)

    if args.cmd == "self-test":
        return _self_test()
    try:
        state = load_sso_storage_state(args.state_file)
    except ValueError as exc:
        print(f"session-check failed: {exc}", file=sys.stderr)
        return 2
    report = check_session_health(state, probe_url=args.probe_url,
                                  domain=args.domain,
                                  warn_within_s=args.warn_within)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_session_report(report))
    return {"ok": 0, "warn": 1, "unknown": 1, "expired": 2}[report["verdict"]]


def _self_test():
    now = [0.0]
    limiter = AdaptiveRateLimiter(
        rate_per_sec=2.0, burst=1, clock=lambda: now[0],
        sleep=lambda s: now.__setitem__(0, now[0] + s))
    limiter.acquire()
    limiter.acquire()
    assert now[0] >= 0.5, now
    assert limiter.observe(429, {"Retry-After": "3"}) == "rate-limited"
    assert limiter.current_rate == 1.0
    assert limiter.cooldown_remaining() >= 3.0
    assert parse_retry_after("120") == 120.0
    print("auth_hardening self-test ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
