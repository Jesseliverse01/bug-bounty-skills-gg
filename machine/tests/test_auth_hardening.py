"""Lab tests: adaptive rate limiter + session health + SSO loader.

Includes a local rate-limited auth server fixture (127.0.0.1 only)
proving the limiter holds 2 req/s against a server that 429s above
that, and that an expired session is detected. No live target.
"""
import json
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import auth_hardening as ah

NOW = 1_800_000_000  # fixed epoch for expiry math


class FakeClock:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


def fake_limiter(clock, **kwargs):
    kwargs.setdefault("rate_per_sec", 2.0)
    kwargs.setdefault("burst", 1)
    return ah.AdaptiveRateLimiter(clock=clock.time, sleep=clock.sleep,
                                  **kwargs)


class TestTokenBucket(unittest.TestCase):
    def test_two_per_second_spacing_exact(self):
        clock = FakeClock()
        limiter = fake_limiter(clock)
        stamps = []
        for _ in range(5):
            limiter.acquire()
            stamps.append(clock.now)
        self.assertEqual(stamps, [0.0, 0.5, 1.0, 1.5, 2.0])
        self.assertEqual(limiter.stats["acquired"], 5)

    def test_burst_allows_initial_spike_only(self):
        clock = FakeClock()
        limiter = fake_limiter(clock, burst=3)
        stamps = []
        for _ in range(5):
            limiter.acquire()
            stamps.append(clock.now)
        self.assertEqual(stamps, [0.0, 0.0, 0.0, 0.5, 1.0])

    def test_acquire_timeout_does_not_consume(self):
        clock = FakeClock()
        limiter = fake_limiter(clock)
        limiter.acquire()
        with self.assertRaises(TimeoutError):
            limiter.acquire(timeout=0.1)
        self.assertEqual(limiter.stats["acquired"], 1)
        limiter.acquire(timeout=1.0)
        self.assertEqual(clock.now, 0.5)

    def test_invalid_config_rejected(self):
        with self.assertRaises(ValueError):
            ah.AdaptiveRateLimiter(rate_per_sec=0)
        with self.assertRaises(ValueError):
            ah.AdaptiveRateLimiter(rate_per_sec=1, burst=0)
        with self.assertRaises(ValueError):
            ah.AdaptiveRateLimiter(rate_per_sec=1, min_rate=2)


class TestBackoff(unittest.TestCase):
    def test_429_retry_after_cooldown_and_rate_halved(self):
        clock = FakeClock()
        limiter = fake_limiter(clock)
        limiter.acquire()
        event = limiter.observe(429, {"Retry-After": "3"})
        self.assertEqual(event, "rate-limited")
        self.assertEqual(limiter.current_rate, 1.0)
        self.assertEqual(limiter.cooldown_remaining(), 3.0)
        limiter.acquire()
        self.assertGreaterEqual(clock.now, 3.0)
        self.assertEqual(limiter.stats["rate_limited"], 1)

    def test_429_without_header_uses_default_cooldown(self):
        clock = FakeClock()
        limiter = fake_limiter(clock, default_cooldown_s=7.0)
        limiter.observe(429, {})
        self.assertEqual(limiter.cooldown_remaining(), 7.0)

    def test_rate_floor_holds_under_repeated_429(self):
        clock = FakeClock()
        limiter = fake_limiter(clock, min_rate=0.25)
        for _ in range(10):
            limiter.observe(429, {"Retry-After": "1"})
        self.assertEqual(limiter.current_rate, 0.25)

    def test_retry_after_http_date(self):
        value = formatdate(NOW + 90, usegmt=True)
        self.assertAlmostEqual(ah.parse_retry_after(value, now=NOW),
                               90, delta=1)
        past = formatdate(NOW - 90, usegmt=True)
        self.assertEqual(ah.parse_retry_after(past, now=NOW), 0.0)
        self.assertEqual(ah.parse_retry_after("45"), 45.0)
        self.assertIsNone(ah.parse_retry_after("soon-ish"))
        self.assertIsNone(ah.parse_retry_after(None))

    def test_latency_slowdown_absolute_and_relative(self):
        clock = FakeClock()
        limiter = fake_limiter(clock, slow_latency_s=2.0)
        self.assertEqual(limiter.observe(200, {}, latency_s=3.5), "slow")
        self.assertAlmostEqual(limiter.current_rate, 1.4)
        # Baseline is now high; use a fresh limiter for the EWMA path.
        limiter2 = fake_limiter(FakeClock(), slow_latency_s=60.0,
                                latency_factor=3.0)
        for _ in range(5):
            limiter2.observe(200, {}, latency_s=0.1)
        self.assertEqual(limiter2.observe(200, {}, latency_s=0.5), "slow")
        self.assertLess(limiter2.current_rate, 2.0)

    def test_recovery_is_additive_and_capped(self):
        clock = FakeClock()
        limiter = fake_limiter(clock)
        limiter.observe(429, {"Retry-After": "1"})
        self.assertEqual(limiter.current_rate, 1.0)
        events = [limiter.observe(200, {}, latency_s=0.05)
                  for _ in range(20)]
        self.assertIn("recovered", events)
        self.assertEqual(limiter.current_rate, 2.0)  # capped at max

    def test_503_mild_cut_with_cooldown(self):
        clock = FakeClock()
        limiter = fake_limiter(clock)
        self.assertEqual(limiter.observe(503, {}), "server-error")
        self.assertEqual(limiter.current_rate, 1.5)
        self.assertEqual(limiter.cooldown_remaining(), 1.0)


def make_state(cookies):
    return ah._validate_state({"cookies": cookies, "origins": []},
                              "test")


def cookie(name="session", domain="app.example.test", expires=NOW + 86400,
           value="secret-value"):
    return {"name": name, "value": value, "domain": domain, "path": "/",
            "expires": expires, "httpOnly": True, "secure": True}


class TestSessionHealth(unittest.TestCase):
    def test_live_cookie_ok(self):
        report = ah.check_session_health(make_state([cookie()]), now=NOW)
        self.assertEqual(report["verdict"], "ok")

    def test_expired_cookie_detected(self):
        report = ah.check_session_health(
            make_state([cookie(expires=NOW - 3600)]), now=NOW)
        self.assertEqual(report["verdict"], "expired")
        self.assertEqual(report["cookies"]["expired"][0]["expired_s_ago"],
                         3600)

    def test_expiring_soon_warns(self):
        report = ah.check_session_health(
            make_state([cookie(expires=NOW + 600)]), now=NOW,
            warn_within_s=3600)
        self.assertEqual(report["verdict"], "warn")
        self.assertEqual(
            report["cookies"]["expiring_soon"][0]["expires_in_s"], 600)

    def test_session_cookie_only_warns_without_probe(self):
        report = ah.check_session_health(
            make_state([cookie(expires=-1)]), now=NOW)
        self.assertEqual(report["verdict"], "warn")
        self.assertEqual(len(report["cookies"]["session_only"]), 1)

    def test_no_cookies_is_expired(self):
        report = ah.check_session_health(make_state([]), now=NOW)
        self.assertEqual(report["verdict"], "expired")

    def test_probe_status_mapping(self):
        state = make_state([cookie()])
        cases = [
            ((200, {}), "ok"),
            ((401, {}), "expired"),
            ((403, {}), "expired"),
            ((302, {"Location": "/login?next=/me"}), "expired"),
            ((302, {"Location": "/dashboard"}), "unknown"),
            ((500, {}), "unknown"),
        ]
        for (status, headers), verdict in cases:
            report = ah.check_session_health(
                state, probe_url="https://app.example.test/me", now=NOW,
                fetcher=lambda u, c, t, s=status, h=headers: (s, h))
            self.assertEqual(report["verdict"], verdict, status)

    def test_probe_network_error_is_unknown_not_expired(self):
        def boom(url, cookie_header, timeout):
            raise OSError("connection refused")

        report = ah.check_session_health(
            make_state([cookie()]), probe_url="https://app.example.test/me",
            now=NOW, fetcher=boom)
        self.assertEqual(report["verdict"], "unknown")

    def test_probe_receives_cookie_and_report_never_leaks_value(self):
        seen = {}

        def fetcher(url, cookie_header, timeout):
            seen["cookie"] = cookie_header
            return 200, {}

        report = ah.check_session_health(
            make_state([cookie(value="topsecret123")]),
            probe_url="https://app.example.test/me", now=NOW,
            fetcher=fetcher)
        self.assertEqual(seen["cookie"], "session=topsecret123")
        self.assertNotIn("topsecret123", json.dumps(report))
        self.assertNotIn("topsecret123",
                         ah.format_session_report(report))


class TestSsoLoader(unittest.TestCase):
    def write_state(self, td, cookies):
        path = Path(td) / "state.json"
        path.write_text(json.dumps({"cookies": cookies, "origins": []}))
        return path

    def test_idp_and_app_cookies_split(self):
        with TemporaryDirectory() as td:
            path = self.write_state(td, [
                cookie(name="idp_session", domain="login.example.test"),
                cookie(name="okta_sid", domain=".acme.okta.com"),
                cookie(name="app_session", domain="app.example.test"),
            ])
            state = ah.load_sso_storage_state(path)
        sso = state["sso"]
        self.assertTrue(sso["looks_like_sso"])
        self.assertEqual({c["name"] for c in sso["idp_cookies"]},
                         {"idp_session", "okta_sid"})
        self.assertEqual({c["name"] for c in sso["app_cookies"]},
                         {"app_session"})
        self.assertNotIn("secret-value", json.dumps(sso))

    def test_app_domains_override_idp_guess(self):
        with TemporaryDirectory() as td:
            path = self.write_state(td, [
                cookie(name="s", domain="auth.app.example.test")])
            state = ah.load_sso_storage_state(
                path, app_domains=["app.example.test"])
        self.assertEqual(len(state["sso"]["app_cookies"]), 1)
        self.assertFalse(state["sso"]["looks_like_sso"])

    def test_cookie_header_domain_filter(self):
        state = make_state([
            cookie(name="a", domain=".example.test", value="1"),
            cookie(name="b", domain="other.test", value="2"),
        ])
        self.assertEqual(ah.cookie_header(state, "app.example.test"),
                         "a=1")
        self.assertEqual(ah.cookie_header(state), "a=1; b=2")

    def test_bad_files_fail_loud(self):
        with TemporaryDirectory() as td:
            missing = Path(td) / "nope.json"
            with self.assertRaises(ValueError):
                ah.load_storage_state(missing)
            junk = Path(td) / "junk.json"
            junk.write_text("{not json")
            with self.assertRaises(ValueError):
                ah.load_storage_state(junk)
            nocookies = Path(td) / "empty.json"
            nocookies.write_text(json.dumps({"origins": []}))
            with self.assertRaises(ValueError):
                ah.load_storage_state(nocookies)

    def test_cli_session_check_exit_codes(self):
        with TemporaryDirectory() as td:
            live = self.write_state(td, [cookie(expires=4102444800)])
            self.assertEqual(ah.main(["session-check", str(live)]), 0)
            dead = self.write_state(td, [cookie(expires=1000)])
            self.assertEqual(ah.main(["session-check", str(dead)]), 2)
            self.assertEqual(
                ah.main(["session-check", str(Path(td) / "nope.json")]), 2)
        self.assertEqual(ah.main(["self-test"]), 0)


# ------------------------------------------------------------ lab server

class RateLimitedAuthHandler(BaseHTTPRequestHandler):
    """Auth endpoint capped at 2 req/s; 429 + Retry-After above that.

    The window carries a small epsilon (0.98s) so scheduler jitter on
    a loaded box does not turn exact 2 req/s pacing into a 429. The
    exact spacing proof lives in the fake-clock unit test; this
    fixture proves the whole loop against a real socket.
    """

    limit = 2
    window_s = 0.98
    lock = threading.Lock()
    hits = []        # monotonic timestamps of accepted+rejected hits
    rejected = 0

    def log_message(self, *args):
        pass

    def do_GET(self):
        now = time.monotonic()
        with self.lock:
            type(self).hits = [t for t in type(self).hits
                               if t > now - self.window_s]
            type(self).hits.append(now)
            over = len(type(self).hits) > self.limit
            if over:
                type(self).rejected += 1
        if over:
            body = b"slow down"
            self.send_response(429)
            self.send_header("Retry-After", "1")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if "session=good" in (self.headers.get("Cookie") or ""):
            body = b'{"user": "lab"}'
            self.send_response(200)
        else:
            body = b'{"error": "unauthorized"}'
            self.send_response(401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestLabRateLimitedAuthServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0),
                                         RateLimitedAuthHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        with RateLimitedAuthHandler.lock:
            RateLimitedAuthHandler.hits = []
            RateLimitedAuthHandler.rejected = 0
        self.url = f"http://127.0.0.1:{self.port}/auth/me"

    def send(self, cookie_value="session=good"):
        def _send():
            req = urllib.request.Request(
                self.url, headers={"Cookie": cookie_value})
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return resp.status, dict(resp.headers), resp.read()
            except urllib.error.HTTPError as exc:
                return exc.code, dict(exc.headers or {}), exc.read()
        return _send

    def test_limiter_respects_two_per_second(self):
        limiter = ah.AdaptiveRateLimiter(rate_per_sec=2.0, burst=1)
        started = time.monotonic()
        statuses = []
        for _ in range(6):
            status, _, _, _ = ah.request_with_limiter(limiter, self.send())
            statuses.append(status)
        elapsed = time.monotonic() - started
        self.assertEqual(statuses, [200] * 6)
        # 6 requests at 2/s with burst 1: first is instant, the rest
        # are spaced 0.5s, so the run cannot finish under ~2.5s.
        self.assertGreaterEqual(elapsed, 2.4)
        self.assertEqual(RateLimitedAuthHandler.rejected, 0)
        self.assertEqual(limiter.stats["rate_limited"], 0)

    def test_unlimited_burst_gets_429_and_limiter_recovers(self):
        # Prove the fixture really enforces: raw burst trips it.
        raw = [self.send()()[0] for _ in range(4)]
        self.assertIn(429, raw)
        time.sleep(1.05)  # let the server window drain
        # A limiter that still trips it backs off and retries to 200.
        limiter = ah.AdaptiveRateLimiter(rate_per_sec=50.0, burst=4,
                                         max_rate=50.0,
                                         default_cooldown_s=1.0)
        statuses = []
        for _ in range(6):
            status, _, _, _ = ah.request_with_limiter(
                limiter, self.send(), max_retries=5)
            statuses.append(status)
        self.assertEqual(statuses, [200] * 6)
        self.assertGreaterEqual(limiter.stats["rate_limited"], 1)
        self.assertLess(limiter.current_rate, 50.0)

    def test_expired_session_detected_against_lab(self):
        state = make_state([cookie(domain="127.0.0.1", expires=NOW - 60,
                                   value="good")])
        report = ah.check_session_health(state, probe_url=self.url,
                                         now=NOW)
        # Cookie expiry alone already says expired; the probe agrees
        # the value is not a live session for this server either way
        # once we send a dead value.
        self.assertEqual(report["verdict"], "expired")
        dead = make_state([cookie(domain="127.0.0.1",
                                  expires=NOW + 86400, value="dead")])
        report2 = ah.check_session_health(dead, probe_url=self.url,
                                          now=NOW)
        self.assertEqual(report2["probe"]["status"], 401)
        self.assertEqual(report2["verdict"], "expired")
        live = make_state([cookie(domain="127.0.0.1",
                                  expires=NOW + 86400, value="good")])
        # Wait out the rate window from the probes above.
        time.sleep(1.05)
        report3 = ah.check_session_health(live, probe_url=self.url,
                                          now=NOW)
        self.assertEqual(report3["probe"]["status"], 200)
        self.assertEqual(report3["verdict"], "ok")


if __name__ == "__main__":
    unittest.main()
