"""Provision-module coverage tests: provision_adapters + provision_accounts.

Real behaviour against a loopback fixture server and local fakes only.
No external network, no real signup, no real mailbox: IMAP is a fake
class patched over imaplib, and every HTTP target is 127.0.0.1.
"""

import base64
import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))

import provision_accounts as pa  # noqa: E402
import provision_adapters as ad  # noqa: E402


# ------------------------------------------------------------ loopback lab

SIGNUP_FORM = """<html><body>
<form action="/search" method="get"><input name="q"></form>
<form action="/register-custom" method="post">
  <input type="hidden" name="csrf" value="tok123">
  <label for="em">Your Email Address</label>
  <input id="em" name="usr_email_addr" type="email" autocomplete="email">
  <label for="pw">Password</label>
  <input id="pw" name="pwd_field" type="password">
  <input name="display_name" type="text" value="preset">
  <textarea name="bio"></textarea>
  <select name="plan">
    <option value="free">Free</option>
    <option value="pro" selected>Pro</option>
  </select>
  <select name="region"><option>eu</option><option>us</option></select>
  <input type="checkbox" name="tos" value="yes" checked>
  <input type="checkbox" name="newsletter" value="yes">
  <input type="radio" name="kind" value="a">
  <input type="radio" name="kind" value="b" checked>
  <input type="submit" name="go" value="Join">
  <input type="file" name="avatar">
  <input type="text" value="nameless">
</form></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status, body, cookie=None, ctype="text/html"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _record(self, data):
        self.server.requests.append({
            "method": self.command, "path": self.path, "data": data,
            "cookie": self.headers.get("Cookie", ""),
            "ctype": self.headers.get("Content-Type", ""),
            "ua": self.headers.get("User-Agent", ""),
            "x_test": self.headers.get("X-Test", ""),
        })

    def do_GET(self):
        srv = self.server
        path = urllib.parse.urlsplit(self.path).path
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query))
        self._record(query)
        flags = srv.flags
        if path == "/signup-form":
            self._send(200, SIGNUP_FORM)
        elif path == "/get-form":
            self._send(200, '<form action="/search-signup" method="get">'
                            '<input name="email" type="email">'
                            '<input name="ref" value="ad1"></form>')
        elif path == "/captcha-form":
            self._send(200, '<form action="/register-custom" method="post">'
                            '<input name="email"><div class="g-recaptcha"></div>'
                            'Are you human?</form>')
        elif path == "/missing-form":
            self._send(200, '<form action="/x" method="post">'
                            '<input name="email"></form>')
        elif path == "/no-form":
            self._send(200, "<p>hello, no form here</p>")
        elif path == "/search-signup":
            self._send(200, json.dumps({"query": query}),
                       cookie="seen=1; Path=/", ctype="application/json")
        elif path == "/later-form":
            self._send(200, '<form action="/register-later" '
                            'method="post"><input name="email"></form>')
        elif path == "/plain":
            self._send(200, "<p>welcome</p>")
        elif path == "/oauth/authorize":
            mode = flags.get("oauth_mode", "consent")
            if mode == "error":
                self._send(500, "boom")
            elif mode == "session":
                self._send(200, "<p>welcome account user</p>",
                           cookie="session=oauth; Path=/")
            else:
                self._send(200, '<p>Authorize this app? Allow access?</p>'
                                '<form action="/oauth/approve" method="post">'
                                '<button>Approve</button></form>')
        elif path == "/magic/verify":
            status = flags.get("magic_open_status", 200)
            self._send(status, "<p>welcome account user</p>",
                       cookie="session=magic; Path=/" if status < 400 else None)
        elif path == "/verify-link":
            self._send(200, "<p>verified account</p>")
        elif path == "/signup":
            srv.signup_page_hits += 1
            mode = flags.get("signup_page", "plain")
            if mode == "captcha" or (mode == "threshold"
                                     and srv.signup_page_hits > 1):
                self._send(200, '<form action="/signup" method="post">'
                                '<input name="email">'
                                '<input name="captcha_token">'
                                'Complete the captcha</form>')
            elif mode == "missing":
                self._send(404, "nope")
            else:
                self._send(200, '<form action="/signup" method="post">'
                                '<input name="email" type="email">'
                                '<input name="password" type="password"></form>')
        elif path == "/me":
            mode = flags.get("me_mode", "cookie")
            if mode == "ok":
                self._send(200, '{"email": "x@example.com", "user": "x"}',
                           ctype="application/json")
            elif mode == "loginpage":
                self._send(200, "<p>please login</p>")
            elif mode == "500":
                self._send(500, "err")
            elif "session=" in self.headers.get("Cookie", ""):
                self._send(200, '{"email": "x@example.com", "account": "x"}',
                           ctype="application/json")
            else:
                self._send(401, "login required")
        elif path == "/error":
            self._send(500, "server oops")
        else:
            self._send(404, "not found")

    def do_POST(self):
        srv = self.server
        path = urllib.parse.urlsplit(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if "application/json" in self.headers.get("Content-Type", ""):
            data = json.loads(raw or b"{}")
        else:
            data = dict(urllib.parse.parse_qsl(raw.decode()))
        self._record(data)
        flags = srv.flags
        if path == "/register-custom":
            self._send(201, json.dumps({"got": data}),
                       cookie="session=abc; Path=/", ctype="application/json")
        elif path == "/register-later":
            self._send(200, "please solve the hcaptcha")
        elif path == "/magic-request":
            if "captcha@" in str(data.get("email", "")):
                self._send(200, "turnstile check required")
            else:
                self._send(200, "link sent")
        elif path == "/echo":
            self._send(200, json.dumps({"got": data}),
                       cookie="echo=1; Path=/", ctype="application/json")
        elif path == "/signup":
            if flags.get("signup_accept_empty_token") \
                    and data.get("captcha_token") != "":
                self._send(400, "captcha required")
            elif "signup_override" in flags:
                status, body = flags["signup_override"]
                self._send(status, body)
            elif data.get("email") in srv.accounts:
                self._send(409, "exists")
            else:
                srv.accounts[data.get("email")] = data.get("password")
                self._send(201, '{"ok": true, "user": "new"}',
                           cookie=f"session={data.get('email')}; Path=/",
                           ctype="application/json")
        elif path == "/login":
            if "login_override" in flags:
                status, body = flags["login_override"]
                self._send(status, body)
            elif srv.accounts.get(data.get("email")) == data.get("password") \
                    and data.get("email") in srv.accounts:
                self._send(200, '{"ok": true, "user": "back"}',
                           cookie=f"session={data.get('email')}; Path=/",
                           ctype="application/json")
            else:
                self._send(401, "bad credentials")
        elif path == "/auth/magic-link":
            if "magic_override" in flags:
                status, body = flags["magic_override"]
                self._send(status, body)
            else:
                self._send(200, "link sent")
        elif path == "/verify":
            self._send(200, '{"verified": true}', ctype="application/json")
        else:
            self._send(404, "not found")


def start_server(test):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.accounts = {}
    server.flags = {}
    server.requests = []
    server.signup_page_hits = 0
    thread = threading.Thread(
        target=lambda: server.serve_forever(poll_interval=0.05),
        daemon=True)
    thread.start()
    test.addCleanup(server.server_close)
    test.addCleanup(server.shutdown)
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def make_config(test, base, **over):
    tmp = tempfile.TemporaryDirectory()
    test.addCleanup(tmp.cleanup)
    root = Path(tmp.name)
    scope = root / "scope.txt"
    scope.write_text("127.0.0.1\n", encoding="utf-8")
    config = {
        "base_url": base,
        "scope_file": str(scope),
        "program_allows_test_accounts": True,
        "email_alias_template": "jesse+{role}@example.com",
        "state_dir": str(root / "state"),
        "inbox": {"type": "manual"},
        "rate_limit_seconds": 0.1,
        "inbox_wait_attempts": 1,
    }
    config.update(over)
    return config, root


@contextlib.contextmanager
def env_vars(**values):
    old = {k: os.environ.get(k) for k in values}
    for key, value in values.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value
    try:
        yield
    finally:
        for key, value in old.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


class FakeClient:
    """Scripted (status, body) replies for provision_accounts helpers."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []

    def request(self, method, url, payload=None, form=False, headers=None):
        self.calls.append((method, url, payload, form))
        status, body = self.replies.pop(0)
        return status, body, {}


# ------------------------------------------------------------ adapters: pure

class AdapterPureTests(unittest.TestCase):
    def test_detect_captcha(self):
        for html in ("CAPTCHA", "g-recaptcha", "h-captcha widget",
                     "cf-turnstile", "Are you human?", "hcaptcha"):
            self.assertTrue(ad.detect_captcha(html), html)
        for html in ("", None, "welcome, sign up here"):
            self.assertFalse(ad.detect_captcha(html), html)

    def test_redact_oauth_url(self):
        url = ("https://idp.example/oauth/authorize?client_id=abc"
               "&state=xyz&code=secret&code_verifier=v&nonce=n"
               "&access_token=a&id_token=i&scope=openid&empty=#frag")
        out = ad.redact_oauth_url(url)
        for leaked in ("xyz", "secret", "access_token=a", "id_token=i",
                       "nonce=n", "code_verifier=v", "#frag"):
            self.assertNotIn(leaked, out)
        self.assertIn("client_id=abc", out)
        self.assertIn("scope=openid", out)
        self.assertIn("empty=", out)
        self.assertEqual(out.count("REDACTED"), 6)
        self.assertEqual(ad.redact_oauth_url("http://127.0.0.1/plain"),
                         "http://127.0.0.1/plain")

    def test_check_scope_loopback_and_refusals(self):
        ad.check_scope("http://127.0.0.1:8080/x")
        ad.check_scope("http://localhost/x")
        ad.check_scope("http://[::1]/x")
        for bad in ("ftp://127.0.0.1/x", "not a url", "http:///path",
                    "https://example.com/x",
                    "http://user:pass@127.0.0.1/x"):
            with self.assertRaises(ValueError, msg=bad):
                ad.check_scope(bad)

    def test_check_scope_with_scope_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = Path(tmp) / "scope.txt"
            scope.write_text("example.com\n127.0.0.1\n", encoding="utf-8")
            ad.check_scope("https://example.com/signup", str(scope))
            ad.check_scope("http://127.0.0.1/x", str(scope))
            with self.assertRaises(ValueError):
                ad.check_scope("https://other.example/x", str(scope))
            with self.assertRaises(ValueError):
                ad.check_scope("https://sub.example.com/x", str(scope))

    def test_parse_forms_fields_labels_selects(self):
        forms = ad.parse_forms(SIGNUP_FORM)
        self.assertEqual(len(forms), 2)
        form = forms[1]
        self.assertEqual(form["action"], "/register-custom")
        self.assertEqual(form["method"], "post")
        by_name = {f["name"]: f for f in form["fields"]}
        self.assertEqual(by_name["usr_email_addr"]["label"],
                         "Your Email Address")
        self.assertEqual(by_name["usr_email_addr"]["autocomplete"], "email")
        self.assertEqual(by_name["csrf"]["value"], "tok123")
        self.assertEqual(by_name["bio"]["type"], "textarea")
        self.assertEqual(by_name["plan"]["value"], "pro")
        self.assertEqual([o["value"] for o in by_name["plan"]["options"]],
                         ["free", "pro"])
        # Option without value falls back to its text; first wins by default.
        self.assertEqual(by_name["region"]["value"], "eu")
        self.assertTrue(by_name["tos"]["checked"])
        self.assertFalse(by_name["newsletter"]["checked"])
        self.assertNotIn("", by_name)  # nameless input skipped
        self.assertEqual(ad.parse_forms(""), [])
        self.assertEqual(ad.parse_forms(None), [])
        self.assertEqual(ad.parse_forms("<p>none</p>"), [])

    def test_field_matches(self):
        field = {"name": "usr_email_addr", "id": "em",
                 "label": "Your Email Address"}
        self.assertTrue(ad._field_matches(field, "usr_email_addr"))
        self.assertTrue(ad._field_matches(field, "em"))
        self.assertTrue(ad._field_matches(field, "email address"))
        self.assertTrue(ad._field_matches(field, "USR_EMAIL_ADDR"))
        self.assertFalse(ad._field_matches(field, "password"))

    def test_plan_no_form_missing_and_best_form(self):
        adapter = ad.CustomFormAdapter(
            {"email": "email address", "password": "pwd_field",
             "name": "display_name"})
        self.assertEqual(adapter.plan("<p>x</p>", "http://127.0.0.1/"),
                         {"status": "no_form"})
        plan = adapter.plan(SIGNUP_FORM, "http://127.0.0.1/signup-form")
        self.assertEqual(plan["status"], "planned")
        self.assertEqual(plan["method"], "POST")
        self.assertEqual(plan["action"], "http://127.0.0.1/register-custom")
        self.assertEqual(plan["resolved"],
                         {"email": "usr_email_addr", "password": "pwd_field",
                          "name": "display_name"})
        self.assertEqual(plan["missing"], [])
        adapter2 = ad.CustomFormAdapter({"email": "email", "age": "age_field"})
        plan2 = adapter2.plan(
            '<form action="/a"><input name="email"></form>',
            "http://127.0.0.1/")
        self.assertEqual(plan2["status"], "missing_fields")
        self.assertEqual(plan2["missing"], ["age"])
        self.assertEqual(plan2["resolved"], {"email": "email"})

    def test_looks_like_consent(self):
        looks = ad.OAuthConsentStop.looks_like_consent
        self.assertTrue(looks("https://github.com/login/oauth/authorize?x=1"))
        self.assertTrue(looks("https://accounts.google.com/o/oauth2/consent"))
        self.assertTrue(looks("http://127.0.0.1/oauth/authorize"))
        self.assertTrue(looks("http://127.0.0.1/auth/authorize"))
        self.assertTrue(looks("http://127.0.0.1/start?client_id=abc",
                              "<p>Allow access to your account?</p>"))
        self.assertTrue(looks("http://127.0.0.1/start",
                              '<form action="/approve" method="post">'))
        self.assertFalse(looks("http://127.0.0.1/start?client_id=abc",
                               "<p>hello</p>"))
        self.assertFalse(looks("https://github.com/settings/profile"))
        self.assertFalse(looks("http://127.0.0.1/plain", "<p>welcome</p>"))

    def test_parse_message_plain_dedupes(self):
        raw = ("Subject: Verify\nFrom: a@example.com\nTo: b@example.com\n\n"
               "code 123456 again 123456, other 654321\n"
               "open http://127.0.0.1/verify?t=1. and "
               "http://127.0.0.1/verify?t=1\n")
        msg = ad.parse_message(raw)
        self.assertEqual(msg["subject"], "Verify")
        self.assertEqual(msg["from"], "a@example.com")
        self.assertEqual(msg["to"], "b@example.com")
        self.assertEqual(msg["codes"], ["123456", "654321"])
        self.assertEqual(msg["links"], ["http://127.0.0.1/verify?t=1"])

    def test_parse_message_multipart_qp_and_html(self):
        raw = (
            b"Subject: Sign in\r\nFrom: app@example.com\r\n"
            b"MIME-Version: 1.0\r\n"
            b'Content-Type: multipart/alternative; boundary="BB"\r\n\r\n'
            b"--BB\r\nContent-Type: text/plain; charset=utf-8\r\n"
            b"Content-Transfer-Encoding: quoted-printable\r\n\r\n"
            b"Your code is 424242. Link: http://127.0.0.1/magic?token=3Dabc\r\n"
            b"--BB\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
            b'<a href="http://127.0.0.1/magic?token=abc">Sign in</a> 999999\r\n'
            b"--BB\r\nContent-Type: application/octet-stream\r\n\r\n"
            b"\x00\x01binary\r\n--BB--\r\n")
        msg = ad.parse_message(raw)
        self.assertEqual(msg["subject"], "Sign in")
        self.assertIn("424242", msg["text"])
        self.assertEqual(msg["codes"], ["424242"])  # HTML code not counted
        self.assertIn("http://127.0.0.1/magic?token=abc", msg["links"])

    def test_parse_message_html_only_and_bad_charset(self):
        html_raw = (b"Subject: hi\r\nContent-Type: text/html\r\n\r\n"
                    b'<a href="http://127.0.0.1/verify">go</a>')
        msg = ad.parse_message(html_raw)
        self.assertEqual(msg["text"], "")
        self.assertEqual(msg["links"], ["http://127.0.0.1/verify"])
        bad = (b"Subject: hi\r\n"
               b"Content-Type: text/plain; charset=x-unknown-zz\r\n\r\n"
               b"hello 123456 http://127.0.0.1/x.\r\n")
        msg = ad.parse_message(bad)
        self.assertIn("hello", msg["text"])
        self.assertEqual(msg["codes"], ["123456"])
        self.assertEqual(msg["links"], ["http://127.0.0.1/x"])

    def test_magic_extract_link(self):
        extract = ad.MagicLinkAdapter.extract_link
        msg = {"links": ["https://evil.example/magic?token=x",
                         "http://127.0.0.1/about",
                         "http://127.0.0.1/magic/verify?token=y"]}
        self.assertEqual(extract(msg, "http://127.0.0.1/auth"),
                         "http://127.0.0.1/magic/verify?token=y")
        self.assertEqual(extract(msg, "http://127.0.0.1/auth", "/about"),
                         "http://127.0.0.1/about")
        self.assertIsNone(extract(msg, "http://127.0.0.1/auth", "/nope"))
        self.assertIsNone(extract({"links": []}, "http://127.0.0.1/"))
        self.assertIsNone(extract({}, "http://127.0.0.1/"))
        footer_only = {"links": ["http://127.0.0.1/unsubscribe"]}
        self.assertEqual(extract(footer_only, "http://127.0.0.1/"),
                         "http://127.0.0.1/unsubscribe")


# ------------------------------------------------------- adapters: loopback

class AdapterLoopbackTests(unittest.TestCase):
    def setUp(self):
        self.server, self.base = start_server(self)

    def test_session_request_cookies_and_error(self):
        session = ad.Session()
        out = session.request(self.base + "/echo",
                              data={"a": "1"}, headers={"X-Test": "yes"})
        self.assertEqual(out["status"], 200)
        self.assertEqual(json.loads(out["body"])["got"], {"a": "1"})
        self.assertEqual(session.cookie_names(), ["echo"])
        req = self.server.requests[-1]
        self.assertEqual(req["x_test"], "yes")
        self.assertIn("application/x-www-form-urlencoded", req["ctype"])
        err = session.request(self.base + "/error")
        self.assertEqual(err["status"], 500)
        self.assertIn("oops", err["body"])
        with self.assertRaises(ValueError):
            session.request("https://example.com/x")

    def test_custom_form_submit_post(self):
        adapter = ad.CustomFormAdapter(
            {"email": "email address", "password": "pwd_field"})
        out = adapter.submit(self.base + "/signup-form",
                             {"email": "a@example.com", "password": "pw123"})
        self.assertEqual(out["status"], "submitted")
        self.assertEqual(out["http_status"], 201)
        self.assertEqual(out["cookie_names"], ["session"])
        got = json.loads(out["body_snippet"])["got"]
        self.assertEqual(got["usr_email_addr"], "a@example.com")
        self.assertEqual(got["pwd_field"], "pw123")
        self.assertEqual(got["csrf"], "tok123")       # hidden rides along
        self.assertEqual(got["plan"], "pro")           # selected option
        self.assertEqual(got["region"], "eu")          # default option
        self.assertEqual(got["tos"], "yes")            # checked checkbox
        self.assertNotIn("newsletter", got)            # unchecked dropped
        self.assertEqual(got["kind"], "b")             # checked radio
        self.assertNotIn("go", got)                    # submit excluded
        self.assertNotIn("avatar", got)                # file excluded
        self.assertEqual(got["display_name"], "preset")

    def test_custom_form_submit_get_and_profile_gap(self):
        adapter = ad.CustomFormAdapter({"email": "email", "ref": "ref"})
        out = adapter.submit(self.base + "/get-form",
                             {"email": "b@example.com"})
        self.assertEqual(out["status"], "submitted")
        got = json.loads(out["body_snippet"])["query"]
        self.assertEqual(got, {"email": "b@example.com", "ref": "ad1"})
        self.assertEqual(out["cookie_names"], ["seen"])

    def test_custom_form_captcha_and_unplannable(self):
        adapter = ad.CustomFormAdapter({"email": "email"})
        out = adapter.submit(self.base + "/captcha-form",
                             {"email": "a@example.com"})
        self.assertEqual(out["status"], "manual_captcha")
        posted = [r for r in self.server.requests if r["method"] == "POST"]
        self.assertEqual(posted, [])  # nothing submitted past a CAPTCHA
        out = adapter.submit(self.base + "/no-form", {"email": "a@example.com"})
        self.assertEqual(out, {"status": "no_form"})
        adapter2 = ad.CustomFormAdapter({"email": "email", "age": "age"})
        out = adapter2.submit(self.base + "/missing-form",
                              {"email": "a@example.com", "age": "3"})
        self.assertEqual(out["status"], "missing_fields")
        self.assertEqual(out["missing"], ["age"])
        self.assertNotIn("form", out)

    def test_custom_form_captcha_after_submit(self):
        adapter = ad.CustomFormAdapter({"email": "email"})
        out = adapter.submit(self.base + "/later-form",
                             {"email": "a@example.com"})
        self.assertEqual(out["status"], "manual_captcha")
        self.assertEqual(out["http_status"], 200)

    def test_oauth_consent_stop(self):
        stop = ad.OAuthConsentStop()
        url = self.base + "/oauth/authorize?client_id=abc&state=secretstate"
        out = stop.start(url)
        self.assertEqual(out["status"], "manual_consent")
        self.assertNotIn("secretstate", out["authorize_url"])
        self.assertIn("client_id=abc", out["authorize_url"])
        self.assertEqual(out["http_status"], 200)
        # The approve form was never submitted.
        self.assertEqual([r for r in self.server.requests
                          if r["method"] == "POST"], [])

    def test_oauth_manual_review_and_scope(self):
        stop = ad.OAuthConsentStop()
        out = stop.start(self.base + "/plain?code=leakme")
        self.assertEqual(out["status"], "manual_review")
        self.assertNotIn("leakme", out["authorize_url"])
        with self.assertRaises(ValueError):
            stop.start("https://github.com/login/oauth/authorize")

    def test_magic_link_request_open_complete(self):
        adapter = ad.MagicLinkAdapter(self.base + "/magic-request",
                                      extra_fields={"next": "/home"})
        out = adapter.request_link("a@example.com")
        self.assertEqual(out, {"status": "requested", "http_status": 200})
        self.assertEqual(self.server.requests[-1]["data"],
                         {"email": "a@example.com", "next": "/home"})
        out = adapter.request_link("captcha@example.com")
        self.assertEqual(out["status"], "manual_captcha")

        link = self.base + "/magic/verify?token=abc&state=hidden"
        msg = {"links": ["https://evil.example/magic", link]}
        out = adapter.complete("a@example.com", msg)
        self.assertEqual(out["status"], "opened")
        self.assertEqual(out["cookie_names"], ["session"])
        self.assertNotIn("hidden", out["final_url"])
        self.assertEqual(out["requested"]["status"], "requested")

        called = []
        out = adapter.complete(
            "a@example.com",
            lambda: called.append(1) or {"links": [link]})
        self.assertEqual(out["status"], "opened")
        self.assertEqual(called, [1])  # callable runs after the request

        out = adapter.complete("a@example.com", {"links": []})
        self.assertEqual(out["status"], "no_link")
        out = adapter.complete("captcha@example.com", {"links": [link]})
        self.assertEqual(out["status"], "manual_captcha")
        with self.assertRaises(ValueError):
            adapter.open_link("https://example.com/magic?token=x")

    def test_demo(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            ad._demo()
        self.assertIn("CustomFormAdapter", buf.getvalue())


class FakeIMAP:
    instances = []
    search_status = "OK"
    search_data = [b"1 2 3"]
    fetch_status = "OK"
    login_error = None
    logout_error = False

    def __init__(self, host, port, timeout=None):
        self.host, self.port, self.timeout = host, port, timeout
        self.fetched = []
        FakeIMAP.instances.append(self)

    def login(self, username, password):
        self.username = username
        if FakeIMAP.login_error:
            raise FakeIMAP.login_error
        return "OK", [b"logged in"]

    def select(self, mailbox, readonly=False):
        self.mailbox = mailbox
        return "OK", [b"3"]

    def search(self, charset, *criteria):
        self.criteria = criteria
        return FakeIMAP.search_status, FakeIMAP.search_data

    def fetch(self, msg_id, spec):
        self.fetched.append(msg_id)
        raw = (b"Subject: code for " + msg_id + b"\r\n\r\n"
               b"your code 123456 http://127.0.0.1/magic\r\n")
        return FakeIMAP.fetch_status, [(b"1 (RFC822", raw), b")"]

    def logout(self):
        if FakeIMAP.logout_error:
            raise OSError("gone")
        return "BYE", [b"bye"]


class AdapterImapTests(unittest.TestCase):
    def setUp(self):
        FakeIMAP.instances = []
        FakeIMAP.search_status = "OK"
        FakeIMAP.search_data = [b"1 2 3"]
        FakeIMAP.fetch_status = "OK"
        FakeIMAP.login_error = None
        FakeIMAP.logout_error = False

    def test_fetch_imap_messages_limit_and_parse(self):
        with env_vars(TEST_IMAP_PW="pw"), \
                mock.patch.object(ad.imaplib, "IMAP4_SSL", FakeIMAP):
            msgs = ad.fetch_imap_messages(
                "127.0.0.1", 993, "user", "TEST_IMAP_PW", limit=2)
        self.assertEqual(len(msgs), 2)  # newest two of three
        self.assertEqual(msgs[0]["subject"], "code for 2")
        self.assertEqual(msgs[0]["codes"], ["123456"])
        client = FakeIMAP.instances[-1]
        self.assertEqual(client.fetched, [b"2", b"3"])
        self.assertEqual(client.mailbox, "INBOX")

    def test_fetch_imap_plain_search_fail_fetch_fail(self):
        with env_vars(TEST_IMAP_PW="pw"), \
                mock.patch.object(ad.imaplib, "IMAP4", FakeIMAP):
            FakeIMAP.search_status = "NO"
            self.assertEqual(ad.fetch_imap_messages(
                "127.0.0.1", 143, "u", "TEST_IMAP_PW", use_ssl=False), [])
            FakeIMAP.search_status = "OK"
            FakeIMAP.fetch_status = "NO"
            FakeIMAP.logout_error = True  # swallowed in finally
            self.assertEqual(ad.fetch_imap_messages(
                "127.0.0.1", 143, "u", "TEST_IMAP_PW", use_ssl=False), [])

    def test_fetch_imap_missing_env(self):
        with env_vars(TEST_IMAP_PW=None):
            with self.assertRaises(ValueError):
                ad.fetch_imap_messages("127.0.0.1", 993, "u", "TEST_IMAP_PW")


# -------------------------------------------------------- accounts: pure

class AccountPureTests(unittest.TestCase):
    def test_strong_password_shape(self):
        for length in (12, 28, 40):
            pw = pa.strong_password(length)
            self.assertEqual(len(pw), length)
            self.assertTrue(any(c.islower() for c in pw))
            self.assertTrue(any(c.isupper() for c in pw))
            self.assertTrue(any(c.isdigit() for c in pw))
            self.assertTrue(any(c in "!@#$%^&*()-_=+" for c in pw))
        self.assertNotEqual(pa.strong_password(), pa.strong_password())

    def test_atomic_write_and_write_json_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sub" / "secret.txt"
            pa.atomic_write(path, "hello")
            self.assertEqual(path.read_text(), "hello")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertFalse(Path(str(path) + ".tmp").exists())
            pa.atomic_write(path, "again", mode=0o640)
            self.assertEqual(path.read_text(), "again")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)
            jpath = Path(tmp) / "data.json"
            pa.write_json(jpath, {"b": 1, "a": 2})
            self.assertEqual(json.loads(jpath.read_text()), {"a": 2, "b": 1})
            self.assertTrue(jpath.read_text().endswith("\n"))

    def test_find_blockers(self):
        self.assertEqual(pa.find_blockers(""), [])
        self.assertEqual(pa.find_blockers(None), [])
        self.assertEqual(pa.find_blockers("welcome back"), [])
        self.assertEqual(
            pa.find_blockers("Complete the CAPTCHA, enter your phone "
                             "number, passport for KYC, card number; "
                             "automated accounts prohibited"),
            ["captcha", "phone", "kyc", "payment", "terms"])
        self.assertEqual(pa.find_blockers("hcaptcha turnstile"),
                         ["captcha"])
        self.assertEqual(pa.find_blockers("bots are prohibited"), ["terms"])

    def test_detect_signup_html_scoring(self):
        html = (
            '<form action="/login" method="post">'
            '<input name="email" type="email"></form>'
            '<form action="/register" method="post">'
            '<input name="username"><input name="email" type="email">'
            '<input name="password" type="password"></form>'
            '<form action="/join" method="post">'
            '<input name="email"><input name="password" type="password">'
            '</form>')
        found = pa.detect_signup(html, base_url="http://127.0.0.1:9")
        self.assertEqual(len(found), 2)  # login form scores too low
        self.assertEqual(found[0]["url"], "http://127.0.0.1:9/register")
        self.assertGreater(found[0]["score"], found[1]["score"])
        self.assertEqual(found[0]["method"], "POST")
        self.assertEqual(found[0]["blockers"], [])
        captcha_html = html.replace("</form>", "captcha</form>", 1)
        self.assertIn("captcha",
                      pa.detect_signup(captcha_html,
                                       base_url="http://127.0.0.1")[0]
                      ["blockers"])
        self.assertEqual(pa.detect_signup(""), [])
        self.assertEqual(pa.detect_signup(), [])

    def test_detect_signup_openapi(self):
        schema = {"properties": {"email": {}, "password": {},
                                 "display_name": {}}}
        signup_op = {"requestBody": {"content": {
            "application/json": {"schema": schema}}}}
        spec = {"paths": {
            "/api/signup": {"post": signup_op},
            "/api/login": {"post": {"summary": "log in"}},
            "/api/register": {"get": {"summary": "register page"},
                              "put": "not-a-dict"},
            "/broken": "not-a-dict",
            "/api/create-account": {"put": {}},
        }}
        found = pa.detect_signup(openapi=spec, base_url="http://127.0.0.1:9")
        urls = {c["url"] for c in found}
        self.assertEqual(urls, {"http://127.0.0.1:9/api/signup",
                                "http://127.0.0.1:9/api/create-account"})
        signup = next(c for c in found if c["url"].endswith("/signup"))
        types = {f["name"]: f["type"] for f in signup["fields"]}
        self.assertEqual(types["password"], "password")
        self.assertEqual(types["email"], "text")
        self.assertTrue(all(c["source"] == "openapi" for c in found))
        self.assertEqual(pa.detect_signup(openapi="nope"), [])
        self.assertEqual(pa.detect_signup(openapi={}), [])

    def test_detect_auth_modes(self):
        self.assertEqual(pa.detect_auth_modes(""), [])
        html = (
            '<form action="/signup" method="post">'
            '<input name="email" type="email">'
            '<input name="password" type="password"></form>'
            '<form action="/auth/magic-link" method="post">'
            '<input name="email" type="email"></form>'
            '<form action="/subscribe" method="post">'
            '<input name="email" type="email"></form>'
            '<a href="/auth/github">GitHub</a>'
            '<a href="/auth/github">GitHub again</a>'
            '<a href="https://accounts.google.com/o/oauth2/auth">Google</a>'
            '<a href="/about">About</a>')
        modes = pa.detect_auth_modes(html, base_url="http://127.0.0.1:9")
        self.assertEqual([m["mode"] for m in modes],
                         ["password", "magic_link", "oauth", "oauth"])
        self.assertEqual(modes[0]["url"], "http://127.0.0.1:9/signup")
        self.assertEqual(modes[2]["url"], "http://127.0.0.1:9/auth/github")
        # Magic-link wording in page text, plain action.
        html2 = ('<p>Email me a link to sign in</p>'
                 '<form action="/request" method="post">'
                 '<input name="email"></form>')
        self.assertEqual(pa.detect_auth_modes(html2)[0]["mode"], "magic_link")
        # Email-only form with no hints is not an auth mode.
        html3 = '<form action="/newsletter"><input name="email"></form>'
        self.assertEqual(pa.detect_auth_modes(html3), [])

    def valid_config(self, tmp, **over):
        config = {
            "base_url": "http://127.0.0.1:9",
            "program_allows_test_accounts": True,
            "email_alias_template": "jesse+{role}@example.com",
            "state_dir": str(Path(tmp) / "state"),
        }
        config.update(over)
        return config

    def test_validate_config_accepts_shapes(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = pa.validate_config(self.valid_config(tmp))
            self.assertTrue(config["_state_dir"].endswith("state"))
            pa.validate_config(self.valid_config(
                tmp, email_alias_template="",
                email_aliases={"attacker": "a@example.com",
                               "victim": "v@example.com"}))
            pa.validate_config(self.valid_config(
                tmp, inbox={"type": "imap", "host": "127.0.0.1",
                            "username": "u", "password_env": "MY_PW"}))
            pa.validate_config(self.valid_config(
                tmp, inbox={"type": "local_dir", "path": tmp}))
            pa.validate_config(self.valid_config(
                tmp, auth_mode="oauth",
                oauth={"authorize_url": "https://idp.example/authorize"}))
            pa.validate_config(self.valid_config(
                tmp, auth_mode="oauth",
                oauth={"authorize_url": "/oauth/authorize"}))
            pa.validate_config(self.valid_config(
                tmp, auth_mode="magic_link", max_accounts=2,
                captcha={"max_attempts_per_role": 12}))

    def test_validate_config_refusals(self):
        cases = [
            ({"base_url": ""}, "base_url is required"),
            ({"program_allows_test_accounts": False},
             "program_allows_test_accounts must be true"),
            ({"max_accounts": 3}, "max_accounts is capped at 2"),
            ({"email_alias_template": "jesse@example.com"},
             "controlled email alias required for attacker"),
            ({"email_alias_template": "jesse+{role}@mailinator.com"},
             "disposable email domain refused"),
            ({"captcha": "yes"}, "captcha config must be an object"),
            ({"captcha": {"max_attempts_per_role": 13}},
             "capped at 12"),
            ({"captcha": {"solved_token": "abc"}},
             "environment variable, not config"),
            ({"auth_mode": "sso"}, "auth_mode must be one of"),
            ({"inbox": "imap"}, "inbox config must be an object"),
            ({"inbox": {"type": "pop3"}}, "inbox type must be"),
            ({"inbox": {"type": "manual", "password": "x"}},
             "password_env"),
            ({"inbox": {"type": "imap", "username": "u"}},
             "imap inbox host is required"),
            ({"inbox": {"type": "imap", "host": "h"}},
             "imap inbox username is required"),
            ({"inbox": {"type": "imap", "host": "h", "username": "u",
                        "password_env": "9BAD"}},
             "must name an environment variable"),
            ({"inbox": {"type": "local_dir"}},
             "local_dir inbox path is required"),
            ({"oauth": "google"}, "oauth config must be an object"),
            ({"oauth": {"client_secret": "x"}},
             "must never be stored in config"),
            ({"oauth": {"provider_password": "x"}},
             "must never be stored in config"),
            ({"auth_mode": "oauth"}, "oauth authorize_url is required"),
            ({"auth_mode": "oauth", "base_url": "https://example.com",
              "oauth": {"authorize_url": "http://example.com/auth"}},
             "must be https"),
            ({"state_dir": "/tmp/bug-bounty-skills-reset/state"},
             "state_dir must stay outside the repo"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for over, needle in cases:
                with self.assertRaises(pa.ProvisionError, msg=str(over)) as ctx:
                    pa.validate_config(self.valid_config(tmp, **over))
                self.assertIn(needle, str(ctx.exception), str(over))

    def test_role_email_endpoint_payload(self):
        config = {"base_url": "http://127.0.0.1:9/app/",
                  "email_alias_template": "j+{role}@example.com"}
        self.assertEqual(pa.role_email(config, "attacker"),
                         "j+attacker@example.com")
        config["email_aliases"] = {"victim": "v@example.com"}
        self.assertEqual(pa.role_email(config, "victim"), "v@example.com")
        self.assertEqual(pa.endpoint(config, "signup", "/signup"),
                         "http://127.0.0.1:9/app/signup")
        config["endpoints"] = {"signup": "api/register"}
        self.assertEqual(pa.endpoint(config, "signup", "/signup"),
                         "http://127.0.0.1:9/app/api/register")
        self.assertEqual(
            pa.payload_for({}, "attacker", "a@example.com", "pw"),
            {"email": "a@example.com", "password": "pw"})
        custom = {"fields": {"email": "mail", "password": "secret",
                             "name": "full_name", "username": "handle"},
                  "signup_fields": ["mail", "secret", "full_name",
                                    "handle", "missing"]}
        self.assertEqual(
            pa.payload_for(custom, "victim", "v@example.com", "pw"),
            {"mail": "v@example.com", "secret": "pw",
             "full_name": "GG Victim Test", "handle": "gg_victim_test"})

    def test_extract_verification_and_magic_link(self):
        text = ("old http://127.0.0.1/verify?token=old\n"
                "new http://127.0.0.1/confirm?token=new).\n")
        self.assertEqual(pa.extract_verification(text),
                         {"url": "http://127.0.0.1/confirm?token=new"})
        self.assertEqual(pa.extract_verification("code: abc12345"),
                         {"token": "abc12345"})
        self.assertEqual(
            pa.extract_verification("token first111 then code: second222"),
            {"token": "second222"})
        self.assertEqual(pa.extract_verification("nothing here"), {})
        self.assertEqual(pa.extract_verification(""), {})
        self.assertEqual(pa.extract_verification(None), {})

        text = ("http://127.0.0.1/unsubscribe\n"
                "http://127.0.0.1/verify?token=v\n"
                "http://127.0.0.1/magic?token=m\n")
        self.assertEqual(pa.extract_magic_link(text),
                         "http://127.0.0.1/magic?token=m")
        self.assertEqual(
            pa.extract_magic_link("http://127.0.0.1/login?next=/x\n"
                                  "http://127.0.0.1/about"),
            "http://127.0.0.1/login?next=/x")
        self.assertEqual(pa.extract_magic_link("http://127.0.0.1/only"),
                         "http://127.0.0.1/only")
        self.assertEqual(pa.extract_magic_link("no links"), "")
        self.assertEqual(pa.extract_magic_link(None), "")

    def test_local_inbox_and_message_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "b.txt").write_text("To: A@Example.com\nsecond")
            (root / "a.txt").write_text("to a@example.com first")
            (root / "c.txt").write_text("to someone@else.example")
            (root / "subdir").mkdir()
            out = pa.read_local_inbox(tmp, "a@example.com")
            self.assertLess(out.index("first"), out.index("second"))
            self.assertNotIn("someone", out)
            config = {"base_url": "http://127.0.0.1",
                      "inbox": {"type": "local_dir", "path": tmp}}
            (root / "d.txt").write_text(
                "a@example.com http://127.0.0.1/verify?token=t1")
            self.assertEqual(
                pa.verification_from_inbox(config, "a@example.com"),
                {"url": "http://127.0.0.1/verify?token=t1"})
            self.assertEqual(pa.inbox_text({"inbox": {"type": "manual"}},
                                           "a@example.com"), "")
            self.assertEqual(pa.inbox_text({}, "a@example.com"), "")
            with mock.patch.object(pa, "read_imap_inbox",
                                   return_value="mail!") as reader:
                config2 = {"inbox": {"type": "imap", "host": "h"}}
                self.assertEqual(pa.inbox_text(config2, "a@example.com"),
                                 "mail!")
                reader.assert_called_once()

        plain = b"Subject: hi\r\nTo: a@example.com\r\n\r\nbody text\r\n"
        out = pa._message_text(plain)
        self.assertIn("Subject: hi", out)
        self.assertIn("body text", out)
        encoded = base64.b64encode(b"magic http://127.0.0.1/m")
        multipart = (
            b"Subject: m\r\nMIME-Version: 1.0\r\n"
            b'Content-Type: multipart/alternative; boundary="B"\r\n\r\n'
            b"--B\r\nContent-Type: text/plain\r\n"
            b"Content-Transfer-Encoding: base64\r\n\r\n" + encoded +
            b"\r\n--B\r\nContent-Type: text/html\r\n\r\n"
            b"<p>html part</p>\r\n--B--\r\n")
        out = pa._message_text(multipart)
        self.assertIn("magic http://127.0.0.1/m", out)
        self.assertIn("html part", out)
        attachment_only = (
            b"Subject: a\r\nContent-Type: application/octet-stream\r\n\r\n"
            b"rawpayload")
        self.assertIn("rawpayload", pa._message_text(attachment_only))
        self.assertIn("body", pa._message_text("Subject: s\n\nbody"))

    def test_scope_guards(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = Path(tmp) / "scope.txt"
            scope.write_text("127.0.0.1\n", encoding="utf-8")
            config = {"base_url": "http://127.0.0.1:9",
                      "scope_file": str(scope)}
            pa.check_scope(config)
            pa.check_scope_url(config, "http://127.0.0.1:9/signup")
            with self.assertRaises(pa.ProvisionError):
                pa.check_scope_url(config, "https://example.com/signup")
            with self.assertRaises(pa.ProvisionError) as ctx:
                pa.check_scope_url({"base_url": "http://127.0.0.1"},
                                   "http://127.0.0.1/")
            self.assertIn("scope_file is required", str(ctx.exception))
            self.assertTrue(pa._same_host("http://127.0.0.1:9/a",
                                          "http://127.0.0.1:9/b"))
            self.assertFalse(pa._same_host("http://127.0.0.1:9/a",
                                           "http://127.0.0.1:10/a"))

    def test_captcha_settings_and_probes_allowed(self):
        settings = pa.captcha_settings({})
        self.assertEqual(settings, {"enabled": True,
                                    "max_attempts_per_role": 8,
                                    "solved_token_env": "GG_CAPTCHA_TOKEN",
                                    "solved_token_context": "signup"})
        settings = pa.captcha_settings(
            {"captcha": {"enabled": False, "field": "cap"}})
        self.assertFalse(settings["enabled"])
        self.assertEqual(settings["field"], "cap")
        self.assertTrue(pa.captcha_probes_allowed(
            {"program_allows_security_testing": True}))
        self.assertFalse(pa.captcha_probes_allowed({}))
        self.assertFalse(pa.captcha_probes_allowed(
            {"program_allows_security_testing": True,
             "captcha": {"enabled": False}}))
        state = {"attempts": [], "patterns": []}
        pa._captcha_attempt(state, "attacker", "omit_field",
                            "http://127.0.0.1/signup?x=1", 400, False)
        self.assertEqual(state["attempts"][0]["endpoint"], "/signup")
        pa._captcha_finding(state, "empty_value")
        pa._captcha_finding(state, "empty_value")
        self.assertEqual(state["patterns"], ["empty_value"])


class CaptchaProbeFakeTests(unittest.TestCase):
    """signup_with_captcha_probes against scripted replies (no network)."""

    def config(self, **over):
        config = {"base_url": "http://127.0.0.1:9",
                  "program_allows_test_accounts": True,
                  "program_allows_security_testing": True,
                  "email_alias_template": "j+{role}@example.com"}
        config.update(over)
        return config

    def state(self, present=True, field="captcha_token"):
        return {"present_initial": present, "field": field, "attempts": [],
                "patterns": [], "solved_token_roles": []}

    def run_probes(self, replies, config=None, state=None, role="attacker"):
        client = FakeClient(replies)
        state = state if state is not None else self.state()
        result = pa.signup_with_captcha_probes(
            client, config or self.config(), role,
            "a@example.com", "pw", state, 0)
        return result, client, state

    def test_omit_accepted_paths(self):
        (status, body, win), _, state = self.run_probes(
            [(201, "ok")], state=self.state(present=False))
        self.assertEqual((status, win), (201, None))
        (status, body, win), _, state = self.run_probes([(201, "ok")])
        self.assertEqual(win["pattern"], "omit_field_client_side_only")
        self.assertEqual(state["patterns"], ["omit_field_client_side_only"])
        # Probes not allowed: accepted omit is just a normal signup.
        (status, body, win), _, _ = self.run_probes(
            [(201, "ok")],
            config=self.config(program_allows_security_testing=False))
        self.assertIsNone(win)
        (status, body, win), _, _ = self.run_probes([(409, "exists")])
        self.assertEqual((status, win), (409, None))

    def test_barrier_and_no_probe_paths(self):
        with self.assertRaises(pa.ProvisionError) as ctx:
            self.run_probes([(400, "phone number required")])
        self.assertIn("phone", str(ctx.exception))
        with self.assertRaises(pa.ProvisionError) as ctx:
            self.run_probes(
                [(400, "captcha required")],
                config=self.config(program_allows_security_testing=False))
        self.assertIn("captcha", str(ctx.exception))
        # Plain failure, no CAPTCHA anywhere: caller sees the status.
        (status, body, win), _, _ = self.run_probes(
            [(500, "boom")],
            config=self.config(program_allows_security_testing=False),
            state=self.state(present=False))
        self.assertEqual((status, win), (500, None))
        (status, body, win), _, _ = self.run_probes(
            [(500, "boom")], state=self.state(present=False))
        self.assertEqual((status, win), (500, None))
        # CAPTCHA advertised but probes not allowed and body is plain.
        with self.assertRaises(pa.ProvisionError):
            self.run_probes(
                [(400, "bad request")],
                config=self.config(program_allows_security_testing=False))

    def test_variant_wins(self):
        patterns = ["empty_value", "null_value", "zero_value",
                    "null_string", "undefined_string"]
        values = ["", None, 0, "null", "undefined"]
        for i, (pattern, value) in enumerate(zip(patterns, values, strict=True)):
            replies = [(400, "captcha")] * (i + 1) + [(201, "ok")]
            (status, body, win), client, state = self.run_probes(replies)
            self.assertEqual(win["pattern"], pattern)
            self.assertEqual(win["field"], "captcha_token")
            self.assertEqual(win["value"], value)
            self.assertEqual(state["patterns"], [pattern])
            self.assertEqual(client.calls[-1][2]["captcha_token"], value)
            self.assertEqual(len(state["attempts"]), i + 2)

    def test_variant_hits_other_barrier(self):
        with self.assertRaises(pa.ProvisionError) as ctx:
            self.run_probes([(400, "captcha"), (400, "card number please")])
        self.assertIn("payment", str(ctx.exception))

    def test_alternate_endpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = Path(tmp) / "scope.txt"
            scope.write_text("127.0.0.1\n", encoding="utf-8")
            config = self.config(
                scope_file=str(scope),
                endpoints={"alternate_signup": "/api/register"})
            replies = [(400, "captcha")] * 6 + [(201, "ok")]
            (status, body, win), client, state = self.run_probes(
                replies, config=config)
            self.assertEqual(win["pattern"],
                             "alternate_endpoint_no_captcha")
            self.assertTrue(client.calls[-1][1].endswith("/api/register"))
            self.assertNotIn("captcha_token", client.calls[-1][2])

    def test_solved_token_paths(self):
        replies = [(400, "captcha")] * 6 + [(201, "ok")]
        with env_vars(GG_CAPTCHA_TOKEN="tok-value"):
            (status, body, win), _, state = self.run_probes(list(replies))
        self.assertEqual(win["pattern"], "solved_token")
        self.assertEqual(state["solved_token_roles"], ["attacker"])
        self.assertEqual(state["patterns"], [])  # first use is not a flaw

        config = self.config(captcha={"solved_token_context":
                                      "other_endpoint"})
        with env_vars(GG_CAPTCHA_TOKEN="tok-value"):
            (status, body, win), _, state = self.run_probes(
                list(replies), config=config)
        self.assertEqual(win["pattern"], "cross_endpoint_token")
        self.assertEqual(state["patterns"],
                         ["cross_endpoint_token_binding"])

        state = self.state()
        state["solved_token_roles"] = ["attacker"]
        with env_vars(GG_CAPTCHA_TOKEN="tok-value"):
            (status, body, win), _, state = self.run_probes(
                list(replies), state=state, role="victim")
        self.assertEqual(state["patterns"], ["token_replay"])

    def test_attempt_cap_and_exhaustion(self):
        config = self.config(captcha={"max_attempts_per_role": 2})
        with env_vars(GG_CAPTCHA_TOKEN="tok"):
            with self.assertRaises(pa.ProvisionError) as ctx:
                self.run_probes([(400, "captcha")] * 5, config=config)
        self.assertIn("captcha", str(ctx.exception))
        # All variants fail, no alternate, no token: barrier error.
        with env_vars(GG_CAPTCHA_TOKEN=None):
            with self.assertRaises(pa.ProvisionError):
                self.run_probes([(400, "captcha")] * 6)

    def test_form_signup_payload(self):
        config = self.config(signup_form=True)
        (status, body, win), client, _ = self.run_probes(
            [(201, "ok")], config=config, state=self.state(present=False))
        self.assertTrue(client.calls[0][3])  # form=True passed through


class AccountImapTests(unittest.TestCase):
    def setUp(self):
        FakeIMAP.instances = []
        FakeIMAP.search_status = "OK"
        FakeIMAP.search_data = [b"1 2"]
        FakeIMAP.fetch_status = "OK"
        FakeIMAP.login_error = None
        FakeIMAP.logout_error = False

    def inbox(self, **over):
        inbox = {"type": "imap", "host": "127.0.0.1", "username": "u",
                 "password_env": "TEST_IMAP_PW"}
        inbox.update(over)
        return inbox

    def test_read_imap_inbox(self):
        with env_vars(TEST_IMAP_PW="pw"), \
                mock.patch.object(pa.imaplib, "IMAP4_SSL", FakeIMAP):
            out = pa.read_imap_inbox(self.inbox(), "a@example.com")
        self.assertIn("code for 1", out)
        self.assertIn("code for 2", out)
        client = FakeIMAP.instances[-1]
        self.assertEqual(client.port, 993)
        self.assertEqual(client.criteria, ("TO", '"a@example.com"'))

    def test_read_imap_plain_empty_and_fetch_fail(self):
        with env_vars(TEST_IMAP_PW="pw"), \
                mock.patch.object(pa.imaplib, "IMAP4", FakeIMAP):
            FakeIMAP.search_data = [b""]
            self.assertEqual(
                pa.read_imap_inbox(self.inbox(ssl=False), "a@example.com"),
                "")
            self.assertEqual(FakeIMAP.instances[-1].port, 143)
            FakeIMAP.search_status = "NO"
            FakeIMAP.search_data = [b"1"]
            self.assertEqual(
                pa.read_imap_inbox(self.inbox(ssl=False), "a@example.com"),
                "")
            FakeIMAP.search_status = "OK"
            FakeIMAP.fetch_status = "NO"
            FakeIMAP.logout_error = True
            self.assertEqual(
                pa.read_imap_inbox(self.inbox(ssl=False), "a@example.com"),
                "")

    def test_read_imap_errors(self):
        with env_vars(TEST_IMAP_PW=None):
            with self.assertRaises(pa.ProvisionError) as ctx:
                pa.read_imap_inbox(self.inbox(), "a@example.com")
            self.assertIn("not set", str(ctx.exception))
        FakeIMAP.login_error = pa.imaplib.IMAP4.error("bad login")
        with env_vars(TEST_IMAP_PW="pw"), \
                mock.patch.object(pa.imaplib, "IMAP4_SSL", FakeIMAP):
            with self.assertRaises(pa.ProvisionError) as ctx:
                pa.read_imap_inbox(self.inbox(), "a@example.com")
            self.assertIn("IMAP read failed", str(ctx.exception))


# ------------------------------------------------------ accounts: loopback

class ClientLoopbackTests(unittest.TestCase):
    def setUp(self):
        self.server, self.base = start_server(self)

    def test_client_json_form_headers_error(self):
        client = pa.Client(timeout=5)
        status, body, headers = client.request(
            "POST", self.base + "/echo", {"a": 1},
            headers={"X-Test": "yes"})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["got"], {"a": 1})
        self.assertEqual(self.server.requests[-1]["x_test"], "yes")
        status, body, _ = client.request(
            "POST", self.base + "/echo", {"a": "1"}, form=True)
        self.assertEqual(json.loads(body)["got"], {"a": "1"})
        self.assertIn("form-urlencoded",
                      self.server.requests[-1]["ctype"])
        full = client.request_full("GET", self.base + "/error")
        self.assertEqual(full["status"], 500)
        self.assertIn("oops", full["body"])
        self.assertTrue(full["url"].endswith("/error"))
        full = client.request_full("GET", self.base + "/plain")
        self.assertEqual(full["status"], 200)

    def test_storage_state_roundtrip(self):
        client = pa.Client()
        client.request("POST", self.base + "/echo", {"a": 1})
        state = client.storage_state(self.base)
        self.assertEqual(state["origins"][0]["origin"], self.base)
        names = {c["name"] for c in state["cookies"]}
        self.assertIn("echo", names)
        cookie = next(c for c in state["cookies"] if c["name"] == "echo")
        self.assertEqual(cookie["value"], "1")
        self.assertEqual(cookie["sameSite"], "Lax")

        other = pa.Client()
        other.load_storage_state({"cookies": [
            {"name": "", "value": "skip"},
            {"name": "session", "value": "xyz", "domain": "127.0.0.1",
             "path": "/", "expires": 9999999999, "secure": False},
            {"name": "temp", "value": "t", "domain": ".example.com",
             "expires": -1},
        ]})
        loaded = {c["name"]: c for c in other.storage_state(self.base)
                  ["cookies"]}
        self.assertEqual(set(loaded), {"session", "temp"})
        self.assertEqual(loaded["session"]["expires"], 9999999999)
        self.assertEqual(loaded["temp"]["expires"], -1)
        other.load_storage_state(None)
        other.load_storage_state({})

    def test_check_session_variants(self):
        config = {"base_url": self.base}
        client = pa.Client()
        self.assertFalse(pa.check_session(client, config))  # 401
        client.request("POST", self.base + "/echo", {"a": 1})
        # echo cookie is not a session cookie; /me still refuses
        self.assertFalse(pa.check_session(client, config))
        self.server.flags["me_mode"] = "ok"
        self.assertTrue(pa.check_session(client, config))
        self.server.flags["me_mode"] = "loginpage"
        self.assertFalse(pa.check_session(client, config))
        self.server.flags["me_mode"] = "500"
        self.assertFalse(pa.check_session(client, config))

    def test_captcha_preflight(self):
        config = {"base_url": self.base}
        out = pa.captcha_preflight(config)
        self.assertEqual(out, {"present": False,
                               "field": "g-recaptcha-response",
                               "page": self.base + "/signup"})
        self.server.flags["signup_page"] = "captcha"
        out = pa.captcha_preflight(config)
        self.assertTrue(out["present"])
        self.assertEqual(out["field"], "captcha_token")
        # Configured field wins over the page field.
        out = pa.captcha_preflight(
            {"base_url": self.base, "fields": {"captcha": "my_cap"}})
        self.assertEqual(out["field"], "my_cap")
        out = pa.captcha_preflight(
            {"base_url": self.base, "captcha": {"field": "cfg_cap",
                                                "present": True}})
        self.assertEqual(out["field"], "cfg_cap")
        self.assertTrue(out["present"])
        # 404 page: fall back to settings, no detection.
        self.server.flags["signup_page"] = "missing"
        out = pa.captcha_preflight(config)
        self.assertFalse(out["present"])
        # Unreachable page: OSError swallowed.
        out = pa.captcha_preflight({"base_url": "http://127.0.0.1:1"})
        self.assertFalse(out["present"])


class ProvisionFlowTests(unittest.TestCase):
    def setUp(self):
        self.server, self.base = start_server(self)

    def test_provision_password_happy_and_hygiene(self):
        config, root = make_config(self, self.base)
        result = pa.provision(config)
        self.assertFalse(result["secrets_printed"])
        for role in pa.ROLES:
            entry = result["roles"][role]
            self.assertTrue(entry["session_alive"])
            self.assertFalse(entry["verified"])
            self.assertEqual(entry["email"], f"jesse+{role}@example.com")
            mode = stat.S_IMODE(Path(entry["session_file"]).stat().st_mode)
            self.assertEqual(mode, 0o600)
        credentials = json.loads(
            (root / "state" / "credentials.json").read_text())
        rendered = json.dumps(result)
        for role in pa.ROLES:
            self.assertNotIn(credentials[role]["password"], rendered)
            self.assertEqual(
                self.server.accounts[credentials[role]["email"]],
                credentials[role]["password"])
        self.assertEqual(
            stat.S_IMODE((root / "state").stat().st_mode), 0o700)

    def test_provision_reuses_credentials_409(self):
        config, root = make_config(self, self.base)
        state = root / "state"
        state.mkdir(parents=True)
        creds = {role: {"email": f"jesse+{role}@example.com",
                        "password": f"known-{role}-pw"}
                 for role in pa.ROLES}
        (state / "credentials.json").write_text(json.dumps(creds))
        for entry in creds.values():
            self.server.accounts[entry["email"]] = entry["password"]
        result = pa.provision(config)
        self.assertTrue(all(r["session_alive"]
                            for r in result["roles"].values()))
        saved = json.loads((state / "credentials.json").read_text())
        self.assertEqual(saved["attacker"]["password"], "known-attacker-pw")

    def test_provision_manual_verification_url_and_token(self):
        config, root = make_config(self, self.base)
        manual = {"attacker": f"open {self.base}/verify-link?token=t1 now",
                  "victim": "tok12345"}
        result = pa.provision(config, manual)
        self.assertTrue(all(r["verified"]
                            for r in result["roles"].values()))
        paths = [r["path"] for r in self.server.requests]
        self.assertTrue(any(p.startswith("/verify-link") for p in paths))
        verify_posts = [r for r in self.server.requests
                        if r["path"] == "/verify"]
        self.assertEqual(verify_posts[0]["data"]["token"], "tok12345")

    def test_provision_inbox_verification(self):
        config, root = make_config(self, self.base)
        inbox = root / "inbox"
        inbox.mkdir()
        (inbox / "a.txt").write_text(
            f"jesse+attacker@example.com {self.base}/verify-link?t=a")
        (inbox / "v.txt").write_text(
            "jesse+victim@example.com your code: vic12345")
        config["inbox"] = {"type": "local_dir", "path": str(inbox)}
        result = pa.provision(config)
        self.assertTrue(all(r["verified"]
                            for r in result["roles"].values()))

    def test_provision_failures(self):
        config, _ = make_config(self, self.base)
        self.server.flags["signup_override"] = (500, "boom")
        with self.assertRaises(pa.ProvisionError) as ctx:
            pa.provision(config)
        self.assertIn("signup failed", str(ctx.exception))

        config, _ = make_config(self, self.base)
        self.server.flags["signup_override"] = (400, "phone number needed")
        with self.assertRaises(pa.ProvisionError) as ctx:
            pa.provision(config)
        self.assertIn("phone", str(ctx.exception))

        config, _ = make_config(self, self.base)
        del self.server.flags["signup_override"]
        self.server.flags["login_override"] = (400, "card number please")
        with self.assertRaises(pa.ProvisionError) as ctx:
            pa.provision(config)
        self.assertIn("login stopped at barrier", str(ctx.exception))

        config, _ = make_config(self, self.base)
        self.server.flags["login_override"] = (401, "nope")
        with self.assertRaises(pa.ProvisionError) as ctx:
            pa.provision(config)
        self.assertIn("login failed", str(ctx.exception))

        config, _ = make_config(self, self.base)
        del self.server.flags["login_override"]
        self.server.accounts.clear()
        self.server.flags["me_mode"] = "500"
        with self.assertRaises(pa.ProvisionError) as ctx:
            pa.provision(config)
        self.assertIn("session check failed", str(ctx.exception))

    def test_provision_captcha_present_omit_finding(self):
        self.server.flags["signup_page"] = "captcha"
        config, root = make_config(
            self, self.base, program_allows_security_testing=True)
        result = pa.provision(config)
        finding = result["captcha_finding"]
        self.assertEqual(finding["patterns"],
                         ["omit_field_client_side_only"])
        self.assertTrue(finding["evidence_redacted"])
        self.assertIn("Medium", finding["severity_candidate"])
        self.assertTrue(Path(finding["evidence_file"]).exists())
        self.assertTrue(all(a["accepted"] for a in finding["attempts"]))

    def test_provision_captcha_present_no_probes(self):
        self.server.flags["signup_page"] = "captcha"
        config, root = make_config(self, self.base)
        result = pa.provision(config)
        finding = result["captcha_finding"]
        self.assertEqual(finding["patterns"], [])
        self.assertIsNone(finding["severity_candidate"])
        self.assertNotIn("evidence_file", finding)

    def test_provision_captcha_threshold_after_n(self):
        self.server.flags["signup_page"] = "threshold"
        config, root = make_config(
            self, self.base, program_allows_security_testing=True)
        result = pa.provision(config)
        self.assertEqual(result["captcha_finding"]["patterns"],
                         ["threshold_after_n"])
        self.assertTrue(
            (root / "state" / "captcha-finding.json").exists())

    def test_refresh_password(self):
        config, root = make_config(self, self.base)
        pa.provision(config)
        refreshed = pa.refresh_sessions(config)
        self.assertTrue(all(r["session_alive"]
                            for r in refreshed["roles"].values()))
        # Break the stored password: refresh must fail loudly.
        creds_path = root / "state" / "credentials.json"
        creds = json.loads(creds_path.read_text())
        creds["attacker"]["password"] = "wrong"
        creds_path.write_text(json.dumps(creds))
        with self.assertRaises(pa.ProvisionError) as ctx:
            pa.refresh_sessions(config)
        self.assertIn("refresh failed", str(ctx.exception))


class MagicLinkFlowTests(unittest.TestCase):
    def setUp(self):
        self.server, self.base = start_server(self)

    def magic_config(self, **over):
        config, root = make_config(self, self.base, auth_mode="magic_link",
                                   **over)
        return config, root

    def test_provision_magic_link_inbox(self):
        config, root = self.magic_config()
        inbox = root / "inbox"
        inbox.mkdir()
        for role in pa.ROLES:
            (inbox / f"{role}.txt").write_text(
                f"jesse+{role}@example.com "
                f"{self.base}/magic/verify?token={role}")
        config["inbox"] = {"type": "local_dir", "path": str(inbox)}
        result = pa.provision(config)
        self.assertEqual(result["status"], "provisioned")
        self.assertEqual(result["auth_mode"], "magic_link")
        for role in pa.ROLES:
            self.assertTrue(result["roles"][role]["session_alive"])
            self.assertTrue(Path(result["roles"][role]["session_file"])
                            .exists())
        refreshed = pa.refresh_sessions(config)
        self.assertEqual(refreshed["status"], "provisioned")

    def test_provision_magic_link_manual(self):
        config, root = self.magic_config()
        manual = {role: f"{self.base}/magic/verify?token={role}"
                  for role in pa.ROLES}
        result = pa.provision(config, manual)
        self.assertEqual(result["status"], "provisioned")

    def test_magic_link_failures(self):
        config, _ = self.magic_config()
        pa.validate_config(config)
        self.server.flags["magic_override"] = (200, "captcha here")
        with self.assertRaises(pa.ProvisionError) as ctx:
            pa.provision_magic_link_role(config, "attacker")
        self.assertIn("barrier", str(ctx.exception))

        self.server.flags["magic_override"] = (500, "boom")
        with self.assertRaises(pa.ProvisionError) as ctx:
            pa.provision_magic_link_role(config, "attacker")
        self.assertIn("HTTP 500", str(ctx.exception))

        del self.server.flags["magic_override"]
        with self.assertRaises(pa.ProvisionError) as ctx:
            pa.provision_magic_link_role(config, "attacker")
        self.assertIn("no magic link found", str(ctx.exception))

        # Cross-host link must pass the scope guard before any request.
        with self.assertRaises(pa.ProvisionError) as ctx:
            pa.provision_magic_link_role(
                config, "attacker",
                manual_link="https://example.com/magic?token=x")
        self.assertIn("outside the scope", str(ctx.exception))

        self.server.flags["magic_open_status"] = 404
        with self.assertRaises(pa.ProvisionError) as ctx:
            pa.provision_magic_link_role(
                config, "attacker",
                manual_link=f"{self.base}/magic/verify?token=x")
        self.assertIn("magic link open failed", str(ctx.exception))

        del self.server.flags["magic_open_status"]
        self.server.flags["me_mode"] = "500"
        with self.assertRaises(pa.ProvisionError) as ctx:
            pa.provision_magic_link_role(
                config, "attacker",
                manual_link=f"{self.base}/magic/verify?token=x")
        self.assertIn("session check failed", str(ctx.exception))


class OAuthFlowTests(unittest.TestCase):
    def setUp(self):
        self.server, self.base = start_server(self)

    def oauth_config(self, **over):
        config, root = make_config(
            self, self.base, auth_mode="oauth",
            oauth={"authorize_url": "/oauth/authorize",
                   "provider_name": "lab-idp"}, **over)
        return config, root

    def test_provision_oauth_awaiting_consent(self):
        config, root = self.oauth_config()
        result = pa.provision(config)
        self.assertEqual(result["status"], "awaiting_consent")
        for role in pa.ROLES:
            entry = result["roles"][role]
            self.assertEqual(entry["status"], "awaiting_consent")
            self.assertFalse(entry["session_alive"])
            self.assertIn("oauth-complete", entry["next_step"])
            pending = json.loads(Path(entry["pending_file"]).read_text())
            self.assertEqual(pending["provider"], "lab-idp")
            self.assertEqual(pending["status"], "awaiting_consent")
        # Consent form never submitted.
        self.assertEqual([r for r in self.server.requests
                          if r["method"] == "POST"], [])

    def test_provision_oauth_session_lands(self):
        self.server.flags["oauth_mode"] = "session"
        config, root = self.oauth_config()
        # Pre-existing storage state is loaded before trying authorize.
        state = root / "state"
        state.mkdir(parents=True)
        (state / "attacker-storage-state.json").write_text(json.dumps(
            {"cookies": [{"name": "old", "value": "1",
                          "domain": "127.0.0.1", "path": "/"}]}))
        (state / "attacker-oauth-pending.json").write_text("{}")
        result = pa.provision(config)
        self.assertEqual(result["status"], "provisioned")
        self.assertTrue(all(r["session_alive"]
                            for r in result["roles"].values()))
        self.assertFalse((state / "attacker-oauth-pending.json").exists())
        creds = json.loads((state / "credentials.json").read_text())
        self.assertEqual(creds["attacker"]["auth_mode"], "oauth")

    def test_provision_oauth_authorize_error(self):
        self.server.flags["oauth_mode"] = "error"
        config, _ = self.oauth_config()
        pa.validate_config(config)
        with self.assertRaises(pa.ProvisionError) as ctx:
            pa.provision_oauth_role(config, "attacker")
        self.assertIn("oauth authorize failed", str(ctx.exception))

    def test_oauth_complete(self):
        config, root = self.oauth_config()
        pa.validate_config(config)
        state = root / "state"
        state.mkdir(parents=True)
        (state / "attacker-oauth-pending.json").write_text("{}")
        exported = root / "exported.json"
        exported.write_text(json.dumps({"cookies": [
            {"name": "session", "value": "live", "domain": "127.0.0.1",
             "path": "/"}]}))
        self.server.flags["me_mode"] = "500"
        with self.assertRaises(pa.ProvisionError) as ctx:
            pa.oauth_complete(config, "attacker", str(exported))
        self.assertIn("no live session", str(ctx.exception))
        self.server.flags["me_mode"] = "ok"
        result = pa.oauth_complete(config, "attacker", str(exported))
        entry = result["roles"]["attacker"]
        self.assertEqual(entry["status"], "provisioned")
        self.assertTrue(Path(entry["session_file"]).exists())
        self.assertFalse((state / "attacker-oauth-pending.json").exists())

    def test_refresh_oauth_paths(self):
        config, root = self.oauth_config()
        pa.validate_config(config)
        state = root / "state"
        state.mkdir(parents=True)
        for role in pa.ROLES:
            (state / f"{role}-storage-state.json").write_text(json.dumps(
                {"cookies": [{"name": "session", "value": "live",
                              "domain": "127.0.0.1", "path": "/"}]}))
        self.server.flags["me_mode"] = "ok"
        result = pa.refresh_sessions(config)
        self.assertEqual(result["status"], "provisioned")
        self.assertTrue(all(r["session_alive"]
                            for r in result["roles"].values()))

        # Expired app session, consent granted before: authorize lands.
        for role in pa.ROLES:
            (state / f"{role}-storage-state.json").write_text(
                json.dumps({"cookies": []}))
        self.server.flags["me_mode"] = "cookie"
        self.server.flags["oauth_mode"] = "session"
        result = pa.refresh_sessions(config)
        self.assertEqual(result["status"], "provisioned")

        # Expired and consent screen again: clean stop for the human.
        for role in pa.ROLES:
            (state / f"{role}-storage-state.json").write_text(
                json.dumps({"cookies": []}))
        self.server.flags["oauth_mode"] = "consent"
        result = pa.refresh_sessions(config)
        self.assertEqual(result["status"], "awaiting_consent")
        self.assertTrue(all(r["status"] == "awaiting_consent"
                            for r in result["roles"].values()))

    def test_oauth_authorize_url_variants(self):
        config = {"base_url": self.base,
                  "oauth": {"authorize_url": "/oauth/authorize"}}
        self.assertEqual(pa.oauth_authorize_url(config),
                         self.base + "/oauth/authorize")
        config = {"base_url": self.base,
                  "endpoints": {"oauth_authorize": "/auth/start"}}
        self.assertEqual(pa.oauth_authorize_url(config),
                         self.base + "/auth/start")


# ------------------------------------------------------------- wallets

class WalletTests(unittest.TestCase):
    def test_keccak_known_vectors(self):
        self.assertEqual(
            pa.keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        self.assertEqual(
            pa.keccak256(b"abc").hex(),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")
        self.assertEqual(len(pa.keccak256(b"x" * 500)), 32)
        self.assertNotEqual(pa.keccak256(b"x" * 500), pa.keccak256(b"x" * 499))

    def test_evm_address_sign_recover(self):
        self.assertEqual(pa.evm_address(1),
                         "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf")
        sig = pa.evm_sign_message(1, "hello")
        self.assertTrue(sig.startswith("0x"))
        self.assertEqual(len(sig), 132)
        self.assertEqual(pa.evm_recover_message("hello", sig),
                         pa.evm_address(1))
        self.assertEqual(pa.evm_recover_message(b"hello", sig[2:]),
                         pa.evm_address(1))
        self.assertNotEqual(pa.evm_recover_message("other", sig),
                            pa.evm_address(1))
        self.assertEqual(pa._ec_add(None, pa.G_POINT), pa.G_POINT)
        self.assertEqual(pa._ec_add(pa.G_POINT, None), pa.G_POINT)
        neg = (pa.G_POINT[0], (-pa.G_POINT[1]) % pa.P_FIELD)
        self.assertIsNone(pa._ec_add(pa.G_POINT, neg))

    def test_ed25519_roundtrip_and_rejects(self):
        seed = bytes(range(32))
        public = pa.ed25519_public(seed)
        self.assertEqual(len(public), 32)
        sig = pa.ed25519_sign(seed, b"message")
        self.assertEqual(len(sig), 64)
        self.assertTrue(pa.ed25519_verify(public, b"message", sig))
        self.assertFalse(pa.ed25519_verify(public, b"tampered", sig))
        self.assertFalse(pa.ed25519_verify(public[:31], b"message", sig))
        self.assertFalse(pa.ed25519_verify(public, b"message", sig[:63]))
        bad_s = sig[:32] + pa.ED_L.to_bytes(32, "little")
        self.assertFalse(pa.ed25519_verify(public, b"message", bad_s))
        self.assertEqual(pa.ed25519_public(seed), public)  # deterministic

    def test_base58(self):
        self.assertEqual(pa.base58_encode(b""), "")
        self.assertEqual(pa.base58_encode(b"\x00"), "1")
        self.assertEqual(pa.base58_encode(b"\x00\x00abc"), "11ZiCa")
        self.assertEqual(pa.base58_encode(b"hello world"), "StV1DL6CwTryKyV")

    def test_provision_wallets_and_sign(self):
        server, base = start_server(self)
        config, root = make_config(self, base)
        result = pa.provision_wallets(config)
        self.assertFalse(result["secrets_printed"])
        self.assertFalse(result["funds_moved"])
        for role in pa.ROLES:
            entry = result["roles"][role]
            self.assertTrue(entry["evm_address"].startswith("0x"))
            self.assertEqual(len(entry["evm_address"]), 42)
            self.assertTrue(entry["solana_address"])
            self.assertNotIn("private", json.dumps(entry))
        wallet_file = root / "state" / "wallets.json"
        self.assertEqual(stat.S_IMODE(wallet_file.stat().st_mode), 0o600)
        stored = json.loads(wallet_file.read_text())
        # Second run reuses keys, addresses stable.
        again = pa.provision_wallets(config)
        self.assertEqual(again["roles"], result["roles"])
        self.assertEqual(json.loads(wallet_file.read_text()), stored)

        signed = pa.sign_wallet_message(config, "attacker", "evm", "hi")
        self.assertEqual(signed["address"],
                         result["roles"]["attacker"]["evm_address"])
        self.assertEqual(pa.evm_recover_message("hi", signed["signature"]),
                         signed["address"])
        signed = pa.sign_wallet_message(config, "victim", "solana", "hi")
        self.assertEqual(signed["address"],
                         result["roles"]["victim"]["solana_address"])
        seed = base64.b64decode(stored["victim"]["solana_seed"])
        self.assertTrue(pa.ed25519_verify(
            pa.ed25519_public(seed), b"hi",
            base64.b64decode(signed["signature_base64"])))


# ------------------------------------------------------------------ main

class MainTests(unittest.TestCase):
    def setUp(self):
        self.server, self.base = start_server(self)

    def write_config(self, config, root):
        path = root / "config.json"
        path.write_text(json.dumps(
            {k: v for k, v in config.items() if not k.startswith("_")}))
        return str(path)

    def run_main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            rc = pa.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_main_detect(self):
        config, root = make_config(self, self.base)
        html = root / "page.html"
        html.write_text('<form action="/register" method="post">'
                        '<input name="email" type="email">'
                        '<input name="password" type="password"></form>'
                        '<a href="/auth/github">gh</a>')
        spec = root / "openapi.json"
        spec.write_text(json.dumps({"paths": {"/api/signup": {"post": {}}}}))
        rc, out, _ = self.run_main(
            ["detect", "--html-file", str(html),
             "--openapi-file", str(spec), "--base-url", self.base])
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertTrue(data["candidates"])
        self.assertTrue(any(m["mode"] == "oauth"
                            for m in data["auth_modes"]))
        rc, out, _ = self.run_main(["detect"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["candidates"], [])

    def test_main_provision_guard_and_oauth_stop(self):
        config, root = make_config(self, self.base)
        path = self.write_config(config, root)
        rc, out, err = self.run_main(["provision", "--config", path])
        self.assertEqual(rc, 2)
        self.assertIn("i-confirm-scope", err)

        config, root = make_config(
            self, self.base, auth_mode="oauth",
            oauth={"authorize_url": "/oauth/authorize"})
        path = self.write_config(config, root)
        rc, out, err = self.run_main(
            ["provision", "--config", path,
             "--i-confirm-scope-and-test-accounts"])
        self.assertEqual(rc, 4)  # clean stop awaiting consent
        self.assertEqual(json.loads(out)["status"], "awaiting_consent")

    def test_main_provision_password_and_refresh(self):
        config, root = make_config(self, self.base)
        path = self.write_config(config, root)
        rc, out, err = self.run_main(
            ["provision", "--config", path,
             "--i-confirm-scope-and-test-accounts",
             "--attacker-verification", "tok12345"])
        self.assertEqual(rc, 0, err)
        self.assertTrue(json.loads(out)["roles"]["attacker"]["verified"])
        rc, out, err = self.run_main(["refresh", "--config", path])
        self.assertEqual(rc, 0, err)
        self.assertTrue(all(r["session_alive"] for r in
                            json.loads(out)["roles"].values()))

    def test_main_wallets_sign_oauth_complete(self):
        config, root = make_config(
            self, self.base, auth_mode="oauth",
            oauth={"authorize_url": "/oauth/authorize"})
        path = self.write_config(config, root)
        rc, out, err = self.run_main(["wallets", "--config", path])
        self.assertEqual(rc, 0, err)
        self.assertIn("evm_address", out)
        rc, out, err = self.run_main(
            ["sign", "--config", path, "--role", "attacker",
             "--chain", "evm", "--message", "hello"])
        self.assertEqual(rc, 0, err)
        self.assertIn("signature", json.loads(out))
        rc, out, err = self.run_main(
            ["sign", "--config", path, "--role", "victim",
             "--chain", "solana", "--message", "hello"])
        self.assertEqual(rc, 0, err)
        self.assertIn("signature_base64", json.loads(out))

        exported = root / "exported.json"
        exported.write_text(json.dumps({"cookies": [
            {"name": "session", "value": "live", "domain": "127.0.0.1",
             "path": "/"}]}))
        self.server.flags["me_mode"] = "ok"
        rc, out, err = self.run_main(
            ["oauth-complete", "--config", path, "--role", "attacker",
             "--storage-state-file", str(exported)])
        self.assertEqual(rc, 0, err)
        self.assertEqual(
            json.loads(out)["roles"]["attacker"]["status"], "provisioned")

    def test_main_bad_config_and_load_config(self):
        rc, out, err = self.run_main(
            ["wallets", "--config", "/nonexistent/config.json"])
        self.assertEqual(rc, 2)
        self.assertIn("error:", err)
        config, root = make_config(self, self.base)
        path = self.write_config(config, root)
        loaded = pa.load_config(path)
        self.assertEqual(loaded["base_url"], self.base)
        self.assertIn("_state_dir", loaded)



class RemainingBranchTests(unittest.TestCase):
    def setUp(self):
        self.server, self.base = start_server(self)

    def test_signup_accepted_but_barrier_in_body(self):
        self.server.flags["signup_override"] = (201, "phone number on file")
        config, _ = make_config(self, self.base)
        with self.assertRaises(pa.ProvisionError) as ctx:
            pa.provision(config)
        self.assertIn("signup stopped at barrier", str(ctx.exception))

    def test_winning_captcha_field_reused_at_login(self):
        self.server.flags["signup_page"] = "captcha"
        self.server.flags["signup_accept_empty_token"] = True
        config, root = make_config(
            self, self.base, program_allows_security_testing=True)
        result = pa.provision(config)
        self.assertEqual(result["captcha_finding"]["patterns"],
                         ["empty_value"])
        logins = [r for r in self.server.requests if r["path"] == "/login"]
        self.assertTrue(logins)
        self.assertEqual(logins[0]["data"]["captcha_token"], "")

    def test_token_replay_same_role(self):
        config = {"base_url": "http://127.0.0.1:9",
                  "program_allows_security_testing": True,
                  "email_alias_template": "j+{role}@example.com"}
        state = {"present_initial": True, "field": "captcha_token",
                 "attempts": [], "patterns": [],
                 "solved_token_roles": ["attacker"]}
        client = FakeClient([(400, "captcha")] * 6 + [(201, "ok")])
        with env_vars(GG_CAPTCHA_TOKEN="tok"):
            status, body, win = pa.signup_with_captcha_probes(
                client, config, "attacker", "a@example.com", "pw", state, 0)
        self.assertEqual(state["patterns"], ["token_replay"])

    def test_message_text_fallbacks(self):
        with mock.patch.object(pa.email_lib, "message_from_string",
                               side_effect=ValueError("bad")):
            self.assertEqual(pa._message_text("raw text"), "raw text")
        empty_body = "Subject: s\nContent-Type: text/plain\n\n"
        self.assertIn("Subject: s", pa._message_text(empty_body))

    def test_scope_url_fallback_without_from_file(self):
        import types
        fake = types.ModuleType("scopeguard")

        class FakeScope:
            def __init__(self, rules):
                self.rules = rules
        fake.Scope = FakeScope
        fake.parse_scope_entry = lambda line: line.strip()
        fake.check_target = lambda url, scope: (True, "ok")
        with tempfile.TemporaryDirectory() as tmp:
            scope = Path(tmp) / "scope.txt"
            scope.write_text("# comment\n127.0.0.1\n\n", encoding="utf-8")
            config = {"base_url": self.base, "scope_file": str(scope)}
            with mock.patch.dict(sys.modules, {"scopeguard": fake}):
                pa.check_scope_url(config, self.base + "/x")
                fake.check_target = lambda url, scope: (False, "no")
                with self.assertRaises(pa.ProvisionError):
                    pa.check_scope_url(config, self.base + "/x")


if __name__ == "__main__":
    unittest.main()
