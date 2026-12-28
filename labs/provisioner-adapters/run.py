#!/usr/bin/env python3
"""Local proof for machine/provision_adapters.py. Loopback only.

The fixture app has the awkward shapes: a signup form with invented
field names, a CSRF hidden field, a select and a pre-checked terms
box; a second signup form behind a CAPTCHA; an OAuth consent screen;
and a magic-link flow whose mail lands in the account-provisioner
IMAP fixture. Checks: the custom form provisions through the field
mapping, the CAPTCHA form is never submitted, consent is never
approved, and the magic link is read over IMAP, kept on-host, and
opened into a session.
"""
import importlib.util
import os
import secrets
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import provision_adapters as adapters  # noqa: E402

spec = importlib.util.spec_from_file_location(
    "imap_fixture", ROOT / "labs" / "account-provisioner" / "imap_fixture.py")
imap_fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(imap_fixture)

STATE = {"accounts": {}, "captcha_posts": 0, "approvals": 0,
         "magic_token": None, "magic_email": None}

SIGNUP = """<!doctype html><title>Create account</title>
<form method="post" action="/signup-custom">
<input type="hidden" name="csrf_token" value="lab-csrf-1">
<label for="f1">Email address</label>
<input id="f1" name="usr_email_addr" type="text">
<label for="f2">Full name</label>
<input id="f2" name="full_nm" type="text">
<label for="f3">Choose a password</label>
<input id="f3" name="pwd_field" type="password">
<label for="f4">Plan</label>
<select id="f4" name="plan_tier">
<option value="free">Free</option><option value="pro" selected>Pro</option>
</select>
<input type="checkbox" name="tos_agree" value="yes" checked> I agree
<button type="submit">Join</button></form>"""

CAPTCHA = """<!doctype html><title>Join</title>
<form method="post" action="/signup-captcha">
<input name="usr_email_addr" type="text">
<div class="g-recaptcha" data-sitekey="lab"></div>
<button type="submit">Join</button></form>"""

CONSENT = """<!doctype html><title>Authorize</title>
<p>Lab App wants access to your account.</p>
<form method="post" action="/oauth/approve">
<button type="submit">Approve</button></form>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body, cookie=None):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def form(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode()
        return {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/signup-custom":
            return self.reply(200, SIGNUP)
        if path == "/signup-captcha":
            return self.reply(200, CAPTCHA)
        if path == "/oauth/authorize":
            return self.reply(200, CONSENT)
        if path == "/magic/verify":
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            if query.get("token", [""])[0] == STATE["magic_token"]:
                return self.reply(200, "signed in via magic link",
                                  "magic_session=lab; Path=/")
            return self.reply(403, "bad token")
        return self.reply(404, "nope")

    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        data = self.form()
        if path == "/signup-custom":
            if data.get("csrf_token") != "lab-csrf-1":
                return self.reply(403, "csrf")
            if data.get("tos_agree") != "yes":
                return self.reply(400, "terms")
            STATE["accounts"][data.get("usr_email_addr", "")] = data
            return self.reply(200, "welcome " + data.get("full_nm", ""),
                              "session=lab; Path=/")
        if path == "/signup-captcha":
            STATE["captcha_posts"] += 1
            return self.reply(200, "should never happen")
        if path == "/oauth/approve":
            STATE["approvals"] += 1
            return self.reply(200, "approved")
        if path == "/magic/request":
            STATE["magic_email"] = data.get("usr_email", "")
            STATE["magic_token"] = secrets.token_urlsafe(16)
            return self.reply(200, "check your inbox")
        return self.reply(404, "nope")


def main():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}"

    imap = imap_fixture.ImapFixture(username="hunter@lab.example",
                                    password="lab-imap-pass")
    imap_server = imap.serve()
    threading.Thread(target=imap_server.serve_forever, daemon=True).start()
    imap_port = imap_server.server_address[1]
    os.environ["LAB_IMAP_PASSWORD"] = "lab-imap-pass"
    try:
        # 1. Custom form through an explicit field mapping. The email
        # mapping matches by label text, the rest by field name.
        adapter = adapters.CustomFormAdapter({
            "email": "Email address", "name": "full_nm",
            "password": "pwd_field", "plan": "plan_tier"})
        result = adapter.submit(base + "/signup-custom", {
            "email": "attacker@lab.example", "name": "Attacker One",
            "password": "lab-password-123", "plan": "free"})
        assert result["status"] == "submitted", result
        assert result["http_status"] == 200
        account = STATE["accounts"]["attacker@lab.example"]
        assert account["plan_tier"] == "free" and account["tos_agree"] == "yes"
        assert "session" in result["cookie_names"]
        print(f"PASS custom form mapping {result['resolved']} -> account "
              "created, CSRF + terms + select handled")

        # 2. CAPTCHA stops the adapter; nothing is submitted.
        captcha = adapters.CustomFormAdapter({"email": "usr_email_addr"})
        stopped = captcha.submit(base + "/signup-captcha",
                                 {"email": "victim@lab.example"})
        assert stopped["status"] == "manual_captcha", stopped
        assert STATE["captcha_posts"] == 0
        print("PASS CAPTCHA is a manual stop, zero submissions, no solver")

        # 3. OAuth consent stops; approval is never submitted and the
        # state value is redacted from the report.
        oauth = adapters.OAuthConsentStop()
        consent = oauth.start(
            base + "/oauth/authorize?client_id=lab-app"
                   "&state=lab-state-secret&response_type=code")
        assert consent["status"] == "manual_consent", consent
        assert STATE["approvals"] == 0
        assert "lab-state-secret" not in str(consent)
        print("PASS OAuth consent stop, zero approvals, state redacted")

        # 4. Magic link: request, mail lands in the IMAP fixture,
        # parser pulls the same-host link out (ignoring the off-host
        # footer link), adapter opens it into a session.
        magic = adapters.MagicLinkAdapter(base + "/magic/request",
                                          email_field="usr_email")

        def inbox():
            link = f"{base}/magic/verify?token={STATE['magic_token']}"
            imap.add_message(
                STATE["magic_email"], "Your sign-in link",
                f"Open {link} to sign in. Code 481516 if asked.\n"
                "Unsubscribe: https://evil.example/unsubscribe")
            messages = adapters.fetch_imap_messages(
                "127.0.0.1", imap_port, "hunter@lab.example",
                "LAB_IMAP_PASSWORD", use_ssl=False)
            assert messages, "IMAP fixture returned nothing"
            return messages[-1]

        done = magic.complete("victim@lab.example", inbox,
                              path_hint="/magic/verify")
        assert done["status"] == "opened", done
        assert done["http_status"] == 200
        assert "magic_session" in done["cookie_names"]
        print("PASS magic link over IMAP fixture -> session cookie")

        # 5. Raw multipart parsing, quoted-printable HTML part included.
        raw = (b"From: noreply@lab.example\r\nTo: a@lab.example\r\n"
               b"Subject: Verify\r\nMIME-Version: 1.0\r\n"
               b"Content-Type: multipart/alternative; boundary=BB\r\n\r\n"
               b"--BB\r\nContent-Type: text/plain\r\n\r\n"
               b"Code 902104. Link http://127.0.0.1/verify?t=1\r\n"
               b"--BB\r\nContent-Type: text/html\r\n"
               b"Content-Transfer-Encoding: quoted-printable\r\n\r\n"
               b"<a href=3D\"http://127.0.0.1/verify?t=3D1\">Verify</a>\r\n"
               b"--BB--\r\n")
        parsed = adapters.parse_message(raw)
        assert parsed["subject"] == "Verify"
        assert parsed["codes"] == ["902104"], parsed
        assert any("/verify" in link for link in parsed["links"]), parsed
        print(f"PASS multipart IMAP parser: codes={parsed['codes']} "
              f"links={len(parsed['links'])}")

        # 6. Scope gate.
        try:
            adapters.CustomFormAdapter({}).submit("http://example.com/", {})
            raise AssertionError("non-loopback without scope file was allowed")
        except ValueError:
            print("PASS scope gate refuses non-loopback without a scope file")
    finally:
        server.shutdown()
        imap_server.shutdown()
    print("PASS provisioner-adapters lab")


if __name__ == "__main__":
    main()
