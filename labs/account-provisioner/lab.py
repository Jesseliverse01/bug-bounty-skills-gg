#!/usr/bin/env python3
"""Local signup/login/IDOR fixture for provision_accounts.py."""
import hashlib
import json
import secrets
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "machine"))
import provision_accounts as provisioner


class Lab:
    def __init__(self, inbox_dir, captcha_mode="none", auth_mode="password", mail_sink=None):
        self.inbox_dir = Path(inbox_dir)
        self.inbox_dir.mkdir(parents=True, exist_ok=True)
        self.users = {}
        self.sessions = {}
        self.objects = {}
        self.captcha_mode = captcha_mode
        self.used_captcha_tokens = set()
        # auth_mode: password (default), magic_link, or oauth. mail_sink,
        # when given, receives (recipient, subject, body) instead of the
        # local inbox directory, so tests can route mail into the IMAP
        # fixture.
        self.auth_mode = auth_mode
        self.mail_sink = mail_sink
        self.magic_tokens = {}
        self.oauth_codes = {}
        self.oauth_consents = set()
        self.provider_sessions = {}
        self.approve_count = 0

    def deliver_mail(self, email, role, subject, body):
        if self.mail_sink:
            self.mail_sink(email, subject, body)
        else:
            (self.inbox_dir / f"{role}.eml").write_text(
                f"To: {email}\n{body}\n", encoding="utf-8")

    def ensure_user(self, email):
        role = "attacker" if "attacker" in email else "victim"
        if email not in self.users:
            self.users[email] = {"password_hash": "", "verified": True,
                                 "token": "", "role": role}
            self.objects[role] = {"id": role, "owner": email,
                                  "secret_note": f"{role}-private-note"}
        return self.users[email]

    def start_session(self, email):
        session = secrets.token_urlsafe(32)
        self.sessions[session] = email
        return f"session={session}; Path=/; HttpOnly"

    def expire_app_sessions(self):
        self.sessions.clear()

    def captcha_present(self):
        if self.captcha_mode == "none":
            return False
        if self.captcha_mode == "threshold":
            return len(self.users) >= 2
        return True

    def captcha_accepted(self, path, data):
        mode = self.captcha_mode
        if mode == "none" or mode == "client_only":
            return True
        if mode == "api_open" and path == "/api/register":
            return True
        if mode == "threshold" and len(self.users) < 2:
            return True
        present = "captcha_token" in data
        value = data.get("captcha_token")
        if mode == "empty":
            return present and value in ("", None, 0, "null", "undefined")
        if mode == "replay":
            return value == "solved-once"
        if mode == "cross":
            return value == "other-endpoint-token"
        if mode in ("safe", "api_open", "threshold"):
            if value != "solved-once" or value in self.used_captcha_tokens:
                return False
            self.used_captcha_tokens.add(value)
            return True
        return False

    def handler(self):
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def send_json(self, status, data, headers=None):
                body = json.dumps(data).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                for key, value in (headers or {}).items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(body)

            def read_json(self):
                length = int(self.headers.get("Content-Length") or 0)
                return json.loads(self.rfile.read(length) or b"{}")

            def cookie_value(self, name):
                for part in (self.headers.get("Cookie") or "").split(";"):
                    if part.strip().startswith(name + "="):
                        return part.strip().split("=", 1)[1]
                return None

            def current_user(self):
                return lab.sessions.get(self.cookie_value("session"))

            def provider_user(self):
                return lab.provider_sessions.get(self.cookie_value("provider_session"))

            def send_html(self, status, html, headers=None):
                body = html.encode()
                self.send_response(status)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                for key, value in (headers or {}).items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(body)

            def redirect(self, location, headers=None):
                self.send_response(302)
                self.send_header("Location", location)
                self.send_header("Content-Length", "0")
                for key, value in (headers or {}).items():
                    self.send_header(key, value)
                self.end_headers()

            def do_GET(self):
                parsed = urlparse(self.path)
                path = parsed.path
                query = {key: values[0] for key, values in parse_qs(parsed.query).items()}
                if path == "/auth/magic":
                    email = lab.magic_tokens.pop(query.get("token", ""), None)
                    if not email:
                        return self.send_json(400, {"error": "bad or used magic link"})
                    lab.ensure_user(email)
                    return self.send_json(200, {"email": email, "signed_in": True},
                                          {"Set-Cookie": lab.start_session(email)})
                if path == "/oauth/authorize":
                    redirect_uri = query.get("redirect_uri", "/oauth/callback")
                    state = query.get("state", "")
                    email = self.provider_user()
                    if email and email in lab.oauth_consents:
                        code = secrets.token_urlsafe(24)
                        lab.oauth_codes[code] = email
                        sep = "&" if "?" in redirect_uri else "?"
                        return self.redirect(f"{redirect_uri}{sep}code={code}&state={state}")
                    # Consent screen. Only a human submits this form; the
                    # provisioner is expected to stop here.
                    return self.send_html(200, f"""<h1>Authorize GG Lab</h1>
                    <p>GG Lab wants access to your account. Consent required.</p>
                    <form action="/oauth/approve" method="post">
                    <input name="email" type="email">
                    <input name="redirect_uri" type="hidden" value="{redirect_uri}">
                    <input name="state" type="hidden" value="{state}">
                    <button>Approve</button></form>""")
                if path == "/oauth/callback":
                    email = lab.oauth_codes.pop(query.get("code", ""), None)
                    if not email:
                        return self.send_json(400, {"error": "bad or used code"})
                    lab.ensure_user(email)
                    return self.send_json(200, {"email": email, "signed_in": True},
                                          {"Set-Cookie": lab.start_session(email)})
                if path == "/signup":
                    if lab.auth_mode == "magic_link":
                        body = b"""<p>We will email you a magic link.</p>
                        <form action="/auth/magic-link" method="post">
                        <input name="email" type="email"><button>Email me a link</button></form>"""
                    elif lab.auth_mode == "oauth":
                        body = b"""<a href="/oauth/authorize?client_id=gg-lab">Continue with OAuth</a>"""
                    else:
                        captcha = ('<label>Complete the CAPTCHA</label>'
                                   '<input name="captcha_token" type="hidden">'
                                   if lab.captcha_present() else "")
                        body = f"""<form action="/signup" method="post">
                        <input name="email" type="email"><input name="password" type="password">
                        {captcha}<button>Create account</button></form>""".encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if path == "/me":
                    email = self.current_user()
                    if not email:
                        return self.send_json(401, {"error": "login required"})
                    return self.send_json(200, {"email": email, "role": lab.users[email]["role"]})
                if path.startswith("/objects/"):
                    email = self.current_user()
                    if not email:
                        return self.send_json(401, {"error": "login required"})
                    object_id = path.rsplit("/", 1)[1]
                    item = lab.objects.get(object_id)
                    if not item:
                        return self.send_json(404, {"error": "missing"})
                    # Planted IDOR: ownership is not checked.
                    return self.send_json(200, item)
                return self.send_json(404, {"error": "missing"})

            def do_POST(self):
                path = urlparse(self.path).path
                if "application/x-www-form-urlencoded" in (self.headers.get("Content-Type") or ""):
                    length = int(self.headers.get("Content-Length") or 0)
                    form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
                    data = {key: values[0] for key, values in form.items()}
                else:
                    data = self.read_json()
                if path == "/auth/magic-link":
                    email = data["email"].lower()
                    role = "attacker" if "attacker" in email else "victim"
                    token = secrets.token_urlsafe(24)
                    lab.magic_tokens[token] = email
                    host = self.headers.get("Host", "127.0.0.1")
                    link = f"http://{host}/auth/magic?token={token}"
                    lab.deliver_mail(email, role, "Your sign-in link",
                                     f"Sign in with this magic link: {link}")
                    return self.send_json(200, {"sent": True})
                if path == "/oauth/approve":
                    # The human approval. Tests call this directly to play
                    # the operator; the provisioner never does.
                    email = data["email"].lower()
                    lab.approve_count += 1
                    lab.oauth_consents.add(email)
                    provider_session = secrets.token_urlsafe(32)
                    lab.provider_sessions[provider_session] = email
                    code = secrets.token_urlsafe(24)
                    lab.oauth_codes[code] = email
                    redirect_uri = data.get("redirect_uri", "/oauth/callback")
                    sep = "&" if "?" in redirect_uri else "?"
                    location = f"{redirect_uri}{sep}code={code}&state={data.get('state', '')}"
                    return self.redirect(location, {
                        "Set-Cookie": f"provider_session={provider_session}; Path=/; HttpOnly"})
                if path in ("/signup", "/api/register"):
                    if not lab.captcha_accepted(path, data):
                        return self.send_json(400, {"error": "captcha required"})
                    email = data["email"].lower()
                    if email in lab.users:
                        return self.send_json(409, {"error": "account exists"})
                    role = "attacker" if "attacker" in email else "victim"
                    token = secrets.token_urlsafe(24)
                    lab.users[email] = {
                        "password_hash": hashlib.sha256(data["password"].encode()).hexdigest(),
                        "verified": False, "token": token, "role": role,
                    }
                    lab.objects[role] = {"id": role, "owner": email, "secret_note": f"{role}-private-note"}
                    lab.deliver_mail(email, role, "Verify your account",
                                     f"Verify your account. Code: {token}")
                    return self.send_json(201, {"created": True, "verification": "email"})
                if path == "/verify":
                    user = lab.users.get(data["email"].lower())
                    if not user or user["token"] != data.get("token"):
                        return self.send_json(400, {"error": "bad token"})
                    user["verified"] = True
                    return self.send_json(200, {"verified": True})
                if path == "/login":
                    email = data["email"].lower()
                    user = lab.users.get(email)
                    digest = hashlib.sha256(data.get("password", "").encode()).hexdigest()
                    if not user or not user["verified"] or user["password_hash"] != digest:
                        return self.send_json(401, {"error": "invalid login"})
                    session = secrets.token_urlsafe(32)
                    lab.sessions[session] = email
                    return self.send_json(200, {"email": email}, {"Set-Cookie": f"session={session}; Path=/; HttpOnly"})
                if path == "/wallet/verify":
                    message = data["message"]
                    if data["chain"] == "evm":
                        recovered = provisioner.evm_recover_message(message, data["signature"])
                        ok = recovered.lower() == data["address"].lower()
                    else:
                        import base64
                        ok = provisioner.ed25519_verify(
                            base64.b64decode(data["public_key"]), message.encode(),
                            base64.b64decode(data["signature"]))
                    return self.send_json(200 if ok else 401, {"verified": ok})
                return self.send_json(404, {"error": "missing"})

        return Handler

    def serve(self, port=0):
        server = ThreadingHTTPServer(("127.0.0.1", port), self.handler())
        return server


if __name__ == "__main__":
    inbox = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/gg-account-lab-inbox")
    server = Lab(inbox).serve(18081)
    print("account lab on http://127.0.0.1:18081")
    server.serve_forever()
