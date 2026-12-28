#!/usr/bin/env python3
"""Tiny foreign-eval lab: one app, two modes (vuln / safe), stdlib only.

It mimics bug *classes* from OWASP Juice Shop and crAPI, in original
code written for gg. It is not Juice Shop, not crAPI, and copies no
upstream code or challenge text. The point is a local target where
machine/foreign_eval.py can prove its checks fire on the vulnerable
twin and stay quiet on the safe twin.

Classes, one endpoint each:
  SQL injection login   POST /rest/user/login     (Juice Shop style)
  IDOR / BOLA           GET  /api/Users/<id>      (both)
                        GET  /api/Baskets/<id>    (Juice Shop basket)
  Reflected XSS         GET  /search?q=           (Juice Shop style)
  JWT alg confusion     GET  /api/admin           (alg=none; both)
  Mass assignment       POST /api/Users           (role/balance; both)

Usage:
  python3 server.py --mode vuln --port 3000
  python3 server.py --mode safe --port 3001

Seed users: admin@lab.local / admin-pass (id 1, role admin),
alice@lab.local / alice-pass (id 2), bob@lab.local / bob-pass (id 3).
Localhost only by default. Never expose the vuln mode anywhere.
"""
import argparse
import base64
import hashlib
import hmac
import html
import json
import re
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SECRET = b"foreign-eval-lab-secret-not-for-production"
MODE = "vuln"

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.row_factory = sqlite3.Row
DB.executescript(
    """
    CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, password TEXT,
                        role TEXT, balance INTEGER);
    INSERT INTO users VALUES
      (1, 'admin@lab.local', 'admin-pass', 'admin', 0),
      (2, 'alice@lab.local', 'alice-pass', 'user', 100),
      (3, 'bob@lab.local',   'bob-pass',   'user', 100);
    CREATE TABLE baskets (id INTEGER PRIMARY KEY, owner_id INTEGER, items TEXT);
    INSERT INTO baskets VALUES
      (1, 1, 'admin basket: internal notes'),
      (2, 2, 'alice basket: apple juice'),
      (3, 3, 'bob basket: orange juice');
    """
)


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def make_jwt(user) -> str:
    head = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = b64u(json.dumps(
        {"sub": user["id"], "email": user["email"], "role": user["role"]}
    ).encode())
    sig = b64u(hmac.new(SECRET, f"{head}.{body}".encode(),
                        hashlib.sha256).digest())
    return f"{head}.{body}.{sig}"


def read_jwt(token: str):
    """Return claims dict or None. Vuln mode trusts alg=none tokens."""
    try:
        head_b, body_b, sig = token.split(".")
        head = json.loads(b64u_decode(head_b))
        claims = json.loads(b64u_decode(body_b))
    except Exception:
        return None
    if MODE == "vuln" and head.get("alg") == "none":
        return claims  # the planted bug: unsigned token, trusted claims
    if head.get("alg") != "HS256":
        return None
    expect = b64u(hmac.new(SECRET, f"{head_b}.{body_b}".encode(),
                           hashlib.sha256).digest())
    return claims if hmac.compare_digest(sig, expect) else None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep lab output clean
        pass

    def send_json(self, code, obj):
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def body_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return {}

    def claims(self):
        auth = self.headers.get("Authorization") or ""
        if auth.startswith("Bearer "):
            return read_jwt(auth[7:])
        return None

    # ---------------------------------------------------------- routes
    def do_POST(self):
        data = self.body_json()
        if self.path == "/rest/user/login":
            return self.login(data)
        if self.path == "/api/Users":
            return self.register(data)
        return self.send_json(404, {"error": "not found"})

    def do_GET(self):
        path = self.path.split("?")[0]
        m = re.fullmatch(r"/api/(Users|Baskets)/(\d+)", path)
        if m:
            return self.read_object(m.group(1), int(m.group(2)))
        if path == "/search":
            return self.search()
        if path == "/api/me":
            c = self.claims()
            if not c:
                return self.send_json(401, {"error": "unauthorized"})
            row = DB.execute("SELECT id,email,role,balance FROM users "
                             "WHERE id=?", (c["sub"],)).fetchone()
            if not row:
                return self.send_json(404, {"error": "no such user"})
            return self.send_json(200, dict(row))
        if path == "/api/admin":
            c = self.claims()
            if not c:
                return self.send_json(401, {"error": "unauthorized"})
            if c.get("role") != "admin":
                return self.send_json(403, {"error": "admin only"})
            return self.send_json(200, {"admin": True, "email": c.get("email")})
        if path == "/":
            return self.send_json(200, {"lab": "foreign-eval", "mode": MODE})
        return self.send_json(404, {"error": "not found"})

    # ---------------------------------------------------------- handlers
    def login(self, data):
        email, password = str(data.get("email", "")), str(data.get("password", ""))
        if MODE == "vuln":
            # Planted bug: string-built query, classic login SQLi.
            q = ("SELECT * FROM users WHERE email='%s' AND password='%s'"
                 % (email, password))
            try:
                row = DB.execute(q).fetchone()
            except sqlite3.Error as exc:
                return self.send_json(400, {"error": str(exc)})
        else:
            row = DB.execute(
                "SELECT * FROM users WHERE email=? AND password=?",
                (email, password)).fetchone()
        if not row:
            return self.send_json(401, {"error": "invalid credentials"})
        return self.send_json(200, {"token": make_jwt(row),
                                    "email": row["email"], "role": row["role"]})

    def register(self, data):
        email, password = str(data.get("email", "")), str(data.get("password", ""))
        if not email or not password:
            return self.send_json(400, {"error": "email and password required"})
        if DB.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
            return self.send_json(409, {"error": "email taken"})
        if MODE == "vuln":
            # Planted bug: client-supplied privileged fields are honored.
            role = str(data.get("role", "user"))
            balance = int(data.get("balance", 100) or 100)
        else:
            role, balance = "user", 100
        cur = DB.execute(
            "INSERT INTO users(email,password,role,balance) VALUES(?,?,?,?)",
            (email, password, role, balance))
        DB.commit()
        return self.send_json(201, {"id": cur.lastrowid, "email": email,
                                    "role": role, "balance": balance})

    def read_object(self, kind, obj_id):
        c = self.claims()
        if not c:
            return self.send_json(401, {"error": "unauthorized"})
        if kind == "Users":
            row = DB.execute("SELECT id,email,role,balance FROM users "
                             "WHERE id=?", (obj_id,)).fetchone()
            owner = obj_id
        else:
            row = DB.execute("SELECT id,owner_id,items FROM baskets "
                             "WHERE id=?", (obj_id,)).fetchone()
            owner = row["owner_id"] if row else None
        if not row:
            return self.send_json(404, {"error": "not found"})
        # Planted bug (vuln): any logged-in user reads anyone's object.
        if MODE == "safe" and c.get("sub") != owner and c.get("role") != "admin":
            return self.send_json(403, {"error": "not your object"})
        return self.send_json(200, dict(row))

    def search(self):
        from urllib.parse import parse_qs, urlparse
        q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
        shown = q if MODE == "vuln" else html.escape(q)
        page = f"<html><body><h1>Results for {shown}</h1></body></html>"
        raw = page.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def main():
    global MODE
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--mode", choices=["vuln", "safe"], required=True)
    ap.add_argument("--port", type=int, default=3000)
    ap.add_argument("--host", default="127.0.0.1")
    args = ap.parse_args()
    MODE = args.mode
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"foreign-eval lab mode={MODE} http://{args.host}:{args.port}",
          flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
