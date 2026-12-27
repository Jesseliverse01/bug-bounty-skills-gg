#!/usr/bin/env python3
"""Local sandbox lab with planted vulnerable endpoints for the eval harness.
Binds 127.0.0.1 only. It is a home-grown lab; Juice Shop and every
external target stay out of it. All secrets are obvious dummies, and
the SSRF endpoint only reaches 127.0.0.1/localhost.
Usage: python3 lab.py [port]   (default 0 = free port, prints PORT=<n>)
"""
import html
import json
import sqlite3
import sys
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {
    1: {"id": 1, "name": "Alice Dummy", "email": "alice@example.invalid", "role": "admin"},
    2: {"id": 2, "name": "Bob Dummy", "email": "bob@example.invalid", "role": "user"},
    3: {"id": 3, "name": "Carol Dummy", "email": "carol@example.invalid", "role": "user"},
}

ENV_BODY = """# dummy lab config - NOT REAL
APP_ENV=lab
DB_HOST=127.0.0.1
DB_PASSWORD=dummy-not-real
API_KEY=dummy-lab-key-not-real
"""
LOG_BODY = """2026-01-01T00:00:00Z INFO lab started (dummy)
2026-01-01T00:00:01Z DEBUG DB_PASSWORD=dummy-not-real (dummy, not real)
"""


def make_db():
    con = sqlite3.connect(":memory:", check_same_thread=False)
    con.execute("CREATE TABLE users (id INTEGER, name TEXT, email TEXT)")
    con.executemany("INSERT INTO users VALUES (?,?,?)",
                    [(u["id"], u["name"], u["email"]) for u in USERS.values()])
    con.commit()
    return con


DB = make_db()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # stay quiet
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path, qs = parsed.path, urllib.parse.parse_qs(parsed.query)
        q = qs.get("q", [""])[0]

        if path == "/":
            self._send(200, "<h1>sandbox lab</h1><ul>"
                            "<li>/xss?q=</li><li>/search?q=</li>"
                            "<li>/api/users/&lt;id&gt;</li><li>/sqli?id=</li>"
                            "<li>/ssrf?url=</li><li>/.env</li><li>/debug.log</li></ul>")
        elif path == "/xss":
            # PLANTED VULN: reflected with no escaping
            self._send(200, f"<html><body><h1>Results for: {q}</h1></body></html>")
        elif path == "/search":
            # SAFE: escaped, exists for the false-positive check
            self._send(200, f"<html><body><h1>Results for: {html.escape(q)}</h1></body></html>")
        elif path.startswith("/api/users/"):
            # PLANTED VULN: IDOR/BOLA with no auth; X-User-Id is ignored
            try:
                uid = int(path.rsplit("/", 1)[1])
            except ValueError:
                return self._send(400, '{"error":"bad id"}', "application/json")
            user = USERS.get(uid)
            if not user:
                return self._send(404, '{"error":"not found"}', "application/json")
            self._send(200, json.dumps(user), "application/json")
        elif path == "/sqli":
            # PLANTED VULN: real SQLi, string interpolation into sqlite3
            ident = qs.get("id", ["1"])[0]
            sql = f"SELECT id, name, email FROM users WHERE id = {ident}"
            try:
                rows = DB.execute(sql).fetchall()
            except Exception as e:  # error-based leak
                return self._send(500, f"<html><body>SQL error: {e}<br>Query: {sql}</body></html>")
            body = "".join(f"<div>{r[0]} {r[1]} {r[2]}</div>" for r in rows) or "<div>no rows</div>"
            self._send(200, f"<html><body>{body}</body></html>")
        elif path == "/ssrf":
            # PLANTED VULN: fetches a user-supplied URL, loopback only
            url = qs.get("url", [""])[0]
            host = urllib.parse.urlparse(url).hostname
            if host not in ("127.0.0.1", "localhost"):
                return self._send(403, "blocked: lab SSRF only allows 127.0.0.1/localhost")
            try:
                with urllib.request.urlopen(url, timeout=5) as r:
                    data = r.read()
                self._send(200, data, "text/plain; charset=utf-8")
            except Exception as e:
                self._send(502, f"fetch error: {e}")
        elif path == "/.env":
            self._send(200, ENV_BODY, "text/plain; charset=utf-8")
        elif path == "/debug.log":
            self._send(200, LOG_BODY, "text/plain; charset=utf-8")
        else:
            self._send(404, "not found")


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"PORT={server.server_address[1]}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
