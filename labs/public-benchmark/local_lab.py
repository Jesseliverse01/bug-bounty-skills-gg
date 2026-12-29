#!/usr/bin/env python3
"""Local benchmark lab: deliberately vulnerable fixture app.

Stands in for a public lab (crAPI / Juice Shop shape) so the
benchmark lifecycle runs for real without docker: start, health,
HTTP probe, teardown. Localhost only, no target, no credentials.
"""
import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body, status=200):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path == "/":
            self._send("<h1>vulnexgg local benchmark lab</h1>")
        elif parts.path.startswith("/api/users/"):
            uid = parts.path.rsplit("/", 1)[-1]
            # IDOR shape: any id readable, no owner check.
            self._send(f'{{"id": "{uid}", "email": '
                       f'"user{uid}@lab.local", "role": "user"}}')
        elif parts.path == "/search":
            q = parse_qs(parts.query).get("q", [""])[0]
            # Reflected XSS shape: query echoed unescaped.
            self._send(f"<p>results for {q}</p>")
        else:
            self._send("not found", 404)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, required=True)
    args = p.parse_args()
    HTTPServer(("127.0.0.1", args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
