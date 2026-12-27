#!/usr/bin/env python3
"""Local proof for machine/deep_crawl.py. Loopback only.

One server plays the whole app: an SPA shell, its JS bundle, a
cookie-gated page, a bearer-gated API, a GraphQL HTTP endpoint, a
plain websocket, and a graphql-transport-ws subscription endpoint.
The crawl must find the SPA routes and endpoints, keep storage values
out of the report, capture websocket frames, and complete the
GraphQL query and subscription probes.
"""
import base64
import hashlib
import json
import struct
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import deep_crawl  # noqa: E402

COOKIE = "session=lab-session-value"
STORAGE_TOKEN = "lab-storage-token-value"
SEEN = {}

APP_JS = """
const routes = [{path: '/settings/billing'}, {path: '/admin/users'}];
fetch('/api/me'); fetch('/api/admin/stats');
const gql = '/graphql';
const ws = new WebSocket('/ws');
const gqlWs = '/graphql-ws';
history.pushState({}, '', '/dashboard');
"""

INDEX = """<!doctype html><title>SPA lab</title>
<script>localStorage.setItem('auth_token', 'set-by-page');
sessionStorage.setItem('tab', 'main');</script>
<a href="#/dashboard">Dashboard</a> <a href="#/admin/users">Admin</a>
<a href="/private">Private</a>
<script src="/app.js"></script>"""


def ws_send(handler, text):
    payload = text.encode()
    if len(payload) < 126:
        header = struct.pack("!BB", 0x81, len(payload))
    else:
        header = struct.pack("!BBH", 0x81, 126, len(payload))
    handler.connection.sendall(header + payload)


def ws_recv(handler):
    head = handler.rfile.read(2)
    if len(head) < 2:
        return None
    opcode = head[0] & 0x0F
    length = head[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", handler.rfile.read(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", handler.rfile.read(8))[0]
    mask = handler.rfile.read(4) if head[1] & 0x80 else None
    payload = handler.rfile.read(length) if length else b""
    if mask:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    if opcode == 0x8:
        return None
    return payload.decode("utf-8", "replace")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def reply(self, status, body, content_type="text/html"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.headers.get("Upgrade", "").lower() == "websocket":
            return self.websocket()
        if self.path == "/":
            return self.reply(200, INDEX)
        if self.path == "/app.js":
            return self.reply(200, APP_JS, "application/javascript")
        if self.path == "/private":
            SEEN["cookie"] = self.headers.get("Cookie", "")
            SEEN["authorization"] = self.headers.get("Authorization", "")
            if COOKIE in SEEN["cookie"]:
                return self.reply(200, "private dashboard")
            return self.reply(401, "login required")
        if self.path == "/api/me":
            if self.headers.get("Authorization") == "Bearer " + STORAGE_TOKEN:
                return self.reply(200, json.dumps({"id": 7}), "application/json")
            return self.reply(401, "{}", "application/json")
        return self.reply(404, "nope")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        payload = json.loads(self.rfile.read(length) or b"{}")
        if self.path == "/graphql":
            query = payload.get("query", "")
            if "__schema" in query:
                data = {"__schema": {"queryType": {"name": "Query"},
                                     "subscriptionType": {"name": "Subscription"}}}
            else:
                data = {"__typename": "Query"}
            return self.reply(200, json.dumps({"data": data}),
                              "application/json")
        return self.reply(404, "{}")

    def websocket(self):
        key = self.headers.get("Sec-WebSocket-Key", "")
        accept = base64.b64encode(hashlib.sha1(
            (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
        ).decode()
        lines = ["HTTP/1.1 101 Switching Protocols", "Upgrade: websocket",
                 "Connection: Upgrade", f"Sec-WebSocket-Accept: {accept}"]
        protocol = self.headers.get("Sec-WebSocket-Protocol")
        if protocol:
            lines.append(f"Sec-WebSocket-Protocol: {protocol}")
        self.connection.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        self.close_connection = True
        if self.path == "/graphql-ws":
            while True:
                message = ws_recv(self)
                if message is None:
                    return
                parsed = json.loads(message)
                if parsed.get("type") == "connection_init":
                    ws_send(self, json.dumps({"type": "connection_ack"}))
                elif parsed.get("type") == "subscribe":
                    ws_send(self, json.dumps({
                        "id": parsed.get("id"), "type": "next",
                        "payload": {"data": {"__typename": "Subscription",
                                             "tick": 1}}}))
                    ws_send(self, json.dumps(
                        {"id": parsed.get("id"), "type": "complete"}))
        else:
            ws_send(self, json.dumps({"type": "welcome", "app": "spa-lab"}))
            while True:
                message = ws_recv(self)
                if message is None:
                    return
                parsed = json.loads(message)
                ws_send(self, json.dumps({
                    "type": "event", "channel": parsed.get("channel"),
                    "data": "tick-1"}))


def main():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}"
    try:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state.json"
            state.write_text(json.dumps({
                "cookies": [{"name": "session", "value": "lab-session-value",
                             "domain": "127.0.0.1", "path": "/"}],
                "origins": [{"origin": base, "localStorage": [
                    {"name": "auth_token", "value": STORAGE_TOKEN},
                    {"name": "theme", "value": "dark"}],
                    "sessionStorage": [{"name": "tab", "value": "main"}]}],
            }))
            report = deep_crawl.crawl(
                base + "/", headers={"Cookie": COOKIE},
                storage_state=str(state), storage_token_key="auth_token")
        print(f"     engine={report['engine']} ({report['playwright_note']})")
        pages = {p["url"]: p["status"] for p in report["pages"]}
        assert pages[base + "/private"] == 200, pages
        assert COOKIE in SEEN["cookie"]
        assert SEEN["authorization"] == "Bearer " + STORAGE_TOKEN, SEEN
        print("PASS authenticated crawl (cookie page 200, storage token "
              "sent as bearer)")
        for route in ("#/dashboard", "#/admin/users", "/settings/billing"):
            assert route in report["spa_routes"], report["spa_routes"]
        for endpoint in ("/api/me", "/api/admin/stats", "/graphql"):
            assert endpoint in report["endpoints"], report["endpoints"]
        print(f"PASS SPA routes {report['spa_routes']}")
        print(f"PASS endpoints {report['endpoints']}")
        blob = json.dumps(report)
        assert STORAGE_TOKEN not in blob and "lab-session-value" not in blob
        store = report["storage"]["origins"][base]
        assert "auth_token" in store["localStorage"]
        assert store["localStorage"]["auth_token"]["length"] == len(STORAGE_TOKEN)
        print("PASS storage snapshot keys reported, values redacted")
        assert len(report["websockets"]) == 1, report["websockets"]
        messages = [json.loads(m) for m in report["websockets"][0]["messages"]]
        assert messages[0]["type"] == "welcome"
        assert any(m.get("data") == "tick-1" for m in messages), messages
        print(f"PASS websocket capture {[m['type'] for m in messages]}")
        gql = report["graphql"][0]
        assert gql["typename"]["body"]["data"]["__typename"] == "Query"
        assert gql["schema_lite"]["body"]["data"]["__schema"][
            "subscriptionType"]["name"] == "Subscription"
        sub = report["graphql_subscription"]
        assert sub["ack"] and any(
            e.get("type") == "next" and
            e["payload"]["data"]["tick"] == 1 for e in sub["events"]), sub
        print("PASS GraphQL query + schema-lite + subscription event")
        try:
            deep_crawl.crawl("http://example.com/")
            raise AssertionError("non-loopback without scope file was allowed")
        except ValueError:
            print("PASS scope gate refuses non-loopback without --scope-file")
    finally:
        server.shutdown()
    print("PASS deep-crawl lab")


if __name__ == "__main__":
    main()
