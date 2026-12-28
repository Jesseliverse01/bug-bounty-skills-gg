"""Lane-module coverage tests: race, deep_crawl, probe, idor,
evidence_media, apimap, origin_waf.

Everything runs against loopback HTTP/WebSocket servers and local
fixtures created here. No external network, no real browser: the
Chromium/Playwright engines are exercised through fake executables
and a fake playwright module.
"""

import base64
import contextlib
import hashlib
import http.server
import importlib.util
import io
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "machine" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


race = load("race")
crawl_mod = load("deep_crawl")
probe_mod = load("probe")
idor = load("idor")
media = load("evidence_media")
apimap = load("apimap")
waf = load("origin_waf")


# --------------------------------------------------------------- harness

def closed_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def ws_accept_key(key):
    digest = hashlib.sha1(
        (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
    return base64.b64encode(digest).decode()


def ws_frame(payload, opcode=0x1):
    if isinstance(payload, str):
        payload = payload.encode()
    if len(payload) < 126:
        head = struct.pack("!BB", 0x80 | opcode, len(payload))
    elif len(payload) < 65536:
        head = struct.pack("!BBH", 0x80 | opcode, 126, len(payload))
    else:
        head = struct.pack("!BBQ", 0x80 | opcode, 127, len(payload))
    return head + payload


def read_ws_frame(rfile):
    """Read one (masked, client-side) frame. Returns (opcode, payload)."""
    head = rfile.read(2)
    if len(head) < 2:
        return None, b""
    opcode = head[0] & 0x0F
    length = head[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", rfile.read(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", rfile.read(8))[0]
    mask = rfile.read(4) if head[1] & 0x80 else None
    payload = rfile.read(length) if length else b""
    if mask:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return opcode, payload


class LoopbackServer:
    """Threading HTTP server; routes maps path -> callable or tuple.

    A callable receives (handler, body_bytes) and returns
    (status, headers_dict, body) or None if it handled the socket
    itself (websocket upgrade). Requests are recorded.
    """

    def __init__(self, routes):
        self.routes = routes
        self.requests = []
        self.lock = threading.Lock()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                with outer.lock:
                    outer.requests.append({
                        "method": self.command, "path": self.path,
                        "headers": dict(self.headers), "body": body})
                route = outer.routes.get(urlsplit(self.path).path)
                if route is None:
                    status, headers, payload = 404, {}, b"not found"
                elif callable(route):
                    result = route(self, body)
                    if result is None:
                        return
                    status, headers, payload = result
                else:
                    status, headers, payload = route
                if isinstance(payload, str):
                    payload = payload.encode()
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(payload)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _handle

            def log_message(self, *args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(
            target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        return False

    def upgrade_ws(self, handler):
        key = handler.headers.get("Sec-WebSocket-Key", "")
        lines = ["HTTP/1.1 101 Switching Protocols", "Upgrade: websocket",
                 "Connection: Upgrade",
                 f"Sec-WebSocket-Accept: {ws_accept_key(key)}"]
        protocol = handler.headers.get("Sec-WebSocket-Protocol")
        if protocol:
            lines.append(f"Sec-WebSocket-Protocol: {protocol}")
        handler.wfile.write(("\r\n".join(lines) + "\r\n\r\n").encode())
        handler.wfile.flush()


def run_main(mod, argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = mod.main(argv)
    return rc, out.getvalue(), err.getvalue()


class TmpDirTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def write(self, name, text):
        path = self.dir / name
        path.write_text(text, encoding="utf-8")
        return path


# ------------------------------------------------------------------- race

class RaceServerTests(TmpDirTest):
    def coupon_server(self):
        state = {"locked_used": False, "vuln_used": False,
                 "last_used": False}
        lock = threading.Lock()

        def locked(handler, body):
            with lock:
                if state["locked_used"]:
                    return 409, {}, "already redeemed"
                state["locked_used"] = True
            return 201, {}, "redeemed"

        def vulnerable(handler, body):
            # Check-then-act with a window: parallel requests all pass
            # the check before any of them records the redemption.
            if state["vuln_used"]:
                return 409, {}, "already redeemed"
            time.sleep(0.25)
            state["vuln_used"] = True
            return 201, {}, "redeemed"

        def last_byte(handler, body):
            with lock:
                if state["last_used"]:
                    return 409, {}, "already redeemed"
                state["last_used"] = True
            return 201, {}, "redeemed"

        return LoopbackServer({"/locked": locked, "/vuln": vulnerable,
                               "/last": last_byte,
                               "/redir": (302, {"Location": "/locked"}, "go")})

    def test_locked_endpoint_single_success_json_and_session(self):
        session = self.write("session.json", json.dumps({"cookies": [
            {"name": "session", "value": "sekret-value"}]}))
        out = self.dir / "report.json"
        with self.coupon_server() as srv:
            rc, stdout, _ = run_main(race, [
                f"{srv.base}/locked", "--i-confirm-scope", "-n", "6",
                "--method", "POST", "--data", '{"code":"X"}',
                "--content-type", "application/json",
                "--session", str(session), "--header", "X-Test: 1",
                "--success-contains", "redeemed", "--json",
                "--out", str(out)])
            cookies = [r["headers"].get("Cookie") for r in srv.requests]
        self.assertEqual(rc, 0)
        payload = json.loads(stdout)
        self.assertEqual(payload["success_count"], 1)
        self.assertFalse(payload["double_success"])
        self.assertEqual(payload["status_distribution"],
                         {"201": 1, "409": 5})
        self.assertEqual(json.loads(out.read_text())["count"], 6)
        self.assertNotIn("sekret-value", stdout)
        self.assertTrue(all(c == "session=sekret-value" for c in cookies))

    def test_vulnerable_endpoint_double_success_text(self):
        with self.coupon_server() as srv:
            rc, stdout, _ = run_main(race, [
                f"{srv.base}/vuln", "--i-confirm-scope", "-n", "5",
                "--method", "POST", "--data", "code=X",
                "--success-status", "200-299"])
        self.assertEqual(rc, 0)
        self.assertIn("DOUBLE-SUCCESS", stdout)
        self.assertIn("status distribution:", stdout)

    def test_last_byte_mode_locked(self):
        with self.coupon_server() as srv:
            rc, stdout, _ = run_main(race, [
                f"{srv.base}/last", "--i-confirm-scope", "-n", "4",
                "--mode", "last-byte", "--method", "POST",
                "--data", '{"code":"X"}', "--json"])
        self.assertEqual(rc, 0)
        payload = json.loads(stdout)
        self.assertEqual(payload["mode"], "last-byte")
        self.assertEqual(payload["success_count"], 1)
        self.assertFalse(payload["double_success"])

    def test_redirect_not_followed_and_errors_reported(self):
        with self.coupon_server() as srv:
            results, _wall = race._run_threads(
                types.SimpleNamespace(count=3, url=f"{srv.base}/redir",
                                      timeout=5),
                "GET", None, {"User-Agent": "t"})
        self.assertEqual([r["status"] for r in results], [302, 302, 302])
        dead = f"http://127.0.0.1:{closed_port()}/x"
        results = race.run_last_byte(dead, "GET", None, {}, 2, 3)
        self.assertTrue(all(r["status"] is None and r["error"]
                            for r in results))
        results = race.run_http2(dead, "GET", None, {}, 2, 2)
        self.assertTrue(all(r["error"] for r in results))

    def test_http2_single_packet_against_fake_h2_server(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        seen = {}

        def serve():
            conn, _ = listener.accept()
            conn.settimeout(10)
            buf = b""
            streams = []
            while len(streams) < 3:  # wait for all final DATA frames
                chunk = conn.recv(65536)
                if not chunk:
                    break
                buf += chunk
                if buf.startswith(b"PRI * HTTP/2.0") and len(buf) >= 24:
                    buf = buf[24:]  # client connection preface
                while len(buf) >= 9:
                    length = int.from_bytes(buf[:3], "big")
                    if len(buf) < 9 + length:
                        break
                    ftype, flags = buf[3], buf[4]
                    sid = struct.unpack(">I", buf[5:9])[0] & 0x7FFFFFFF
                    payload = buf[9:9 + length]
                    buf = buf[9 + length:]
                    seen.setdefault("frames", []).append((ftype, sid))
                    if ftype == 0x0 and flags & 0x1:
                        streams.append(sid)
                        seen.setdefault("bodies", []).append(payload)
            out = [race._h2_frame(0x4, 0, 0, b""),          # SETTINGS
                   race._h2_frame(0x6, 0, 0, b"12345678")]   # PING
            for sid in streams:
                # HEADERS with indexed :status 200, then DATA+END_STREAM
                out.append(race._h2_frame(0x1, 0x4, sid, b"\x88"))
                out.append(race._h2_frame(0x0, 0x1, sid, b"redeemed"))
            conn.sendall(b"".join(out))
            time.sleep(0.2)
            conn.close()
            listener.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        results = race.run_http2(f"http://127.0.0.1:{port}/coupon",
                                 "POST", b"code=X",
                                 {"Content-Type": "text/plain"}, 5, 3)
        thread.join(timeout=5)
        self.assertEqual([r["status"] for r in results], [200, 200, 200])
        self.assertEqual([r["body_text"] for r in results],
                         ["redeemed"] * 3)
        self.assertEqual(seen["bodies"], [b"code=X"] * 3)


class RacePureTests(TmpDirTest):
    def test_load_session_formats_and_errors(self):
        plain = self.write("a.txt", "Cookie: session=abc; theme=dark\n")
        self.assertEqual(race.load_session(plain), "session=abc; theme=dark")
        multi = self.write("b.txt", "a=1;\nb=2")
        self.assertEqual(race.load_session(multi), "a=1; b=2")
        state = self.write("c.json", json.dumps({"cookies": [
            {"name": "s", "value": "v"}, {"name": "x"},
            {"name": "n", "value": 0}]}))
        self.assertEqual(race.load_session(state), "s=v; n=0")
        for name, text in [("empty.txt", "  "), ("bad.json", "{nope"),
                           ("nocookies.json", '{"cookies": []}'),
                           ("nopairs.json", '{"cookies": [{"name": "x"}]}'),
                           ("junk.txt", "no equals here")]:
            with self.assertRaises(ValueError, msg=name):
                race.load_session(self.write(name, text))
        with self.assertRaises(ValueError):
            race.load_session(self.dir / "missing.txt")

    def test_parse_success_status_edges(self):
        self.assertEqual(race.parse_success_status(" 200 , 201-202,"),
                         {200, 201, 202})
        for bad in ("", "99", "600", "300-200", "20x"):
            with self.assertRaises(ValueError, msg=bad):
                race.parse_success_status(bad)

    def test_request_bytes_and_parse_http1(self):
        parts = urlsplit("http://127.0.0.1:9/api/x?q=1")
        raw = race._request_bytes(parts, "POST", b"body",
                                  {"Host": "evil", "X-A": "1",
                                   "Content-Length": "99"})
        self.assertIn(b"POST /api/x?q=1 HTTP/1.1", raw)
        self.assertIn(b"Host: 127.0.0.1:9", raw)
        self.assertNotIn(b"evil", raw)
        self.assertIn(b"Content-Length: 4", raw)
        self.assertTrue(raw.endswith(b"\r\n\r\nbody"))
        status, body = race._parse_http1(
            b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok")
        self.assertEqual((status, body), (201, b"ok"))
        status, body = race._parse_http1(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\n\r\n")
        self.assertEqual(body, b"Wikipedia")
        self.assertEqual(race._parse_http1(b"garbage"), (None, b""))
        status, body = race._parse_http1(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n")
        self.assertEqual((status, body), (200, b""))

    def test_hpack_helpers_and_status_decode(self):
        self.assertEqual(race._hpack_int(5, 7, 0x80), bytes([0x85]))
        big = race._hpack_int(300, 7, 0)
        self.assertGreater(len(big), 2)
        self.assertEqual(race._hpack_decode_status(b"\x88"), 200)
        self.assertEqual(race._hpack_decode_status(b"\x8d"), 404)
        # dynamic-table-size update, then indexed :status
        self.assertEqual(race._hpack_decode_status(b"\x20\x88"), 200)
        # literal without indexing, name index 8 (:status), plain value
        block = bytes([0x08]) + race._hpack_str("201")
        self.assertEqual(race._hpack_decode_status(block), 201)
        # literal incremental indexing, new name
        block = bytes([0x40]) + race._hpack_str(":status") \
            + race._hpack_str("202")
        self.assertEqual(race._hpack_decode_status(block), 202)
        # literal without indexing, new name that is not :status
        block = race._hpack_literal("x-other", "1") + b"\x88"
        self.assertEqual(race._hpack_decode_status(block), 200)
        # Huffman-coded value is not guessed
        self.assertIsNone(race._hpack_decode_status(b"\x08\x83abc"))
        self.assertIsNone(race._hpack_decode_status(b""))
        frame = race._h2_frame(0x1, 0x5, 3, b"abc")
        self.assertEqual(frame[3], 0x1)
        self.assertTrue(frame.endswith(b"abc"))

    def test_one_request_broken_barrier(self):
        barrier = threading.Barrier(2)
        barrier.abort()
        results = [None]
        race.one_request(0, "http://127.0.0.1:9/", "GET", None, {}, 1,
                         barrier, results)
        self.assertIn("barrier broken", results[0]["error"])

    def test_main_validation_refusals(self):
        url = "http://127.0.0.1:9/x"
        cases = [
            [url],                                            # no confirm
            ["ftp://x.test/", "--i-confirm-scope"],
            [url, "--i-confirm-scope", "-n", "1"],
            [url, "--i-confirm-scope", "-n", "51"],
            [url, "--i-confirm-scope", "--expect-max-success", "-1"],
            [url, "--i-confirm-scope", "--timeout", "0"],
            [url, "--i-confirm-scope", "--method", "G3T"],
            [url, "--i-confirm-scope", "--success-status", "abc"],
            [url, "--i-confirm-scope", "--session",
             str(self.dir / "missing")],
            [url, "--i-confirm-scope", "--header", "no-colon"],
            [url, "--i-confirm-scope", "--method", "POST",
             "--data", "x", "--data-file", "y"],
            [url, "--i-confirm-scope", "--method", "POST",
             "--data-file", str(self.dir / "missing")],
            [url, "--i-confirm-scope", "--data", "x"],        # GET + data
        ]
        for argv in cases:
            rc, _out, err = run_main(race, argv)
            self.assertEqual(rc, 2, argv)
            self.assertTrue(err.strip(), argv)

    def test_report_out_unwritable(self):
        with LoopbackServer({"/ok": (200, {}, "fine")}) as srv:
            rc, _out, err = run_main(race, [
                f"{srv.base}/ok", "--i-confirm-scope", "-n", "2",
                "--out", str(self.dir)])  # a directory: cannot write
        self.assertEqual(rc, 2)
        self.assertIn("cannot write", err)


# ------------------------------------------------------------- deep_crawl

SPA_HTML = """<html><head><title>app</title>
<link rel="stylesheet" href="/style.css"></head><body>
<a href="/page2">two</a><a href="#/dashboard">dash</a>
<a href="https://elsewhere.example/x">ext</a>
<a href="/missing">gone</a>
<script src="/app.js"></script></body></html>"""

SPA_JS = """
const routes = [{path: '/settings'}, {path: "/profile/:id"}];
history.pushState({}, '', '/history-route');
navigate('/nav-route');
fetch('/api/users'); fetch("/v1/orders"); fetch('/graphql');
const sock = '/ws';
"""


class CrawlServerMixin:
    def spa_server(self):
        outer = self

        def ws_plain(handler, body):
            outer.server.upgrade_ws(handler)
            handler.wfile.write(ws_frame("hello from ws"))
            handler.wfile.flush()
            opcode, payload = read_ws_frame(handler.rfile)
            outer.ws_received = payload
            handler.wfile.write(ws_frame(b"", opcode=0x8))
            handler.wfile.flush()
            return None

        def graphql(handler, body):
            if handler.headers.get("Upgrade"):
                outer.server.upgrade_ws(handler)
                opcode, payload = read_ws_frame(handler.rfile)
                outer.gql_init = json.loads(payload)
                handler.wfile.write(ws_frame('{"type":"connection_ack"}'))
                handler.wfile.flush()
                opcode, payload = read_ws_frame(handler.rfile)
                outer.gql_sub = json.loads(payload)
                handler.wfile.write(ws_frame(
                    '{"type":"next","payload":{"data":{"__typename":"Q"}}}'))
                handler.wfile.write(ws_frame('{"type":"complete"}'))
                handler.wfile.flush()
                return None
            query = json.loads(body or b"{}").get("query", "")
            if "__schema" in query:
                data = {"data": {"__schema": {"queryType": {"name": "Query"},
                                              "subscriptionType": None}}}
            else:
                data = {"data": {"__typename": "Query"}}
            return 200, {"Content-Type": "application/json"}, json.dumps(data)

        self.server = LoopbackServer({
            "/": (200, {"Content-Type": "text/html"}, SPA_HTML),
            "/page2": (200, {"Content-Type": "text/html"},
                       "<html><a href='/'>home</a>fetch('/api/page2')</html>"),
            "/app.js": (200, {"Content-Type": "application/javascript"},
                        SPA_JS),
            "/style.css": (200, {"Content-Type": "text/css"}, "body{}"),
            "/ws": ws_plain,
            "/graphql": graphql,
        })
        return self.server


class DeepCrawlTests(CrawlServerMixin, TmpDirTest):
    def test_full_crawl_spa_ws_graphql_storage(self):
        with self.spa_server() as srv:
            state = self.write("state.json", json.dumps({
                "cookies": [{"name": "session", "domain": "127.0.0.1",
                             "value": "cookie-secret"}],
                "origins": [{
                    "origin": srv.base,
                    "localStorage": [
                        {"name": "token", "value": "storage-secret"},
                        {"name": "theme", "value": "dark"}],
                    "sessionStorage": [{"name": "tab", "value": "1"}]}]}))
            report = crawl_mod.crawl(
                srv.base + "/", headers={}, storage_state=str(state),
                storage_token_key="token", use_playwright=False)
            auth = [r["headers"].get("Authorization")
                    for r in srv.requests]
        self.assertEqual(report["engine"], "http+raw-websocket")
        self.assertEqual(report["playwright_note"],
                         "playwright not requested")
        self.assertTrue(report["authenticated"])
        paths = {urlsplit(p["url"]).path for p in report["pages"]}
        self.assertTrue({"/", "/page2", "/app.js", "/missing"} <= paths)
        self.assertTrue({"/settings", "/profile/:id", "/history-route",
                         "/nav-route", "#/dashboard"}
                        <= set(report["spa_routes"]))
        self.assertTrue({"/api/users", "/v1/orders", "/graphql"}
                        <= set(report["endpoints"]))
        blob = json.dumps(report)
        self.assertNotIn("storage-secret", blob)
        self.assertNotIn("cookie-secret", blob)
        stored = report["storage"]["origins"][srv.base]["localStorage"]
        self.assertEqual(stored["theme"]["length"], 4)
        self.assertEqual(report["storage"]["cookie_names"],
                         [{"name": "session", "domain": "127.0.0.1"}])
        self.assertEqual(len(report["websockets"]), 1)
        self.assertEqual(report["websockets"][0]["messages"],
                         ["hello from ws"])
        self.assertIn(b"deep-crawl-probe", self.ws_received)
        gql = report["graphql"][0]
        self.assertEqual(gql["typename"]["body"]["data"]["__typename"],
                         "Query")
        self.assertEqual(
            gql["schema_lite"]["body"]["data"]["__schema"]
            ["queryType"]["name"], "Query")
        sub = report["graphql_subscription"]
        self.assertTrue(sub["ack"])
        self.assertTrue(sub["guessed_url"])
        self.assertEqual(sub["events"][-1]["type"], "complete")
        self.assertEqual(self.gql_init["type"], "connection_init")
        self.assertIn("Bearer storage-secret", auth)

    def test_scope_gate(self):
        crawl_mod.check_scope("http://127.0.0.1:8080/")
        crawl_mod.check_scope("ws://localhost:9/ws")
        for bad in ("http://example.com/", "ftp://127.0.0.1/",
                    "http://user:pw@127.0.0.1/", "not-a-url"):
            with self.assertRaises(ValueError, msg=bad):
                crawl_mod.check_scope(bad)
        scope = self.write("scope.txt", "127.0.0.1\n")
        crawl_mod.check_scope("http://127.0.0.1:8080/", str(scope))
        with self.assertRaises(ValueError):
            crawl_mod.check_scope("http://example.com/", str(scope))
        self.assertEqual(crawl_mod.origin_of("ws://LOCALHOST:9/x"),
                         ("http", "localhost", 9))
        self.assertEqual(crawl_mod.origin_of("wss://127.0.0.1/x"),
                         ("https", "127.0.0.1", None))

    def test_storage_helpers_and_link_parser(self):
        state = self.write("s.json", json.dumps({"origins": [
            {"origin": "http://127.0.0.1",
             "localStorage": [{"name": "a", "value": "12345"}, {}]}]}))
        storage = crawl_mod.load_storage_state(state)
        report = crawl_mod.storage_report(storage)
        entry = report["origins"]["http://127.0.0.1"]["localStorage"]["a"]
        self.assertEqual(entry["length"], 5)
        self.assertEqual(len(entry["sha256_prefix"]), 12)
        self.assertEqual(crawl_mod.redact_value({"k": 1})["length"],
                         len('{"k": 1}'))
        parser = crawl_mod._LinkParser()
        parser.feed('<a href="/x">x</a><script src="/a.js"></script>'
                    '<link href="/c.css"><a>nohref</a><script>inline</script>')
        self.assertEqual(parser.links, ["/x", "/c.css"])
        self.assertEqual(parser.scripts, ["/a.js"])

    def test_crawler_allowed_fetch_harvest(self):
        with self.spa_server() as srv:
            crawler = crawl_mod.Crawler(srv.base + "/", {})
            self.assertTrue(crawler.allowed(srv.base + "/page2"))
            self.assertFalse(crawler.allowed("http://example.com/"))
            self.assertFalse(crawler.allowed(
                f"http://127.0.0.1:{closed_port()}/"))  # other origin
            status, ctype, body = crawler.fetch(srv.base + "/missing")
            self.assertEqual(status, 404)
            status, _c, body = crawler.fetch(
                f"http://127.0.0.1:{closed_port()}/")
            self.assertIsNone(status)
            self.assertIn("Error", body)
            crawler.harvest(
                "fetch('/api/x'); const u='wss://example.com/ws';"
                "const v='/socket';", srv.base + "/")
            self.assertIn("/api/x", crawler.endpoints)
            self.assertTrue(any(u.endswith("/socket")
                                for u in crawler.ws_urls))
            self.assertFalse(any("example.com" in u
                                 for u in crawler.ws_urls))

    def test_graphql_http_error_shapes(self):
        routes = {
            "/graphql": (500, {"Content-Type": "application/json"},
                         '{"errors":[{"message":"boom"}]}'),
            "/raw": (502, {}, "bad gateway text"),
        }
        with LoopbackServer(routes) as srv:
            out = crawl_mod.graphql_http(srv.base + "/graphql", {},
                                         "{ __typename }")
            self.assertEqual(out["status"], 500)
            self.assertEqual(out["body"]["errors"][0]["message"], "boom")
            out = crawl_mod.graphql_http(srv.base + "/raw", {}, "q")
            self.assertEqual(out["body"], {"raw": "bad gateway text"})
        out = crawl_mod.graphql_http(
            f"http://127.0.0.1:{closed_port()}/graphql", {}, "q")
        self.assertIsNone(out["status"])
        self.assertIn("error", out)
        with self.assertRaises(ValueError):
            crawl_mod.graphql_http("http://example.com/graphql", {}, "q")


class WebSocketTests(CrawlServerMixin, TmpDirTest):
    def test_raw_websocket_ping_large_and_close(self):
        outer = self

        def echo(handler, body):
            outer.server.upgrade_ws(handler)
            handler.wfile.write(ws_frame(b"pingdata", opcode=0x9))
            handler.wfile.flush()
            for _ in range(2):  # client text and pong, either order
                opcode, payload = read_ws_frame(handler.rfile)
                if opcode == 0xA:
                    outer.pong = (opcode, payload)
                else:
                    outer.client_msg = payload
            handler.wfile.write(ws_frame("x" * 200))       # 126-length
            handler.wfile.write(ws_frame("y" * 70000))     # 127-length
            handler.wfile.flush()
            return None

        self.server = LoopbackServer({"/echo": echo})
        with self.server as srv:
            ws = crawl_mod.RawWebSocket(
                srv.base.replace("http", "ws") + "/echo?room=1",
                headers={"X-Test": "1"}, subprotocol="chat", timeout=5)
            ws.send_text("m" * 300)          # 126-length masked send
            self.assertEqual(ws.recv_text(timeout=5), "x" * 200)
            self.assertEqual(len(ws.recv_text(timeout=5)), 70000)
            ws.close()
        self.assertEqual(self.pong, (0xA, b"pingdata"))
        self.assertEqual(self.client_msg, b"m" * 300)

    def test_websocket_handshake_refused_and_capture_error(self):
        with LoopbackServer({"/plain": (200, {}, "hi")}) as srv:
            with self.assertRaises(crawl_mod.WebSocketError):
                crawl_mod.RawWebSocket(
                    srv.base.replace("http", "ws") + "/plain", timeout=5)
            result = crawl_mod.capture_websocket(
                srv.base.replace("http", "ws") + "/plain", {},
                wait_seconds=0.2)
            self.assertIn("handshake refused", result["error"])
            self.assertEqual(result["messages"], [])
        with self.assertRaises(ValueError):
            crawl_mod.capture_websocket("ws://example.com/ws", {})

    def test_graphql_subscription_direct(self):
        with self.spa_server() as srv:
            result = crawl_mod.graphql_subscription(
                srv.base.replace("http", "ws") + "/graphql", {},
                wait_seconds=2)
        self.assertTrue(result["ack"])
        self.assertEqual([e["type"] for e in result["events"]],
                         ["next", "complete"])
        result = crawl_mod.graphql_subscription(
            f"ws://127.0.0.1:{closed_port()}/graphql", {}, wait_seconds=1)
        self.assertFalse(result["ack"])
        self.assertTrue(result["error"])

    def test_playwright_unavailable_is_reported_not_faked(self):
        with mock.patch.dict(sys.modules, {"playwright.sync_api": None}):
            snapshot, note = crawl_mod.playwright_snapshot(
                "http://127.0.0.1:9/", {})
        self.assertIsNone(snapshot)
        self.assertIn("playwright unavailable", note)

    def test_crawl_extra_ws_and_explicit_graphql_path(self):
        with self.spa_server() as srv:
            report = crawl_mod.crawl(
                srv.base + "/page2", use_playwright=False,
                extra_ws_urls=[srv.base.replace("http", "ws") + "/ws"],
                graphql_path="/graphql")
        self.assertEqual(report["websockets"][0]["messages"],
                         ["hello from ws"])
        self.assertEqual(len(report["graphql"]), 1)

    def test_main_out_env_and_refusals(self):
        with self.spa_server() as srv:
            out = self.dir / "crawl.json"
            env = {"LANE_COOKIE": "session=abc", "LANE_BEARER": "tok"}
            with mock.patch.dict(os.environ, env):
                rc, stdout, _ = run_main(crawl_mod, [
                    "--url", srv.base + "/page2", "--no-playwright",
                    "--cookie-env", "LANE_COOKIE",
                    "--bearer-env", "LANE_BEARER", "--out", str(out)])
            self.assertEqual(rc, 0)
            self.assertIn("wrote", stdout)
            self.assertTrue(json.loads(out.read_text())["authenticated"])
            rc, stdout, _ = run_main(crawl_mod, [
                "--url", srv.base + "/page2", "--no-playwright"])
            self.assertEqual(rc, 0)
            self.assertIn('"start_url"', stdout)
        rc, _o, err = run_main(crawl_mod, [
            "--url", "http://127.0.0.1:9/", "--cookie-env",
            "LANE_MISSING_VAR_XYZ"])
        self.assertEqual(rc, 2)
        self.assertIn("empty", err)
        rc, _o, err = run_main(crawl_mod, [
            "--url", "http://example.com/", "--no-playwright"])
        self.assertEqual(rc, 2)
        self.assertIn("refused", err)


# ------------------------------------------------------------------ probe

class ProbeTests(TmpDirTest):
    def server(self):
        def invoices(handler, body):
            return 200, {"Content-Type": "application/json"}, '{"ok":true}'
        return LoopbackServer({
            "/invoices": invoices,
            "/redir": (302, {"Location": "http://127.0.0.1/else"}, ""),
            "/error": (500, {}, "server boom"),
        })

    def scope_for(self, base, extra=""):
        return probe_mod.Scope.from_text(
            "127.0.0.1\n"
            f"endpoint: GET {base}/invoices\n"
            f"endpoint: POST {base}/invoices\n"
            f"endpoint: GET {base}/redir\n"
            f"endpoint: GET {base}/error\n" + extra)

    def test_allowed_refused_and_receipts(self):
        receipts = self.dir / "receipts.jsonl"
        with self.server() as srv:
            scope = self.scope_for(srv.base)
            code, r = probe_mod.probe("GET", srv.base + "/invoices",
                                      scope, receipts, min_interval=0)
            self.assertEqual((code, r["status"], r["decision"]),
                             (0, 200, "allowed"))
            self.assertEqual(r["bytes"], len('{"ok":true}'))
            self.assertEqual(
                r["body_sha256"],
                hashlib.sha256(b'{"ok":true}').hexdigest())
            code, r = probe_mod.probe("GET", srv.base + "/invoices/1",
                                      scope, receipts, min_interval=0)
            self.assertEqual(code, 3)
            self.assertIn("out of scope", r["reason"])
            code, r = probe_mod.probe("TRACE", srv.base + "/invoices",
                                      scope, receipts, min_interval=0)
            self.assertEqual(code, 3)
            self.assertIn("not allowed", r["reason"])
            code, r = probe_mod.probe("GET", srv.base + "/redir",
                                      scope, receipts, min_interval=0)
            self.assertEqual((code, r["status"]), (0, 302))
            self.assertTrue(r["location"].endswith("/else"))
            code, r = probe_mod.probe("GET", srv.base + "/error",
                                      scope, receipts, min_interval=0)
            self.assertEqual((code, r["status"]), (0, 500))
            code, r = probe_mod.probe(
                "GET", srv.base + "/invoices", scope, receipts,
                min_interval=0, researcher_handle="jesse-research")
            self.assertEqual(r["attribution"], "X-Researcher present")
            sent = srv.requests[-1]["headers"]
            self.assertEqual(sent.get("X-Researcher"), "jesse-research")
        lines = receipts.read_text().splitlines()
        self.assertEqual(len(lines), 6)
        self.assertTrue(all(json.loads(x)["receipt_id"] for x in lines))

    def test_mutating_approval_gate(self):
        receipts = self.dir / "r.jsonl"
        with self.server() as srv:
            scope = self.scope_for(srv.base)
            url = srv.base + "/invoices"
            code, r = probe_mod.probe("POST", url, scope, receipts,
                                      body=b"{}", min_interval=0)
            self.assertEqual(code, 3)
            self.assertIn("--allow-mutating", r["reason"])
            code, r = probe_mod.probe("POST", url, scope, receipts,
                                      body=b"{}", allow_mutating=True,
                                      min_interval=0)
            self.assertIn("approval record", r["reason"])
            approval = {"request_hash": probe_mod.request_hash(
                            "POST", url, b"{}"),
                        "approver_role": "reviewer",
                        "requester_role": "hunter"}
            code, r = probe_mod.probe("POST", url, scope, receipts,
                                      body=b'{"changed":1}',
                                      allow_mutating=True,
                                      approval=approval, min_interval=0)
            self.assertEqual(code, 3)
            self.assertIn("hash does not match", r["reason"])
            code, r = probe_mod.probe(
                "POST", url, scope, receipts, body=b"{}",
                allow_mutating=True,
                approval=dict(approval, approver_role="hunter"),
                min_interval=0)
            self.assertIn("self-approval", r["reason"])
            code, r = probe_mod.probe(
                "POST", url, scope, receipts, body=b"{}",
                allow_mutating=True,
                approval=dict(approval, approver_role=""),
                min_interval=0)
            self.assertEqual(code, 3)
            code, r = probe_mod.probe("POST", url, scope, receipts,
                                      body=b"{}", allow_mutating=True,
                                      approval=approval, min_interval=0)
            self.assertEqual((code, r["status"]), (0, 200))
            self.assertEqual(r["approved_by_role"], "reviewer")

    def test_transport_failure_and_pacing(self):
        receipts = self.dir / "r.jsonl"
        dead = f"http://127.0.0.1:{closed_port()}"
        scope = probe_mod.Scope.from_text(
            f"127.0.0.1\nendpoint: GET {dead}/invoices\n")
        code, r = probe_mod.probe("GET", dead + "/invoices", scope,
                                  receipts, min_interval=0, timeout=2)
        self.assertEqual(code, 1)
        self.assertIn("transport failure", r["reason"])
        with self.server() as srv:
            scope = self.scope_for(srv.base)
            probe_mod.probe("GET", srv.base + "/invoices", scope,
                            receipts, min_interval=0)
            started = time.time()
            probe_mod.probe("GET", srv.base + "/invoices", scope,
                            receipts, min_interval=0.4)
            self.assertGreaterEqual(time.time() - started, 0.3)

    def test_dns_guard_and_pinned_ip_with_fake_opener(self):
        receipts = self.dir / "r.jsonl"
        scope = probe_mod.Scope.from_text("*.example.test\n")
        url = "https://api.example.test/invoices"
        with mock.patch.object(probe_mod, "resolve_and_check",
                               return_value=(None, "rebinds to loopback")):
            code, r = probe_mod.probe("GET", url, scope, receipts,
                                      min_interval=0)
        self.assertEqual(code, 3)
        self.assertIn("dns guard", r["reason"])

        class FakeResp:
            status = 200
            headers = {}

            def read(self, n=-1):
                return b"x" * (probe_mod.MAX_BYTES + 5)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        with mock.patch.object(probe_mod, "resolve_and_check",
                               return_value=("93.184.216.34", "ok")):
            code, r = probe_mod.probe(
                "GET", url, scope, receipts, min_interval=0,
                opener=lambda req, timeout=None: FakeResp())
        self.assertEqual(code, 0)
        self.assertEqual(r["pinned_ip"], "93.184.216.34")
        self.assertTrue(r["truncated"])

    def test_receipt_helpers(self):
        self.assertIsNone(probe_mod.last_receipt_time(self.dir / "none"))
        path = self.dir / "r.jsonl"
        probe_mod.write_receipt(path, {"ts_epoch": 10.5})
        with open(path, "a", encoding="utf-8") as fh:
            fh.write("not json\n\n")
        probe_mod.write_receipt(path, {"other": 1})
        self.assertEqual(probe_mod.last_receipt_time(path), 10.5)
        self.assertNotEqual(
            probe_mod.request_hash("GET", "http://x.test/", b"a"),
            probe_mod.request_hash("GET", "http://x.test/", b"b"))
        self.assertEqual(
            probe_mod.request_hash("get", "http://x.test/"),
            probe_mod.request_hash("GET", "http://x.test/", None))
        self.assertTrue(probe_mod._now().endswith("+00:00"))
        self.assertEqual(len(probe_mod._receipt_id("GET", "u", "t")), 16)

    def test_main_paths_and_self_test(self):
        with self.server() as srv:
            scope_file = self.write(
                "scope.txt",
                "127.0.0.1\n"
                f"endpoint: GET {srv.base}/invoices\n"
                f"endpoint: POST {srv.base}/invoices\n")
            receipts = self.dir / "r.jsonl"
            rc, out, _ = run_main(probe_mod, [
                "GET", srv.base + "/invoices", "--scope", str(scope_file),
                "--receipts", str(receipts), "--min-interval", "0"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["status"], 200)
            approval = self.write("approval.json", json.dumps({
                "request_hash": probe_mod.request_hash(
                    "POST", srv.base + "/invoices", b"{}"),
                "approver_role": "reviewer", "requester_role": "hunter"}))
            rc, out, _ = run_main(probe_mod, [
                "POST", srv.base + "/invoices", "--scope", str(scope_file),
                "--receipts", str(receipts), "--min-interval", "0",
                "--allow-mutating", "--approval", str(approval),
                "--body", "{}"])
            self.assertEqual(rc, 0)
            rc, out, _ = run_main(probe_mod, [
                "POST", srv.base + "/invoices", "--print-request-hash",
                "--body", "{}"])
            self.assertEqual(rc, 0)
            self.assertEqual(out.strip(), probe_mod.request_hash(
                "POST", srv.base + "/invoices", b"{}"))
        rc, _o, err = run_main(probe_mod, ["GET"])
        self.assertEqual(rc, 2)
        rc, _o, err = run_main(probe_mod, ["GET", "http://127.0.0.1/x"])
        self.assertEqual(rc, 2)
        self.assertIn("--scope is required", err)
        rc, _o, err = run_main(probe_mod, [
            "GET", "http://127.0.0.1/x", "--scope",
            str(self.dir / "missing-scope")])
        self.assertEqual(rc, 2)
        rc, out, _ = run_main(probe_mod, ["self-test"])
        self.assertEqual(rc, 0)
        self.assertIn("PASS", out)


# ------------------------------------------------------------------- idor

VICTIM_BODY = ("victim invoice 42 total 100 address private street "
               "account 998877 ") * 4


class IdorServerTests(TmpDirTest):
    def setUp(self):
        super().setUp()
        self.attacker = self.write("attacker.txt", "session=attacker-secret")
        self.victim = self.write("victim.txt", "session=victim-secret")
        self.state = {"item_alive": True}

        def cookie(handler):
            return handler.headers.get("Cookie", "")

        def invoice_vuln(handler, body):
            if cookie(handler) in ("session=attacker-secret",
                                   "session=victim-secret"):
                return 200, {}, VICTIM_BODY
            return 401, {}, "login required"

        def invoice_secure(handler, body):
            if cookie(handler) == "session=victim-secret":
                return 200, {}, VICTIM_BODY
            if cookie(handler) == "session=attacker-secret":
                return 403, {}, "forbidden"
            return 401, {}, "login required"

        def item(handler, body):
            if handler.command == "DELETE":
                if not cookie(handler):
                    return 401, {}, "login"
                if cookie(handler) == "session=attacker-secret":
                    self.state["item_alive"] = False
                    return 204, {}, ""
                return (200, {}, "deleted") if self.state["item_alive"] \
                    else (404, {}, "gone")
            return 200, {}, "item"

        def note(handler, body):
            if not cookie(handler):
                return 401, {}, "login"
            return 200, {}, ""

        self.routes = {
            "/invoice/42": invoice_vuln,
            "/secure/42": invoice_secure,
            "/public": (200, {}, VICTIM_BODY),
            "/item/7": item,
            "/note/9": note,
            "/redir": (302, {"Location": "/invoice/42"}, "go"),
        }

    def run_idor(self, srv, paths, extra=()):
        urls = self.write("urls.txt", "# comment\n\n" + "\n".join(
            srv.base + p for p in paths) + "\n")
        out = self.dir / "result.json"
        rc, stdout, err = run_main(idor, [
            "--urls", str(urls), "--attacker", str(self.attacker),
            "--victim", str(self.victim), "--out", str(out), *extra])
        return rc, stdout, err, out

    def test_candidate_secure_and_public(self):
        with LoopbackServer(self.routes) as srv:
            rc, stdout, _err, out = self.run_idor(
                srv, ["/invoice/42", "/secure/42", "/public"])
        self.assertEqual(rc, 0)
        self.assertIn("1 candidate(s)", stdout)
        self.assertIn("[CANDIDATE] GET", stdout)
        payload = json.loads(out.read_text())
        self.assertEqual(payload["candidate_count"], 1)
        by_path = {urlsplit(r["url"]).path: r for r in payload["results"]}
        self.assertTrue(by_path["/invoice/42"]["candidate"])
        self.assertFalse(by_path["/secure/42"]["candidate"])
        self.assertIn("attacker blocked", by_path["/secure/42"]["reason"])
        self.assertFalse(by_path["/public"]["candidate"])
        self.assertIn("public content", by_path["/public"]["reason"])
        blob = out.read_text() + stdout
        self.assertNotIn("attacker-secret", blob)
        self.assertNotIn("victim-secret", blob)
        self.assertNotIn("private street", blob)

    def test_json_stdout_no_file_and_id_substitution(self):
        with LoopbackServer(self.routes) as srv:
            urls = self.write("urls.txt", srv.base + "/invoice/{id}\n")
            rc, stdout, _ = run_main(idor, [
                "--urls", str(urls), "--attacker", str(self.attacker),
                "--victim", str(self.victim), "--out", "-", "--json",
                "--id", "42", "--min-body", "10", "--similarity", "0.9"])
        self.assertEqual(rc, 0)
        payload = json.loads(stdout)
        self.assertEqual(payload["candidate_count"], 1)
        self.assertTrue(payload["results"][0]["url"].endswith("/42"))

    def test_mutating_delete_and_post_body_template(self):
        with LoopbackServer(self.routes) as srv:
            rc, stdout, _err, out = self.run_idor(
                srv, ["/item/{id}"], extra=[
                    "--methods", "DELETE", "--i-confirm-scope",
                    "--id", "7"])
            self.assertEqual(rc, 0)
            payload = json.loads(out.read_text())
            self.assertTrue(payload["results"][0]["candidate"])
            self.assertIn("already", payload["results"][0]["reason"])
            rc, _stdout, _err, out = self.run_idor(
                srv, ["/note/9"], extra=[
                    "--methods", "POST", "--i-confirm-scope",
                    "--body-template", '{"note": "x-{id}"}', "--id", "9"])
            self.assertEqual(rc, 0)
            payload = json.loads(out.read_text())
            self.assertTrue(payload["results"][0]["candidate"])
            bodies = [r["body"] for r in srv.requests
                      if r["path"] == "/note/9"]
            self.assertTrue(all(b == b'{"note": "x-9"}' for b in bodies))

    def test_fetch_direct(self):
        with LoopbackServer(self.routes) as srv:
            resp = idor.fetch(srv.base + "/invoice/42",
                              "session=victim-secret", 5)
            self.assertEqual(resp["status"], 200)
            self.assertEqual(resp["body_text"], VICTIM_BODY)
            resp = idor.fetch(srv.base + "/redir", None, 5)
            self.assertEqual(resp["status"], 302)
            resp = idor.fetch(srv.base + "/note/9",
                              "session=attacker-secret", 5, method="POST",
                              body=b"{}", content_type="application/json")
            self.assertEqual(resp["status"], 200)
            sent = srv.requests[-1]["headers"]
            self.assertEqual(sent.get("Content-Type"), "application/json")
        resp = idor.fetch(f"http://127.0.0.1:{closed_port()}/x", None, 2)
        self.assertIsNone(resp["status"])
        self.assertTrue(resp["error"])
        self.assertEqual(idor.public_view(resp)["status"], None)

    def test_main_validation(self):
        urls = self.write("urls.txt", "http://127.0.0.1:9/x\n")
        base = ["--urls", str(urls), "--attacker", str(self.attacker),
                "--victim", str(self.victim)]
        cases = [
            base + ["--similarity", "1.5"],
            base + ["--timeout", "0"],
            base + ["--methods", "FETCH"],
            base + ["--methods", ""],
            base + ["--methods", "GET,GET"],
            base + ["--methods", "DELETE"],       # no confirm-scope
            ["--urls", str(urls), "--attacker", str(self.attacker),
             "--victim", str(self.attacker)],     # identical sessions
            ["--urls", str(urls), "--attacker",
             str(self.dir / "missing"), "--victim", str(self.victim)],
            ["--urls", str(self.dir / "missing"),
             "--attacker", str(self.attacker),
             "--victim", str(self.victim)],
        ]
        for argv in cases:
            rc, _o, err = run_main(idor, argv)
            self.assertEqual(rc, 2, argv)
            self.assertTrue(err.strip(), argv)
        bad = self.write("bad.txt", "ftp://example.com/x\n")
        rc, _o, _e = run_main(idor, ["--urls", str(bad), "--attacker",
                                     str(self.attacker), "--victim",
                                     str(self.victim)])
        self.assertEqual(rc, 2)
        empty = self.write("empty.txt", "# only comments\n\n")
        rc, _o, _e = run_main(idor, ["--urls", str(empty), "--attacker",
                                     str(self.attacker), "--victim",
                                     str(self.victim)])
        self.assertEqual(rc, 2)
        many = self.write("many.txt", "\n".join(
            f"http://127.0.0.1:9/{i}" for i in range(501)))
        rc, _o, err = run_main(idor, ["--urls", str(many), "--attacker",
                                      str(self.attacker), "--victim",
                                      str(self.victim)])
        self.assertEqual(rc, 2)
        self.assertIn("cap of 500", err)
        hundred = self.write("hundred.txt", "\n".join(
            f"http://127.0.0.1:9/{i}" for i in range(101)))
        rc, _o, err = run_main(idor, [
            "--urls", str(hundred), "--attacker", str(self.attacker),
            "--victim", str(self.victim),
            "--methods", "GET,POST,PUT,PATCH,DELETE",
            "--i-confirm-scope"])
        self.assertEqual(rc, 2)
        self.assertIn("exceeds cap of 1500", err)

    def test_out_unwritable(self):
        with LoopbackServer(self.routes) as srv:
            urls = self.write("urls.txt", srv.base + "/public\n")
            rc, _o, err = run_main(idor, [
                "--urls", str(urls), "--attacker", str(self.attacker),
                "--victim", str(self.victim), "--out", str(self.dir)])
        self.assertEqual(rc, 2)
        self.assertIn("cannot write", err)


def fake_resp(status, body, error=None):
    return {"status": status, "body_text": body, "length": len(body),
            "error": error,
            "sha256": hashlib.sha256(body.encode()).hexdigest()
            if status is not None else None}


class IdorJudgeBranchTests(TmpDirTest):
    def test_judge_all_branches(self):
        body = VICTIM_BODY
        cand, reason, sims = idor.judge(
            fake_resp(200, body), fake_resp(200, body),
            fake_resp(401, "login"), 0.85, 10)
        self.assertTrue(cand)
        self.assertEqual(sims["attacker_victim"], 1.0)
        cand, reason, _ = idor.judge(
            fake_resp(None, "", error="boom"), fake_resp(200, body),
            fake_resp(401, "login"), 0.85, 10)
        self.assertFalse(cand)
        self.assertIn("inconclusive", reason)
        cand, reason, _ = idor.judge(
            fake_resp(200, body), fake_resp(500, "err"),
            fake_resp(401, "login"), 0.85, 10)
        self.assertFalse(cand)
        self.assertIn("victim did not get 2xx", reason)
        cand, reason, _ = idor.judge(
            fake_resp(200, "tiny"), fake_resp(200, "tiny"),
            fake_resp(401, "login"), 0.85, 100)
        self.assertFalse(cand)
        self.assertIn("too small", reason)
        cand, reason, _ = idor.judge(
            fake_resp(200, "attacker own data " * 10),
            fake_resp(200, body), fake_resp(401, "login"), 0.85, 10)
        self.assertFalse(cand)
        self.assertIn("differs", reason)
        cand, reason, _ = idor.judge(
            fake_resp(204, ""), fake_resp(404, "gone"),
            fake_resp(401, "login"), 0.85, 10, method="DELETE")
        self.assertTrue(cand)
        cand, reason, _ = idor.judge(
            fake_resp(200, ""), fake_resp(200, ""),
            fake_resp(401, "login"), 0.85, 10, method="POST")
        self.assertTrue(cand)
        self.assertIn("small/empty", reason)

    def test_similarity_and_load_session(self):
        self.assertEqual(idor.similarity(fake_resp(200, ""),
                                         fake_resp(200, "")), 1.0)
        self.assertEqual(idor.similarity(fake_resp(200, "abc"),
                                         fake_resp(200, "")), 0.0)
        sim = idor.similarity(fake_resp(200, "hello world"),
                              fake_resp(200, "hello there"))
        self.assertTrue(0 < sim < 1)
        state = self.write("s.json", json.dumps({"cookies": [
            {"name": "a", "value": "1"}, {"bad": True}]}))
        self.assertEqual(idor.load_session(state), "a=1")
        for name, text in [("e.txt", ""), ("b.json", "{bad"),
                           ("n.json", '{"cookies": []}'),
                           ("p.json", '{"cookies": [{"name": "x"}]}'),
                           ("j.txt", "junk")]:
            with self.assertRaises(ValueError, msg=name):
                idor.load_session(self.write(name, text))
        with self.assertRaises(ValueError):
            idor.load_session(self.dir / "missing")


# ---------------------------------------------------------- evidence_media

PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32

FAKE_CHROMIUM = """#!/usr/bin/env python3
import sys
dest = [a.split("=", 1)[1] for a in sys.argv if a.startswith("--screenshot=")]
if dest:
    with open(dest[0], "wb") as fh:
        fh.write(%r)
""" % PNG_BYTES


class EvidenceMediaTests(TmpDirTest):
    def fake_chromium(self, body=FAKE_CHROMIUM):
        path = self.dir / "fake-chromium"
        path.write_text(body, encoding="utf-8")
        path.chmod(0o755)
        return str(path)

    def test_redact_and_redact_url(self):
        self.assertEqual(media.redact(""), "")
        self.assertIsNone(media.redact(None))
        text = media.redact(
            "see https://x.test/cb?token=abc123&page=2 and "
            "password=hunter2 Authorization: Bearer abcdefghij")
        self.assertNotIn("abc123", text)
        self.assertNotIn("hunter2", text)
        self.assertNotIn("abcdefghij", text)
        self.assertIn("page=2", text)
        url = media.redact_url(
            "https://user:pw@127.0.0.1:8080/p?api_key=sekret&ok=1"
            "&session=&code=xyz#frag")
        self.assertNotIn("sekret", url)
        self.assertNotIn("user", url)
        self.assertNotIn("frag", url)
        self.assertIn("ok=1", url)
        self.assertIn("127.0.0.1:8080", url)
        self.assertEqual(media._frame_url("http://127.0.0.1/p?a=1#top", 3),
                         "http://127.0.0.1/p?a=1&__evidence_frame=3#top")

    def test_check_scope(self):
        media.check_scope("http://localhost:8080/x")
        for bad in ("http://example.com/x", "ws://127.0.0.1/x",
                    "http://u:p@127.0.0.1/x"):
            with self.assertRaises(ValueError, msg=bad):
                media.check_scope(bad)
        scope = self.write("scope.txt", "127.0.0.1\n")
        media.check_scope("http://127.0.0.1:9/x", str(scope))
        with self.assertRaises(ValueError):
            media.check_scope("http://example.com/x", str(scope))

    def test_find_chromium_and_playwright_status(self):
        fake = self.fake_chromium()
        with mock.patch.dict(os.environ, {"CHROMIUM_PATH": fake}):
            self.assertEqual(media.find_chromium(), fake)
        with mock.patch.dict(os.environ, {"CHROMIUM_PATH": "/no/such"}), \
                mock.patch.object(media.shutil, "which",
                                  return_value="/usr/bin/chromium"):
            self.assertEqual(media.find_chromium(), "/usr/bin/chromium")
        with mock.patch.dict(sys.modules, {"playwright": None,
                                           "playwright.sync_api": None}):
            available, reason = media.playwright_status()
        self.assertFalse(available)
        self.assertTrue(reason)

    def test_fetch_metadata_redacts_title_and_headers(self):
        routes = {"/page": (200, {
            "Content-Type": "text/html",
            "X-Auth-Token": "header-secret",
            "X-Debug": "token=debug-secret",
            "Server": "loopback"},
            "<html><title>  Finding   token=title-secret </title>"
            "<body>x</body></html>"),
            "/notitle": (200, {"Content-Type": "text/html"}, "<p>hi</p>")}
        with LoopbackServer(routes) as srv:
            meta = media.fetch_metadata(
                srv.base + "/page?token=query-secret&ok=1")
            self.assertEqual(meta["status"], 200)
            blob = json.dumps(meta)
            for secret in ("header-secret", "debug-secret",
                           "title-secret", "query-secret"):
                self.assertNotIn(secret, blob)
            self.assertIn("Finding", meta["title"])
            meta = media.fetch_metadata(srv.base + "/notitle")
            self.assertEqual(meta["title"], "")
            meta = media.fetch_metadata(srv.base + "/missing")
            self.assertIn("fetch_error", meta)
        meta = media.fetch_metadata(
            f"http://127.0.0.1:{closed_port()}/x", timeout=2)
        self.assertIsNone(meta["status"])
        self.assertIn("fetch_error", meta)

    def test_chromium_shot_fake_and_failures(self):
        dest = self.dir / "shot.png"
        media._chromium_shot(self.fake_chromium(), "http://127.0.0.1/",
                             dest)
        self.assertEqual(dest.read_bytes(), PNG_BYTES)
        failing = self.fake_chromium(
            "#!/usr/bin/env python3\nimport sys; sys.stderr.write('nope\\n')\n")
        with self.assertRaises(RuntimeError):
            media._chromium_shot(failing, "http://127.0.0.1/",
                                 self.dir / "x.png")
        not_png = self.fake_chromium(
            "#!/usr/bin/env python3\nimport sys\n"
            "dest=[a.split('=',1)[1] for a in sys.argv "
            "if a.startswith('--screenshot=')][0]\n"
            "open(dest,'wb').write(b'not a png at all')\n")
        with self.assertRaises(RuntimeError):
            media._chromium_shot(not_png, "http://127.0.0.1/",
                                 self.dir / "y.png")

    def test_capture_chromium_frames_kept_without_ffmpeg(self):
        outdir = self.dir / "pack"
        outdir.mkdir()
        with mock.patch.dict(os.environ,
                             {"CHROMIUM_PATH": self.fake_chromium()}), \
                mock.patch.object(media.shutil, "which",
                                  return_value=None):
            result = media.capture_chromium(
                "http://127.0.0.1:9/page", outdir, frames=3)
        self.assertEqual(result["engine"], "chromium-headless")
        self.assertTrue(result["frames_kept"])
        self.assertIsNone(result["video"])
        self.assertIn("ffmpeg not found", result["note"])
        self.assertEqual(
            len(list((outdir / "frames").glob("*.png"))), 3)

    def test_capture_chromium_ffmpeg_success_and_failure(self):
        fake_ffmpeg = self.dir / "ffmpeg"
        fake_ffmpeg.write_text(
            "#!/usr/bin/env python3\nimport sys\n"
            "open(sys.argv[-1], 'wb').write(b'fake-mp4')\n",
            encoding="utf-8")
        fake_ffmpeg.chmod(0o755)
        outdir = self.dir / "pack2"
        outdir.mkdir()
        with mock.patch.dict(os.environ,
                             {"CHROMIUM_PATH": self.fake_chromium()}), \
                mock.patch.object(media.shutil, "which",
                                  return_value=str(fake_ffmpeg)):
            result = media.capture_chromium(
                "http://127.0.0.1:9/page", outdir, frames=2)
        self.assertTrue(result["video"].endswith("video.mp4"))
        self.assertFalse(result["frames_kept"])
        self.assertFalse((outdir / "frames").exists())

        bad_ffmpeg = self.dir / "ffmpeg-bad"
        bad_ffmpeg.write_text(
            "#!/usr/bin/env python3\nimport sys\n"
            "sys.stderr.write('encode died\\n'); sys.exit(1)\n",
            encoding="utf-8")
        bad_ffmpeg.chmod(0o755)
        outdir2 = self.dir / "pack3"
        outdir2.mkdir()
        with mock.patch.dict(os.environ,
                             {"CHROMIUM_PATH": self.fake_chromium()}), \
                mock.patch.object(media.shutil, "which",
                                  return_value=str(bad_ffmpeg)):
            result = media.capture_chromium(
                "http://127.0.0.1:9/page", outdir2, frames=1)
        self.assertIsNone(result["video"])
        self.assertIn("ffmpeg failed", result["note"])
        with mock.patch.object(media, "find_chromium", return_value=None):
            with self.assertRaises(RuntimeError):
                media.capture_chromium("http://127.0.0.1/", self.dir)

    def test_sha256_and_manifest(self):
        outdir = self.dir / "pack"
        (outdir / "frames").mkdir(parents=True)
        (outdir / "screenshot.png").write_bytes(PNG_BYTES)
        (outdir / "frames" / "frame-000.png").write_bytes(PNG_BYTES)
        (outdir / "manifest.json").write_text("old", encoding="utf-8")
        self.assertEqual(media.sha256_of(outdir / "screenshot.png"),
                         hashlib.sha256(PNG_BYTES).hexdigest())
        manifest = media.write_manifest(
            outdir,
            {"engine": "chromium-headless", "note": "n",
             "redact_selectors": [".secret"]},
            {"url": "http://127.0.0.1/p", "title": "t"})
        paths = {f["path"] for f in manifest["files"]}
        self.assertEqual(paths, {"screenshot.png", "frames/frame-000.png"})
        self.assertIn("selectors masked", manifest["pixel_redaction"])
        self.assertTrue(manifest["captured_at_wib"])
        manifest = media.write_manifest(
            outdir, {"engine": "playwright"},
            {"url": "http://127.0.0.1/p", "title": ""})
        self.assertIn("check the PNG", manifest["pixel_redaction"])

    def test_capture_orchestration_chromium_path(self):
        routes = {"/page": (200, {"Content-Type": "text/html"},
                            "<title>Evidence</title>body")}
        with LoopbackServer(routes) as srv, \
                mock.patch.dict(os.environ,
                                {"CHROMIUM_PATH": self.fake_chromium()}), \
                mock.patch.object(media.shutil, "which",
                                  return_value=None):
            outcome = media.capture(
                srv.base + "/page?token=query-secret", self.dir / "pack",
                frames=2, note="IDOR password=note-secret",
                redact_selectors=(".token",), prefer_playwright=False)
        self.assertEqual(outcome["result"]["engine"], "chromium-headless")
        self.assertIn("chromium headless requested",
                      outcome["result"]["fallback_reason"])
        self.assertIn("not applied", outcome["result"]["note"])
        metadata = json.loads(
            (self.dir / "pack" / "metadata.json").read_text())
        blob = json.dumps(metadata) + json.dumps(outcome["manifest"])
        self.assertNotIn("query-secret", blob)
        self.assertNotIn("note-secret", blob)
        self.assertEqual(metadata["title"], "Evidence")

    def test_capture_playwright_fallbacks(self):
        routes = {"/page": (200, {"Content-Type": "text/html"},
                            "<title>T</title>")}
        with LoopbackServer(routes) as srv:
            url = srv.base + "/page"
            with mock.patch.object(media, "playwright_status",
                                   return_value=(False, "not installed")), \
                    mock.patch.dict(os.environ, {
                        "CHROMIUM_PATH": self.fake_chromium()}), \
                    mock.patch.object(media.shutil, "which",
                                      return_value=None):
                outcome = media.capture(url, self.dir / "p1", frames=1)
            self.assertIn("playwright unavailable",
                          outcome["result"]["fallback_reason"])
            with mock.patch.object(media, "playwright_status",
                                   return_value=(True, "")), \
                    mock.patch.object(
                        media, "capture_playwright",
                        side_effect=RuntimeError("browser died")), \
                    mock.patch.dict(os.environ, {
                        "CHROMIUM_PATH": self.fake_chromium()}), \
                    mock.patch.object(media.shutil, "which",
                                      return_value=None):
                outcome = media.capture(url, self.dir / "p2", frames=1)
            self.assertIn("playwright failed",
                          outcome["result"]["fallback_reason"])

            def fake_pw(url_, outdir, selectors=(), wait_ms=1500):
                Path(outdir, "screenshot.png").write_bytes(PNG_BYTES)
                Path(outdir, "video.webm").write_bytes(b"webm")
                return {"engine": "playwright",
                        "screenshot": str(Path(outdir, "screenshot.png")),
                        "video": str(Path(outdir, "video.webm")),
                        "frames_kept": False, "note": ""}

            with mock.patch.object(media, "playwright_status",
                                   return_value=(True, "")), \
                    mock.patch.object(media, "capture_playwright", fake_pw):
                outcome = media.capture(url, self.dir / "p3",
                                        redact_selectors=(".x",))
            self.assertEqual(outcome["result"]["engine"], "playwright")
            self.assertEqual(outcome["result"]["fallback_reason"], "")

    def test_capture_playwright_with_fake_module(self):
        calls = []

        class FakePage:
            def goto(self, url, wait_until=None, timeout=None):
                calls.append(("goto", url))

            def evaluate(self, script, selector):
                calls.append(("evaluate", selector))

            def wait_for_timeout(self, ms):
                calls.append(("wait", ms))

            def screenshot(self, path):
                Path(path).write_bytes(PNG_BYTES)

            @property
            def mouse(self):
                return types.SimpleNamespace(
                    wheel=lambda x, y: calls.append(("wheel", y)))

        class FakeContext:
            def __init__(self, video_dir):
                self.video_dir = video_dir

            def new_page(self):
                return FakePage()

            def close(self):
                Path(self.video_dir, "rec.webm").write_bytes(b"webm")

        class FakeBrowser:
            def __init__(self, video_dir):
                self.video_dir = video_dir

            def new_context(self, viewport=None, record_video_dir=None,
                            record_video_size=None):
                return FakeContext(record_video_dir)

            def close(self):
                calls.append(("browser-close",))

        class FakePW:
            def __enter__(self):
                return types.SimpleNamespace(chromium=types.SimpleNamespace(
                    launch=lambda: FakeBrowser(None)))

            def __exit__(self, *exc):
                return False

        fake_module = types.ModuleType("playwright.sync_api")
        fake_module.sync_playwright = lambda: FakePW()
        outdir = self.dir / "pw"
        outdir.mkdir()
        with mock.patch.dict(sys.modules,
                             {"playwright.sync_api": fake_module}):
            result = media.capture_playwright(
                "http://127.0.0.1/page", outdir,
                redact_selectors=(".secret",), wait_ms=10)
        self.assertEqual(result["engine"], "playwright")
        self.assertTrue(result["video"].endswith("video.webm"))
        self.assertIn(("evaluate", ".secret"), calls)
        self.assertFalse((outdir / "_video_tmp").exists())

    def test_main_success_refused_and_failed(self):
        routes = {"/page": (200, {"Content-Type": "text/html"},
                            "<title>T</title>")}
        with LoopbackServer(routes) as srv, \
                mock.patch.dict(os.environ,
                                {"CHROMIUM_PATH": self.fake_chromium()}), \
                mock.patch.object(media.shutil, "which",
                                  return_value=None):
            rc, out, _ = run_main(media, [
                "--url", srv.base + "/page", "--out",
                str(self.dir / "pack"), "--frames", "1",
                "--no-playwright", "--note", "finding"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["engine"], "chromium-headless")
        rc, _o, err = run_main(media, [
            "--url", "http://example.com/x", "--out",
            str(self.dir / "nope")])
        self.assertEqual(rc, 2)
        self.assertIn("refused", err)
        with mock.patch.object(media, "playwright_status",
                               return_value=(False, "no")), \
                mock.patch.object(media, "find_chromium",
                                  return_value=None):
            rc, _o, err = run_main(media, [
                "--url", "http://127.0.0.1:9/page", "--out",
                str(self.dir / "fail"), "--frames", "1"])
        self.assertEqual(rc, 3)
        self.assertIn("capture failed", err)


# ----------------------------------------------------------------- apimap

OPENAPI_SPEC = {
    "openapi": "3.0.0",
    "components": {
        "parameters": {
            "Tenant": {"name": "tenant_id", "in": "query",
                       "required": True,
                       "schema": {"type": "string", "format": "uuid"}}},
        "schemas": {
            "Order": {"type": "object", "required": ["user_id"],
                      "properties": {
                          "user_id": {"type": "integer",
                                      "format": "int64"},
                          "items": {"type": "array",
                                    "items": {"type": "string"}},
                          "address": {"type": "object",
                                      "required": ["zip"],
                                      "properties": {
                                          "zip": {"type": "string"},
                                          "note": {"type": ["string",
                                                            "null"]}}}}},
            "a/b": {"type": "string"}}},
    "paths": {
        "/orders/{orderId}": {
            "parameters": [{"$ref": "#/components/parameters/Tenant"},
                           {"name": "trace", "in": "header"}],
            "get": {"parameters": [
                {"name": "orderId", "in": "path", "required": True,
                 "schema": {"type": "integer"}},
                {"name": "verbose", "in": "query",
                 "schema": {"type": "boolean"}},
                {"bogus": True}, "junk"]},
            "post": {"requestBody": {"content": {
                "application/json": {"schema": {
                    "$ref": "#/components/schemas/Order"}}}}},
            "delete": {}},
        "/health": {"get": {}},
        "/legacy/{account_uuid}": {
            "post": {"parameters": [
                {"name": "payload", "in": "body", "required": True,
                 "schema": {"type": "object",
                            "properties": {"id": {"type": "integer"}}}}]}},
        "/plain": {"post": {"requestBody": {"content": {
            "text/plain": {"schema": {"type": "string"}}}}}},
        "/broken": "not-a-dict",
        "/odd": {"get": "not-a-dict", "parameters": []},
    },
}

GRAPHQL_SPEC = {"data": {"__schema": {
    "queryType": {"name": "Query"},
    "mutationType": {"name": "Mutation"},
    "subscriptionType": {"name": "Subscription"},
    "types": [
        {"name": "Query", "fields": [
            {"name": "user", "args": [
                {"name": "userId", "type": {"kind": "NON_NULL",
                                            "ofType": {"kind": "SCALAR",
                                                       "name": "ID"}}},
                {"name": "tags", "type": {"kind": "LIST",
                                          "ofType": {"kind": "NON_NULL",
                                                     "ofType": {
                                                         "kind": "SCALAR",
                                                         "name": "String"}}}}]},
            {"name": "health", "args": []}]},
        {"name": "Mutation", "fields": [
            {"name": "deleteOrder", "args": [
                {"name": "order_id", "type": {"kind": "SCALAR",
                                              "name": "ID"}}]}]},
        {"name": "Subscription", "fields": [
            {"name": "events", "args": []}]},
        {"name": "User", "fields": []},
        "junk",
    ]}}}

YAML_SPEC = """\
# a small OpenAPI spec
openapi: 3.0.0
info:
  title: "Lane API"
  version: '1'
  count: 3
  ratio: 1.5
  beta: true
  stable: false
  nothing: null
  tags: ['a', 'b']
  limits: {"max": 10}
paths:
  /users/{userId}:
    get:
      parameters:
        - name: userId
          in: path
          required: true
          schema:
            type: integer
        - name: q
          in: query
  /health:
    get: {}
servers:
  - url: http://127.0.0.1
  -
    url: http://localhost
empty_list:
  - one
  - 2
"""


class ApimapTests(TmpDirTest):
    def test_openapi_rows_full(self):
        rows = apimap.openapi_rows(OPENAPI_SPEC)
        by_key = {(r[0], r[1], r[2]): r for r in rows}
        self.assertEqual(
            by_key[("/orders/{orderId}", "GET", "tenant_id")][3:],
            ("query", "yes", "string(uuid)"))
        self.assertEqual(
            by_key[("/orders/{orderId}", "GET", "orderId")][5], "integer")
        self.assertEqual(
            by_key[("/orders/{orderId}", "POST", "user_id")][3:],
            ("body", "yes", "integer(int64)"))
        self.assertEqual(
            by_key[("/orders/{orderId}", "POST", "items")][5],
            "array<string>")
        self.assertEqual(
            by_key[("/orders/{orderId}", "POST", "address.zip")][4], "yes")
        self.assertEqual(
            by_key[("/orders/{orderId}", "POST", "address.note")][5],
            "string|null")
        # undeclared path var still appears (legacy POST)
        self.assertIn(("/legacy/{account_uuid}", "POST", "account_uuid"),
                      by_key)
        self.assertIn(("/legacy/{account_uuid}", "POST", "id"), by_key)
        self.assertIn(("/health", "GET", ""), by_key)
        self.assertIn(("/plain", "POST", "(body)"), by_key)
        candidates = apimap.idor_candidates(rows)
        joined = "\n".join(candidates)
        for needle in ("orderId", "tenant_id", "user_id", "account_uuid"):
            self.assertIn(needle, joined)
        self.assertEqual(len(candidates), len(set(candidates)))

    def test_schema_and_ref_helpers(self):
        self.assertEqual(apimap._schema_type(None), "")
        self.assertEqual(apimap._schema_type({"type": "array"}), "array")
        self.assertEqual(apimap._schema_type({"format": "uuid"}), "")
        spec = {"components": {"schemas": {"a/b": {"type": "string"},
                                           "x~y": {"type": "integer"}}}}
        self.assertEqual(apimap._resolve_ref(
            spec, {"$ref": "#/components/schemas/a~1b"}), {"type": "string"})
        self.assertEqual(apimap._resolve_ref(
            spec, {"$ref": "#/components/schemas/x~0y"}),
            {"type": "integer"})
        external = {"$ref": "https://example.com/schema.json"}
        self.assertIs(apimap._resolve_ref(spec, external), external)
        missing = {"$ref": "#/components/schemas/nope"}
        self.assertIs(apimap._resolve_ref(spec, missing), missing)
        self.assertEqual(apimap._schema_fields(spec, "junk"), [])
        deep = {"type": "string"}
        for name in ("d", "c", "b", "a"):
            deep = {"type": "object", "properties": {name: deep}}
        names = [r[0] for r in apimap._schema_fields(spec, deep)]
        self.assertIn("a.b.c", names)

    def test_graphql_rows_variants(self):
        rows = apimap.graphql_rows(GRAPHQL_SPEC)
        by_key = {(r[0], r[1], r[2]): r for r in rows}
        self.assertEqual(by_key[("Query.user", "QUERY", "userId")][3:],
                         ("argument", "yes", "ID!"))
        self.assertEqual(by_key[("Query.user", "QUERY", "tags")][5],
                         "[String!]")
        self.assertIn(("Query.health", "QUERY", ""), by_key)
        self.assertIn(("Mutation.deleteOrder", "MUTATION", "order_id"),
                      by_key)
        self.assertIn(("Subscription.events", "SUBSCRIPTION", ""), by_key)
        candidates = apimap.idor_candidates(rows)
        self.assertTrue(any("userId" in c for c in candidates))
        # __schema wrapper and bare-types fallback roots
        rows2 = apimap.graphql_rows(
            {"__schema": GRAPHQL_SPEC["data"]["__schema"]})
        self.assertEqual(len(rows2), len(rows))
        bare = {"types": [{"name": "Query", "fields": [
            {"name": "me", "args": []}]},
            {"name": "Mutation", "fields": []}]}
        self.assertEqual(apimap.graphql_rows(bare),
                         [("Query.me", "QUERY", "", "", "", "")])
        self.assertEqual(apimap.graphql_rows({"types": []}), [])
        self.assertEqual(apimap._gql_type(None), "")
        self.assertEqual(apimap._gql_type({"kind": "OBJECT"}), "")

    def test_idor_param_names(self):
        for yes in ("id", "ID", "userId", "user_id", "uuid", "accountUuid",
                    "account_uuid", "guid", "orderGUID", "x9Id"):
            self.assertTrue(apimap.is_idor_param(yes), yes)
        for no in ("", None, "valid", "grid", "identity", "user", "id2"):
            self.assertFalse(apimap.is_idor_param(no), no)
        rows = [("/a", "GET", "nested.user_id", "body", "yes", "int"),
                ("/a", "GET", "nested.user_id", "body", "yes", "int"),
                ("/a", "GET", "valid", "query", "no", "bool"),
                ("/a", "GET", "", "", "", "")]
        self.assertEqual(apimap.idor_candidates(rows),
                         ["GET /a nested.user_id (body)"])

    def test_render_csv_md(self):
        rows = [("/a|b", "GET", "userId", "query", "yes", "integer"),
                ("/c", "POST", "", "", "", "")]
        csv_text = apimap.render_csv(rows)
        self.assertIn("endpoint,method,parameter", csv_text)
        self.assertIn("/a|b,GET,userId", csv_text)
        md = apimap.render_md(rows, ["GET /a|b userId (query)"])
        self.assertIn("/a\\|b", md)
        self.assertIn("## IDOR candidates", md)
        self.assertIn("- (none)", apimap.render_md(rows, []))

    def test_mini_yaml_full_and_errors(self):
        spec = apimap.parse_yaml(YAML_SPEC, force_fallback=True)
        self.assertEqual(spec["info"]["title"], "Lane API")
        self.assertEqual(spec["info"]["version"], "1")
        self.assertEqual(spec["info"]["count"], 3)
        self.assertEqual(spec["info"]["ratio"], 1.5)
        self.assertIs(spec["info"]["beta"], True)
        self.assertIs(spec["info"]["stable"], False)
        self.assertIsNone(spec["info"]["nothing"])
        self.assertEqual(spec["info"]["tags"], ["a", "b"])
        self.assertEqual(spec["info"]["limits"], {"max": 10})
        self.assertEqual(spec["servers"][0]["url"], "http://127.0.0.1")
        self.assertEqual(spec["servers"][1]["url"], "http://localhost")
        self.assertEqual(spec["empty_list"], ["one", 2])
        rows = apimap.openapi_rows(spec)
        self.assertTrue(any(r[2] == "userId" for r in rows))
        with mock.patch.dict(os.environ, {"APIMAP_NO_YAML": "1"}):
            self.assertEqual(apimap.parse_yaml("a: 1"), {"a": 1})
        for bad in ("", "\ta: 1", "a: &anchor 1", "a: [unclosed",
                    "just words", "a:\n  b: 1\n c: 2", "- one\n- two"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                apimap.parse_yaml(bad, force_fallback=True)
        self.assertEqual(apimap._yaml_scalar("~", 1), None)
        self.assertEqual(apimap._yaml_scalar("'quoted'", 1), "quoted")
        with self.assertRaises(ValueError):
            apimap._yaml_scalar("|block", 1)

    def test_parse_yaml_pyyaml_path_with_fake_module(self):
        fake_yaml = types.ModuleType("yaml")
        fake_yaml.safe_load = lambda text: {"parsed": text}
        with mock.patch.dict(sys.modules, {"yaml": fake_yaml}), \
                mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("APIMAP_NO_YAML", None)
            self.assertEqual(apimap.parse_yaml("a: 1"), {"parsed": "a: 1"})
            fake_yaml.safe_load = lambda text: ["not", "a", "dict"]
            with self.assertRaises(ValueError):
                apimap.parse_yaml("a: 1")

    def test_load_input_files_and_loopback_url(self):
        spec_file = self.write("spec.json", json.dumps(OPENAPI_SPEC))
        self.assertIn("paths", apimap.load_input(str(spec_file)))
        bom = self.dir / "bom.json"
        bom.write_bytes(b"\xef\xbb\xbf" + b'{"paths": {}}')
        self.assertEqual(apimap.load_input(str(bom)), {"paths": {}})
        yaml_file = self.write("spec.yaml", YAML_SPEC)
        with mock.patch.dict(os.environ, {"APIMAP_NO_YAML": "1"}):
            self.assertIn("paths", apimap.load_input(str(yaml_file)))
        routes = {"/openapi.json": (200, {}, json.dumps(OPENAPI_SPEC)),
                  "/spec.yaml": (200, {}, YAML_SPEC)}
        with LoopbackServer(routes) as srv:
            self.assertIn("paths", apimap.load_input(
                srv.base + "/openapi.json?x=1"))
            with mock.patch.dict(os.environ, {"APIMAP_NO_YAML": "1"}):
                self.assertIn("paths", apimap.load_input(
                    srv.base + "/spec.yaml"))
            with self.assertRaises(HTTPError):
                apimap.load_input(srv.base + "/missing.json")

    def test_main_outputs_and_errors(self):
        spec_file = self.write("spec.json", json.dumps(OPENAPI_SPEC))
        rc, out, _ = run_main(apimap, [str(spec_file)])
        self.assertEqual(rc, 0)
        self.assertIn("IDOR candidates", out)
        csv_path, md_path, idor_path = (self.dir / "m.csv",
                                        self.dir / "m.md",
                                        self.dir / "idor.txt")
        rc, _out, err = run_main(apimap, [
            str(spec_file), "--csv", str(csv_path), "--md", str(md_path),
            "--idor", str(idor_path)])
        self.assertEqual(rc, 0)
        self.assertIn("matrix rows", err)
        self.assertIn("orderId", csv_path.read_text())
        self.assertIn("orderId", idor_path.read_text())
        gql_file = self.write("gql.json", json.dumps(GRAPHQL_SPEC))
        rc, out, _ = run_main(apimap, [str(gql_file)])
        self.assertEqual(rc, 0)
        self.assertIn("Query.user", out)
        yaml_file = self.write("spec.yaml", YAML_SPEC)
        rc, out, _ = run_main(apimap, [str(yaml_file), "--no-yaml"])
        self.assertEqual(rc, 0)
        self.assertIn("userId", out)
        for name, text in [("unknown.json", '{"hello": 1}'),
                           ("list.json", "[1, 2]"),
                           ("broken.json", "{nope")]:
            rc, _o, err = run_main(apimap, [str(self.write(name, text))])
            self.assertEqual(rc, 2, name)
            self.assertTrue(err.strip(), name)
        rc, _o, _e = run_main(apimap, [str(self.dir / "missing.json")])
        self.assertEqual(rc, 2)
        health = self.write("health.json", json.dumps(
            {"paths": {"/health": {"get": {}}}}))
        empty_idor = self.dir / "empty-idor.txt"
        rc, _o, _e = run_main(apimap, [str(health), "--idor",
                                       str(empty_idor)])
        self.assertEqual(rc, 0)
        self.assertEqual(empty_idor.read_text(), "")


# -------------------------------------------------------------- origin_waf

class OriginWafTests(TmpDirTest):
    def test_fingerprint_vendors(self):
        cases = [
            ({"CF-RAY": "abc", "Server": "cloudflare"}, 403,
             "Attention Required", "Cloudflare", "high"),
            ({"X-Akamai-Request-Id": "1"}, 200, "", "Akamai", "medium"),
            ({"X-Amz-Cf-Id": "x", "Via": "1.1 cloudfront"}, 200, "",
             "AWS CloudFront/WAF", "high"),
            ({"X-Iinfo": "1"}, 403, "Incapsula incident", "Imperva",
             "high"),
            ({"X-Served-By": "cache-iad1", "Fastly-Debug-Digest": "d"},
             200, "", "Fastly", "high"),
            ({"X-Sucuri-Id": "1"}, 200, "", "Sucuri", "medium"),
            ({"Set-Cookie": "BIGipServerpool=1"}, 200, "", "F5 BIG-IP",
             "medium"),
            ({"Server": "Apache"}, 406, "ModSecurity action", "ModSecurity",
             "medium"),
            ({"Server": "nginx"}, 200, "hello", "unknown", None),
        ]
        for headers, status, body, vendor, confidence in cases:
            result = waf.fingerprint_waf(headers, status=status, body=body)
            self.assertEqual(result["verdict"], vendor, headers)
            if confidence:
                self.assertEqual(result["vendors"][0]["confidence"],
                                 confidence)
                self.assertTrue(result["vendors"][0]["evidence"])
        self.assertTrue(waf.fingerprint_waf({}, status=429)
                        ["challenge_status"])
        self.assertFalse(waf.fingerprint_waf({}, status=200)
                         ["challenge_status"])
        self.assertEqual(waf.fingerprint_waf(None)["verdict"], "unknown")

    def test_hosts_in_and_origin_leaks(self):
        hosts = waf._hosts_in(
            "see Origin.Example.com. and 10.0.0.5 and app.js and "
            "cdn.example.com/logo.png")
        self.assertIn("origin.example.com", hosts)
        self.assertIn("10.0.0.5", hosts)
        self.assertNotIn("app.js", hosts)
        leads = waf.origin_leaks(
            {"X-Origin": "origin.example.com",
             "X-Backend-Server": "10.0.0.9",
             "Location": "https://app.example.com/login",
             "Set-Cookie": "s=1; domain=.example.com; Path=/"},
            body="<!-- backend: internal.example.com --> text",
            target_host="app.example.com")
        candidates = {lead["candidate"] for lead in leads}
        self.assertEqual(candidates, {"origin.example.com", "10.0.0.9",
                                      "example.com",
                                      "internal.example.com"})
        sources = {lead["source"] for lead in leads}
        self.assertIn("body-comment", sources)
        self.assertIn("header:set-cookie", sources)

    def test_dns_cert_leads_and_ranking(self):
        leads = waf.dns_history_leads([
            {"host": "app.example.com", "ips": ["10.0.0.1", "10.0.0.2"],
             "last_seen": "2026-01-01"},
            {"host": "old.example.com", "ip": "10.0.0.3"},
            {"host": "gone.example.com"},
            {"host": "app.example.com"},
            "plain old2.example.com seen",
            "app.example.com only",
        ], target_host="app.example.com")
        candidates = [lead["candidate"] for lead in leads]
        self.assertEqual(candidates.count("10.0.0.1"), 1)
        self.assertIn("gone.example.com", candidates)
        self.assertIn("old2.example.com", candidates)
        self.assertNotIn("app.example.com", candidates)
        cert = waf.cert_san_leads(
            ["*.example.com", "app.example.com", " ", "API.Example.com"],
            target_host="app.example.com")
        self.assertEqual([c["candidate"] for c in cert],
                         ["example.com", "api.example.com"])
        ranked = waf.rank_candidates(
            leads + cert + [
                {"candidate": "10.0.0.1", "source": "cert-san",
                 "evidence": "SAN"},
                {"candidate": "10.0.0.1", "source": "header:x-origin",
                 "evidence": "hdr"}])
        top = ranked[0]
        self.assertEqual(top["candidate"], "10.0.0.1")
        self.assertEqual(top["score"], 3)
        self.assertEqual(top["confidence"], "high")
        self.assertEqual(waf.rank_candidates([]), [])

    def test_check_scope(self):
        waf.check_scope("http://127.0.0.1:8080/")
        for bad in ("http://example.com/", "ftp://127.0.0.1/",
                    "http://u:p@127.0.0.1/"):
            with self.assertRaises(ValueError, msg=bad):
                waf.check_scope(bad)
        scope = self.write("scope.txt", "127.0.0.1\n")
        waf.check_scope("http://127.0.0.1:9/", str(scope))
        with self.assertRaises(ValueError):
            waf.check_scope("http://example.com/", str(scope))

    def waf_server(self):
        def front(handler, body):
            return 403, {"CF-RAY": "abc123", "Server": "cloudflare",
                         "X-Origin": "origin.example.com",
                         "Set-Cookie": "s=1; Domain=.example.com"}, \
                "Attention Required <!-- origin.example.com -->"

        def verify(handler, body):
            return 200, {"Server": "nginx", "X-Origin-True": "yes"}, \
                "real app body"
        return LoopbackServer({"/": front, "/verify": verify})

    def test_fetch_and_analyze_loopback(self):
        with self.waf_server() as srv:
            fetched = waf.fetch(srv.base + "/")
            self.assertEqual(fetched["status"], 403)
            self.assertIn("Attention", fetched["body"])
            report = waf.analyze(
                srv.base + "/",
                dns_history=[{"host": "127.0.0.1",
                              "ips": ["origin.example.com"]}],
                cert_sans=["origin.example.com", "api.example.com"],
                verify_urls=[srv.base + "/verify"],
                host_header="app.example.com")
            verify_host = srv.requests[-1]["headers"].get("Host")
        self.assertEqual(report["status"], 403)
        self.assertEqual(report["waf"]["verdict"], "Cloudflare")
        self.assertTrue(report["waf"]["challenge_status"])
        top = report["origin_candidates"][0]
        self.assertEqual(top["candidate"], "origin.example.com")
        self.assertGreaterEqual(top["score"], 3)
        verification = report["verifications"][0]
        self.assertEqual(verification["status"], 200)
        self.assertEqual(verification["origin_marker"], "yes")
        self.assertEqual(verification["server"], "nginx")
        self.assertEqual(verify_host, "app.example.com")
        fetched = waf.fetch(f"http://127.0.0.1:{closed_port()}/")
        self.assertIsNone(fetched["status"])
        self.assertIn("error", fetched)
        with self.assertRaises(ValueError):
            waf.analyze("http://127.0.0.1:9/",
                        verify_urls=["http://example.com/"])

    def test_load_dns_history_and_main(self):
        as_list = self.write("h1.json", json.dumps(
            [{"host": "a.example.com", "ips": ["10.0.0.1"]}]))
        self.assertEqual(len(waf._load_dns_history(as_list)), 1)
        as_dict = self.write("h2.json", json.dumps(
            {"records": [{"host": "b.example.com"}]}))
        self.assertEqual(waf._load_dns_history(as_dict)[0]["host"],
                         "b.example.com")
        plain = self.write("h3.txt", "old.example.com\n\n10.0.0.7\n")
        self.assertEqual(waf._load_dns_history(plain),
                         ["old.example.com", "10.0.0.7"])
        sans = self.write("sans.txt", "origin.example.com\napi.example.com\n")
        with self.waf_server() as srv:
            rc, out, _ = run_main(waf, [
                "--url", srv.base + "/", "--dns-history", str(as_list),
                "--cert-sans", str(sans),
                "--verify", srv.base + "/verify",
                "--host-header", "app.example.com"])
        self.assertEqual(rc, 0)
        report = json.loads(out)
        self.assertEqual(report["waf"]["verdict"], "Cloudflare")
        self.assertEqual(len(report["verifications"]), 1)
        rc, _o, err = run_main(waf, ["--url", "http://example.com/"])
        self.assertEqual(rc, 2)
        self.assertIn("refused", err)


# ------------------------------------------------------- extra branches

class ExtraBranchTests(TmpDirTest):
    def test_race_read_http1_and_report_errors(self):
        class FakeSock:
            def __init__(self, chunks):
                self.chunks = list(chunks)

            def recv(self, n):
                return self.chunks.pop(0) if self.chunks else b""

        raw = race._read_http1(FakeSock([
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokEXTRA"]))
        self.assertTrue(raw.endswith(b"okEXTRA"))
        self.assertEqual(race._read_http1(FakeSock([])), b"")
        raw = race._request_bytes(urlsplit("http://127.0.0.1/"), "GET",
                                  None, {})
        self.assertTrue(raw.startswith(b"GET / HTTP/1.1"))
        self.assertNotIn(b"Content-Length", raw)
        self.assertEqual(race._hpack_decode_status(b"\xff\x00"), None)
        self.assertIsNone(race._hpack_decode_status(b"\x00"))
        dead = f"http://127.0.0.1:{closed_port()}/x"
        rc, out, _ = run_main(race, [dead, "--i-confirm-scope", "-n", "2",
                                     "--timeout", "2"])
        self.assertEqual(rc, 0)
        self.assertIn("errors: 2", out)
        self.assertIn("no double-success", out)
        with LoopbackServer({"/ok": (200, {}, "fine")}) as srv:
            out_path = self.dir / "r.json"
            rc, out, _ = run_main(race, [
                srv.base + "/ok", "--i-confirm-scope", "-n", "2",
                "--out", str(out_path)])
        self.assertEqual(rc, 0)
        self.assertIn("JSON written to", out)

    def test_race_http2_padded_priority_rst(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]

        def serve():
            conn, _ = listener.accept()
            conn.settimeout(10)
            buf, streams = b"", []
            while len(streams) < 2:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                buf += chunk
                if buf.startswith(b"PRI * HTTP/2.0") and len(buf) >= 24:
                    buf = buf[24:]
                while len(buf) >= 9:
                    length = int.from_bytes(buf[:3], "big")
                    if len(buf) < 9 + length:
                        break
                    ftype, flags = buf[3], buf[4]
                    sid = struct.unpack(">I", buf[5:9])[0] & 0x7FFFFFFF
                    buf = buf[9 + length:]
                    if ftype == 0x0 and flags & 0x1:
                        streams.append(sid)
            # stream 1: PADDED|PRIORITY HEADERS, PADDED DATA
            block = bytes([3]) + b"\x00\x00\x00\x01\xff" + b"\x88" + b"\x00" * 3
            data = bytes([2]) + b"done" + b"\x00\x00"
            out = [race._h2_frame(0x1, 0x4 | 0x8 | 0x20, streams[0], block),
                   race._h2_frame(0x0, 0x1 | 0x8, streams[0], data),
                   race._h2_frame(0x3, 0, streams[1],
                                  struct.pack(">I", 8))]  # RST_STREAM
            conn.sendall(b"".join(out))
            time.sleep(0.2)
            conn.close()
            listener.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        results = race.run_http2(f"http://127.0.0.1:{port}/x", "GET",
                                 None, {}, 5, 2)
        thread.join(timeout=5)
        self.assertEqual(results[0]["status"], 200)
        self.assertEqual(results[0]["body_text"], "done")
        self.assertIsNone(results[1]["status"])
        self.assertIn("no :status", results[1]["error"])

    def test_deep_ws_masked_binary_and_timeouts(self):
        outer = self

        def masked_echo(handler, body):
            outer.server.upgrade_ws(handler)
            # masked text frame from "server", then binary, then close
            payload = b"masked-hello"
            mask = b"\x01\x02\x03\x04"
            masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            handler.wfile.write(struct.pack("!BB", 0x81,
                                            0x80 | len(payload))
                                + mask + masked)
            handler.wfile.write(ws_frame(b"bin", opcode=0x2))
            handler.wfile.flush()
            opcode, payload = read_ws_frame(handler.rfile)
            outer.big_len = len(payload)
            handler.wfile.write(ws_frame(b"", opcode=0x8))
            handler.wfile.flush()
            return None

        def silent(handler, body):
            outer.server.upgrade_ws(handler)
            time.sleep(1)
            return None

        def gql_slow(handler, body):
            outer.server.upgrade_ws(handler)
            read_ws_frame(handler.rfile)
            handler.wfile.write(ws_frame('{"type":"next","payload":{}}'))
            handler.wfile.write(ws_frame('{"type":"connection_ack"}'))
            handler.wfile.flush()
            read_ws_frame(handler.rfile)
            time.sleep(1)
            return None

        self.server = LoopbackServer({"/masked": masked_echo,
                                      "/silent": silent,
                                      "/gqlslow": gql_slow})
        with self.server as srv:
            ws_base = srv.base.replace("http", "ws")
            ws = crawl_mod.RawWebSocket(ws_base + "/masked", timeout=5)
            self.assertEqual(ws.recv_text(timeout=5), "masked-hello")
            self.assertEqual(ws.recv_text(timeout=5), "bin")
            ws.send_text("z" * 70000)  # 127-length masked send
            with self.assertRaises(crawl_mod.WebSocketError):
                ws.recv_text(timeout=5)
            ws.sock.close()
            ws.close()  # close on a dead socket must not raise
            result = crawl_mod.capture_websocket(
                ws_base + "/silent", {}, wait_seconds=0.2)
            self.assertEqual(result["messages"], [])
            self.assertEqual(result["error"], "")
            result = crawl_mod.graphql_subscription(
                ws_base + "/gqlslow", {}, wait_seconds=0.3)
            self.assertTrue(result["ack"])
            self.assertEqual(result["events"][0]["type"], "next")
        self.assertEqual(self.big_len, 70000)

    def test_deep_crawl_playwright_snapshot_merged(self):
        routes = {"/": (200, {"Content-Type": "text/html"},
                        "<html>hi</html>")}
        with LoopbackServer(routes) as srv:
            snapshot = {"storage": {"origins": {srv.base: {
                            "localStorage": {"k": "v"},
                            "sessionStorage": {}}}, "cookies": []},
                        "ws_urls": ["ws://example.com/ws"]}
            with mock.patch.object(crawl_mod, "playwright_snapshot",
                                   return_value=(snapshot, "")):
                report = crawl_mod.crawl(srv.base + "/",
                                         use_playwright=True)
        self.assertEqual(report["engine"],
                         "playwright+http+raw-websocket")
        stored = report["storage"]["origins"][srv.base]["localStorage"]
        self.assertEqual(stored["k"]["length"], 1)
        rc, _o, err = run_main(crawl_mod, [
            "--url", "http://127.0.0.1:9/", "--bearer-env",
            "LANE_MISSING_BEARER_XYZ"])
        self.assertEqual(rc, 2)
        self.assertIn("empty", err)

    def test_media_chromium_cache_and_playwright_status_ok(self):
        cache = (self.dir / ".cache" / "ms-playwright" /
                 "chromium-123" / "chrome-linux64")
        cache.mkdir(parents=True)
        (cache / "chrome").write_text("fake", encoding="utf-8")
        with mock.patch.dict(os.environ, {"CHROMIUM_PATH": "/no/such"}), \
                mock.patch.object(media.shutil, "which",
                                  return_value=None), \
                mock.patch.object(media.Path, "home",
                                  return_value=self.dir):
            self.assertTrue(media.find_chromium().endswith(
                "chrome-linux64/chrome"))
        fake_pw = types.ModuleType("playwright")
        fake_sync = types.ModuleType("playwright.sync_api")
        fake_sync.sync_playwright = lambda: None
        with mock.patch.dict(sys.modules, {"playwright": fake_pw,
                                           "playwright.sync_api":
                                           fake_sync}):
            self.assertEqual(media.playwright_status(), (True, ""))

    def test_apimap_yaml_import_error_and_seq_at_key(self):
        with mock.patch.dict(sys.modules, {"yaml": None}):
            os.environ.pop("APIMAP_NO_YAML", None)
            self.assertEqual(apimap.parse_yaml("a: 1"), {"a": 1})
        spec = apimap.parse_yaml("key:\n- a\n- b\nother: 1\n",
                                 force_fallback=True)
        self.assertEqual(spec, {"key": ["a", "b"], "other": 1})
        spec = apimap.parse_yaml("key:\n  -\n", force_fallback=True)
        self.assertEqual(spec, {"key": [None]})
        rows = apimap._body_params({}, {"requestBody": {"content": {
            "text/plain": "junk", "application/json": {"schema": {
                "type": "object",
                "properties": {"id": {"type": "integer"}}}}}}})
        self.assertEqual(rows[0][0], "id")
        self.assertEqual(apimap._body_params({}, {}), [])

    def test_idor_similarity_no_hash(self):
        a = {"status": None, "body_text": "", "length": 0,
             "sha256": None, "error": "x"}
        self.assertEqual(idor.similarity(a, dict(a)), 1.0)


if __name__ == "__main__":
    unittest.main()
