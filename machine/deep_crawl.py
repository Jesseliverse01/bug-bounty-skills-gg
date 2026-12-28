#!/usr/bin/env python3
"""Authenticated crawl of a single-page app, with the parts a plain
link crawler cannot see.

What it collects, same-origin only:

  * pages and SPA routes (hash routes, history routes named in JS,
    router path literals) by crawling HTML and the scripts it loads
  * API endpoints named in those scripts
  * localStorage / sessionStorage keys, from a Playwright
    storageState file you hand it, or live from the page when
    Playwright is installed. Values are never reported: key, length,
    and a short SHA256 prefix only.
  * WebSocket traffic: connects to each ws(s) URL the app names (or
    --ws-url), sends one subscribe-style JSON frame, and records the
    frames that come back
  * GraphQL: a {__typename} query and a schema-lite probe over HTTP,
    plus a subscription probe over graphql-transport-ws when a
    GraphQL websocket path is known or guessed from the page

Authentication comes from the environment, never the command line:
--cookie-env NAME and --bearer-env NAME name the variables. A token
found in the storage snapshot can be used with --storage-token-key.

Scope: loopback only by default. Anything else needs --scope-file, a
scopeguard scope file that names the target. Every URL the crawler
follows, including websockets, is checked against the same gate and
must stay on the start origin.

Playwright, when installed, drives the start page once so storage and
live websocket URLs come from the real app state. When it is not, the
HTTP crawl plus the raw websocket client below do the work and the
report says which path ran.

Examples:
    SESSION_COOKIE='session=...' python3 deep_crawl.py \\
        --url http://127.0.0.1:8080/ --cookie-env SESSION_COOKIE \\
        --storage-state state.json --out crawl.json

Exit codes: 0 = report written, 2 = bad input or out of scope.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import socket
import ssl
import struct
import sys
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import auth_hardening  # noqa: E402

LIMITER = auth_hardening.AdaptiveRateLimiter(rate_per_sec=2.0, burst=1)

_LOOPBACK = {"127.0.0.1", "localhost", "::1"}
MAX_PAGES = 60
MAX_BYTES = 2 * 1024 * 1024


def check_scope(url, scope_file=None):
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https", "ws", "wss") or not parts.hostname:
        raise ValueError(f"not an http(s)/ws(s) URL: {url!r}")
    if parts.username or parts.password:
        raise ValueError("URLs with embedded credentials are refused")
    if scope_file:
        from scopeguard import Scope
        decision = Scope.from_file(scope_file).check(url)
        if not decision.allowed:
            raise ValueError(f"out of scope: {decision.reason}")
        return
    if parts.hostname.lower() not in _LOOPBACK:
        raise ValueError(
            f"{parts.hostname} is not loopback; pass --scope-file naming it")


def origin_of(url):
    parts = urllib.parse.urlsplit(url)
    scheme = {"ws": "http", "wss": "https"}.get(parts.scheme, parts.scheme)
    return (scheme, parts.hostname.lower(), parts.port)


def redact_value(value):
    text = value if isinstance(value, str) else json.dumps(value)
    return {"length": len(text),
            "sha256_prefix": hashlib.sha256(text.encode()).hexdigest()[:12]}


# ------------------------------------------------------------ storage

def load_storage_state(path):
    """Playwright storageState -> {origin: {localStorage: {...}, ...}}.

    Values stay in memory for optional token use; reports only ever
    carry redact_value() shapes.
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    origins = {}
    for entry in data.get("origins") or []:
        store = {"localStorage": {}, "sessionStorage": {}}
        for item in entry.get("localStorage") or []:
            store["localStorage"][item.get("name", "")] = item.get("value", "")
        for item in entry.get("sessionStorage") or []:
            store["sessionStorage"][item.get("name", "")] = item.get("value", "")
        origins[entry.get("origin", "")] = store
    cookies = [{"name": c.get("name", ""), "domain": c.get("domain", "")}
               for c in data.get("cookies") or []]
    return {"origins": origins, "cookies": cookies}


def storage_report(storage):
    report = {}
    for origin, store in (storage.get("origins") or {}).items():
        report[origin] = {
            kind: {key: redact_value(value) for key, value in items.items()}
            for kind, items in store.items()}
    return {"origins": report, "cookie_names": storage.get("cookies", [])}


# ------------------------------------------------------------ HTTP crawl

class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.scripts = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a" and attrs.get("href"):
            self.links.append(attrs["href"])
        elif tag == "script" and attrs.get("src"):
            self.scripts.append(attrs["src"])
        elif tag == "link" and attrs.get("href"):
            self.links.append(attrs["href"])


_ROUTE_RES = [
    re.compile(r"""['"](#/[A-Za-z0-9_\-/{}:]*)['"]"""),
    re.compile(r"""path\s*:\s*['"](/[A-Za-z0-9_\-/{}:]*)['"]"""),
    re.compile(r"""pushState\([^,]+,\s*['"][^'"]*['"]\s*,\s*['"](/[^'"]*)['"]\)"""),
    re.compile(r"""navigate\(\s*['"](/[A-Za-z0-9_\-/{}:]*)['"]"""),
]
_ENDPOINT_RE = re.compile(
    r"""['"`](/(?:api|v\d+|graphql|rest)(?:/[A-Za-z0-9_\-./~%{}:]*)?)['"`]""")
_WS_RE = re.compile(r"""['"`](wss?://[^'"`\s]+|/(?:ws|socket|graphql-ws|subscriptions)[A-Za-z0-9_\-/]*)['"`]""")
_GRAPHQL_RE = re.compile(r"""['"`](/(?:graphql|api/graphql)[A-Za-z0-9_\-/]*)['"`]""")


class Crawler:
    def __init__(self, start_url, headers, scope_file=None, max_pages=MAX_PAGES):
        self.start_url = start_url
        self.origin = origin_of(start_url)
        self.headers = headers
        self.scope_file = scope_file
        self.max_pages = max_pages
        self.pages = []
        self.routes = set()
        self.endpoints = set()
        self.ws_urls = set()
        self.graphql_paths = set()

    def allowed(self, url):
        try:
            check_scope(url, self.scope_file)
        except ValueError:
            return False
        return origin_of(url) == self.origin

    def fetch(self, url):
        def send():
            request = urllib.request.Request(
                url, headers={"User-Agent": "deep-crawl/1.0",
                              **self.headers})
            try:
                with urllib.request.urlopen(request,
                                            timeout=10) as response:
                    return (response.status, dict(response.headers),
                            (response.headers.get_content_type(),
                             response.read(MAX_BYTES).decode(
                                 "utf-8", "replace")))
            except urllib.error.HTTPError as exc:
                return exc.code, dict(exc.headers or {}), \
                    ("", exc.read(MAX_BYTES).decode("utf-8", "replace"))
        try:
            status, _h, (ctype, body), _e = \
                auth_hardening.request_with_limiter(LIMITER, send)
            return status, ctype, body
        except Exception as exc:
            return None, "", f"{type(exc).__name__}: {exc}"

    def harvest(self, text, base_url):
        for pattern in _ROUTE_RES:
            for match in pattern.finditer(text):
                self.routes.add(match.group(1))
        for match in _ENDPOINT_RE.finditer(text):
            self.endpoints.add(match.group(1))
        for match in _GRAPHQL_RE.finditer(text):
            self.graphql_paths.add(match.group(1))
            self.endpoints.add(match.group(1))
        for match in _WS_RE.finditer(text):
            raw = match.group(1)
            if raw.startswith("/"):
                parts = urllib.parse.urlsplit(base_url)
                scheme = "wss" if parts.scheme == "https" else "ws"
                raw = urllib.parse.urlunsplit(
                    (scheme, parts.netloc, raw, "", ""))
            if self.allowed(raw):
                self.ws_urls.add(raw)

    def crawl(self):
        queue = [self.start_url]
        seen = set()
        while queue and len(self.pages) < self.max_pages:
            url = queue.pop(0)
            clean = urllib.parse.urlunsplit(
                urllib.parse.urlsplit(url)._replace(fragment=""))
            if clean in seen or not self.allowed(clean):
                continue
            seen.add(clean)
            status, content_type, body = self.fetch(clean)
            self.pages.append({"url": clean, "status": status,
                               "content_type": content_type})
            if status is None or status >= 400:
                continue
            self.harvest(body, clean)
            if "html" in content_type or clean == self.start_url:
                parser = _LinkParser()
                parser.feed(body)
                for href in parser.links:
                    absolute = urllib.parse.urljoin(clean, href)
                    if "#" in href:
                        fragment = urllib.parse.urlsplit(absolute).fragment
                        if fragment.startswith("/"):
                            self.routes.add("#" + fragment)
                    if self.allowed(absolute):
                        queue.append(absolute)
                for src in parser.scripts:
                    absolute = urllib.parse.urljoin(clean, src)
                    if self.allowed(absolute):
                        queue.append(absolute)
        return self


# ------------------------------------------------------------ websocket

class WebSocketError(Exception):
    pass


class RawWebSocket:
    """Minimal RFC 6455 client: handshake, masked sends, frame reads."""

    def __init__(self, url, headers=None, subprotocol=None, timeout=8):
        parts = urllib.parse.urlsplit(url)
        self.url = url
        host = parts.hostname
        port = parts.port or (443 if parts.scheme == "wss" else 80)
        raw = socket.create_connection((host, port), timeout=timeout)
        if parts.scheme == "wss":
            raw = ssl.create_default_context().wrap_socket(
                raw, server_hostname=host)
        self.sock = raw
        self.sock.settimeout(timeout)
        self.buffer = b""
        key = base64.b64encode(os.urandom(16)).decode()
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        lines = [f"GET {path} HTTP/1.1", f"Host: {parts.netloc}",
                 "Upgrade: websocket", "Connection: Upgrade",
                 f"Sec-WebSocket-Key: {key}", "Sec-WebSocket-Version: 13"]
        if subprotocol:
            lines.append(f"Sec-WebSocket-Protocol: {subprotocol}")
        for name, value in (headers or {}).items():
            lines.append(f"{name}: {value}")
        self.sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        response = b""
        while b"\r\n\r\n" not in response:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise WebSocketError("connection closed during handshake")
            response += chunk
        head, _, rest = response.partition(b"\r\n\r\n")
        status_line = head.decode("utf-8", "replace").splitlines()[0]
        if " 101" not in status_line:
            raise WebSocketError(f"handshake refused: {status_line}")
        self.buffer = rest

    def _read_exact(self, count):
        while len(self.buffer) < count:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise WebSocketError("connection closed")
            self.buffer += chunk
        out, self.buffer = self.buffer[:count], self.buffer[count:]
        return out

    def send_text(self, text):
        payload = text.encode()
        mask = os.urandom(4)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        if len(payload) < 126:
            header = struct.pack("!BB", 0x81, 0x80 | len(payload))
        elif len(payload) < 65536:
            header = struct.pack("!BBH", 0x81, 0x80 | 126, len(payload))
        else:
            header = struct.pack("!BBQ", 0x81, 0x80 | 127, len(payload))
        self.sock.sendall(header + mask + masked)

    def recv_text(self, timeout=None):
        if timeout is not None:
            self.sock.settimeout(timeout)
        while True:
            first, second = self._read_exact(2)
            opcode = first & 0x0F
            length = second & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if second & 0x80 else None
            payload = self._read_exact(length) if length else b""
            if mask:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 0x8:
                raise WebSocketError("server closed the connection")
            if opcode == 0x9:  # ping -> pong
                self._send_frame(0x8A, payload)
                continue
            if opcode in (0x1, 0x2):
                return payload.decode("utf-8", "replace")

    def _send_frame(self, first_byte, payload):
        mask = os.urandom(4)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(struct.pack("!BB", first_byte, 0x80 | len(payload))
                          + mask + masked)

    def close(self):
        try:
            self._send_frame(0x88, b"")
        except Exception:
            pass
        self.sock.close()


def capture_websocket(url, headers, scope_file=None, wait_seconds=3):
    check_scope(url, scope_file)
    result = {"url": url, "messages": [], "error": ""}
    try:
        ws = RawWebSocket(url, headers=headers)
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result
    try:
        ws.send_text(json.dumps(
            {"type": "subscribe", "channel": "deep-crawl-probe"}))
        while len(result["messages"]) < 10:
            try:
                result["messages"].append(ws.recv_text(timeout=wait_seconds))
            except TimeoutError:
                break
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        ws.close()
    return result


# ------------------------------------------------------------ GraphQL

def graphql_http(url, headers, query, scope_file=None):
    check_scope(url, scope_file)
    body = json.dumps({"query": query}).encode()
    request = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json",
                 "User-Agent": "deep-crawl/1.0", **headers})
    def send():
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status, dict(response.headers), \
                    response.read(MAX_BYTES)
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers or {}), exc.read(MAX_BYTES)
    try:
        status, _h, raw_bytes, _e = \
            auth_hardening.request_with_limiter(LIMITER, send)
        if status != 429 and status < 400:
            return {"status": status,
                    "body": json.loads(raw_bytes or b"{}")}
        raw = raw_bytes.decode("utf-8", "replace")
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = {"raw": raw[:500]}
        return {"status": status, "body": parsed,
                "rate_limited": status == 429}
    except Exception as exc:
        return {"status": None, "error": f"{type(exc).__name__}: {exc}"}


def graphql_subscription(ws_url, headers, scope_file=None, wait_seconds=4):
    """graphql-transport-ws probe: init, ack, subscribe, first event."""
    check_scope(ws_url, scope_file)
    result = {"url": ws_url, "ack": False, "events": [], "error": ""}
    try:
        ws = RawWebSocket(ws_url, headers=headers,
                          subprotocol="graphql-transport-ws")
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result
    try:
        ws.send_text(json.dumps({"type": "connection_init", "payload": {}}))
        while True:
            message = json.loads(ws.recv_text(timeout=wait_seconds))
            if message.get("type") == "connection_ack":
                result["ack"] = True
                break
            result["events"].append(message)
        ws.send_text(json.dumps({
            "id": "1", "type": "subscribe",
            "payload": {"query": "subscription { __typename }"}}))
        while len(result["events"]) < 5:
            try:
                message = json.loads(ws.recv_text(timeout=wait_seconds))
            except TimeoutError:
                break
            result["events"].append(message)
            if message.get("type") in ("complete", "error"):
                break
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        ws.close()
    return result


# ------------------------------------------------------------ Playwright

def playwright_snapshot(url, headers, storage_state_path=None):
    """Live storage + websocket URLs from the real page, when possible."""
    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:
        return None, f"playwright unavailable ({type(exc).__name__}: {exc})"
    ws_urls = []
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch()
            context = browser.new_context(
                extra_http_headers=headers,
                storage_state=storage_state_path or None)
            page = context.new_page()
            page.on("websocket", lambda ws: ws_urls.append(ws.url))
            page.goto(url, wait_until="networkidle", timeout=30000)
            snapshot = page.evaluate("""() => {
              const dump = (store) => Object.fromEntries(
                Object.keys(store).map(k => [k, store.getItem(k)]));
              return {localStorage: dump(localStorage),
                      sessionStorage: dump(sessionStorage),
                      origin: location.origin};
            }""")
            browser.close()
    except Exception as exc:
        return None, f"playwright failed ({type(exc).__name__}: {exc})"
    storage = {"origins": {snapshot["origin"]: {
        "localStorage": snapshot["localStorage"],
        "sessionStorage": snapshot["sessionStorage"]}}, "cookies": []}
    return {"storage": storage, "ws_urls": ws_urls}, ""


# ------------------------------------------------------------ driver

def crawl(start_url, headers=None, scope_file=None, storage_state=None,
          storage_token_key=None, extra_ws_urls=(), graphql_path=None,
          use_playwright=True):
    check_scope(start_url, scope_file)
    headers = dict(headers or {})
    storage = {"origins": {}, "cookies": []}
    if storage_state:
        storage = load_storage_state(storage_state)
    if storage_token_key:
        for store in storage["origins"].values():
            for kind in ("localStorage", "sessionStorage"):
                if storage_token_key in store[kind]:
                    headers["Authorization"] = \
                        "Bearer " + store[kind][storage_token_key]
    crawler = Crawler(start_url, headers, scope_file).crawl()

    engine = "http+raw-websocket"
    playwright_note = "playwright not requested"
    if use_playwright:
        snapshot, playwright_note = playwright_snapshot(
            start_url, headers, storage_state)
        if snapshot:
            engine = "playwright+http+raw-websocket"
            for origin, store in snapshot["storage"]["origins"].items():
                storage["origins"].setdefault(origin, store)
            for ws_url in snapshot["ws_urls"]:
                if crawler.allowed(ws_url):
                    crawler.ws_urls.add(ws_url)
    for ws_url in extra_ws_urls:
        check_scope(ws_url, scope_file)
        crawler.ws_urls.add(ws_url)

    ws_results = []
    graphql_ws = None
    for ws_url in sorted(crawler.ws_urls):
        if "graphql" in ws_url:
            graphql_ws = ws_url
        else:
            ws_results.append(capture_websocket(ws_url, headers, scope_file))

    parts = urllib.parse.urlsplit(start_url)
    paths = set(crawler.graphql_paths)
    if graphql_path:
        paths.add(graphql_path)
    graphql_results = []
    for path in sorted(paths):
        url = urllib.parse.urlunsplit(
            (parts.scheme, parts.netloc, path, "", ""))
        graphql_results.append({
            "url": url,
            "typename": graphql_http(url, headers, "{ __typename }", scope_file),
            "schema_lite": graphql_http(
                url, headers,
                "{ __schema { queryType { name } subscriptionType { name } } }",
                scope_file),
        })
    subscription = None
    if graphql_ws:
        subscription = graphql_subscription(graphql_ws, headers, scope_file)
    elif paths:
        # Common convention: subscriptions on the same path, ws scheme.
        scheme = "wss" if parts.scheme == "https" else "ws"
        guess = urllib.parse.urlunsplit(
            (scheme, parts.netloc, sorted(paths)[0], "", ""))
        subscription = graphql_subscription(guess, headers, scope_file)
        subscription["guessed_url"] = True

    return {
        "start_url": start_url,
        "engine": engine,
        "playwright_note": playwright_note,
        "authenticated": bool(headers),
        "pages": crawler.pages,
        "spa_routes": sorted(crawler.routes),
        "endpoints": sorted(crawler.endpoints),
        "storage": storage_report(storage),
        "websockets": ws_results,
        "graphql": graphql_results,
        "graphql_subscription": subscription,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", required=True)
    parser.add_argument("--scope-file")
    parser.add_argument("--cookie-env", help="env var holding the Cookie header")
    parser.add_argument("--bearer-env", help="env var holding a bearer token")
    parser.add_argument("--storage-state")
    parser.add_argument("--storage-token-key")
    parser.add_argument("--ws-url", action="append", default=[])
    parser.add_argument("--graphql-path")
    parser.add_argument("--no-playwright", action="store_true")
    parser.add_argument("--out")
    args = parser.parse_args(argv)
    headers = {}
    if args.cookie_env:
        value = os.environ.get(args.cookie_env)
        if not value:
            print(f"env var {args.cookie_env} is empty", file=sys.stderr)
            return 2
        headers["Cookie"] = value
    if args.bearer_env:
        value = os.environ.get(args.bearer_env)
        if not value:
            print(f"env var {args.bearer_env} is empty", file=sys.stderr)
            return 2
        headers["Authorization"] = "Bearer " + value
    try:
        report = crawl(args.url, headers, scope_file=args.scope_file,
                       storage_state=args.storage_state,
                       storage_token_key=args.storage_token_key,
                       extra_ws_urls=args.ws_url,
                       graphql_path=args.graphql_path,
                       use_playwright=not args.no_playwright)
    except ValueError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(report, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(f"wrote {args.out}: {len(report['pages'])} pages, "
              f"{len(report['spa_routes'])} routes, "
              f"{len(report['endpoints'])} endpoints")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
