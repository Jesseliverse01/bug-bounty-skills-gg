#!/usr/bin/env python3
"""Race-condition checker: fire N parallel requests at one explicit URL.

All threads wait on a barrier and start together, so the requests land
as close to simultaneously as the network allows. The report shows the
status distribution and the distinct response bodies (by SHA-256), and
flags a double-success: more successful responses than the action should
allow (default: more than 1), e.g. a coupon redeemed twice or a limit
spent twice.

Guards (deliberate, do not remove):
  * --i-confirm-scope is required. Without it the tool refuses to run.
    Passing it means: this exact URL is in scope and you are authorized
    to race it. One URL per run, named explicitly on the command line.
  * N is capped at 50.
  * Session/cookie and header values are never printed or stored.
    Response bodies are reported as hash + length only.

Success definition: status in --success-status (default 200,201) and,
if --success-contains is given, the body must contain that substring.
Use --success-contains when the endpoint returns 200 for both the win
and the "already used" answer.

Sessions: Playwright storageState JSON or plain "name=value; ..." file.

Modes (--mode):
  threads    barrier-start parallel requests (default, original mode)
  last-byte  HTTP/1.1 last-byte synchronization: every connection sends
             all but the final byte, waits, then all final bytes go out
             back to back. Beats thread-scheduling jitter on endpoints
             that only act once the full request has arrived.
  http2      HTTP/2 single-packet: one connection, all HEADERS frames
             first (no END_STREAM), then every stream's final DATA
             frame in a single TCP send. h2c prior-knowledge for
             http://, ALPN h2 for https://. Minimal hand-rolled HPACK
             (literal, no Huffman); a Huffman-coded :status value is
             reported as an error for that stream, not guessed.

Both new modes keep the same guards: --i-confirm-scope required,
N capped at 50, secrets never printed.

Examples:
  python3 race.py https://target.example/api/coupon/redeem --i-confirm-scope \
      -n 20 --method POST --data '{"code":"X"}' --content-type application/json \
      --session attacker.json
  python3 race.py http://127.0.0.1:8000/coupon --i-confirm-scope -n 10 \
      --method POST --success-contains redeemed

Exit codes: 0 = ran, 2 = refused / bad arguments.
"""

import argparse
import hashlib
import json
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

MAX_N = 50
MAX_BODY_BYTES = 2_000_000
USER_AGENT = "race-check/1.0 (authorized testing)"

sys.path.insert(0, str(Path(__file__).resolve().parent))
import auth_hardening  # noqa: E402

LIMITER = auth_hardening.AdaptiveRateLimiter(rate_per_sec=2.0, burst=1)


def rate_limit_verdict(results):
    """429s poison a race verdict: the server throttled the burst,
    so a clean result may mean rate limiting, not safety."""
    limited = sum(1 for r in results if r.get("status") == 429)
    for r in results:
        LIMITER.observe(r.get("status"))
    return {"rate_limited": limited,
            "inconclusive": limited > 0,
            "note": (f"{limited} of {len(results)} requests got 429; "
                     "verdict inconclusive, lower concurrency or "
                     "respect Retry-After before re-running"
                     if limited else "no 429 observed")}


def load_session(path):
    """Cookie header value from storageState JSON or cookie file.

    Secret: never print the return value.
    """
    try:
        raw = Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError as exc:
        raise ValueError(f"cannot read session file {path}: {exc.strerror or exc}")
    if not raw:
        raise ValueError(f"session file is empty: {path}")
    if raw.startswith("{"):
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            raise ValueError(f"session file looks like JSON but does not parse: {path}")
        cookies = data.get("cookies") if isinstance(data, dict) else None
        if not isinstance(cookies, list) or not cookies:
            raise ValueError(f"no cookies list found in session JSON: {path}")
        pairs = [f"{c['name']}={c['value']}" for c in cookies
                 if isinstance(c, dict) and c.get("name") and c.get("value") is not None]
        if not pairs:
            raise ValueError(f"cookies list has no name/value pairs: {path}")
        return "; ".join(pairs)
    text = " ".join(raw.splitlines()).strip()
    if text.lower().startswith("cookie:"):
        text = text[len("cookie:"):].strip()
    pairs = [p.strip() for p in text.split(";") if "=" in p and p.strip()]
    if not pairs:
        raise ValueError(
            f"session file is neither storageState JSON nor 'name=value; ...': {path}")
    return "; ".join(pairs)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def parse_success_status(text):
    """'200,201' or '200-299' -> set of ints. Raises ValueError."""
    out = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            lo, hi = int(lo), int(hi)
            if not (100 <= lo <= hi <= 599):
                raise ValueError(f"bad status range: {part}")
            out.update(range(lo, hi + 1))
        else:
            code = int(part)
            if not 100 <= code <= 599:
                raise ValueError(f"bad status code: {part}")
            out.add(code)
    if not out:
        raise ValueError("empty --success-status")
    return out


def one_request(idx, url, method, data, headers, timeout, barrier, results):
    """Wait at the barrier, then fire. Records into results[idx]."""
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        barrier.wait(timeout=30)
    except threading.BrokenBarrierError:
        results[idx] = {"index": idx, "status": None, "length": 0,
                        "sha256": None, "elapsed_ms": None,
                        "error": "barrier broken before start", "body_text": ""}
        return
    start = time.perf_counter()
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            body = resp.read(MAX_BODY_BYTES)
            status = resp.status
        error = None
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(MAX_BODY_BYTES)
        except Exception:
            body = b""
        status, error = exc.code, None
    except Exception as exc:
        body, status = b"", None
        error = f"{type(exc).__name__}: {exc}"
    results[idx] = {
        "index": idx,
        "status": status,
        "length": len(body),
        "sha256": hashlib.sha256(body).hexdigest() if status is not None else None,
        "elapsed_ms": round((time.perf_counter() - start) * 1000, 1),
        "error": error,
        "body_text": body.decode("utf-8", errors="replace"),
    }


# ------------------------------------------------- last-byte / http2 modes

def _result(idx, status, body, elapsed_ms, error=None):
    return {"index": idx, "status": status, "length": len(body),
            "sha256": hashlib.sha256(body).hexdigest()
            if status is not None else None,
            "elapsed_ms": elapsed_ms, "error": error,
            "body_text": body.decode("utf-8", errors="replace")}


def _connect(parts, timeout, alpn=None):
    sock = socket.create_connection(
        (parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)),
        timeout=timeout)
    if parts.scheme == "https":
        ctx = ssl.create_default_context()
        if alpn:
            ctx.set_alpn_protocols(alpn)
        sock = ctx.wrap_socket(sock, server_hostname=parts.hostname)
    sock.settimeout(timeout)
    return sock


def _request_bytes(parts, method, data, headers):
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    host = parts.netloc
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}",
             "Connection: close"]
    for name, value in headers.items():
        if name.lower() not in ("host", "connection", "content-length"):
            lines.append(f"{name}: {value}")
    body = data or b""
    if data is not None:
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def _read_http1(sock):
    raw = b""
    while len(raw) <= MAX_BODY_BYTES + 65536:
        chunk = sock.recv(65536)
        if not chunk:
            break
        raw += chunk
        head, sep, body = raw.partition(b"\r\n\r\n")
        if sep:
            for line in head.split(b"\r\n")[1:]:
                if line.lower().startswith(b"content-length:"):
                    if len(body) >= int(line.split(b":", 1)[1]):
                        return raw
    return raw


def _parse_http1(raw):
    head, _, body = raw.partition(b"\r\n\r\n")
    status = None
    first = head.split(b"\r\n", 1)[0].split()
    if len(first) >= 2 and first[1].isdigit():
        status = int(first[1])
    if b"transfer-encoding: chunked" in head.lower():
        out, rest = b"", body
        while True:
            size_line, sep, rest = rest.partition(b"\r\n")
            if not sep:
                break
            try:
                size = int(size_line.split(b";")[0], 16)
            except ValueError:
                break
            if size == 0:
                break
            out += rest[:size]
            rest = rest[size + 2:]
        body = out
    return status, body[:MAX_BODY_BYTES]


def run_last_byte(url, method, data, headers, timeout, count):
    """Send all-but-last-byte on every connection, then release."""
    parts = urlsplit(url)
    request = _request_bytes(parts, method, data, headers)
    socks, results = [], [None] * count
    try:
        for _ in range(count):
            sock = _connect(parts, timeout)
            sock.sendall(request[:-1])
            socks.append(sock)
    except Exception as exc:
        for i in range(count):
            results[i] = _result(i, None, b"", None,
                                 f"{type(exc).__name__}: {exc}")
        for sock in socks:
            sock.close()
        return results
    time.sleep(0.05)  # let the server park on the missing byte
    start = time.perf_counter()
    for sock in socks:  # back to back: the synchronization point
        try:
            sock.sendall(request[-1:])
        except Exception:
            pass
    for i, sock in enumerate(socks):
        try:
            status, body = _parse_http1(_read_http1(sock))
            error = None if status is not None else "no HTTP response"
        except Exception as exc:
            status, body, error = None, b"", f"{type(exc).__name__}: {exc}"
        results[i] = _result(i, status, body,
                             round((time.perf_counter() - start) * 1000, 1),
                             error)
        sock.close()
    return results


def _hpack_int(value, prefix_bits, first_byte):
    limit = (1 << prefix_bits) - 1
    if value < limit:
        return bytes([first_byte | value])
    out = bytes([first_byte | limit])
    value -= limit
    while value >= 128:
        out += bytes([(value % 128) + 128])
        value //= 128
    return out + bytes([value])


def _hpack_str(text):
    raw = text.encode()
    return _hpack_int(len(raw), 7, 0) + raw


def _hpack_literal(name, value):
    # Literal without indexing, new name (0000xxxx, index 0).
    return b"\x00" + _hpack_str(name) + _hpack_str(value)


def _h2_frame(ftype, flags, stream_id, payload):
    return (len(payload).to_bytes(3, "big") + bytes([ftype, flags])
            + struct.pack(">I", stream_id & 0x7FFFFFFF) + payload)


def _hpack_decode_status(block):
    """Extract :status from a header block, or None.

    Handles indexed fields (the usual :status encodings) and literal
    fields with plain (non-Huffman) strings. Huffman-coded strings
    return None for that field rather than a guess.
    """
    indexed_status = {8: 200, 9: 204, 10: 206, 11: 304, 12: 400,
                      13: 404, 14: 500}
    i = 0

    def read_int(prefix_bits):
        nonlocal i
        limit = (1 << prefix_bits) - 1
        value = block[i] & limit
        i += 1
        if value < limit:
            return value
        shift = 0
        while i < len(block):
            value += (block[i] & 0x7F) << shift
            shift += 7
            done = not block[i] & 0x80
            i += 1
            if done:
                break
        return value

    def read_str():
        nonlocal i
        if i >= len(block):
            return None
        huffman = block[i] & 0x80
        length = read_int(7)
        raw = block[i:i + length]
        i += length
        if huffman or len(raw) < length:
            return None
        return raw.decode("utf-8", errors="replace")

    while i < len(block):
        byte = block[i]
        if byte & 0x80:  # indexed
            index = read_int(7)
            if index in indexed_status:
                return indexed_status[index]
        elif byte & 0xC0 == 0x40:  # literal, incremental indexing
            index = read_int(6)
            name = ":status" if index == 8 else (read_str() if index == 0 else None)
            value = read_str()
            if name == ":status" and value and value.isdigit():
                return int(value)
        elif byte & 0xE0 == 0x20:  # dynamic table size update
            read_int(5)
        else:  # literal without / never indexed
            index = read_int(4)
            name = ":status" if index == 8 else (read_str() if index == 0 else None)
            value = read_str()
            if name == ":status" and value and value.isdigit():
                return int(value)
    return None


def run_http2(url, method, data, headers, timeout, count):
    """Single-packet HTTP/2: all HEADERS, then all final DATA at once."""
    parts = urlsplit(url)
    results = [None] * count
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    body = data or b""
    try:
        sock = _connect(parts, timeout,
                        alpn=["h2"] if parts.scheme == "https" else None)
        if parts.scheme == "https" and sock.selected_alpn_protocol() != "h2":
            raise ValueError("server did not negotiate h2 via ALPN")
        sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        sock.sendall(_h2_frame(0x4, 0, 0, b""))  # SETTINGS
        header_block = b"".join([
            _hpack_literal(":method", method),
            _hpack_literal(":path", path),
            _hpack_literal(":scheme", parts.scheme),
            _hpack_literal(":authority", parts.netloc),
        ] + [_hpack_literal(k.lower(), v) for k, v in headers.items()
             if k.lower() not in ("host", "connection", "content-length",
                                  "transfer-encoding")])
        stream_ids = [1 + 2 * i for i in range(count)]
        for sid in stream_ids:  # HEADERS, deliberately no END_STREAM
            sock.sendall(_h2_frame(0x1, 0x4, sid, header_block))  # END_HEADERS
        time.sleep(0.05)
        final = b"".join(_h2_frame(0x0, 0x1, sid, body)  # DATA+END_STREAM
                         for sid in stream_ids)
        start = time.perf_counter()
        sock.sendall(final)  # one send: the single packet
        statuses, bodies, done = {}, {sid: b"" for sid in stream_ids}, set()
        buf = b""
        deadline = start + timeout
        while len(done) < count and time.perf_counter() < deadline:
            try:
                chunk = sock.recv(65536)
            except TimeoutError:
                break
            if not chunk:
                break
            buf += chunk
            while len(buf) >= 9:
                length = int.from_bytes(buf[:3], "big")
                if len(buf) < 9 + length:
                    break
                ftype, flags = buf[3], buf[4]
                sid = struct.unpack(">I", buf[5:9])[0] & 0x7FFFFFFF
                payload = buf[9:9 + length]
                buf = buf[9 + length:]
                if ftype == 0x4 and not flags & 0x1:  # SETTINGS -> ACK
                    sock.sendall(_h2_frame(0x4, 0x1, 0, b""))
                elif ftype == 0x6 and not flags & 0x1:  # PING -> ACK
                    sock.sendall(_h2_frame(0x6, 0x1, 0, payload[:8]))
                elif ftype == 0x1 and sid in bodies:  # HEADERS
                    block = payload
                    if flags & 0x8:  # PADDED
                        block = block[1:len(block) - block[0]] if block else b""
                    if flags & 0x20:  # PRIORITY: 5-byte prefix
                        block = block[5:]
                    status = _hpack_decode_status(block)
                    if status is not None:
                        statuses[sid] = status
                    if flags & 0x1:
                        done.add(sid)
                elif ftype == 0x0 and sid in bodies:  # DATA
                    chunk_body = payload
                    if flags & 0x8 and chunk_body:
                        chunk_body = chunk_body[1:len(chunk_body) - chunk_body[0]]
                    bodies[sid] = (bodies[sid] + chunk_body)[:MAX_BODY_BYTES]
                    if flags & 0x1:
                        done.add(sid)
                elif ftype == 0x3 and sid in bodies:  # RST_STREAM
                    done.add(sid)
        elapsed = round((time.perf_counter() - start) * 1000, 1)
        for i, sid in enumerate(stream_ids):
            status = statuses.get(sid)
            results[i] = _result(
                i, status, bodies[sid], elapsed,
                None if status is not None else
                "no :status decoded (stream incomplete or Huffman-coded)")
        sock.close()
    except Exception as exc:
        for i in range(count):
            if results[i] is None:
                results[i] = _result(i, None, b"", None,
                                     f"{type(exc).__name__}: {exc}")
    return results


def parse_args(argv):
    p = argparse.ArgumentParser(
        prog="race.py",
        description="Fire N parallel requests (barrier start) at one explicit "
                    "URL and detect double-success. Secrets are never printed.",
        epilog="Refuses to run without --i-confirm-scope. N is capped at 50. "
               "Only race targets you are authorized to test.")
    p.add_argument("url", help="the single explicit URL to race")
    p.add_argument("--i-confirm-scope", action="store_true",
                   help="REQUIRED: confirm this URL is in scope and you are "
                        "authorized to send parallel requests to it")
    p.add_argument("-n", "--count", type=int, default=10,
                   help=f"parallel requests, 2..{MAX_N} (default: %(default)s)")
    p.add_argument("--mode", choices=["threads", "last-byte", "http2"],
                   default="threads",
                   help="threads: barrier start (default). last-byte: "
                        "HTTP/1.1 last-byte synchronization. http2: "
                        "HTTP/2 single-packet final frames")
    p.add_argument("--method", default="GET",
                   help="HTTP method (default: %(default)s)")
    p.add_argument("--data", default=None,
                   help="request body string (sent as-is, UTF-8)")
    p.add_argument("--data-file", default=None,
                   help="read request body from file instead of --data")
    p.add_argument("--content-type", default=None,
                   help="Content-Type header, e.g. application/json")
    p.add_argument("--session", default=None,
                   help="session file (Playwright storageState JSON or cookie file)")
    p.add_argument("--header", action="append", default=[], metavar="'Name: value'",
                   help="extra header, repeatable. Values are never printed.")
    p.add_argument("--success-status", default="200,201",
                   help="statuses that count as success, e.g. '200,201' or "
                        "'200-299' (default: %(default)s)")
    p.add_argument("--success-contains", default=None,
                   help="body substring that must also be present to count "
                        "as success (for 200-for-everything endpoints)")
    p.add_argument("--expect-max-success", type=int, default=1,
                   help="max successes the action should allow; more = "
                        "double-success (default: %(default)s)")
    p.add_argument("--timeout", type=float, default=15.0,
                   help="per-request timeout in seconds (default: %(default)s)")
    p.add_argument("--out", default=None,
                   help="also write the JSON report to this path")
    p.add_argument("--json", action="store_true",
                   help="print JSON report to stdout instead of text summary")
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)

    if not args.i_confirm_scope:
        print("refusing to run: --i-confirm-scope is required.\n"
              "Pass it only if this exact URL is in scope and you are "
              "authorized to race it.", file=sys.stderr)
        return 2
    if not args.url.lower().startswith(("http://", "https://")):
        print("error: URL must start with http:// or https://", file=sys.stderr)
        return 2
    if args.count < 2:
        print("error: --count must be at least 2", file=sys.stderr)
        return 2
    if args.count > MAX_N:
        print(f"error: --count {args.count} exceeds hard cap of {MAX_N}",
              file=sys.stderr)
        return 2
    if args.expect_max_success < 0:
        print("error: --expect-max-success must be >= 0", file=sys.stderr)
        return 2
    if args.timeout <= 0:
        print("error: --timeout must be > 0", file=sys.stderr)
        return 2
    method = args.method.upper()
    if not method.isalpha():
        print(f"error: bad HTTP method: {args.method}", file=sys.stderr)
        return 2
    try:
        success_status = parse_success_status(args.success_status)
    except ValueError as exc:
        print(f"error: --success-status: {exc}", file=sys.stderr)
        return 2

    headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if args.session:
        try:
            headers["Cookie"] = load_session(args.session)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    for raw_header in args.header:
        if ":" not in raw_header:
            print("error: --header must look like 'Name: value'", file=sys.stderr)
            return 2
        name, value = raw_header.split(":", 1)
        headers[name.strip()] = value.strip()
    if args.content_type:
        headers["Content-Type"] = args.content_type

    data = None
    if args.data is not None and args.data_file:
        print("error: use --data or --data-file, not both", file=sys.stderr)
        return 2
    if args.data is not None:
        data = args.data.encode("utf-8")
    elif args.data_file:
        try:
            data = Path(args.data_file).read_bytes()
        except OSError as exc:
            print(f"error: cannot read --data-file: {exc.strerror or exc}",
                  file=sys.stderr)
            return 2
    if data is not None and method == "GET":
        print("error: --data with GET is not supported; pick a method like POST",
              file=sys.stderr)
        return 2

    if args.mode in ("last-byte", "http2"):
        wall_start = time.perf_counter()
        runner = run_last_byte if args.mode == "last-byte" else run_http2
        results = runner(args.url, method, data, headers,
                         args.timeout, args.count)
        wall_ms = round((time.perf_counter() - wall_start) * 1000, 1)
    else:
        results, wall_ms = _run_threads(args, method, data, headers)
    return _report(args, method, results, wall_ms, success_status)


def _run_threads(args, method, data, headers):
    results = [None] * args.count
    barrier = threading.Barrier(args.count)
    threads = [
        threading.Thread(target=one_request,
                         args=(i, args.url, method, data, headers,
                               args.timeout, barrier, results),
                         daemon=True)
        for i in range(args.count)
    ]
    wall_start = time.perf_counter()
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=args.timeout + 35)
    wall_ms = round((time.perf_counter() - wall_start) * 1000, 1)
    for i, r in enumerate(results):
        if r is None:
            results[i] = {"index": i, "status": None, "length": 0,
                          "sha256": None, "elapsed_ms": None,
                          "error": "thread did not finish", "body_text": ""}
    return results, wall_ms


def _report(args, method, results, wall_ms, success_status):
    def is_success(r):
        if r["status"] not in success_status:
            return False
        if args.success_contains and args.success_contains not in r["body_text"]:
            return False
        return True

    for r in results:
        r["success"] = is_success(r)
    success_count = sum(1 for r in results if r["success"])
    double_success = success_count > args.expect_max_success

    status_dist = Counter(str(r["status"]) for r in results)
    body_dist = Counter(r["sha256"] for r in results if r["sha256"])
    body_lengths = {}
    for r in results:
        if r["sha256"]:
            body_lengths[r["sha256"]] = r["length"]

    try:
        now = datetime.now(ZoneInfo("Asia/Jakarta")).isoformat(timespec="seconds")
    except Exception:
        now = datetime.now().astimezone().isoformat(timespec="seconds")

    payload = {
        "tool": "race.py",
        "mode": args.mode,
        "generated_at_wib": now,
        "url": args.url,
        "method": method,
        "count": args.count,
        "wall_ms": wall_ms,
        "success_definition": {
            "status_in": sorted(success_status),
            "body_contains": args.success_contains,
        },
        "expect_max_success": args.expect_max_success,
        "success_count": success_count,
        "double_success": double_success,
        "rate_limit": rate_limit_verdict(results),
        "status_distribution": dict(sorted(status_dist.items())),
        "unique_bodies": [
            {"sha256": h, "length": body_lengths[h], "count": c}
            for h, c in body_dist.most_common()
        ],
        "responses": [
            {k: r[k] for k in ("index", "status", "length", "sha256",
                               "elapsed_ms", "error", "success")}
            for r in results
        ],
    }

    if args.out:
        try:
            Path(args.out).write_text(json.dumps(payload, indent=2) + "\n",
                                      encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write {args.out}: {exc.strerror or exc}",
                  file=sys.stderr)
            return 2

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"Race check [{args.mode}]: {method} {args.url}  n={args.count}  "
              f"wall={wall_ms}ms  [{now}]")
        print("status distribution: " +
              ", ".join(f"{s} x{c}" for s, c in sorted(status_dist.items())))
        print(f"unique bodies: {len(body_dist)}")
        for h, c in body_dist.most_common():
            print(f"  sha256={h[:16]}... length={body_lengths[h]}B count={c}")
        errors = [r for r in results if r["error"]]
        if errors:
            print(f"errors: {len(errors)} (first: {errors[0]['error']})")
        print(f"successes: {success_count} "
              f"(expected max {args.expect_max_success})")
        if payload["rate_limit"]["inconclusive"]:
            print("INCONCLUSIVE: " + payload["rate_limit"]["note"])
        if double_success:
            print("DOUBLE-SUCCESS: more successes than allowed. "
                  "Verify the side effect server-side before reporting.")
        else:
            print("no double-success observed in this run "
                  "(one clean run does not prove the endpoint is safe).")
        if args.out:
            print(f"JSON written to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
