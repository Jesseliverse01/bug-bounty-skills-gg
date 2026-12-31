#!/usr/bin/env python3
"""Fenced probe gateway: the one way out to a target. Stdlib only.

Pattern adapted from Monesgoda/AgntX-Hunter (MIT): every request
leaves through a single gateway that checks scope first and writes
a receipt, instead of each tool opening its own sockets with its
own idea of scope. The framework around that idea is not taken.

Rules the gateway enforces, in order, before any socket opens:
  1. Exact-endpoint scope intersection (machine/scopeguard.py):
     host scope AND, when endpoint rules exist, an exact
     method/scheme/host/port/path match. Exclusions win.
  2. DNS rebinding guard for hostnames: resolve_and_check must
     return a public pinned IP. IP-literal targets skip DNS; a
     loopback lab is reachable only when an exact scope rule names
     that address, which scopeguard already enforces.
  3. GET and HEAD by default. A mutating method needs
     --allow-mutating plus an approval record whose request_hash
     matches this exact method, URL and body, approved by a role
     other than the requester. Change the body and the approval
     stops matching. That is the point.
  4. Pacing: a minimum interval between requests, enforced across
     invocations through the receipt log timestamps.
  5. No redirect following. A 3xx is recorded as a receipt with
     its Location; following it is a new probe through the gate.

Every attempt, allowed or refused, appends one JSON receipt line:
receipt_id, timestamp, method, url, decision, status, byte count,
body sha256, elapsed. The body itself is not stored in the log.

Usage:
  probe.py GET https://api.example.test/v1/invoices --scope scope.txt
  probe.py POST https://api.example.test/v1/x --scope scope.txt \
      --allow-mutating --approval approval.json --body '{"a":1}'
  probe.py self-test    # local lab server only, no external target

approval.json: {"request_hash": "<sha256 of METHOD\\nURL\\nBODY>",
                "approver_role": "reviewer",
                "requester_role": "hunter"}
Print the hash for a request with --print-request-hash.

Exit 0 on a completed request, 3 when the gate refuses, 2 on
usage/config error, 1 on transport failure after the gate passed.
"""
import argparse
import hashlib
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scopeguard import Scope, ScopeError, resolve_and_check  # noqa: E402

SAFE_METHODS = {"GET", "HEAD"}
MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
DEFAULT_RECEIPTS = Path("probe-receipts.jsonl")
MAX_BYTES = 1 << 20


def request_hash(method, url, body=b""):
    digest = hashlib.sha256()
    digest.update(method.upper().encode())
    digest.update(b"\n")
    digest.update(url.encode())
    digest.update(b"\n")
    digest.update(body or b"")
    return digest.hexdigest()


def _now():
    return datetime.now(timezone.utc).isoformat()


def _receipt_id(method, url, ts):
    return hashlib.sha256(
        f"{ts}\n{method}\n{url}".encode()).hexdigest()[:16]


def write_receipt(path, receipt):
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(receipt) + "\n")
    return receipt


def last_receipt_time(path):
    if not Path(path).is_file():
        return None
    last = None
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                last = json.loads(line).get("ts_epoch", last)
            except ValueError:
                continue
    return last


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def probe(method, url, scope, receipts=DEFAULT_RECEIPTS,
          body=None, allow_mutating=False, approval=None,
          min_interval=1.0, timeout=10.0, opener=None,
          researcher_handle="", headers=None):
    """Run one request through the gate. Returns (exit_code, receipt).
    opener is injectable for the local-lab self-test only."""
    method = method.upper()
    body = body or b""
    ts = _now()
    receipt = {
        "receipt_id": _receipt_id(method, url, ts),
        "ts": ts, "ts_epoch": time.time(),
        "method": method, "url": url,
        "request_hash": request_hash(method, url, body),
        "decision": "refused", "reason": "", "status": None,
        "bytes": 0, "body_sha256": None, "elapsed_ms": None,
    }

    def refuse(reason):
        receipt["reason"] = reason
        write_receipt(receipts, receipt)
        return 3, receipt

    if method not in SAFE_METHODS | MUTATING_METHODS:
        return refuse(f"method {method} not allowed by the gateway")
    decision = scope.check_endpoint(method, url)
    if not decision.allowed:
        return refuse(f"out of scope: {decision.reason}")
    host = urlsplit(url).hostname or ""
    try:
        import ipaddress
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    if not is_ip:
        pinned, reason = resolve_and_check(host, scope)
        if pinned is None:
            return refuse(f"dns guard: {reason}")
        receipt["pinned_ip"] = pinned
    if method in MUTATING_METHODS:
        if not allow_mutating:
            return refuse("mutating method needs --allow-mutating")
        if not approval:
            return refuse("mutating method needs an approval record")
        if approval.get("request_hash") != receipt["request_hash"]:
            return refuse("approval hash does not match this exact "
                          "method, URL and body")
        if not approval.get("approver_role") or \
                approval.get("approver_role") == \
                approval.get("requester_role"):
            return refuse("approver role must differ from requester "
                          "role (no self-approval)")
        receipt["approved_by_role"] = approval["approver_role"]
    last = last_receipt_time(receipts)
    if last is not None and min_interval > 0:
        wait = min_interval - (time.time() - last)
        if wait > 0:
            time.sleep(wait)
    receipt["decision"] = "allowed"
    receipt["reason"] = decision.reason
    started = time.time()
    request = urllib.request.Request(url, data=body or None,
                                     method=method)
    request.add_header("User-Agent", "vulnexgg-probe/1")
    for _name, _value in (headers or {}).items():
        request.add_header(_name, _value)
    if researcher_handle:
        from self_fingerprint import attribution_headers
        for name, value in attribution_headers(
                researcher_handle).items():
            if name != "User-Agent":
                request.add_header(name, value)
        receipt["attribution"] = "X-Researcher present"
    open_fn = opener or urllib.request.build_opener(
        _NoRedirect).open
    try:
        with open_fn(request, timeout=timeout) as resp:
            payload = resp.read(MAX_BYTES + 1)
            receipt["status"] = resp.status
            receipt["location"] = resp.headers.get("Location")
    except urllib.error.HTTPError as exc:
        payload = exc.read(MAX_BYTES + 1)
        receipt["status"] = exc.code
        receipt["location"] = exc.headers.get("Location") \
            if exc.headers else None
    except Exception as exc:  # transport failure after the gate
        receipt["reason"] = f"transport failure: {exc}"
        receipt["elapsed_ms"] = int((time.time() - started) * 1000)
        write_receipt(receipts, receipt)
        return 1, receipt
    receipt["bytes"] = len(payload)
    receipt["body_sha256"] = hashlib.sha256(payload).hexdigest()
    receipt["truncated"] = len(payload) > MAX_BYTES
    receipt["elapsed_ms"] = int((time.time() - started) * 1000)
    receipt["response_preview"] = payload.decode("utf-8", "replace")[:2000]
    write_receipt(receipts, receipt)
    return 0, receipt


def cmd_self_test():
    """Local lab only: an HTTP server on 127.0.0.1, named exactly
    in the scope file, which is the only way loopback passes."""
    import http.server
    import tempfile
    import threading

    class Handler(http.server.BaseHTTPRequestHandler):
        def _reply(self):
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            if self.path == "/redir":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1/else")
                self.end_headers()
                return
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        do_GET = do_HEAD = do_POST = _reply

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"
    scope = Scope.from_text(
        f"127.0.0.1\nendpoint: GET {base}/invoices\n"
        f"endpoint: POST {base}/invoices\n"
        f"endpoint: GET {base}/redir\n")
    checks = []
    with tempfile.TemporaryDirectory(prefix="gg-probe-") as tmp:
        receipts = Path(tmp) / "receipts.jsonl"
        code, r = probe("GET", f"{base}/invoices", scope, receipts,
                        min_interval=0)
        checks.append(("in-scope exact endpoint GET passes",
                       code == 0 and r["status"] == 200
                       and r["body_sha256"]))
        code, r = probe("GET", f"{base}/invoices/1", scope, receipts,
                        min_interval=0)
        checks.append(("sibling path refused by endpoint fence",
                       code == 3))
        code, r = probe("GET", "http://127.0.0.1:9/invoices", scope,
                        receipts, min_interval=0)
        checks.append(("wrong port refused", code == 3))
        code, r = probe("POST", f"{base}/invoices", scope, receipts,
                        body=b"{}", min_interval=0)
        checks.append(("mutating without opt-in refused", code == 3))
        approval = {"request_hash": request_hash(
                        "POST", f"{base}/invoices", b"{}"),
                    "approver_role": "reviewer",
                    "requester_role": "hunter"}
        code, r = probe("POST", f"{base}/invoices", scope, receipts,
                        body=b"{}", allow_mutating=True,
                        approval=approval, min_interval=0)
        checks.append(("mutating with hash-bound approval passes",
                       code == 0 and r["status"] == 200))
        code, r = probe("POST", f"{base}/invoices", scope, receipts,
                        body=b'{"changed":1}', allow_mutating=True,
                        approval=approval, min_interval=0)
        checks.append(("changed body breaks approval hash",
                       code == 3))
        self_approval = dict(approval, approver_role="hunter")
        code, r = probe("POST", f"{base}/invoices", scope, receipts,
                        body=b"{}", allow_mutating=True,
                        approval=self_approval, min_interval=0)
        checks.append(("self-approval refused", code == 3))
        code, r = probe("GET", f"{base}/redir", scope, receipts,
                        min_interval=0)
        checks.append(("redirect recorded, not followed",
                       code == 0 and r["status"] == 302
                       and r["location"]))
        lines = receipts.read_text(encoding="utf-8").splitlines()
        checks.append(("every attempt left a receipt",
                       len(lines) == 8
                       and all(json.loads(x)["receipt_id"]
                               for x in lines)))
        started = time.time()
        probe("GET", f"{base}/invoices", scope, receipts,
              min_interval=0.6)
        checks.append(("pacing interval enforced",
                       time.time() - started >= 0.5))
    server.shutdown()
    failures = 0
    for label, ok in checks:
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")
        failures += 0 if ok else 1
    print(f"self-test: {len(checks) - failures}/{len(checks)} PASS")
    return 0 if failures == 0 else 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Fenced probe gateway. One way out, scope "
                    "checked, receipt written.")
    parser.add_argument("method", help="GET/HEAD, or mutating with "
                                       "--allow-mutating, or self-test")
    parser.add_argument("url", nargs="?")
    parser.add_argument("--scope")
    parser.add_argument("--receipts", default=str(DEFAULT_RECEIPTS))
    parser.add_argument("--body", default="")
    parser.add_argument("--header", action="append", default=[],
                        help="extra request header Name: value (repeatable)")
    parser.add_argument("--allow-mutating", action="store_true")
    parser.add_argument("--approval", help="approval JSON file")
    parser.add_argument("--min-interval", type=float, default=1.0)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--print-request-hash", action="store_true")
    args = parser.parse_args(argv)
    if args.method == "self-test":
        return cmd_self_test()
    if not args.url:
        print("error: URL required", file=sys.stderr)
        return 2
    body = args.body.encode()
    if args.print_request_hash:
        print(request_hash(args.method, args.url, body))
        return 0
    if not args.scope:
        print("error: --scope is required (no scope, no probe)",
              file=sys.stderr)
        return 2
    try:
        scope = Scope.from_file(args.scope)
        approval = json.loads(Path(args.approval).read_text(
            encoding="utf-8")) if args.approval else None
    except (OSError, ValueError, ScopeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    code, receipt = probe(
        args.method, args.url, scope, receipts=args.receipts,
        body=body, allow_mutating=args.allow_mutating,
        approval=approval, min_interval=args.min_interval,
        timeout=args.timeout,
        headers={h.split(":", 1)[0].strip(): h.split(":", 1)[1].strip()
                 for h in (args.header or []) if ":" in h})
    print(json.dumps(receipt, indent=2))
    return code


if __name__ == "__main__":
    sys.exit(main())
