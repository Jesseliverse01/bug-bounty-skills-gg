#!/usr/bin/env python3
"""Packet recorder for your own test traffic.

A small HTTP forward proxy. Point your test client at it and every
request/response pair is stored as one JSON line, redacted, with a
SHA-256 hash chained to the previous record. Each record can carry
a finding id and step number, so evidence in a report points at the
exact packet that proves the step.

Guardrails, in code: the caller must pass --i-confirm-own-traffic,
and every target host must be on the allowlist (default: loopback
only). This records traffic you generate with your own accounts.
It does not intercept anyone else.

Usage:
  packet_recorder.py serve --port 8899 --out packets.jsonl \
      --allow 127.0.0.1 --finding F-1 --i-confirm-own-traffic
  packet_recorder.py verify packets.jsonl
"""
import argparse
import hashlib
import http.client
import json
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

SENSITIVE = re.compile(r"(authorization|cookie|set-cookie|api[-_]?key|token|"
                       r"password|secret|session)", re.I)
MAX_BODY = 65536


def redact_headers(headers):
    return {k: ("[REDACTED]" if SENSITIVE.search(k) else v)
            for k, v in headers.items()}


def record_hash(prev, rec):
    blob = prev + json.dumps(rec, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()


class Recorder:
    def __init__(self, out, allow, finding=""):
        self.out = Path(out)
        self.allow = set(allow)
        self.finding = finding
        self.step = 0
        self.prev = "0" * 64
        if self.out.exists() and self.out.stat().st_size:
            last = self.out.read_text().strip().splitlines()[-1]
            self.prev = json.loads(last)["hash"]
            self.step = json.loads(last).get("step", 0)

    def append(self, rec):
        self.step += 1
        rec["step"] = self.step
        rec["finding"] = self.finding
        rec["prev"] = self.prev
        rec["hash"] = record_hash(self.prev, rec)
        self.prev = rec["hash"]
        with self.out.open("a") as fh:
            fh.write(json.dumps(rec) + "\n")
        return rec


def make_handler(recorder):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _proxy(self):
            parts = urlsplit(self.path)
            host = parts.hostname or ""
            if host not in recorder.allow:
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b"host not on recorder allowlist")
                return
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
            fwd = {k: v for k, v in self.headers.items()
                   if k.lower() not in ("host", "proxy-connection",
                                        "connection", "content-length")}
            conn = http.client.HTTPConnection(host, parts.port or 80,
                                              timeout=15)
            try:
                conn.request(self.command, path, body=body, headers=fwd)
                resp = conn.getresponse()
                rbody = resp.read(MAX_BODY)
                rheaders = dict(resp.getheaders())
                status = resp.status
            finally:
                conn.close()
            recorder.append({
                "request": {"method": self.command, "url": self.path,
                            "headers": redact_headers(dict(self.headers)),
                            "body": body[:MAX_BODY].decode("utf-8", "replace")},
                "response": {"status": status,
                             "headers": redact_headers(rheaders),
                             "body": rbody.decode("utf-8", "replace")},
            })
            self.send_response(status)
            for k, v in rheaders.items():
                if k.lower() not in ("transfer-encoding", "connection",
                                     "content-length"):
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(rbody)))
            self.end_headers()
            self.wfile.write(rbody)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _proxy
    return Handler


def verify(path):
    prev = "0" * 64
    count = 0
    for line in Path(path).read_text().splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        stored = rec.pop("hash")
        if rec["prev"] != prev or record_hash(prev, rec) != stored:
            return {"ok": False, "at_step": rec.get("step")}
        prev = stored
        count += 1
    return {"ok": True, "records": count}


def main(argv=None):
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--port", type=int, default=8899)
    s.add_argument("--out", required=True)
    s.add_argument("--allow", action="append", default=["127.0.0.1"])
    s.add_argument("--finding", default="")
    s.add_argument("--i-confirm-own-traffic", action="store_true")
    v = sub.add_parser("verify")
    v.add_argument("file")
    a = p.parse_args(argv)
    if a.cmd == "verify":
        result = verify(a.file)
        print(json.dumps(result))
        return 0 if result["ok"] else 1
    if not a.i_confirm_own_traffic:
        print("refusing: pass --i-confirm-own-traffic for your own "
              "test traffic", file=sys.stderr)
        return 2
    rec = Recorder(a.out, a.allow, a.finding)
    server = ThreadingHTTPServer(("127.0.0.1", a.port), make_handler(rec))
    print(f"recording own traffic on 127.0.0.1:{a.port} -> {a.out}",
          file=sys.stderr)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
