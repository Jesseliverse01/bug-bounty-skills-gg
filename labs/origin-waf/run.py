#!/usr/bin/env python3
"""Local proof for machine/origin_waf.py. Loopback only.

Two servers: a front door wearing Cloudflare headers (and Akamai
headers on /akamai) that leaks its backend in X-Origin-Host, and the
origin itself with no WAF markers. DNS history and cert SAN fixtures
sit next to this file. The merged candidate must rank first with
three independent sources, and the scope-gated verification fetch to
the origin must show the origin marker and no WAF.
"""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "machine"))
import origin_waf  # noqa: E402


class Front(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/akamai":
            body = b"Access Denied. Reference #18.9f3a2b1c.1700000000"
            self.send_response(403)
            self.send_header("Server", "AkamaiGHost")
            self.send_header("X-Akamai-Request-Id", "lab-akamai-1")
            self.send_header("Set-Cookie", "ak_bmsc=lab; Path=/")
        else:
            body = (b"<!doctype html><title>app</title>"
                    b"<!-- rendered by origin.lab.internal -->hello")
            self.send_response(200)
            self.send_header("Server", "cloudflare")
            self.send_header("CF-Ray", "labray123-JKT")
            self.send_header("CF-Cache-Status", "DYNAMIC")
            self.send_header("X-Origin-Host", "origin.lab.internal")
            self.send_header("Set-Cookie",
                             "__cf_bm=lab; Domain=app.lab.example; Path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Origin(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"origin direct: same app, no CDN in front"
        self.send_response(200)
        self.send_header("Server", "nginx")
        self.send_header("X-Origin-True", "origin.lab.internal")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


def main():
    front, front_port = serve(Front)
    origin, origin_port = serve(Origin)
    try:
        dns_history = origin_waf._load_dns_history(HERE / "dns-history.json")
        cert_sans = (HERE / "cert-sans.txt").read_text().splitlines()
        report = origin_waf.analyze(
            f"http://127.0.0.1:{front_port}/",
            dns_history=dns_history, cert_sans=cert_sans,
            verify_urls=[f"http://127.0.0.1:{origin_port}/"],
            host_header="app.lab.example")
        waf = report["waf"]
        assert waf["verdict"] == "Cloudflare", waf
        assert waf["vendors"][0]["confidence"] == "high"
        print(f"PASS WAF fingerprint Cloudflare, evidence: "
              f"{waf['vendors'][0]['evidence']}")
        top = report["origin_candidates"][0]
        assert top["candidate"] == "origin.lab.internal", report["origin_candidates"]
        assert top["score"] >= 3 and top["confidence"] == "high", top
        print(f"PASS origin candidate {top['candidate']} score={top['score']} "
              f"sources={top['sources']}")
        verify = report["verifications"][0]
        assert verify["status"] == 200
        assert verify["origin_marker"] == "origin.lab.internal"
        assert verify["waf"] == "unknown", verify
        print("PASS verification fetch reaches origin directly "
              "(marker present, no WAF fingerprint)")

        akamai = origin_waf.analyze(f"http://127.0.0.1:{front_port}/akamai")
        assert akamai["waf"]["verdict"] == "Akamai", akamai["waf"]
        assert akamai["waf"]["challenge_status"] is True
        print(f"PASS Akamai simulation fingerprinted on 403: "
              f"{akamai['waf']['vendors'][0]['evidence']}")

        unknown = origin_waf.fingerprint_waf({"Server": "nginx"}, 200, "hi")
        assert unknown["verdict"] == "unknown"
        print("PASS bare nginx stays 'unknown', not a guessed vendor")
        try:
            origin_waf.analyze("http://example.com/")
            raise AssertionError("non-loopback without scope file was allowed")
        except ValueError:
            print("PASS scope gate refuses non-loopback without --scope-file")
        print(json.dumps({"candidates": [
            (c["candidate"], c["score"]) for c in report["origin_candidates"]]}))
    finally:
        front.shutdown()
        origin.shutdown()
    print("PASS origin-waf lab")


if __name__ == "__main__":
    main()
