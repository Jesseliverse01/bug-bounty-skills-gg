#!/usr/bin/env python3
"""Local proof for machine/evidence_media.py. Loopback only.

Serves a page whose step number follows the __evidence_frame query the
Chromium fallback sends, so the frame sequence actually moves. The URL
carries a fake token and the server sends a fake session header; both
must be redacted in metadata.json and absent from the manifest.
"""
import hashlib
import json
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import evidence_media  # noqa: E402

FAKE_TOKEN = "lab-fake-token-0123456789"
FAKE_SESSION = "lab-fake-session-abcdef"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        query = parse_qs(urlsplit(self.path).query)
        step = query.get("__evidence_frame", ["0"])[0]
        body = f"""<!doctype html><title>Evidence lab step {step}</title>
<body style="font-family:sans-serif;background:#123;color:#fff">
<h1>Finding reproduced</h1><p style="font-size:64px">Step {step}</p>
<p>Invoice 2 opened with the victim session.</p></body>""".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Session-Id", FAKE_SESSION)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}/finding?token={FAKE_TOKEN}&invoice=2"
    try:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "pack"
            outcome = evidence_media.capture(
                url, out, frames=4, note=f"operator note token={FAKE_TOKEN}")
            shot = out / "screenshot.png"
            assert shot.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n", "not a PNG"
            print(f"PASS screenshot PNG {shot.stat().st_size} bytes "
                  f"engine={outcome['result']['engine']}")
            print(f"     fallback: {outcome['result']['fallback_reason']}")
            video = outcome["result"]["video"]
            if video:
                size = Path(video).stat().st_size
                assert size > 0
                print(f"PASS video {Path(video).name} {size} bytes")
            else:
                frames = sorted((out / "frames").glob("*.png"))
                assert len(frames) == 4, frames
                print(f"PASS frames kept ({len(frames)}), no ffmpeg: "
                      f"{outcome['result']['note']}")
            metadata = (out / "metadata.json").read_text()
            manifest_text = (out / "manifest.json").read_text()
            assert FAKE_TOKEN not in metadata and FAKE_TOKEN not in manifest_text
            assert FAKE_SESSION not in metadata
            assert "[REDACTED]" in metadata
            print("PASS metadata redaction (token + session header masked)")
            manifest = json.loads(manifest_text)
            for entry in manifest["files"]:
                data = (out / entry["path"]).read_bytes()
                assert hashlib.sha256(data).hexdigest() == entry["sha256"]
                assert len(data) == entry["bytes"]
            print(f"PASS manifest SHA256 verified for {len(manifest['files'])} files")
            try:
                evidence_media.capture("http://example.com/", Path(tmp) / "nope")
                raise AssertionError("non-loopback without scope file was allowed")
            except ValueError:
                print("PASS scope gate refuses non-loopback without --scope-file")
    finally:
        server.shutdown()
    print("PASS evidence-media lab")


if __name__ == "__main__":
    main()
