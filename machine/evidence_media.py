#!/usr/bin/env python3
"""Capture screenshot and video evidence for one in-scope page.

Two engines, tried in order, and the manifest says which one ran:

1. Playwright (Python) when it is installed. That path records a real
   browser video (webm) and can mask page elements before the shot
   with --redact-selector.
2. A local Chromium binary in headless screenshot mode. That path
   takes one PNG plus a short frame sequence and stitches the frames
   into an mp4 with ffmpeg when ffmpeg is present. Without ffmpeg the
   frames stay as PNGs and the manifest says so. Nothing here claims
   Playwright ran when it did not.

Scope: loopback only by default. Anything else needs --scope-file, a
scopeguard scope file that names the target.

Redaction covers the metadata we write (URL, title, response headers,
operator note) using the same masks as evidence.py. It does not scrub
pixels. A secret rendered on the page will be visible in the PNG, so
check the shot before sharing it, or mask the element first on the
Playwright path.

Output folder:
    screenshot.png   the still
    video.webm       Playwright path, or
    video.mp4        Chromium frames + ffmpeg, or
    frames/          Chromium frames when ffmpeg is missing
    metadata.json    redacted page metadata
    manifest.json    SHA256 and size for every file above, engine,
                     fallback reason, WIB timestamp

Examples:
    python3 evidence_media.py --url http://127.0.0.1:8080/finding --out pack/
    python3 evidence_media.py --url https://app.example.com/x \\
        --scope-file scope.txt --out pack/ --note "IDOR on invoice 2"

Exit codes: 0 = capture written, 2 = bad input or out of scope,
3 = no browser engine available or capture failed.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

try:
    from zoneinfo import ZoneInfo
    WIB = ZoneInfo("Asia/Jakarta")
except Exception:
    WIB = timezone(timedelta(hours=7), name="WIB")

try:
    from evidence import redact as _evidence_redact
except Exception:  # evidence.py moved or renamed: keep a local mask
    _evidence_redact = None

_LOOPBACK = {"127.0.0.1", "localhost", "::1"}
_SENSITIVE_QS = re.compile(
    r"(?i)(token|secret|password|passwd|pwd|session|cookie|api[_-]?key|auth|code|key)")


def redact(text):
    if not text:
        return text
    if _evidence_redact is not None:
        text = _evidence_redact(text)
    # Query-string values with sensitive names, even inside a URL.
    text = re.sub(r"(?i)([?&][^=&#]*(?:token|secret|password|session|cookie|"
                  r"api[_-]?key|auth)[^=&#]*=)[^&#\s]+", r"\1[REDACTED]", text)
    return text


def redact_url(url):
    parts = urllib.parse.urlsplit(url)
    query = []
    for name, value in urllib.parse.parse_qsl(parts.query, keep_blank_values=True):
        query.append((name, "[REDACTED]" if _SENSITIVE_QS.search(name) else value))
    netloc = parts.hostname or ""
    if parts.port:
        netloc = f"{netloc}:{parts.port}"
    return urllib.parse.urlunsplit(
        (parts.scheme, netloc, parts.path, urllib.parse.urlencode(query), ""))


def check_scope(url, scope_file=None):
    """Loopback by default; a scope file is the only way out."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"not an http(s) URL: {url!r}")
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


def find_chromium():
    env = os.environ.get("CHROMIUM_PATH")
    if env and Path(env).is_file():
        return env
    for name in ("chromium", "chromium-browser", "google-chrome",
                 "google-chrome-stable", "chrome", "headless_shell"):
        found = shutil.which(name)
        if found:
            return found
    patterns = [
        ".cache/ms-playwright/chromium-*/chrome-linux64/chrome",
        ".cache/ms-playwright/chromium_headless_shell-*/"
        "chrome-headless-shell-linux64/chrome-headless-shell",
    ]
    for pattern in patterns:
        hits = sorted(Path.home().glob(pattern))
        if hits:
            return str(hits[-1])
    fallback = Path("/opt/meta-chromium/chrome")
    return str(fallback) if fallback.is_file() else None


def playwright_status():
    try:
        import playwright  # noqa: F401
        from playwright.sync_api import sync_playwright  # noqa: F401
        return True, ""
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def fetch_metadata(url, timeout=10):
    """Title and response headers, redacted. Failure is recorded, not fatal."""
    meta = {"url": redact_url(url), "title": "", "status": None, "headers": {}}
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "evidence-media/1.0"})
        with urllib.request.urlopen(request, timeout=timeout) as response:
            meta["status"] = response.status
            meta["headers"] = {
                k: ("[REDACTED]" if _SENSITIVE_QS.search(k) else redact(v))
                for k, v in response.headers.items()}
            body = response.read(512 * 1024).decode("utf-8", "replace")
        match = re.search(r"(?is)<title[^>]*>(.*?)</title>", body)
        if match:
            meta["title"] = redact(re.sub(r"\s+", " ", match.group(1)).strip())
    except Exception as exc:
        meta["fetch_error"] = redact(f"{type(exc).__name__}: {exc}")
    return meta


def _frame_url(url, index):
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    query.append(("__evidence_frame", str(index)))
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path,
         urllib.parse.urlencode(query), parts.fragment))


def _chromium_shot(chromium, url, dest, width=1280, height=800):
    cmd = [chromium, "--headless=new", "--no-sandbox", "--disable-gpu",
           "--hide-scrollbars", f"--window-size={width},{height}",
           "--virtual-time-budget=5000", f"--screenshot={dest}", url]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if not Path(dest).is_file():
        # Older headless builds reject --headless=new; retry plain.
        cmd[1] = "--headless"
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if not Path(dest).is_file():
        tail = (proc.stderr or proc.stdout or "").strip().splitlines()[-3:]
        raise RuntimeError("chromium screenshot failed: " + " | ".join(tail))
    if Path(dest).read_bytes()[:8] != b"\x89PNG\r\n\x1a\n":
        raise RuntimeError(f"{dest} is not a PNG")


def capture_chromium(url, outdir, frames=6):
    chromium = find_chromium()
    if not chromium:
        raise RuntimeError("no Chromium binary found (set CHROMIUM_PATH)")
    outdir = Path(outdir)
    shot = outdir / "screenshot.png"
    _chromium_shot(chromium, url, shot)
    frames_dir = outdir / "frames"
    frames_dir.mkdir(exist_ok=True)
    for index in range(frames):
        _chromium_shot(chromium, _frame_url(url, index),
                       frames_dir / f"frame-{index:03d}.png")
    video = None
    note = ""
    ffmpeg = shutil.which("ffmpeg")
    if ffmpeg:
        target = outdir / "video.mp4"
        proc = subprocess.run(
            [ffmpeg, "-y", "-framerate", "2", "-i",
             str(frames_dir / "frame-%03d.png"), "-c:v", "libx264",
             "-pix_fmt", "yuv420p", "-movflags", "+faststart", str(target)],
            capture_output=True, text=True, timeout=120)
        if proc.returncode == 0 and target.is_file() and target.stat().st_size > 0:
            video = target
            shutil.rmtree(frames_dir)
        else:
            note = "ffmpeg failed; frames kept: " + (
                proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else "?")
    else:
        note = "ffmpeg not found; frame sequence kept instead of a video"
    return {"engine": "chromium-headless", "chromium": chromium,
            "screenshot": str(shot), "video": str(video) if video else None,
            "frames_kept": video is None, "note": note}


def capture_playwright(url, outdir, redact_selectors=(), wait_ms=1500):
    from playwright.sync_api import sync_playwright
    outdir = Path(outdir)
    video_dir = outdir / "_video_tmp"
    video_dir.mkdir(exist_ok=True)
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        context = browser.new_context(
            viewport={"width": 1280, "height": 800},
            record_video_dir=str(video_dir),
            record_video_size={"width": 1280, "height": 800})
        page = context.new_page()
        page.goto(url, wait_until="networkidle", timeout=30000)
        for selector in redact_selectors:
            page.evaluate(
                """(sel) => document.querySelectorAll(sel).forEach(
                       el => { el.style.filter = 'blur(12px)';
                               el.textContent = '[REDACTED]'; })""",
                selector)
        page.wait_for_timeout(wait_ms)
        page.screenshot(path=str(outdir / "screenshot.png"))
        page.mouse.wheel(0, 600)
        page.wait_for_timeout(wait_ms)
        context.close()
        browser.close()
    videos = sorted(video_dir.glob("*.webm"))
    video = None
    if videos:
        video = outdir / "video.webm"
        videos[0].replace(video)
    shutil.rmtree(video_dir, ignore_errors=True)
    return {"engine": "playwright", "screenshot": str(outdir / "screenshot.png"),
            "video": str(video) if video else None,
            "frames_kept": False, "note": "" if video else "no webm produced"}


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_manifest(outdir, result, metadata):
    outdir = Path(outdir)
    files = []
    for path in sorted(outdir.rglob("*")):
        if path.is_file() and path.name != "manifest.json":
            files.append({"path": str(path.relative_to(outdir)),
                          "bytes": path.stat().st_size,
                          "sha256": sha256_of(path)})
    manifest = {
        "captured_at_wib": datetime.now(WIB).isoformat(timespec="seconds"),
        "engine": result["engine"],
        "fallback_reason": result.get("fallback_reason", ""),
        "note": result.get("note", ""),
        "url": metadata["url"],
        "title": metadata["title"],
        "files": files,
        "pixel_redaction": ("selectors masked before capture"
                            if result.get("redact_selectors")
                            else "none: check the PNG before sharing"),
    }
    (outdir / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def capture(url, outdir, scope_file=None, frames=6, note="",
            redact_selectors=(), prefer_playwright=True):
    check_scope(url, scope_file)
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    metadata = fetch_metadata(url)
    if note:
        metadata["note"] = redact(note)
    available, reason = playwright_status()
    if prefer_playwright and available:
        try:
            result = capture_playwright(url, outdir, redact_selectors)
            result["fallback_reason"] = ""
        except Exception as exc:
            result = capture_chromium(url, outdir, frames)
            result["fallback_reason"] = redact(
                f"playwright failed ({type(exc).__name__}: {exc}); "
                "chromium headless used")
    else:
        result = capture_chromium(url, outdir, frames)
        result["fallback_reason"] = (
            f"playwright unavailable ({reason}); chromium headless used"
            if prefer_playwright else "chromium headless requested")
        if redact_selectors:
            result["note"] = (result.get("note", "") +
                              " redact selectors need Playwright; not applied").strip()
    result["redact_selectors"] = list(redact_selectors)
    (outdir / "metadata.json").write_text(
        json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    manifest = write_manifest(outdir, result, metadata)
    return {"result": result, "metadata": metadata, "manifest": manifest}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--scope-file")
    parser.add_argument("--frames", type=int, default=6)
    parser.add_argument("--note", default="")
    parser.add_argument("--redact-selector", action="append", default=[])
    parser.add_argument("--no-playwright", action="store_true")
    args = parser.parse_args(argv)
    try:
        outcome = capture(args.url, args.out, scope_file=args.scope_file,
                          frames=args.frames, note=args.note,
                          redact_selectors=args.redact_selector,
                          prefer_playwright=not args.no_playwright)
    except ValueError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"capture failed: {exc}", file=sys.stderr)
        return 3
    print(json.dumps({"engine": outcome["result"]["engine"],
                      "fallback_reason": outcome["result"]["fallback_reason"],
                      "files": outcome["manifest"]["files"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
