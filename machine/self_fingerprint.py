#!/usr/bin/env python3
"""Self-fingerprint check: what your own traffic tells defenders.

Defender catalogs of agentic offensive frameworks (LOLAOFs at
lolaofs.htora.dev is the public example: 118 frameworks, thousands
of artifacts) identify tools by fixed user agents, cookie names,
header names, and marker strings. A bounty hunter wants the
opposite of stealth and the opposite of noise: traffic that is
attributable to a named researcher, and nothing that looks like a
known offensive framework or a default scanner. This module checks
your own request headers before a hunt and grades them.

It reads headers you supply. It fires no requests.

Usage:
  self_fingerprint.py check headers.json
  self_fingerprint.py check --ua "vulnexgg-probe/1" \
      --attribution "X-Researcher: handle"
"""
import argparse
import json
import re
import sys

# Fixed markers defenders match on. Framework names and tool
# defaults, written from public catalog descriptions, not copied
# indicator data.
FRAMEWORK_MARKERS = [
    "artex", "antifox", "pentagi", "hexstrike", "decepticon",
    "cairn", "scopeweaver", "artifex", "pojun", "forang",
    "diting", "yueluo", "clpz", "bugtraceai", "airecon",
]
TOOL_DEFAULT_UAS = [
    "nuclei", "sqlmap", "ffuf", "dalfox", "katana", "httpx",
    "python-requests", "python-urllib", "go-http-client",
    "curl/", "wget/", "masscan", "nmap", "zgrab", "dirsearch",
    "feroxbuster", "gobuster", "nikto", "wpscan", "burp",
]
MARKER_COOKIES = ["artex_token", "scopeweaver", "artifex"]
ATTRIBUTION_HEADERS = [
    "x-researcher", "x-bug-bounty", "x-bugbounty",
    "x-security-researcher", "x-hackerone-research",
]


def _norm(headers):
    return {str(k).lower(): str(v) for k, v in (headers or {}).items()}


def check_headers(headers, attribution=""):
    """Grade one request's headers. Returns findings + verdict."""
    h = _norm(headers)
    findings = []
    ua = h.get("user-agent", "")
    ua_low = ua.lower()
    if not ua:
        findings.append({
            "level": "warn", "code": "no-user-agent",
            "detail": "missing User-Agent reads as a broken bot; "
                      "set an identifiable one"})
    for marker in FRAMEWORK_MARKERS:
        if marker in ua_low:
            findings.append({
                "level": "fail", "code": "framework-marker",
                "detail": f"User-Agent carries framework marker "
                          f"{marker!r}; defender catalogs match "
                          f"this string"})
    for tool in TOOL_DEFAULT_UAS:
        if tool in ua_low:
            findings.append({
                "level": "warn", "code": "tool-default-ua",
                "detail": f"User-Agent advertises default tool "
                          f"{tool!r}; programs read this as "
                          f"unattended scanning"})
    cookie = h.get("cookie", "").lower()
    for name in MARKER_COOKIES:
        if name in cookie:
            findings.append({
                "level": "fail", "code": "marker-cookie",
                "detail": f"cookie name {name!r} is a known "
                          f"framework artifact"})
    for name, value in h.items():
        if name.startswith("x-") and any(
                m in value.lower() for m in FRAMEWORK_MARKERS):
            findings.append({
                "level": "fail", "code": "framework-header",
                "detail": f"header {name} carries a framework "
                          f"marker value"})
    has_attribution = any(name in h for name in ATTRIBUTION_HEADERS)
    if attribution:
        name = attribution.split(":", 1)[0].strip().lower()
        has_attribution = has_attribution or name in h
    if has_attribution:
        findings.append({
            "level": "ok", "code": "attribution-present",
            "detail": "researcher attribution header present; "
                      "the program can tell who is testing"})
    else:
        findings.append({
            "level": "warn", "code": "no-attribution",
            "detail": "no researcher attribution header; add "
                      "X-Researcher with your program handle "
                      "where the program allows it"})
    if "vulnexgg" in ua_low:
        findings.append({
            "level": "ok", "code": "identifiable-ua",
            "detail": "User-Agent identifies the hunt machine; "
                      "attributable beats anonymous in bounty"})
    levels = {f["level"] for f in findings}
    verdict = "fail" if "fail" in levels else (
        "warn" if "warn" in levels else "ok")
    return {"ok": verdict != "fail", "verdict": verdict,
            "findings": findings,
            "attribution_present": has_attribution}


def attribution_headers(handle, header_name="X-Researcher"):
    """Headers every lane should send when the program allows it.

    A handle only, never a credential. Empty handle means the
    owner has not set one and lanes send the identifiable UA only.
    """
    headers = {"User-Agent": "vulnexgg-probe/1"}
    handle = str(handle or "").strip()
    if handle and re.fullmatch(r"[A-Za-z0-9._@-]{1,64}", handle):
        headers[header_name] = handle
    return headers


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("check")
    p.add_argument("file", nargs="?",
                   help="JSON file of header name to value")
    p.add_argument("--ua", default="")
    p.add_argument("--attribution", default="",
                   help="'X-Researcher: handle'")
    args = parser.parse_args(argv)
    headers = {}
    if args.file:
        headers = json.loads(open(args.file).read())
    if args.ua:
        headers["User-Agent"] = args.ua
    if args.attribution and ":" in args.attribution:
        name, value = args.attribution.split(":", 1)
        headers[name.strip()] = value.strip()
    result = check_headers(headers, args.attribution)
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
