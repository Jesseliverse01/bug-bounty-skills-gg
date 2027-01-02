#!/usr/bin/env python3
"""Mobile static lane: package surface from local fixtures.

Mobile Criticals start as surface nobody mapped: an exported
component another app can drive, a deep link that lands inside
an authenticated flow, a native parser library that eats files
from strangers. This lane reads an extracted package fixture
(manifest or plist text plus a file listing) and maps that
surface before anyone runs the app.

Everything here is local and read-only. It does not download
apps, does not talk to a store or a device, and does not run
package code. Endpoints and secret-shaped strings come out as
redacted leads, never as values, and a lead is not a finding:
dynamic proof with own accounts and own devices decides.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import plistlib
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
DANGEROUS_PERMISSIONS = (
    "READ_CONTACTS", "READ_SMS", "RECEIVE_SMS", "RECORD_AUDIO",
    "CAMERA", "ACCESS_FINE_LOCATION", "READ_EXTERNAL_STORAGE",
    "WRITE_EXTERNAL_STORAGE", "READ_CALL_LOG", "PROCESS_OUTGOING_CALLS",
    "BIND_ACCESSIBILITY_SERVICE", "SYSTEM_ALERT_WINDOW",
    "REQUEST_INSTALL_PACKAGES", "QUERY_ALL_PACKAGES",
)
SECRET_PATTERNS = (
    ("aws-access-key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private-key-block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("bearer-token", re.compile(r"Bearer\s+[A-Za-z0-9._\-]{20,}")),
    ("generic-api-key", re.compile(
        r"(?i)(api[_-]?key|secret|token)\s*[:=]\s*['\"][^'\"]{12,}['\"]")),
)
URL_RE = re.compile(r"https?://[A-Za-z0-9.\-]+(?::\d+)?(?:/[^\s'\"]*)?")
NATIVE_SUFFIXES = (".so", ".dylib", ".a")
PARSER_HINTS = ("image", "video", "audio", "codec", "ffmpeg",
                "webp", "jpeg", "png", "gif", "pdf", "zip",
                "archive", "font", "media", "sticker", "doc")


def _hash(payload):
    canonical = json.dumps(payload, sort_keys=True,
                           default=str).encode()
    return hashlib.sha256(canonical).hexdigest()


def _redact(text):
    return text[:4] + "...redacted" if len(text) > 4 else "redacted"


def _scan_text(name, text, endpoints, secret_leads):
    for url in URL_RE.findall(text or ""):
        endpoints.add(url.split("?")[0])
    for label, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text or ""):
            secret_leads.append({"file": name, "kind": label,
                                 "preview": _redact(match.group(0)),
                                 "class": "lead-only"})


def _parse_manifest(text):
    """Map exported components, deep links, and permissions."""
    root = ET.fromstring(text)
    package = root.attrib.get("package", "")
    permissions = []
    for node in root.iter("uses-permission"):
        name = node.attrib.get(ANDROID_NS + "name", "")
        if name:
            permissions.append(name)
    exported = []
    deep_links = []
    for tag in ("activity", "activity-alias", "service",
                "receiver", "provider"):
        for node in root.iter(tag):
            name = node.attrib.get(ANDROID_NS + "name", "")
            declared = node.attrib.get(ANDROID_NS + "exported")
            filters = node.findall("intent-filter")
            is_exported = declared == "true" or (
                declared is None and bool(filters))
            schemes = []
            for data in node.iter("data"):
                scheme = data.attrib.get(ANDROID_NS + "scheme")
                host = data.attrib.get(ANDROID_NS + "host", "")
                path = data.attrib.get(ANDROID_NS + "path", "")
                if scheme:
                    link = f"{scheme}://{host}{path}"
                    schemes.append(link)
                    deep_links.append({"component": name,
                                       "link": link})
            if is_exported:
                exported.append({
                    "component": name, "kind": tag,
                    "permission": node.attrib.get(
                        ANDROID_NS + "permission"),
                    "deep_links": schemes,
                    "unguarded": not node.attrib.get(
                        ANDROID_NS + "permission")})
    debuggable = False
    cleartext = False
    for node in root.iter("application"):
        debuggable = node.attrib.get(
            ANDROID_NS + "debuggable") == "true"
        cleartext = node.attrib.get(
            ANDROID_NS + "usesCleartextTraffic") == "true"
    return {"package": package, "permissions": permissions,
            "exported": exported, "deep_links": deep_links,
            "debuggable": debuggable, "cleartext": cleartext}


def _parse_plist(text):
    """Map iOS URL schemes, ATS exceptions, and entitlements."""
    data = plistlib.loads(text.encode())
    schemes = []
    for entry in data.get("CFBundleURLTypes") or []:
        for scheme in entry.get("CFBundleURLSchemes") or []:
            schemes.append({"scheme": scheme,
                            "name": entry.get("CFBundleURLName")})
    ats = data.get("NSAppTransportSecurity") or {}
    return {"package": data.get("CFBundleIdentifier", ""),
            "url_schemes": schemes,
            "ats_allows_arbitrary_loads": bool(
                ats.get("NSAllowsArbitraryLoads")),
            "ats_exception_domains": sorted(
                (ats.get("NSExceptionDomains") or {}).keys()),
            "background_modes": list(
                data.get("UIBackgroundModes") or [])}


def analyze(bundle):
    """Analyze one extracted package fixture into a surface map.

    Bundle keys: platform (android|ios), manifest_text or
    plist_text, files (list of {path, text?} or plain paths),
    claimed_severity carried verbatim. No fixture, no verdict:
    an absent package is NOT RUN, never clean.
    """
    bundle = bundle or {}
    platform = str(bundle.get("platform") or "").lower()
    out = {"platform": platform,
           "claimed_severity": bundle.get("claimed_severity"),
           "submit": "owner-decision-only"}
    if platform not in ("android", "ios"):
        out.update(verdict="rejected", proof="NOT RUN", findings=0,
                   reason="platform must be android or ios")
        return out
    manifest_text = bundle.get("manifest_text") or ""
    plist_text = bundle.get("plist_text") or ""
    files = bundle.get("files") or []
    if not manifest_text and not plist_text and not files:
        out.update(verdict="not-run", proof="NOT RUN", findings=0,
                   reason="no package fixture supplied; nothing "
                          "was analyzed")
        return out
    surface = {}
    try:
        if platform == "android" and manifest_text:
            surface = _parse_manifest(manifest_text)
        elif platform == "ios" and plist_text:
            surface = _parse_plist(plist_text)
    except (ET.ParseError, plistlib.InvalidFileException,
            ValueError) as exc:
        out.update(verdict="rejected", proof="NOT RUN", findings=0,
                   reason=f"fixture does not parse: {exc}")
        return out
    endpoints = set()
    secret_leads = []
    native = []
    parser_native = []
    for entry in files:
        if isinstance(entry, dict):
            path = str(entry.get("path") or "")
            text = entry.get("text") or ""
        else:
            path, text = str(entry), ""
        lowered = path.lower()
        if lowered.endswith(NATIVE_SUFFIXES) or ".framework/" in lowered:
            native.append(path)
            if any(hint in lowered for hint in PARSER_HINTS):
                parser_native.append(path)
        if text:
            _scan_text(path, text, endpoints, secret_leads)
    if manifest_text:
        _scan_text("AndroidManifest.xml", manifest_text,
                   endpoints, secret_leads)
    permissions = surface.get("permissions") or []
    dangerous = [p for p in permissions
                 if p.rsplit(".", 1)[-1] in DANGEROUS_PERMISSIONS]
    unguarded = [c for c in surface.get("exported") or []
                 if c.get("unguarded")]
    leads = []
    if unguarded:
        leads.append({"class": "unguarded-exported-component",
                      "count": len(unguarded),
                      "next": "drive each component from a test "
                              "app on an own device; proof "
                              "decides, the map does not"})
    if parser_native:
        leads.append({"class": "native-parser-surface",
                      "count": len(parser_native),
                      "next": "plan a media parser fuzz campaign "
                              "under budget caps"})
    if secret_leads:
        leads.append({"class": "secret-shaped-string",
                      "count": len(secret_leads),
                      "next": "verify by hand whether the value "
                              "is live; never paste it into a "
                              "report"})
    if surface.get("debuggable") or surface.get("cleartext"):
        leads.append({"class": "build-hardening",
                      "debuggable": bool(surface.get("debuggable")),
                      "cleartext": bool(surface.get("cleartext")),
                      "next": "confirm on the release build, not "
                              "a debug fixture"})
    out.update(verdict="mapped", proof="NOT RUN", findings=0,
               surface=surface, dangerous_permissions=dangerous,
               native_libraries=native,
               parser_native_libraries=parser_native,
               endpoints=sorted(endpoints),
               secret_leads=secret_leads, leads=leads,
               reason="surface mapped from fixture; every lead "
                      "needs dynamic proof on own accounts and "
                      "devices before it is a finding")
    out["output_hash"] = _hash(
        {"surface": surface, "native": native,
         "endpoints": sorted(endpoints), "leads": leads})
    return out


def auto_pipeline(bundle):
    return analyze(bundle)


def _load(path):
    if path and path != "-":
        return json.loads(Path(path).read_text())
    return json.loads(sys.stdin.read() or "{}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("analyze", "auto"):
        cmd = sub.add_parser(name)
        cmd.add_argument("bundle", nargs="?", default="-")
    args = parser.parse_args(argv)
    print(json.dumps(analyze(_load(args.bundle)), indent=2,
                     default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
