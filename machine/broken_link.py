#!/usr/bin/env python3
"""Broken-link hijack lane over offline page snapshots.

Own-written pattern informed by the broken-link methodology class
in aw-junaid/bug-bounty (MIT; see LICENSES.md). No text or payload
is copied. The lane reads hunter-supplied HTML snapshots and domain
records, ranks external references whose registrable domain may be
expired, and plans proof that never requires buying the domain.
It does not fetch pages, resolve DNS, register domains, serve
content, or submit. Unknown domain state stays unknown, a missing
record means the live check is NOT RUN, candidates are leads with
findings at zero, and claimed severity passes through verbatim.
Stdlib only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlparse

TRUST = {"executable": 50, "active": 35, "passive": 15,
         "navigation": 5}
STATE = {"available_candidate": 40, "pending_delete": 34,
         "expired_grace": 28, "expiring_soon": 16,
         "registered": 0, "unknown": 0}
RISKY = ("available_candidate", "pending_delete", "expired_grace",
         "expiring_soon")
AUTHORITY = (("checkout", 15), ("payment", 15), ("login", 14),
             ("signin", 14), ("account", 10), ("admin", 10),
             ("dashboard", 8))
CDN_SUFFIXES = ("cloudfront.net", "akamaihd.net", "fastly.net",
                "azureedge.net", "googleapis.com", "gstatic.com",
                "cloudflare.com", "jsdelivr.net", "unpkg.com",
                "cdnjs.cloudflare.com")
MULTI_SUFFIX = {"co.id", "or.id", "ac.id", "co.uk", "org.uk",
                "com.au", "co.jp", "com.br", "co.kr", "com.sg"}
INLINE_URL = re.compile(
    r"""(?:fetch|axios(?:\.\w+)?|XMLHttpRequest|open)\s*\(\s*"""
    r"""['"](https?://[^'"]+)['"]|['"](https?://[^'"]+\.(?:js|json"""
    r"""|css)(?:\?[^'"]*)?)['"]""")
SECRET = re.compile(
    r"(?i)(api[_-]?key|access[_-]?token|private[_-]?key|password)"
    r"\s*[:=]\s*\S+|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|gh[pousr]_[A-Za-z0-9]{20,}")


def _clean(value):
    if isinstance(value, str):
        return SECRET.sub("[redacted]", value)[:4000]
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean(v) for v in value]
    return value


def registrable(host):
    host = (host or "").lower().strip(".")
    parts = [p for p in host.split(".") if p]
    if len(parts) < 2:
        return host
    if ".".join(parts[-2:]) in MULTI_SUFFIX and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


class _Refs(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.refs = []
        self._script = False
        self._buf = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "script":
            self._script = True
            self._buf = []
            if a.get("src"):
                self.refs.append(("executable", "script src", a["src"]))
        elif tag == "link" and a.get("href"):
            rel = (a.get("rel") or "").lower()
            kind = "stylesheet" if "stylesheet" in rel else "link"
            self.refs.append(("passive", kind, a["href"]))
        elif tag == "iframe" and a.get("src"):
            self.refs.append(("active", "iframe src", a["src"]))
        elif tag == "img" and a.get("src"):
            self.refs.append(("passive", "img src", a["src"]))
        elif tag == "a" and a.get("href"):
            self.refs.append(("navigation", "a href", a["href"]))
        elif tag == "form" and a.get("action"):
            self.refs.append(("active", "form action", a["action"]))
        elif tag == "meta":
            equiv = (a.get("http-equiv") or "").lower()
            if equiv == "content-security-policy":
                for host in re.findall(r"https?://[^\s;'\"]+",
                                       a.get("content") or ""):
                    self.refs.append(("active", "csp domain", host))

    def handle_data(self, data):
        if self._script:
            self._buf.append(data)

    def handle_endtag(self, tag):
        if tag == "script" and self._script:
            self._script = False
            text = "".join(self._buf)
            for match in INLINE_URL.finditer(text):
                url = match.group(1) or match.group(2)
                if url:
                    self.refs.append(("active", "inline fetch", url))


def _pages(bundle):
    pages = list(bundle.get("pages") or [])
    if bundle.get("html") or bundle.get("url"):
        pages.append({"url": bundle.get("url", ""),
                      "html": bundle.get("html", "")})
    for url in bundle.get("urls") or []:
        pages.append({"url": "", "html": "", "ref_url": url})
    return pages


def extract(bundle=None):
    """Extract outbound references from supplied snapshots."""
    bundle = bundle or {}
    if not isinstance(bundle, dict):
        return {"status": "rejected", "findings": 0,
                "reason": "bundle must be an object"}
    refs, seen = [], set()
    for page in _pages(bundle):
        page_url = str(page.get("url") or "")
        base_host = urlparse(page_url).hostname or ""
        raw = []
        if page.get("ref_url"):
            raw.append(("navigation", "url list", page["ref_url"]))
        if page.get("html"):
            parser = _Refs()
            parser.feed(str(page["html"]))
            raw.extend(parser.refs)
        headers = page.get("headers") or {}
        csp = headers.get("content-security-policy") or \
            headers.get("Content-Security-Policy") or ""
        for host in re.findall(r"https?://[^\s;'\"]+", str(csp)):
            raw.append(("active", "csp header", host))
        for trust, kind, href in raw:
            absolute = urljoin(page_url or "https://invalid.local/",
                               str(href).strip())
            parsed = urlparse(absolute)
            if parsed.scheme not in ("http", "https") or \
                    not parsed.hostname:
                continue
            domain = registrable(parsed.hostname)
            if base_host and domain == registrable(base_host):
                continue
            key = (page_url, trust, kind, absolute)
            if key in seen:
                continue
            seen.add(key)
            refs.append({
                "page_url": page_url, "trust": trust, "kind": kind,
                "url": absolute, "host": parsed.hostname,
                "domain": domain, "path": parsed.path or "/",
                "snippet_hash": hashlib.sha256(
                    f"{page_url}|{kind}|{absolute}".encode()
                ).hexdigest()[:16]})
    if not refs:
        return {"status": "NOT RUN", "findings": 0, "refs": [],
                "reason": "no external references supplied, "
                          "not clean"}
    return {"status": "extracted", "findings": 0,
            "denominator": len(refs), "refs": _clean(refs)}


def _state(record):
    if not record:
        return "unknown"
    state = str(record.get("state") or "").lower()
    if state in STATE:
        return state
    days = record.get("expires_days")
    if isinstance(days, (int, float)):
        if days < -30:
            return "pending_delete"
        if days < 0:
            return "expired_grace"
        if days <= 30:
            return "expiring_soon"
        return "registered"
    status = str(record.get("rdap_status") or
                 record.get("registrar_status") or "").lower()
    if "pendingdelete" in status or "pending delete" in status:
        return "pending_delete"
    if "redemption" in status or "expired" in status:
        return "expired_grace"
    if record.get("available") is True and record.get("evidence"):
        return "available_candidate"
    if record.get("dns") or record.get("ns"):
        return "registered"
    return "unknown"


def _authority(page_url, hint):
    text = f"{page_url} {hint or ''}".lower()
    for word, score in AUTHORITY:
        if word in text:
            return score, word
    if urlparse(page_url).path in ("", "/"):
        return 8, "home"
    return 0, "page"


def _guards(ref, record):
    guards = []
    if record.get("parked"):
        guards.append("parked domain, still controlled")
    if record.get("premium"):
        guards.append("registrar premium pricing, owner decision")
    if record.get("reserved"):
        guards.append("reserved name, registration may be blocked")
    if record.get("wildcard"):
        guards.append("wildcard DNS still resolves, verify control")
    if record.get("trademark"):
        guards.append("trademark flag, legal review before any use")
    if ref["host"].endswith(CDN_SUFFIXES):
        guards.append("shared CDN domain, not registrable by hunter")
    return guards


def assess(bundle=None):
    """Rank broken-link candidates from refs plus domain records."""
    bundle = bundle or {}
    if not isinstance(bundle, dict):
        return {"status": "rejected", "findings": 0,
                "reason": "bundle must be an object"}
    got = extract(bundle)
    if got["status"] == "NOT RUN":
        return {**got, "candidates": [], "leads": 0,
                "claimed_severity": bundle.get("claimed_severity")}
    records = bundle.get("domain_records") or {}
    hints = {str(p.get("url") or ""): p.get("authority")
             for p in _pages(bundle)}
    candidates, suppressed, routed, unknown = [], [], [], []
    for ref in got["refs"]:
        record = records.get(ref["domain"]) or \
            records.get(ref["host"]) or {}
        if record.get("cname_dangling"):
            routed.append({**ref, "route": "subdomain-takeover",
                           "reason": "dangling CNAME belongs to the "
                                     "takeover lane, no duplicate "
                                     "verdict here"})
            continue
        state = _state(record)
        if state == "unknown":
            unknown.append({**ref, "state": state,
                            "live_check": "NOT RUN",
                            "reason": "no DNS or RDAP record "
                                      "supplied, unknown is not "
                                      "clean"})
            continue
        if state == "registered":
            continue
        auth, auth_word = _authority(ref["page_url"],
                                     hints.get(ref["page_url"]))
        recreatable = 10 if ref["path"] not in ("", "/") else 4
        score = TRUST[ref["trust"]] + STATE[state] + auth + \
            recreatable
        guards = _guards(ref, record)
        hard = [g for g in guards if "parked" in g or
                "shared CDN" in g or "reserved" in g]
        basis = (f"{ref['trust']} reference ({ref['kind']}) on "
                 f"{auth_word} page loads from {state} domain "
                 f"{ref['domain']}; whoever controls that domain "
                 f"controls the resource at {ref['path']}")
        item = {**ref, "state": state, "score": score,
                "severity_basis": basis, "guards": guards,
                "evidence_needed": [
                    "page snapshot showing the reference",
                    "RDAP or registrar record for domain state",
                    "availability evidence, not a guess",
                    "target load evidence for the exact path"],
                "claimed_severity": bundle.get("claimed_severity"),
                "findings": 0, "status": "lead"}
        if hard:
            suppressed.append({**item, "suppressed_by": hard})
        else:
            candidates.append(item)
    candidates.sort(key=lambda c: -c["score"])
    return _clean({
        "status": "assessed", "findings": 0,
        "leads": len(candidates), "candidates": candidates,
        "suppressed": suppressed, "routed": routed,
        "unknown": unknown,
        "denominator": got["denominator"],
        "claimed_severity": bundle.get("claimed_severity"),
        "note": "leads only until the evidence verifier decides; "
                "buying a domain is an owner spending decision"})


def proof_plan(bundle=None):
    """Proof steps that stop before purchase or serving content."""
    bundle = bundle or {}
    got = assess(bundle)
    plans = []
    for cand in got.get("candidates", []):
        plans.append({
            "domain": cand["domain"], "url": cand["url"],
            "steps": [
                "archive the page snapshot and snippet hash",
                "record RDAP state and expiry from the registry",
                "record registrar availability and price evidence",
                "show the target page requesting the exact path",
                "stop here and report; registration needs owner "
                "approval as a spending decision"],
            "blocked": ["auto-register the domain",
                        "serve replacement content",
                        "collect visitor data"],
            "canary": "only after owner approval and program "
                      "permission, inert marker file, no visitor "
                      "data collection",
            "status": "NOT RUN",
            "claimed_severity": cand.get("claimed_severity")})
    return {"status": "planned" if plans else "NOT RUN",
            "findings": 0, "plans": plans,
            "reason": None if plans else
            "no candidate to plan proof for, not clean"}


def fixture(bundle=None):
    """Offline fixture set covering the ranking shapes."""
    pages = [
        {"url": "https://shop.example/login",
         "html": '<script src="https://old-cdn.example.net/app.js">'
                 '</script><img src="https://gone.example.org/x.png">'
                 '<a href="https://dead.example.com/page">old</a>'
                 '<script src="https://alive.example.net/a.js">'
                 '</script><script src="https://mystery.example.io/'
                 'm.js"></script>'},
    ]
    records = {
        "example.net": {"state": "available_candidate",
                        "evidence": "registrar lookup record"},
        "example.org": {"state": "expired_grace"},
        "example.com": {"state": "pending_delete"},
        "example.io": {},
    }
    # alive.example.net shares example.net record in this fixture,
    # so use distinct registrable domains for a clean read.
    pages[0]["html"] = pages[0]["html"].replace(
        "alive.example.net", "alive.example.dev")
    records["example.dev"] = {"state": "registered",
                              "expires_days": 400}
    got = assess({"pages": pages, "domain_records": records,
                  "claimed_severity": "High"})
    return {"status": "fixture", "findings": 0, **got}


def auto_pipeline(bundle=None):
    bundle = bundle or {}
    return {"extract": extract(bundle), "assess": assess(bundle),
            "proof_plan": proof_plan(bundle),
            "findings": 0,
            "claimed_severity": bundle.get("claimed_severity")
            if isinstance(bundle, dict) else None,
            "submit": "owner decision, no submit tool"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=[
        "extract", "assess", "proof", "fixture", "auto"])
    parser.add_argument("--bundle", help="JSON bundle file")
    args = parser.parse_args(argv)
    bundle = {}
    if args.bundle:
        bundle = json.loads(Path(args.bundle).read_text())
    fn = {"extract": extract, "assess": assess,
          "proof": proof_plan, "fixture": fixture,
          "auto": auto_pipeline}[args.command]
    print(json.dumps(fn(bundle), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
