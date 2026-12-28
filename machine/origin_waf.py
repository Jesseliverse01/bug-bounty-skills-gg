#!/usr/bin/env python3
"""Fingerprint the WAF/CDN in front of a target and rank origin leads.

Two halves:

WAF fingerprint, from response headers, status, and body markers:
Cloudflare, Akamai, AWS CloudFront/WAF, Imperva, Fastly, Sucuri,
F5 BIG-IP, and ModSecurity. Each hit lists the evidence that fired,
so a guess never dresses up as a fact. No match means "unknown", not
"no WAF".

Origin discovery, from pointers you supply plus leaks in the
response itself:
  * headers that name a backend (X-Origin, X-Backend-Server,
    X-Served-By, Via, Location, Set-Cookie domain, and friends)
  * certificate SANs you paste in (--cert-sans file, one per line)
  * DNS history pointers (--dns-history file: JSON list of
    {"host": ..., "ips": [...], "last_seen": ...} or plain lines)
  * hostnames in body comments and absolute URLs on other hosts

Candidates are merged and scored by how many independent sources
name them. A candidate is only fetched for verification when it
passes the scope gate and you pass --verify with an explicit
candidate URL. This tool does no DNS lookups, no passive-DNS queries,
and no scanning on its own: history comes from your records, and the
only request it makes by default is the one target URL.

Scope: loopback only by default. Anything else needs --scope-file, a
scopeguard scope file that names the target. That gate covers the
target fetch and every verification fetch.

Examples:
    python3 origin_waf.py --url http://127.0.0.1:8080/
    python3 origin_waf.py --url https://app.example.com/ \\
        --scope-file scope.txt --dns-history history.json \\
        --cert-sans sans.txt

Exit codes: 0 = report printed, 2 = bad input or out of scope.
"""

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

_LOOPBACK = {"127.0.0.1", "localhost", "::1"}
MAX_BYTES = 512 * 1024
_HOST_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b", re.I)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def check_scope(url, scope_file=None):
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


# ------------------------------------------------------------ WAF rules
# Each rule: (vendor, header name or None, regex on header value or
# body, where to look). Evidence strings quote what fired.

_WAF_RULES = [
    ("Cloudflare", "cf-ray", r".+", "header"),
    ("Cloudflare", "cf-cache-status", r".+", "header"),
    ("Cloudflare", "server", r"cloudflare", "header"),
    ("Cloudflare", "set-cookie", r"__cf_bm|cf_clearance", "header"),
    ("Cloudflare", None, r"attention required|cloudflare ray id|"
                          r"challenges\.cloudflare\.com", "body"),
    ("Akamai", "x-akamai-transformed", r".+", "header"),
    ("Akamai", "x-akamai-request-id", r".+", "header"),
    ("Akamai", "server", r"akamai", "header"),
    ("Akamai", "set-cookie", r"ak_bmsc|bm_sz|_abck", "header"),
    ("Akamai", None, r"access denied.*akamai|reference #\d+\.[0-9a-f]+\.",
     "body"),
    ("AWS CloudFront/WAF", "x-amz-cf-id", r".+", "header"),
    ("AWS CloudFront/WAF", "x-amz-cf-pop", r".+", "header"),
    ("AWS CloudFront/WAF", "via", r"cloudfront", "header"),
    ("AWS CloudFront/WAF", "server", r"awselb|cloudfront", "header"),
    ("Imperva", "x-iinfo", r".+", "header"),
    ("Imperva", "set-cookie", r"incap_ses|visid_incap", "header"),
    ("Imperva", None, r"imperva|incapsula", "body"),
    ("Fastly", "x-served-by", r"cache-", "header"),
    ("Fastly", "x-cache", r".+", "header"),
    ("Fastly", "fastly-debug-digest", r".+", "header"),
    ("Sucuri", "x-sucuri-id", r".+", "header"),
    ("Sucuri", "server", r"sucuri", "header"),
    ("F5 BIG-IP", "set-cookie", r"BIGipServer", "header"),
    ("F5 BIG-IP", "server", r"BIG-IP|bigip", "header"),
    ("ModSecurity", None, r"mod_security|modsecurity|not acceptable.*"
                          r"security", "body"),
    ("ModSecurity", "server", r"mod_security", "header"),
]

_CHALLENGE_STATUSES = {403, 429, 503}


def fingerprint_waf(headers, status=None, body=""):
    """headers: dict with any casing. Returns ranked vendor hits."""
    lowered = {k.lower(): v for k, v in (headers or {}).items()}
    hits = {}
    for vendor, header, pattern, where in _WAF_RULES:
        evidence = None
        if where == "header":
            value = lowered.get(header, "")
            if value and re.search(pattern, value, re.I):
                evidence = f"{header}: {value[:80]}"
        elif body and re.search(pattern, body, re.I | re.S):
            evidence = f"body matches /{pattern[:40]}/"
        if evidence:
            hits.setdefault(vendor, []).append(evidence)
    ranked = [{"vendor": vendor, "evidence": evidence,
               "confidence": "high" if len(evidence) >= 2 else "medium"}
              for vendor, evidence in hits.items()]
    ranked.sort(key=lambda item: -len(item["evidence"]))
    return {
        "status": status,
        "challenge_status": status in _CHALLENGE_STATUSES,
        "vendors": ranked,
        "verdict": ranked[0]["vendor"] if ranked else "unknown",
    }


# ------------------------------------------------------------ origin leads

_LEAK_HEADERS = ("x-origin", "x-origin-host", "x-origin-server",
                 "x-backend", "x-backend-server", "x-served-by",
                 "x-upstream", "x-host", "via", "location",
                 "content-location", "x-real-server")


def _hosts_in(text):
    hosts = set()
    for match in _HOST_RE.finditer(text or ""):
        host = match.group(0).lower().rstrip(".")
        if not host.endswith((".js", ".css", ".png", ".jpg", ".svg",
                              ".woff", ".woff2", ".ico", ".map")):
            hosts.add(host)
    for match in _IP_RE.finditer(text or ""):
        hosts.add(match.group(0))
    return hosts


def origin_leaks(headers, body="", target_host=""):
    """Backend names the response itself gives away."""
    lowered = {k.lower(): v for k, v in (headers or {}).items()}
    leads = []
    for header in _LEAK_HEADERS:
        value = lowered.get(header)
        if not value:
            continue
        for host in _hosts_in(value):
            if host != target_host:
                leads.append({"candidate": host, "source": f"header:{header}",
                              "evidence": f"{header}: {value[:120]}"})
    cookie = lowered.get("set-cookie", "")
    for match in re.finditer(r"domain=\.?([A-Za-z0-9.\-]+)", cookie):
        host = match.group(1).lower()
        if host != target_host:
            leads.append({"candidate": host, "source": "header:set-cookie",
                          "evidence": f"cookie domain {host}"})
    for comment in re.findall(r"<!--(.*?)-->", body or "", re.S):
        for host in _hosts_in(comment):
            if host != target_host:
                leads.append({"candidate": host, "source": "body-comment",
                              "evidence": comment.strip()[:120]})
    return leads


def dns_history_leads(records, target_host=""):
    """Records: list of dicts {host, ips, last_seen} or plain strings."""
    leads = []
    for record in records or []:
        if isinstance(record, str):
            for host in _hosts_in(record):
                if host != target_host:
                    leads.append({"candidate": host, "source": "dns-history",
                                  "evidence": record[:120]})
            continue
        host = (record.get("host") or "").lower()
        ips = record.get("ips") or record.get("ip") or []
        if isinstance(ips, str):
            ips = [ips]
        seen = record.get("last_seen") or record.get("seen") or ""
        for ip in ips:
            leads.append({"candidate": ip, "source": "dns-history",
                          "evidence": f"{host} -> {ip}"
                                      + (f" last seen {seen}" if seen else "")})
        if host and host != target_host and not ips:
            leads.append({"candidate": host, "source": "dns-history",
                          "evidence": f"historical host {host}"})
    return leads


def cert_san_leads(sans, target_host=""):
    leads = []
    for san in sans or []:
        host = san.strip().lower().lstrip("*.")
        if host and host != target_host:
            leads.append({"candidate": host, "source": "cert-san",
                          "evidence": f"SAN {san.strip()}"})
    return leads


def rank_candidates(leads):
    merged = {}
    for lead in leads:
        entry = merged.setdefault(lead["candidate"],
                                  {"candidate": lead["candidate"],
                                   "sources": set(), "evidence": []})
        entry["sources"].add(lead["source"].split(":")[0])
        entry["evidence"].append(lead)
    ranked = []
    for entry in merged.values():
        sources = sorted(entry["sources"])
        ranked.append({
            "candidate": entry["candidate"],
            "sources": sources,
            "score": len(sources),
            "confidence": ("high" if len(sources) >= 3 else
                           "medium" if len(sources) == 2 else "low"),
            "evidence": entry["evidence"],
        })
    ranked.sort(key=lambda item: (-item["score"], item["candidate"]))
    return ranked


# ------------------------------------------------------------ fetching

def fetch(url, scope_file=None, host_header=None):
    check_scope(url, scope_file)
    headers = {"User-Agent": "origin-waf/1.0"}
    if host_header:
        headers["Host"] = host_header
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return {"status": response.status,
                    "headers": dict(response.headers.items()),
                    "body": response.read(MAX_BYTES).decode("utf-8", "replace"),
                    "final_url": response.geturl()}
    except urllib.error.HTTPError as exc:
        return {"status": exc.code,
                "headers": dict(exc.headers.items()) if exc.headers else {},
                "body": exc.read(MAX_BYTES).decode("utf-8", "replace"),
                "final_url": url}
    except Exception as exc:
        return {"status": None, "headers": {}, "body": "",
                "error": f"{type(exc).__name__}: {exc}", "final_url": url}


def analyze(url, scope_file=None, dns_history=None, cert_sans=None,
            verify_urls=(), host_header=None):
    check_scope(url, scope_file)
    target_host = (urllib.parse.urlsplit(url).hostname or "").lower()
    response = fetch(url, scope_file)
    leads = []
    leads += origin_leaks(response["headers"], response["body"], target_host)
    leads += dns_history_leads(dns_history, target_host)
    leads += cert_san_leads(cert_sans, target_host)
    candidates = rank_candidates(leads)

    verifications = []
    for verify_url in verify_urls:
        # Explicit operator-supplied URL, still scope-gated. A marker
        # header or a body that matches the front door is the signal;
        # we report what came back and let the operator judge.
        check_scope(verify_url, scope_file)
        probe = fetch(verify_url, scope_file, host_header=host_header)
        probe_headers = {k.lower(): v for k, v in probe["headers"].items()}
        verifications.append({
            "url": verify_url,
            "status": probe["status"],
            "error": probe.get("error", ""),
            "origin_marker": probe_headers.get("x-origin-true", ""),
            "server": probe_headers.get("server", ""),
            "body_snippet": probe["body"][:200],
            "waf": fingerprint_waf(probe["headers"], probe["status"],
                                   probe["body"])["verdict"],
        })
    return {
        "url": url,
        "status": response["status"],
        "error": response.get("error", ""),
        "waf": fingerprint_waf(response["headers"], response["status"],
                               response["body"]),
        "origin_candidates": candidates,
        "verifications": verifications,
        "note": ("candidates are leads from supplied pointers and "
                 "response leaks; nothing was resolved or scanned"),
    }


def _load_dns_history(path):
    text = Path(path).read_text(encoding="utf-8")
    try:
        data = json.loads(text)
        return data if isinstance(data, list) else data.get("records", [])
    except json.JSONDecodeError:
        return [line.strip() for line in text.splitlines() if line.strip()]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", required=True)
    parser.add_argument("--scope-file")
    parser.add_argument("--dns-history", help="JSON list or plain lines")
    parser.add_argument("--cert-sans", help="one SAN per line")
    parser.add_argument("--verify", action="append", default=[],
                        help="candidate URL to fetch once, scope-gated")
    parser.add_argument("--host-header",
                        help="Host header for verification fetches")
    args = parser.parse_args(argv)
    try:
        report = analyze(
            args.url, scope_file=args.scope_file,
            dns_history=_load_dns_history(args.dns_history)
            if args.dns_history else None,
            cert_sans=Path(args.cert_sans).read_text().splitlines()
            if args.cert_sans else None,
            verify_urls=args.verify, host_header=args.host_header)
    except ValueError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
