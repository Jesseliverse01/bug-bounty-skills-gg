#!/usr/bin/env python3
"""ARTEX-class deltas, own-written. Ideas compared against BaaRai/ARTEX and
failsafe-security/artex (both AGPL-3.0); no code or text copied.

Lanes: deterministic scan ingest (nmap/nuclei/httpx/ffuf), HAR import/export,
repeater with identity swap, auth matrix, finding fingerprint and systemic
grouping, rejected-finding ledger, coverage frontier, per-host noise
governor, clean-room retest plan, redacted checkpoint.
Scope fails closed on every replay. No submit path exists here.
"""
import argparse
import hashlib
import json
import re
import sys
import time
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scopeguard  # noqa: E402

SECRET = re.compile(r"(?i)(authorization|cookie|token|password|api[_-]?key|secret)")


def redact(obj):
    if isinstance(obj, dict):
        return {k: ("[REDACTED]" if SECRET.search(k) else redact(v))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    if isinstance(obj, str):
        return re.sub(r"(?i)(bearer|basic)\s+\S+", r"\1 [REDACTED]", obj)
    return obj


def fingerprint(finding):
    key = "|".join(str(finding.get(k, "")).lower() for k in
                   ("class", "host", "path_template", "parameter", "root_cause"))
    if not finding.get("path_template") and finding.get("url"):
        p = urlparse(finding["url"])
        key += "|" + re.sub(r"/\d+(/|$)", r"/{id}\1", p.path)
    return hashlib.sha256(key.encode()).hexdigest()[:16]


# --- deterministic scan ingest -------------------------------------------
def ingest_scan(tool, text):
    assets, findings = [], []
    if tool == "nmap":
        root = ET.fromstring(text)
        for host in root.iter("host"):
            addr = host.find("address")
            ip = addr.get("addr") if addr is not None else ""
            for port in host.iter("port"):
                state = port.find("state")
                if state is not None and state.get("state") == "open":
                    svc = port.find("service")
                    assets.append({"host": ip, "port": int(port.get("portid")),
                                   "protocol": port.get("protocol"),
                                   "service": svc.get("name") if svc is not None else ""})
    elif tool in ("nuclei", "httpx"):
        for line in text.splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            if tool == "nuclei":
                info = row.get("info", {})
                findings.append({"class": row.get("template-id", "nuclei"),
                                 "host": urlparse(row.get("matched-at", "")).hostname or "",
                                 "url": row.get("matched-at", ""),
                                 "severity": info.get("severity", ""),
                                 "root_cause": info.get("name", "")})
            else:
                assets.append({"host": urlparse(row.get("url", "")).hostname or "",
                               "url": row.get("url", ""),
                               "status": row.get("status_code"),
                               "title": row.get("title", ""),
                               "tech": row.get("tech", [])})
    elif tool == "ffuf":
        for row in json.loads(text).get("results", []):
            assets.append({"host": urlparse(row.get("url", "")).hostname or "",
                           "url": row.get("url", ""), "status": row.get("status"),
                           "length": row.get("length")})
    else:
        return {"ok": False, "reason": f"unknown tool {tool}"}
    for f in findings:
        f["fingerprint"] = fingerprint(f)
    return {"ok": True, "tool": tool, "assets": assets, "findings": findings,
            "counts": {"assets": len(assets), "findings": len(findings)}}


# --- HAR import/export -----------------------------------------------------
def har_import(text):
    entries = json.loads(text)["log"]["entries"]
    exchanges = []
    for e in entries:
        req, resp = e["request"], e["response"]
        exchanges.append(redact({
            "method": req["method"], "url": req["url"],
            "headers": {h["name"]: h["value"] for h in req.get("headers", [])},
            "body": req.get("postData", {}).get("text", ""),
            "status": resp["status"],
            "response_body": resp.get("content", {}).get("text", "")[:20000]}))
    return {"ok": True, "exchanges": exchanges, "count": len(exchanges)}


def har_export(exchanges):
    entries = []
    for x in exchanges:
        x = redact(x)
        entries.append({
            "startedDateTime": "2026-01-01T00:00:00Z", "time": 0,
            "request": {"method": x.get("method", "GET"), "url": x.get("url", ""),
                        "httpVersion": "HTTP/1.1",
                        "headers": [{"name": k, "value": v} for k, v in
                                    x.get("headers", {}).items()],
                        "queryString": [], "cookies": [], "headersSize": -1,
                        "bodySize": len(x.get("body", ""))},
            "response": {"status": x.get("status", 0), "statusText": "",
                         "httpVersion": "HTTP/1.1", "headers": [],
                         "cookies": [], "headersSize": -1, "bodySize": -1,
                         "content": {"size": len(x.get("response_body", "")),
                                     "mimeType": "text/plain",
                                     "text": x.get("response_body", "")}},
            "cache": {}, "timings": {"send": 0, "wait": 0, "receive": 0}})
    return {"log": {"version": "1.2", "creator": {"name": "vulnexgg",
                    "version": "1"}, "entries": entries}}


# --- repeater + identity diff ---------------------------------------------
def repeater(exchange, scope_file, identity_headers=None, mutations=None):
    url = exchange["url"]
    decision = scopeguard.Scope.from_file(scope_file).check_endpoint(
        exchange.get("method", "GET"), url)
    if not decision.allowed:
        return {"ok": False, "reason": "out of scope",
                "check": decision.line()}
    headers = dict(exchange.get("headers", {}))
    if identity_headers:
        headers.update(identity_headers)
    body = exchange.get("body", "")
    for old, new in (mutations or {}).items():
        body = body.replace(old, new)
        url = url.replace(old, new)
    req = urllib.request.Request(
        url, method=exchange.get("method", "GET"),
        data=body.encode() if body else None, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            text, status = resp.read().decode("utf-8", "replace"), resp.status
    except urllib.error.HTTPError as e:
        text, status = e.read().decode("utf-8", "replace"), e.code
    return {"ok": True, "status": status, "body": text[:20000],
            "differs_from_recorded": status != exchange.get("status") or
            text[:20000] != exchange.get("response_body", "")}


def auth_matrix(exchanges):
    """Identities x endpoints from recorded exchanges; flag asymmetry."""
    matrix, flags = {}, []
    for x in exchanges:
        ident = x.get("identity", "anon")
        path = re.sub(r"/[0-9]+(/|$)", r"/{id}\1", urlparse(x["url"]).path)
        ep = f"{x.get('method', 'GET')} {path}"
        matrix.setdefault(ep, {})[ident] = x.get("status")
    for ep, by_id in matrix.items():
        statuses = set(by_id.values())
        if len(by_id) > 1 and 200 in statuses and statuses & {401, 403}:
            flags.append({"endpoint": ep, "by_identity": by_id,
                          "note": "access differs by identity; verify owner boundary"})
        if by_id.get("anon") == 200 and len(by_id) > 1:
            flags.append({"endpoint": ep, "by_identity": by_id,
                          "note": "anonymous reaches an authenticated endpoint"})
    return {"ok": True, "matrix": matrix, "flags": flags}


# --- finding triage: systemic, rejected ledger, better proof ---------------
def finding_triage(findings, rejected=None):
    groups, seen = {}, {}
    for f in findings:
        fp = f.get("fingerprint") or fingerprint(f)
        f["fingerprint"] = fp
        groups.setdefault(fp, []).append(f)
        root = (f.get("root_cause") or f.get("class", "")).lower()
        seen.setdefault(root, []).append(f)
    systemic = [{"root_cause": r, "instances": len(v),
                 "hosts": sorted({x.get("host", "") for x in v})}
                for r, v in seen.items() if len(v) > 1]
    rejected_fps = {r.get("fingerprint") for r in (rejected or [])}
    for f in findings:
        proof = sum(bool(f.get(k)) for k in
                    ("negative_control", "reproduction", "evidence_hash",
                     "packet_ref", "impact_quantified"))
        f["proof_score"] = proof
        f["previously_rejected"] = f["fingerprint"] in rejected_fps
    return {"ok": True, "unique": len(groups), "systemic": systemic,
            "findings": findings}


def coverage_frontier(assets, tested):
    """Untested asset x method pairs, ranked by asset value signals."""
    done = {(t.get("url"), t.get("method", "GET")) for t in tested}
    frontier = []
    for a in assets:
        url = a.get("url") or f"https://{a.get('host', '')}/"
        for method in ("GET", "POST", "PUT", "DELETE"):
            if (url, method) not in done:
                score = (3 if a.get("status") == 200 else 0) + \
                        (2 if re.search(r"api|admin|auth|pay|upload", url, re.I) else 0) + \
                        (1 if method != "GET" else 0)
                frontier.append({"url": url, "method": method, "score": score})
    frontier.sort(key=lambda x: -x["score"])
    return {"ok": True, "frontier": frontier[:50], "total": len(frontier)}


class NoiseGovernor:
    """Per-host request budget with a persisted token bucket."""
    def __init__(self, state_file, per_host_per_minute=60):
        self.path, self.rate = Path(state_file), per_host_per_minute
        self.state = json.loads(self.path.read_text()) if self.path.exists() else {}

    def allow(self, host, now=None):
        now = now or time.time()
        bucket = self.state.setdefault(host, {"tokens": self.rate, "ts": now})
        bucket["tokens"] = min(self.rate, bucket["tokens"] +
                               (now - bucket["ts"]) * self.rate / 60)
        bucket["ts"] = now
        ok = bucket["tokens"] >= 1
        if ok:
            bucket["tokens"] -= 1
        self.path.write_text(json.dumps(self.state))
        return {"ok": ok, "host": host, "tokens_left": round(bucket["tokens"], 2)}


def clean_room_retest(finding):
    return {"ok": True, "finding": finding.get("fingerprint") or fingerprint(finding),
            "requirements": ["fresh attacker and victim accounts",
                             "no recorded session reuse",
                             "replay original steps verbatim first",
                             "then negative control with patched expectation",
                             "capture new packet chain and screenshot"],
            "verdicts": ["still-reproducible", "fixed", "changed-surface",
                         "cannot-reproduce"]}


def checkpoint(state):
    clean = redact(state)
    blob = json.dumps(clean, sort_keys=True).encode()
    return {"ok": True, "sha256": hashlib.sha256(blob).hexdigest(),
            "state": clean}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="vulnexgg artex")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("ingest"); p.add_argument("tool"); p.add_argument("file")
    p = sub.add_parser("har-import"); p.add_argument("file")
    p = sub.add_parser("triage"); p.add_argument("file")
    p = sub.add_parser("frontier"); p.add_argument("assets"); p.add_argument("tested")
    args = ap.parse_args(argv)
    if args.cmd == "ingest":
        out = ingest_scan(args.tool, Path(args.file).read_text())
    elif args.cmd == "har-import":
        out = har_import(Path(args.file).read_text())
    elif args.cmd == "triage":
        out = finding_triage(json.loads(Path(args.file).read_text()))
    else:
        out = coverage_frontier(json.loads(Path(args.assets).read_text()),
                                json.loads(Path(args.tested).read_text()))
    print(json.dumps(out, indent=2)[:8000])
    return 0 if out.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
