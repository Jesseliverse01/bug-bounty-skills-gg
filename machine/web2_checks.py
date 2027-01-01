#!/usr/bin/env python3
"""Gated Web2 check catalog plus HAR endpoint extraction.

Own-written patterns only, from hunter-supplied records and HAR
files the hunter captured from their own test accounts. Nothing
here dials a target, sends a request, solves a challenge, evades
a filter, or submits. Scope is fail-closed, every check carries
an inert negative control, claimed severity stays verbatim, and
output is a lead until a recorded attack-versus-control pair
decides. Credential values in a HAR are never echoed back; only
endpoint shapes and parameter names leave this module.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from urllib.parse import parse_qsl, urlsplit

SECRET = re.compile(
    r"(?i)(api[_-]?key|access[_-]?token|private[_-]?key|password)"
    r"\s*[:=]\s*\S+|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|gh[pousr]_[A-Za-z0-9]{20,}")
HOST = re.compile(r"^[a-z0-9.-]+$")
ID_SEGMENT = re.compile(
    r"^(\d+|[0-9a-f]{8}-[0-9a-f-]{27,}|[0-9a-f]{16,})$", re.I)
SENSITIVE_PARAM = re.compile(
    r"(?i)(token|secret|password|passwd|session|auth|key|otp|code)$")

# Check id -> bug home, surface signal, inert negative control.
CHECKS = {
    "security-headers": ("misconfig", "response-headers",
                         "same route, headers present, no lead"),
    "exposed-files": ("misconfig", "well-known-paths",
                      "random sibling path returns the same 404"),
    "cors-origin": ("cors", "origin-reflection",
                    "untrusted origin is not reflected back"),
    "graphql-introspection": ("api", "graphql-endpoint",
                              "introspection query is refused"),
    "mass-assignment": ("api", "extra-field-persists",
                        "extra field is dropped on own object"),
    "prototype-pollution": ("api", "json-merge-input",
                            "polluted key never appears on a "
                            "fresh object"),
    "hpp": ("api", "duplicate-parameter",
            "first and second value resolve the same way"),
    "host-header": ("misconfig", "absolute-url-generation",
                    "forged host never lands in generated links"),
    "cache-poisoning": ("cache", "unkeyed-header-reflected",
                        "poisoned response is not served to a "
                        "clean request"),
    "timing-oracle": ("auth", "response-time-split",
                      "known and unknown account timing overlap"),
    "bola-object-id": ("bola", "object-id-in-url",
                       "other account is denied the owner object"),
    "bfla-role-route": ("bfla", "privileged-route",
                        "low role is denied the admin function"),
    "ssrf-url-fetch": ("ssrf", "url-fetch-feature",
                       "canary URL is refused server side"),
    "sqli-boolean": ("sqli", "string-built-query",
                     "true and false pair answer identically"),
    "xss-reflected": ("xss", "echoed-input",
                      "marker is encoded, never executes"),
    "csrf-state-change": ("csrf", "state-change-no-token",
                          "cross-origin form cannot change "
                          "own state"),
    "xxe-entity": ("xxe", "xml-input",
                   "external entity is never resolved"),
    "ssti-template": ("ssti", "template-input",
                      "arithmetic marker renders literally"),
    "upload-type": ("upload", "file-upload",
                    "disguised file is rejected or inert"),
    "jwt-alg": ("jwt", "jwt-token",
                "forged algorithm token is rejected"),
    "oauth-redirect": ("oauth", "oauth-redirect",
                       "unlisted redirect URI is refused"),
    "race-condition": ("logic", "parallel-state-change",
                       "parallel calls settle to one outcome"),
    "deserialization": ("deserialization", "serialized-input",
                        "crafted blob is rejected by type "
                        "allowlist"),
    "open-redirect": ("redirect", "redirect-parameter",
                      "external destination is refused"),
}
MUTATING = {"mass-assignment", "csrf-state-change", "upload-type",
            "race-condition", "bola-object-id", "bfla-role-route"}


def _hash(obj):
    raw = json.dumps(obj, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()


def _secret(obj):
    return bool(SECRET.search(json.dumps(obj, default=str)))


def _reject(reason):
    return {"verdict": "rejected", "reason": reason,
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def _scope(bundle):
    hosts = [str(h).strip().lower().removeprefix("*.")
             for h in (bundle or {}).get("scope_hosts") or []]
    return [h for h in hosts if h and HOST.match(h)]


def _in_scope(host, hosts):
    return host in hosts or any(
        host.endswith("." + h) for h in hosts)


def check_catalog(bundle):
    """Plan gated checks per endpoint; mutating needs approval."""
    bundle = bundle or {}
    if _secret({k: bundle.get(k) for k in
                ("scope_hosts", "endpoints", "checks")}):
        return _reject("secret value in bundle; names only")
    hosts = _scope(bundle)
    if not hosts:
        return _reject("scope_hosts required and fail-closed")
    wanted = [str(c).lower() for c in bundle.get("checks") or []]
    unknown = [c for c in wanted if c not in CHECKS]
    selected = [c for c in wanted if c in CHECKS] or sorted(CHECKS)
    approved = bool(bundle.get("owner_approved_mutating"))
    plan, dropped, blocked = [], [], []
    for row in bundle.get("endpoints") or []:
        host = str((row or {}).get("host") or "").lower()
        if not _in_scope(host, hosts):
            dropped.append({"host": host,
                            "reason": "out-of-scope"})
            continue
        signals = {str(s).lower()
                   for s in row.get("signals") or []}
        for check in selected:
            home, signal, control = CHECKS[check]
            if signals and signal not in signals:
                continue
            if check in MUTATING and not approved:
                blocked.append({"host": host, "check": check,
                                "reason": "mutating check needs "
                                          "recorded owner approval"})
                continue
            plan.append({
                "host": host,
                "path": str(row.get("path") or "/"),
                "check": check, "bug_home": home,
                "signal": signal, "negative_control": control,
                "severity": row.get("severity"),
                "status": "lead", "proof": "NOT RUN",
            })
    return {"verdict": "planned", "plan": plan,
            "dropped": dropped, "blocked": blocked,
            "unknown_checks": unknown,
            "catalog_size": len(CHECKS),
            "denominator": len(plan) + len(blocked),
            "findings": 0, "proof": "NOT RUN",
            "checkpoint": _hash(plan)}


def _shape(path):
    parts = []
    for seg in path.split("/"):
        parts.append("{id}" if ID_SEGMENT.match(seg) else seg)
    return "/".join(parts) or "/"


def har_extract(bundle):
    """Extract endpoint shapes and parameter names from a HAR.

    Values are dropped on the floor: query values, bodies, and
    headers never leave, sensitive parameter names are masked,
    and out-of-scope hosts are counted, not listed.
    """
    bundle = bundle or {}
    if _secret(bundle.get("scope_hosts")):
        return _reject("secret value in bundle; names only")
    hosts = _scope(bundle)
    if not hosts:
        return _reject("scope_hosts required and fail-closed")
    entries = ((bundle.get("har") or {}).get("log") or {}
               ).get("entries") or []
    seen, out_of_scope = {}, 0
    for entry in entries:
        request = (entry or {}).get("request") or {}
        url = str(request.get("url") or "")
        split = urlsplit(url)
        host = (split.hostname or "").lower()
        if not host or not _in_scope(host, hosts):
            out_of_scope += 1
            continue
        params = []
        for name, _value in parse_qsl(split.query):
            params.append("[masked]" if SENSITIVE_PARAM.search(name)
                          else name)
        for item in request.get("queryString") or []:
            name = str((item or {}).get("name") or "")
            if name:
                params.append(
                    "[masked]" if SENSITIVE_PARAM.search(name)
                    else name)
        key = (str(request.get("method") or "GET").upper(),
               host, _shape(split.path or "/"))
        row = seen.setdefault(key, {
            "method": key[0], "host": host, "path": key[2],
            "params": [], "hits": 0, "status": "lead",
            "proof": "NOT RUN"})
        row["hits"] += 1
        for name in params:
            if name not in row["params"]:
                row["params"].append(name)
    endpoints = sorted(seen.values(),
                       key=lambda r: (r["host"], r["path"],
                                      r["method"]))
    return {"verdict": "extracted", "endpoints": endpoints,
            "entries_seen": len(entries),
            "out_of_scope_entries": out_of_scope,
            "findings": 0, "proof": "NOT RUN",
            "checkpoint": _hash(endpoints)}


def control_grade(bundle):
    """Grade attack versus inert control; both must be recorded."""
    bundle = bundle or {}
    if _secret({k: bundle.get(k) for k in
                ("check", "severity", "attack", "control")}):
        return _reject("secret value in bundle; names only")
    check = str(bundle.get("check") or "").lower()
    if check not in CHECKS:
        return _reject("unknown check; catalog decides")
    attack = bundle.get("attack") or {}
    control = bundle.get("control") or {}
    if not attack.get("recorded") or not control.get("recorded"):
        verdict, proof = "not-run", "NOT RUN"
    elif attack.get("marker_hit") and not control.get("marker_hit"):
        verdict, proof = "confirmed-lead", "recorded"
    elif attack.get("marker_hit") and control.get("marker_hit"):
        verdict, proof = "refuted", "recorded"
    else:
        verdict, proof = "no-signal", "recorded"
    return {"verdict": verdict, "check": check,
            "bug_home": CHECKS[check][0],
            "negative_control": CHECKS[check][2],
            "severity": bundle.get("severity"),
            "findings": 0, "proof": proof,
            "submit": "owner-decision-only"}


def auto_pipeline(bundle):
    bundle = bundle or {}
    return {"catalog": check_catalog(bundle),
            "har": har_extract(bundle),
            "grade": control_grade(bundle),
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=(
        "catalog", "har", "grade", "auto"))
    parser.add_argument("--bundle", default="-")
    args = parser.parse_args(argv)
    raw = sys.stdin.read() if args.bundle == "-" else open(
        args.bundle).read()
    bundle = json.loads(raw or "{}")
    fn = {"catalog": check_catalog, "har": har_extract,
          "grade": control_grade, "auto": auto_pipeline
          }[args.command]
    print(json.dumps(fn(bundle), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
