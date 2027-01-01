#!/usr/bin/env python3
"""Three small recall deltas: recon rank, vuln map, funds risk.

Own-written patterns only, from hunter-supplied records. Nothing
here dials a target, sends a request, runs a tool, or submits.
Scope is fail-closed, claimed severity stays verbatim, output is
a lead or a checklist until proof decides, and an unmeasured
number stays NOT RUN instead of becoming a claim.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys

SECRET = re.compile(
    r"(?i)(api[_-]?key|access[_-]?token|private[_-]?key|password)"
    r"\s*[:=]\s*\S+|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|gh[pousr]_[A-Za-z0-9]{20,}")
HOST = re.compile(r"^[a-z0-9.-]+$")

# Recon ranking weights: value, boundary, novelty, forgotten.
SIGNALS = {
    "payment": 30, "auth": 28, "admin": 26, "upload": 22,
    "internal-api": 24, "integration": 18, "webhook": 18,
    "tenant-boundary": 26, "role-boundary": 24,
    "new-feature": 16, "complex-flow": 14,
    "forgotten-asset": 22, "staging": 20, "deprecated-api": 18,
    "historical-endpoint": 12,
}
ANTI_PATTERNS = (
    ("collect-without-analysis",
     "asset list grows while deep analysis stays at zero"),
    ("tool-sprawl",
     "every tool runs at once and no output is read"),
    ("wildcard-scope",
     "active probing widens past the named scope hosts"),
    ("skip-passive",
     "aggressive probing before passive context is recorded"),
)

# Detection signal -> bug home, fix shape, proof needed.
VULN_MAP = {
    "object-id-in-url": ("bola", "per-object server-side "
                         "authorization, deny by default",
                         "two own accounts, other reads owner object"),
    "role-transition": ("bfla", "per-function authorization on "
                        "every privileged route",
                        "low role reaches admin function"),
    "url-fetch-feature": ("ssrf", "destination allowlist, block "
                          "internal ranges, reject redirects",
                          "canary hit from server side only"),
    "string-built-query": ("sqli", "parameterized queries",
                           "boolean pair differs, control inert"),
    "echoed-input": ("xss", "contextual output encoding, CSP",
                     "marker executes in own browser session"),
    "state-change-no-token": ("csrf", "anti-CSRF token plus "
                              "SameSite and origin check",
                              "cross-origin form changes own state"),
    "serialized-input": ("deserialization", "safe format, type "
                         "allowlist, signing",
                         "crafted blob reaches gadget path"),
    "xml-input": ("xxe", "external entities disabled",
                  "canary entity resolves server side"),
    "file-upload": ("upload", "type and content validation, "
                    "storage outside webroot",
                    "stored file executes or is served raw"),
    "workflow-step": ("logic", "server-side state machine, "
                      "atomic transitions",
                      "skipped step still grants the outcome"),
    "mass-assignment": ("api", "field allowlist per endpoint",
                        "extra field persists on own object"),
    "debug-surface": ("misconfig", "debug off, hardening, "
                      "secret rotation",
                      "debug data reachable unauthenticated"),
    "outdated-component": ("known-cve", "patch and SCA in CI",
                           "exact version matches advisory"),
    "websocket": ("cswsh", "origin check plus auth on handshake",
                  "cross-origin socket acts as own account"),
    "oauth-redirect": ("oauth", "strict redirect allowlist, "
                       "PKCE, state",
                       "code lands on attacker-controlled URI"),
    "jwt-token": ("jwt", "pinned algorithm, claim validation, "
                  "strong keys",
                  "forged token accepted as own account"),
}

FUNDS_CHECKS = (
    "scope-contract-named", "exploit-path-proven-in-fork",
    "attacker-starting-capital", "extractable-amount-measured",
    "liquidity-to-exit", "repeatable-or-one-shot",
    "victim-set-named", "protocol-loss-vs-user-loss",
)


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


def recon_rank(bundle):
    """Rank recon candidates; flag anti-patterns, never widen."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; names only")
    hosts = _scope(bundle)
    if not hosts:
        return _reject("scope_hosts required and fail-closed")
    ranked, dropped = [], []
    for row in bundle.get("candidates") or []:
        host = str((row or {}).get("host") or "").lower()
        if host not in hosts and not any(
                host.endswith("." + h) for h in hosts):
            dropped.append({"host": host, "reason": "out-of-scope"})
            continue
        signals = [str(s).lower() for s in row.get("signals") or []]
        score = sum(SIGNALS.get(s, 0) for s in signals)
        ranked.append({
            "host": host, "path": str(row.get("path") or "/"),
            "score": score,
            "signals": [s for s in signals if s in SIGNALS],
            "hypothesis": str(row.get("hypothesis") or ""),
            "severity": row.get("severity"),
        })
    ranked.sort(key=lambda r: -r["score"])
    stats = bundle.get("stats") or {}
    warnings = []
    if int(stats.get("assets_collected", 0)) >= 1000 and not int(
            stats.get("assets_analyzed", 0)):
        warnings.append(ANTI_PATTERNS[0][1])
    if int(stats.get("tools_run", 0)) > 5 and not int(
            stats.get("outputs_read", 0)):
        warnings.append(ANTI_PATTERNS[1][1])
    if dropped:
        warnings.append(ANTI_PATTERNS[2][1])
    if stats.get("active_before_passive"):
        warnings.append(ANTI_PATTERNS[3][1])
    return {"verdict": "ranked", "ranked": ranked,
            "dropped": dropped, "warnings": warnings,
            "anti_patterns": [a for a, _ in ANTI_PATTERNS],
            "findings": 0, "proof": "NOT RUN",
            "checkpoint": _hash(ranked)}


def vuln_map(bundle):
    """Map observed signals to bug home, fix, proof needed."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; names only")
    rows, unknown = [], []
    for signal in bundle.get("signals") or []:
        key = str(signal).lower()
        if key not in VULN_MAP:
            unknown.append(key)
            continue
        home, fix, proof = VULN_MAP[key]
        rows.append({"signal": key, "bug_home": home,
                     "fix": fix, "proof_needed": proof,
                     "severity": bundle.get("severity"),
                     "status": "lead"})
    return {"verdict": "mapped", "rows": rows,
            "unknown_signals": unknown,
            "denominator": len(bundle.get("signals") or []),
            "findings": 0, "proof": "NOT RUN"}


def funds_risk(bundle):
    """Grade a funds-at-risk claim; unmeasured stays NOT RUN."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; names only")
    done = {str(c) for c in bundle.get("checks_done") or []}
    missing = [c for c in FUNDS_CHECKS if c not in done]
    claimed = bundle.get("claimed_usd")
    measured = bundle.get("measured_extractable_usd")
    overclaim = bool(
        claimed is not None and measured is not None
        and float(claimed) > float(measured) * 1.5)
    if measured is None:
        verdict = "unmeasured"
        reportable = None
    elif missing:
        verdict = "incomplete"
        reportable = float(measured)
    else:
        verdict = "measured"
        reportable = float(measured)
    return {"verdict": verdict, "missing_checks": missing,
            "claimed_usd": claimed,
            "measured_extractable_usd": measured,
            "reportable_usd": reportable,
            "overclaim": overclaim,
            "severity": bundle.get("severity"),
            "findings": 0,
            "proof": "NOT RUN" if measured is None else "recorded"}


def auto_pipeline(bundle):
    bundle = bundle or {}
    return {"recon": recon_rank(bundle),
            "vuln": vuln_map(bundle),
            "funds": funds_risk(bundle),
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=(
        "recon", "vuln", "funds", "auto"))
    parser.add_argument("--bundle", default="-")
    args = parser.parse_args(argv)
    raw = sys.stdin.read() if args.bundle == "-" else open(
        args.bundle).read()
    bundle = json.loads(raw or "{}")
    fn = {"recon": recon_rank, "vuln": vuln_map,
          "funds": funds_risk, "auto": auto_pipeline}[args.command]
    print(json.dumps(fn(bundle), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
