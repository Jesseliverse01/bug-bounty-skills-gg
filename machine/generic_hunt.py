#!/usr/bin/env python3
"""Generic hunt workflow: any target, scope supplied per hunt.

Program profiles age fast and only fit one bounty. This
workflow is the target-agnostic version: the caller supplies
the scope and the surface types, and the builder composes
spore fragments, lanes, skills, and gates for exactly that
surface. No program name, payout, or deadline is hardcoded;
those belong to the hunt brief the owner hands in.

The gates do not move with the target. Empty scope refuses.
Account and mobile testing needs own accounts and own devices
recorded up front. Dupe check runs before the hunt and before
the draft, proof grades before drafting, severity rides
verbatim, and the pipeline stops at a draft. Submit stays the
owner's decision on every target, forever.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))

SURFACES = {
    "web": {
        "lanes": ["recon-delta", "web-critical", "authz-matrix"],
        "skills": ["account-takeover-chains"],
        "proof": "evidence-verifier canary, attack/control",
        "own_accounts": True},
    "api": {
        "lanes": ["apimap", "authz-matrix", "workflow-web2"],
        "skills": ["account-takeover-chains"],
        "proof": "two-account authz proof, attack/control",
        "own_accounts": True},
    "mobile": {
        "lanes": ["mobile-static", "device-control",
                  "parser-fuzz"],
        "skills": ["mobile-rce-hunting",
                   "device-control-hunting",
                   "human-in-the-loop-gates"],
        "proof": "own-device dynamic proof or parser crash "
                 "graded two rounds",
        "own_accounts": True},
    "ai-agent": {
        "lanes": ["ai-escape-proof", "agent-guard"],
        "skills": ["ai-agent-security-hunting"],
        "proof": "ai escape proof, attack/control both rounds",
        "own_accounts": False},
    "protocol": {
        "lanes": ["crypto-proof", "fuzz-lane", "github-dupe-corpus"],
        "skills": ["e2ee-protocol-audit",
                   "spec-vs-code-differential"],
        "proof": "crypto proof or differential divergence, "
                 "attack/control both rounds",
        "own_accounts": False},
    "open-source": {
        "lanes": ["github-dupe-corpus", "code-audit",
                  "spec-vs-code-differential"],
        "skills": ["open-source-surface-audit"],
        "proof": "local reproduction on a pinned revision, "
                 "attack/control",
        "own_accounts": False},
    "smart-contract": {
        "lanes": ["sc-profiler", "drain-web3", "fork-proof"],
        "skills": ["post-quantum-migration-audit"],
        "proof": "fork proof, pinned block, inert control",
        "own_accounts": False},
}

GLOBAL_GATES = (
    "scope-boundary: targets outside the supplied scope refuse",
    "dupe-check before hunt and before draft; empty corpus is "
    "incomplete, never clean",
    "proof attack/control both rounds before draft",
    "severity claimed verbatim; gates flag beside the claim, "
    "never overwrite it",
    "CAPTCHA, phone, KYC, and payment stop for the owner",
    "budget caps reserve before dispatch; unknown cost stops",
    "device actions: own-device attestation, approval "
    "classes pay/delete/send/install wait for the owner, "
    "agent never self-approves",
    "coverage accounting: planned and reference never count "
    "as performed; performed needs a linked record",
    "signed dispatch: fragments execute operator-signed "
    "commands only; unsigned or replayed dispatch refuses",
    "partitioned swarm cannot recompose as complete",
    "pipeline stops at draft; submit is the owner's decision",
)

DEFAULT_BUDGET = {"steps": 200, "minutes": 240,
                  "tokens": 2_000_000, "cost": None}


def _hash(payload):
    canonical = json.dumps(payload, sort_keys=True,
                           default=str).encode()
    return hashlib.sha256(canonical).hexdigest()


def _host(target):
    text = str(target or "").strip()
    parsed = urlparse(text if "://" in text else "//" + text)
    return (parsed.hostname or text).lower()


def plan(bundle):
    """Compose a target-agnostic hunt plan from scope+surface.

    Bundle: scope (list of targets/hosts/repos), surfaces
    (subset of SURFACES), own_accounts (recorded attestation
    when a surface needs it), budget overrides within caps,
    claimed_severity carried verbatim into fragments.
    """
    bundle = bundle or {}
    out = {"claimed_severity": bundle.get("claimed_severity"),
           "submit": "owner-decision-only"}
    scope = [str(s).strip() for s in bundle.get("scope") or []
             if str(s).strip()]
    if not scope:
        out.update(verdict="rejected", proof="NOT RUN", findings=0,
                   reason="empty scope refuses; name the targets "
                          "the owner authorized")
        return out
    surfaces = [str(s).strip().lower()
                for s in bundle.get("surfaces") or []]
    unknown = [s for s in surfaces if s not in SURFACES]
    if not surfaces or unknown:
        out.update(verdict="rejected", proof="NOT RUN", findings=0,
                   reason="surfaces must be a non-empty subset "
                          f"of {', '.join(sorted(SURFACES))}; "
                          f"unknown: {unknown}")
        return out
    needs_own = [s for s in surfaces if SURFACES[s]["own_accounts"]]
    if needs_own and not bundle.get("own_accounts"):
        out.update(verdict="rejected", proof="NOT RUN", findings=0,
                   reason="surfaces "
                          f"{', '.join(needs_own)} need own "
                          "accounts and own devices recorded "
                          "before the hunt plans")
        return out
    scope_hosts = {_host(s) for s in scope}
    targets = [str(t).strip()
               for t in bundle.get("targets") or scope]
    outside = [t for t in targets if _host(t) not in scope_hosts]
    if outside:
        out.update(verdict="rejected", proof="NOT RUN", findings=0,
                   reason="targets outside the supplied scope: "
                          f"{outside}")
        return out
    budget = dict(DEFAULT_BUDGET)
    for key, value in (bundle.get("budget") or {}).items():
        if key in budget and isinstance(value, (int, float)) \
                and value > 0:
            budget[key] = value
    fragments = []
    for surface in surfaces:
        spec = SURFACES[surface]
        for target in targets:
            fragments.append({
                "fragment_id": _hash(
                    {"surface": surface, "target": target})[:12],
                "surface": surface, "target": target,
                "lanes": spec["lanes"], "skills": spec["skills"],
                "proof_required": spec["proof"],
                "gates": list(GLOBAL_GATES),
                "receipts": "per-attempt receipts v2",
                "status": "planned"})
            if surface == "mobile":
                fragments[-1]["device_stage"] = (
                    "planned: dynamic device stage after "
                    "mobile-static, own device and own "
                    "accounts, approval classes enforced"
                    if bundle.get("own_device") else
                    "blocked: dynamic device stage needs an "
                    "own-device attestation record")
    out.update(verdict="planned", proof="NOT RUN", findings=0,
               scope=scope, surfaces=surfaces, budget=budget,
               fragments=fragments,
               coverage={"states": ["planned", "reference",
                                    "performed", "blocked"],
                         "performed_requires": "linked "
                         "receipt or proof record",
                         "ledger": "machine/coverage_matrix.py"},
               completeness_threshold=0.7,
               max_extraction_rounds=3,
               reason="plan composed from supplied scope and "
                      "surfaces; nothing has run yet")
    out["plan_hash"] = _hash(
        {"scope": scope, "surfaces": surfaces,
         "fragments": [f["fragment_id"] for f in fragments]})
    return out


def surfaces(bundle=None):
    """List the generic surfaces and their lanes."""
    return {"surfaces": {name: {"lanes": spec["lanes"],
                                "skills": spec["skills"],
                                "proof": spec["proof"],
                                "own_accounts": spec["own_accounts"]}
                         for name, spec in SURFACES.items()},
            "gates": list(GLOBAL_GATES),
            "submit": "owner-decision-only"}


def auto_pipeline(bundle):
    bundle = bundle or {}
    if bundle.get("list_surfaces"):
        return surfaces(bundle)
    return plan(bundle)


def _load(path):
    if path and path != "-":
        return json.loads(Path(path).read_text())
    return json.loads(sys.stdin.read() or "{}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("plan", "surfaces", "auto"):
        cmd = sub.add_parser(name)
        cmd.add_argument("bundle", nargs="?", default="-")
    args = parser.parse_args(argv)
    handler = {"plan": plan, "surfaces": surfaces,
               "auto": auto_pipeline}[args.command]
    print(json.dumps(handler(_load(args.bundle)), indent=2,
                     default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
