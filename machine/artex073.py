#!/usr/bin/env python3
"""ARTEX 0.7.3 pattern deltas, own-written and offline.

Four light seams inspired by the proof-bundle, near-miss chain,
hypothesis-tournament and deferred-schema shapes in that release:
package a finding as a proof-carrying bundle, surface attack chains
exactly one capability short, rank hunt hypotheses head to head, and
emit compact tool stubs before full schemas.

Nothing here dials a target or submits; running a bundle's PoC is
the gated local runner in ``bundle_runner.py``, reached only when
``run_bundle`` is set. Nothing here executes a tool or submits
a report. Secrets are stripped from bundles, a finding without a run
record stays a lead with proof NOT RUN, claimed severity is copied
verbatim, and submit remains the owner's decision.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import re
import sys
import zipfile

SECRET_KEY = re.compile(
    r"(?i)(authorization|cookie|api[_-]?key|access[_-]?token|"
    r"private[_-]?key|password|secret|session)")
SECRET_VALUE = re.compile(
    r"(?i)(bearer\s+\S+|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,})")
REDACTED = "[redacted]"


def _hash(obj):
    if isinstance(obj, bytes):
        raw = obj
    elif isinstance(obj, str):
        raw = obj.encode()
    else:
        raw = json.dumps(obj, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()


def _strip(obj):
    if isinstance(obj, dict):
        return {k: (REDACTED if SECRET_KEY.search(str(k)) else _strip(v))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [_strip(v) for v in obj]
    if isinstance(obj, str):
        return SECRET_VALUE.sub(REDACTED, obj)
    return obj


def _reject(reason):
    return {"verdict": "rejected", "reason": reason, "findings": 0,
            "proof": "NOT RUN", "submit": "owner-decision-only"}


def poc_bundle(bundle):
    """Package one finding; verified only with a complete run record."""
    bundle = bundle or {}
    finding = bundle.get("finding") or {}
    if not finding.get("title"):
        return _reject("finding title required")
    run = bundle.get("run_record") or {}
    verified = bool(run.get("attack_confirmed")
                    and run.get("control_inert")
                    and run.get("output_hash"))
    poc = bundle.get("poc") or {}
    poc_name = str(poc.get("name") or "poc.txt")
    poc_body = str(poc.get("content") or "")
    evidence = []
    for item in bundle.get("evidence") or []:
        item = _strip(item)
        evidence.append({"name": str(item.get("name") or "evidence"),
                         "sha256": _hash(item.get("content") or ""),
                         "record": item})
    report = "\n".join([
        f"# {finding['title']}", "",
        f"Claimed severity: {finding.get('claimed_severity', 'unset')}",
        f"State: {'verified' if verified else 'lead'}",
        f"Proof: {'recorded' if verified else 'NOT RUN'}", "",
        str(finding.get("summary") or ""), "",
        "## Replay", str(bundle.get("replay_instructions")
                         or "NOT RUN: no replay instructions recorded."),
        "", "## Negative control",
        str(bundle.get("negative_control")
            or "NOT RUN: no negative control recorded."), ""])
    files = {"report.md": report, poc_name: _strip(poc_body)}
    manifest = {
        "format": "vulnexgg-poc-bundle/1",
        "title": finding["title"],
        "claimed_severity": finding.get("claimed_severity"),
        "severity_preserved": True,
        "state": "verified" if verified else "lead",
        "proof": "recorded" if verified else "NOT RUN",
        "files": {name: {"sha256": _hash(body),
                         "bytes": len(body.encode())}
                  for name, body in sorted(files.items())},
        "evidence": evidence,
        "negative_control": bundle.get("negative_control"),
        "replay_instructions": bundle.get("replay_instructions"),
        "fix_verification": {
            "plan": ["replay the PoC against the fixed build",
                     "confirm the attack delta is gone",
                     "confirm the negative control stays inert",
                     "record output hash and compare with the bundle"],
            "status": "NOT RUN"},
        "submit": "owner-decision-only",
    }
    manifest["manifest_sha256"] = _hash(manifest)
    out = {"verdict": "bundled", "manifest": _strip(manifest),
           "report_md": report, "findings": 1 if verified else 0,
           "proof": manifest["proof"],
           "submit": "owner-decision-only"}
    if bundle.get("make_zip"):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, body in sorted(files.items()):
                info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                zf.writestr(info, body)
            info = zipfile.ZipInfo("manifest.json",
                                   date_time=(1980, 1, 1, 0, 0, 0))
            zf.writestr(info, json.dumps(out["manifest"], indent=2,
                                         sort_keys=True))
        raw = buf.getvalue()
        out["zip_base64"] = base64.b64encode(raw).decode()
        out["zip_sha256"] = _hash(raw)
    return out


def gap_chains(bundle):
    """Chains exactly one capability short, missing precondition named."""
    bundle = bundle or {}
    held = {str(c) for c in bundle.get("capabilities") or []}
    near, complete, farther = [], [], 0
    for chain in bundle.get("chains") or []:
        requires = [str(r) for r in chain.get("requires") or []]
        missing = [r for r in requires if r not in held]
        entry = {"id": chain.get("id"), "requires": requires,
                 "value": chain.get("value", 0),
                 "claimed_severity": chain.get("claimed_severity"),
                 "severity_preserved": True}
        if not missing:
            complete.append(entry)
        elif len(missing) == 1:
            near.append({**entry, "missing": missing[0],
                         "next_probe": f"prove or refute: {missing[0]}"})
        else:
            farther += 1
    near.sort(key=lambda e: (-(e["value"] or 0), str(e["id"])))
    return {"verdict": "ranked", "near_miss": near,
            "complete": complete, "farther_count": farther,
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def _score(h):
    return (2.0 * float(h.get("expected_value") or 0)
            + 1.5 * float(h.get("evidence") or 0)
            - 1.0 * float(h.get("cost") or 0)
            - 2.0 * float(h.get("dupe_risk") or 0))


def hypothesis_tournament(bundle):
    """Deterministic round-robin; ties explicit, losers kept."""
    hyps = (bundle or {}).get("hypotheses") or []
    if len(hyps) < 2:
        return _reject("at least two hypotheses required")
    table = {str(h.get("id")): {"id": h.get("id"), "score": _score(h),
                                "wins": 0, "losses": 0, "ties": 0,
                                "claimed_severity":
                                    h.get("claimed_severity"),
                                "severity_preserved": True}
             for h in hyps}
    ids = sorted(table)
    for i, a in enumerate(ids):
        for b in ids[i + 1:]:
            if table[a]["score"] > table[b]["score"]:
                table[a]["wins"] += 1
                table[b]["losses"] += 1
            elif table[a]["score"] < table[b]["score"]:
                table[b]["wins"] += 1
                table[a]["losses"] += 1
            else:
                table[a]["ties"] += 1
                table[b]["ties"] += 1
    ranking = sorted(table.values(),
                     key=lambda e: (-e["wins"], -e["score"], str(e["id"])))
    tie_groups = {}
    for entry in ranking:
        tie_groups.setdefault(entry["score"], []).append(entry["id"])
    return {"verdict": "ranked", "ranking": ranking,
            "tie_groups": [v for v in tie_groups.values() if len(v) > 1],
            "kept": len(ranking), "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def deferred_schema(bundle):
    """Compact stubs first, full schema only for named tools."""
    bundle = bundle or {}
    tools = bundle.get("tools") or []
    if not tools:
        return _reject("tools required")
    wanted = {str(n) for n in bundle.get("full") or []}
    stubs, full = [], {}
    full_bytes = stub_bytes = 0
    for tool in tools:
        schema = tool.get("schema") or {}
        stub = {"name": tool.get("name"),
                "description": str(tool.get("description") or "")[:120],
                "required": schema.get("required") or []}
        stubs.append(stub)
        full_bytes += len(json.dumps(tool, sort_keys=True).encode())
        stub_bytes += len(json.dumps(stub, sort_keys=True).encode())
        if str(tool.get("name")) in wanted:
            full[str(tool.get("name"))] = tool
    saved = full_bytes - stub_bytes
    return {"verdict": "catalogued", "stubs": stubs, "full": full,
            "full_bytes": full_bytes, "stub_bytes": stub_bytes,
            "saved_bytes": saved,
            "saved_percent": round(100.0 * saved / full_bytes, 1)
            if full_bytes else 0.0,
            "estimated_tokens_saved": saved // 4,
            "executed": False, "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def auto_pipeline(bundle):
    bundle = bundle or {}
    out = {"verdict": "planned", "findings": 0, "proof": "NOT RUN",
           "submit": "owner-decision-only"}
    if bundle.get("finding"):
        out["poc_bundle"] = poc_bundle(bundle)
    if bundle.get("run_bundle"):
        import bundle_runner  # local: avoids a cycle at import time
        out["bundle_run"] = bundle_runner.bundle_run(bundle)
        out["proof"] = out["bundle_run"]["proof"]
        out["findings"] = out["bundle_run"]["findings"]
    if bundle.get("chains"):
        out["gap_chains"] = gap_chains(bundle)
    if bundle.get("hypotheses"):
        out["tournament"] = hypothesis_tournament(bundle)
    if bundle.get("tools"):
        out["deferred_schema"] = deferred_schema(bundle)
    if len(out) == 4:
        return _reject("no finding, chains, hypotheses, or tools given")
    return out


COMMANDS = {"bundle": poc_bundle, "gap": gap_chains,
            "tournament": hypothesis_tournament,
            "schema": deferred_schema, "auto": auto_pipeline}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=sorted(COMMANDS))
    parser.add_argument("bundle", nargs="?", default="-")
    args = parser.parse_args(argv)
    raw = sys.stdin.read() if args.bundle == "-" else \
        open(args.bundle, encoding="utf-8").read()
    print(json.dumps(COMMANDS[args.command](json.loads(raw or "{}")),
                     indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
