#!/usr/bin/env python3
"""Detection linkage: every rule names what it detects.

A detection rule floating free of the behavior it claims to
catch is decoration. This module links Sigma and YARA style
rule descriptors to the behavior and artifact records they
describe, validates that every reference resolves, and
tracks false-positive measurement honestly: a rule whose
false-positive rate was never measured is labeled unmeasured,
never given an invented number.

The bundle manifest is the export: rule, format, linked
behaviors, linked artifacts, and measurement status in one
place an auditor can check. Rules are descriptors here; this
module runs no detection engine and touches no host.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

FORMATS = ("sigma", "yara", "other")


def _hash(payload):
    canonical = json.dumps(payload, sort_keys=True,
                           default=str).encode()
    return hashlib.sha256(canonical).hexdigest()


def link(bundle):
    """Link rules to behavior/artifact records, validate refs.

    Bundle: rules (list of {id, format, title, behaviors,
    artifacts, false_positive: {measured, rate, samples}}),
    behaviors (list of {id, ...}), artifacts (list of
    {id or hash, ...}).
    """
    bundle = bundle or {}
    behavior_ids = {str(b.get("id")) for b in
                    bundle.get("behaviors") or []
                    if isinstance(b, dict) and b.get("id")}
    artifact_ids = set()
    for art in bundle.get("artifacts") or []:
        if isinstance(art, dict):
            for key in ("id", "hash", "sha256"):
                if art.get(key):
                    artifact_ids.add(str(art[key]))
    linked, broken = [], []
    for raw in bundle.get("rules") or []:
        if not isinstance(raw, dict) or not raw.get("id"):
            continue
        fmt = str(raw.get("format") or "other").lower()
        behaviors = [str(b) for b in raw.get("behaviors") or []]
        artifacts = [str(a) for a in raw.get("artifacts") or []]
        missing = [b for b in behaviors
                   if b not in behavior_ids] + \
                  [a for a in artifacts
                   if a not in artifact_ids]
        fp = raw.get("false_positive") or {}
        measured = bool(fp.get("measured")) and \
            isinstance(fp.get("rate"), (int, float)) and \
            isinstance(fp.get("samples"), int) and \
            fp.get("samples", 0) > 0
        rule = {
            "id": str(raw["id"]),
            "format": fmt if fmt in FORMATS else "other",
            "title": raw.get("title"),
            "behaviors": behaviors,
            "artifacts": artifacts,
            "false_positive": (
                {"status": "measured", "rate": fp["rate"],
                 "samples": fp["samples"]} if measured else
                {"status": "unmeasured",
                 "note": "false-positive rate not measured; "
                         "no number is claimed"}),
            "resolves": not missing and bool(behaviors
                                             or artifacts)}
        if missing or not (behaviors or artifacts):
            rule["broken_refs"] = missing
            if not (behaviors or artifacts):
                rule["broken_refs"] = missing + [
                    "rule links no behavior or artifact"]
            broken.append(rule["id"])
        linked.append(rule)
    manifest = {"rules": linked,
                "rule_count": len(linked),
                "broken": broken,
                "unmeasured": [r["id"] for r in linked
                               if r["false_positive"]["status"]
                               == "unmeasured"]}
    manifest["manifest_hash"] = _hash(
        {k: manifest[k] for k in
         ("rules", "rule_count", "broken", "unmeasured")})
    return {"verdict": "linked" if linked and not broken
            else "incomplete" if linked else "empty",
            "manifest": manifest,
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def auto_pipeline(bundle):
    return link(bundle)


def _load(path):
    if path and path != "-":
        return json.loads(Path(path).read_text())
    return json.loads(sys.stdin.read() or "{}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("link", "auto"):
        cmd = sub.add_parser(name)
        cmd.add_argument("bundle", nargs="?", default="-")
    args = parser.parse_args(argv)
    print(json.dumps(auto_pipeline(_load(args.bundle)),
                     indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
