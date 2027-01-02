#!/usr/bin/env python3
"""Artifact ledger: hashes and detection verdicts, no payloads.

During a hunt, files get produced: seeds, payloads for the
owner's own test rig, crash inputs, proof artifacts. Which
of them would detection catch, and which sail past? This
ledger records the answer per artifact hash. Hashes only;
the payload itself is never stored here.

A verdict is a claim, so it needs a check record behind it.
Detected or undetected without a recorded check is rejected
back to unchecked, in the open. Unchecked is an honest state,
not a failure to hide.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

VERDICTS = ("detected", "undetected", "unchecked")
HASH_RE = re.compile(r"^[0-9a-fA-F]{32,128}$")


def ledger(bundle):
    """Record artifact hashes with detection verdicts.

    Bundle: hunt_id, artifacts (list of {hash, kind, verdict,
    check: {engine, record_id, at}}).
    """
    bundle = bundle or {}
    entries, rejected = [], []
    seen = set()
    for raw in bundle.get("artifacts") or []:
        if not isinstance(raw, dict):
            continue
        digest = str(raw.get("hash") or raw.get("sha256")
                     or "").strip().lower()
        if not HASH_RE.match(digest):
            rejected.append({"hash": digest or None,
                             "reason": "not a hash; payloads "
                                       "are never stored here"})
            continue
        if digest in seen:
            rejected.append({"hash": digest,
                             "reason": "duplicate hash"})
            continue
        seen.add(digest)
        verdict = str(raw.get("verdict")
                      or "unchecked").strip().lower()
        check = raw.get("check") or {}
        entry = {"hash": digest, "kind": raw.get("kind"),
                 "verdict": verdict, "check": None}
        if verdict not in VERDICTS:
            entry["verdict"] = "unchecked"
            entry["downgraded"] = (
                f"unknown verdict {verdict or 'empty'}; "
                "recorded as unchecked")
        elif verdict != "unchecked":
            if check.get("engine") and check.get("record_id"):
                entry["check"] = {
                    "engine": check["engine"],
                    "record_id": check["record_id"],
                    "at": check.get("at")}
            else:
                entry["verdict"] = "unchecked"
                entry["downgraded"] = (
                    f"{verdict} claimed without a check "
                    "record (engine + record_id); recorded "
                    "as unchecked")
        entries.append(entry)
    counts = {v: 0 for v in VERDICTS}
    for entry in entries:
        counts[entry["verdict"]] += 1
    checked = counts["detected"] + counts["undetected"]
    return {
        "verdict": "recorded" if entries else "empty",
        "hunt_id": bundle.get("hunt_id"),
        "entries": entries,
        "rejected": rejected,
        "counts": counts,
        "detection_rate_checked": (
            round(counts["detected"] / checked, 4)
            if checked else None),
        "note": "rate covers checked artifacts only; "
                "unchecked is never counted as undetected",
        "findings": 0, "proof": "NOT RUN",
        "submit": "owner-decision-only"}


def auto_pipeline(bundle):
    return ledger(bundle)


def _load(path):
    if path and path != "-":
        return json.loads(Path(path).read_text())
    return json.loads(sys.stdin.read() or "{}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("ledger", "auto"):
        cmd = sub.add_parser(name)
        cmd.add_argument("bundle", nargs="?", default="-")
    args = parser.parse_args(argv)
    print(json.dumps(auto_pipeline(_load(args.bundle)),
                     indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
