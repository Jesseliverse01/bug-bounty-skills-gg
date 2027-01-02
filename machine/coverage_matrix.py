#!/usr/bin/env python3
"""Coverage matrix: planned is not performed, ever.

A hunt plan lists techniques it intends to try. A reference
list names techniques worth knowing. Neither is work done.
This ledger keeps the four states apart, planned, reference,
performed, and blocked, and refuses the oldest inflation in
security reporting: performed without a record. A technique
only counts as performed when a receipt or proof record is
linked to it. Without that link the claim is downgraded back
to planned and the downgrade is written down, not hidden.

The summary never counts planned or reference as performed.
Coverage is performed over the techniques the hunt committed
to, and blocked techniques stay visible with their reason
instead of quietly leaving the denominator.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

STATES = ("planned", "reference", "performed", "blocked")


def _entry(raw):
    raw = raw or {}
    technique = str(raw.get("technique") or "").strip()
    state = str(raw.get("state") or "planned").strip().lower()
    record = raw.get("record") or raw.get("receipt_id") \
        or raw.get("proof_id")
    entry = {"technique": technique, "state": state,
             "record": record,
             "reason": raw.get("reason")}
    if state not in STATES:
        entry["state"] = "planned"
        entry["downgraded"] = (
            f"unknown state {state or 'empty'}; "
            "counted as planned, never performed")
    elif state == "performed" and not record:
        entry["state"] = "planned"
        entry["downgraded"] = (
            "performed claimed without a linked receipt or "
            "proof record; downgraded to planned")
    elif state == "blocked" and not raw.get("reason"):
        entry["reason"] = "blocked, reason not recorded"
    return entry


def ledger(bundle):
    """Build the coverage ledger from technique entries.

    Bundle: techniques (list of {technique, state, record,
    reason}), claimed_severity carried verbatim.
    """
    bundle = bundle or {}
    entries = []
    seen = set()
    duplicates = []
    for raw in bundle.get("techniques") or []:
        entry = _entry(raw)
        if not entry["technique"]:
            continue
        if entry["technique"] in seen:
            duplicates.append(entry["technique"])
            continue
        seen.add(entry["technique"])
        entries.append(entry)
    counts = {state: 0 for state in STATES}
    for entry in entries:
        counts[entry["state"]] += 1
    committed = counts["planned"] + counts["performed"] \
        + counts["blocked"]
    coverage = round(counts["performed"] / committed, 4) \
        if committed else 0.0
    return {
        "verdict": "recorded" if entries else "empty",
        "entries": entries,
        "counts": counts,
        "committed": committed,
        "coverage_performed": coverage,
        "downgraded": [e["technique"] for e in entries
                       if e.get("downgraded")],
        "duplicates_ignored": duplicates,
        "note": "planned and reference never count as "
                "performed; blocked stays in the denominator",
        "claimed_severity": bundle.get("claimed_severity"),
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
