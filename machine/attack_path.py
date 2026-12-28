#!/usr/bin/env python3
"""Attack path labels: Possible vs Evidence-Backed.

Idea adapted from ASCIT31/Dark-Moon (AGPL-3.0, idea only): a
chain is only as strong as its weakest link. A path with one
guessed step is Possible, however solid the other steps look.
Evidence-Backed needs every step tied to a recorded fact or a
replayed proof, so a hypothesis chain never reads like proof
in a report or a triage queue.
"""
import argparse
import json
import sys
from pathlib import Path

EVIDENCE_KINDS = {"fact", "proof-capsule", "packet", "screenshot",
                  "fork-test", "negative-control"}


def label_step(step):
    evidence = step.get("evidence") or []
    kinds = {str(e.get("kind", "")) for e in evidence
             if isinstance(e, dict)}
    backed = bool(kinds & EVIDENCE_KINDS) and all(
        str(e.get("ref", "")).strip() for e in evidence
        if isinstance(e, dict))
    return {"step": step.get("step", ""),
            "label": "evidence-backed" if backed else "possible",
            "evidence_kinds": sorted(kinds)}


def label_path(steps):
    if not steps:
        return {"ok": False, "reason": "path needs at least one step"}
    labeled = [label_step(s) for s in steps]
    weakest = [row for row in labeled
               if row["label"] == "possible"]
    label = "possible" if weakest else "evidence-backed"
    return {"ok": True, "label": label, "steps": labeled,
            "weakest_links": [row["step"] for row in weakest],
            "rule": "one possible step makes the whole path "
                    "possible; evidence-backed needs recorded "
                    "evidence on every step"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path_file",
                        help="JSON list of steps with evidence")
    args = parser.parse_args(argv)
    steps = json.loads(Path(args.path_file).read_text())
    result = label_path(steps)
    print(json.dumps(result, indent=2))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
