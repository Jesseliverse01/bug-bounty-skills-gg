#!/usr/bin/env python3
"""Per-phase hunt checkpoints: die mid-hunt, resume where you fell.

A checkpoint is a hash-locked snapshot of the hunt state plus the
artifact list per phase. Resume verifies the hash before trusting
the snapshot, then reports exactly which phases are done, which is
active, and which artifacts are missing from disk, so a resumed
hunt redoes only the work that actually vanished.

Usage:
    checkpoint.py write state.json checkpoint.json [source-path]
    checkpoint.py verify checkpoint.json
    checkpoint.py resume checkpoint.json state.json [source-path]
    checkpoint.py self-test

With a source path, the checkpoint binds to that tree's
fingerprint (repro_gate.source_fingerprint) and carries a
partial label until the hunt completes. Resume against changed
source is refused: it would mix two codebases. A partial
checkpoint never reads as a clean, complete scan.
"""
from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))


def _digest(state):
    blob = json.dumps(state, sort_keys=True,
                      ensure_ascii=False).encode()
    return hashlib.sha256(blob).hexdigest()


def make_checkpoint(state, source_path=None):
    snapshot = copy.deepcopy(state)
    checkpoint = {"tool": "checkpoint.py", "version": 1,
                  "hunt_id": snapshot.get("hunt_id", ""),
                  "current_phase": snapshot.get("current_phase", ""),
                  "partial": snapshot.get("status") != "completed",
                  "state_sha256": _digest(snapshot),
                  "state": snapshot}
    if source_path:
        import repro_gate
        fingerprint = repro_gate.source_fingerprint(source_path)
        checkpoint["source_sha256"] = fingerprint["source_sha256"]
        checkpoint["source_files"] = fingerprint["files"]
    return checkpoint


def verify(checkpoint):
    if not isinstance(checkpoint, dict) \
            or checkpoint.get("tool") != "checkpoint.py":
        return {"ok": False, "reason": "not a checkpoint.py file"}
    state = checkpoint.get("state")
    if not isinstance(state, dict):
        return {"ok": False, "reason": "checkpoint has no state"}
    if _digest(state) != checkpoint.get("state_sha256"):
        return {"ok": False,
                "reason": "hash mismatch: checkpoint was edited "
                          "after writing, do not resume from it"}
    return {"ok": True, "hunt_id": checkpoint.get("hunt_id", ""),
            "current_phase": checkpoint.get("current_phase", "")}


def resume_plan(checkpoint, base_dir=".", source_path=None):
    """What a resumed hunt must redo, phase by phase."""
    verdict = verify(checkpoint)
    if not verdict["ok"]:
        return verdict
    if source_path:
        import repro_gate
        bound = repro_gate.resume_verdict(checkpoint, source_path)
        if bound["verdict"] != "resume-ok":
            return {"ok": False, "reason": bound["reason"],
                    "partial": bound.get("partial", True),
                    "resume": bound}
    state = checkpoint["state"]
    base = Path(base_dir)
    phases = {}
    redo = []
    for name, record in (state.get("phases") or {}).items():
        artifacts = record.get("artifacts") or []
        missing = [a for a in artifacts
                   if not (base / a).exists() and not Path(a).exists()]
        phases[name] = {"status": record.get("status"),
                        "artifacts": artifacts, "missing": missing}
        if record.get("status") == "done" and missing:
            redo.append(name)
    return {"ok": True, "hunt_id": verdict["hunt_id"],
            "resume_phase": state.get("current_phase"),
            "partial": bool(checkpoint.get("partial", True)),
            "label": ("partial" if checkpoint.get("partial", True)
                      else "complete"),
            "phases": phases, "redo_phases": redo,
            "state": state}


def write_checkpoint(state_path, out_path, source_path=None):
    state = json.loads(Path(state_path).read_text(encoding="utf-8"))
    checkpoint = make_checkpoint(state, source_path=source_path)
    import stitch
    stitch.atomic_write_json(out_path, checkpoint)
    return checkpoint


def self_test():
    state = {"hunt_id": "demo", "current_phase": "hunt",
             "phases": {
                 "scope": {"status": "done",
                           "artifacts": ["scope.md"]},
                 "hunt": {"status": "active", "artifacts": []}}}
    cp = make_checkpoint(state)
    tampered = copy.deepcopy(cp)
    tampered["state"]["current_phase"] = "report"
    plan = resume_plan(cp, base_dir="/nonexistent-dir")
    checks = [
        ("fresh checkpoint verifies", verify(cp)["ok"]),
        ("tampered checkpoint refused", not verify(tampered)["ok"]),
        ("resume phase preserved", plan["resume_phase"] == "hunt"),
        ("missing artifact flags redo", plan["redo_phases"] == ["scope"]),
    ]
    for label, passed in checks:
        print(f"[{'PASS' if passed else 'FAIL'}] {label}")
    print(f"self-test: {sum(p for _, p in checks)}/{len(checks)} PASS")
    return 0 if all(p for _, p in checks) else 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        if argv[:1] == ["self-test"]:
            return self_test()
        if len(argv) in (3, 4) and argv[0] == "write":
            cp = write_checkpoint(
                argv[1], argv[2],
                source_path=argv[3] if len(argv) == 4 else None)
            print(f"checkpoint {cp['hunt_id']} at "
                  f"{cp['current_phase']} -> {argv[2]}")
            return 0
        if len(argv) == 2 and argv[0] == "verify":
            result = verify(json.loads(Path(argv[1]).read_text()))
            print(json.dumps(result, indent=2))
            return 0 if result["ok"] else 1
        if len(argv) in (3, 4) and argv[0] == "resume":
            cp = json.loads(Path(argv[1]).read_text())
            plan = resume_plan(
                cp, Path(argv[1]).resolve().parent,
                source_path=argv[3] if len(argv) == 4 else None)
            if not plan["ok"]:
                print(json.dumps(plan, indent=2))
                return 1
            Path(argv[2]).write_text(
                json.dumps(plan.pop("state"), indent=2) + "\n",
                encoding="utf-8")
            print(json.dumps(plan, indent=2))
            return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
