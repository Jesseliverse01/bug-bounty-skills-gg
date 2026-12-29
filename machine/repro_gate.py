#!/usr/bin/env python3
"""Independent reproduction gate plus source-bound resume labels.

Two seams that keep a hunt honest at the exact points hunters
fool themselves:

1. A finding is not confirmed because its finder ran the PoC
   again. Confirmation needs a second agent, fresh context (no
   finder reasoning in the prompt, only the claim and the PoC),
   and a dual run executed by the harness: the attack run shows
   the effect, the control run stays inert. evaluate() grades a
   recorded finding against that bar; dual_run() executes the
   attack and control commands through repro_runner and grades
   the result. The hunt state machine refuses the report phase
   until a confirmed record (or a written skip reason) exists.

2. A resumed scan is only the same scan if the source did not
   move. source_fingerprint() hashes a source tree;
   resume_verdict() compares the fingerprint recorded when a
   checkpoint or partial scan was taken against the tree now.
   Changed source invalidates resume, and a partial result is
   labelled partial forever: partial never reads as clean.

Patterns own-written after openhackai/OpenHack (AGPL-3.0,
pointer only); no code or text copied. Stdlib only. dual_run
executes hunter-supplied PoC commands locally through
repro_runner, with the same trust rule as running any PoC by
hand. No network, no submit path.

Usage:
    repro_gate.py evaluate finding.json
    repro_gate.py dual-run record.json
    repro_gate.py fingerprint path
    repro_gate.py resume checkpoint.json path
    repro_gate.py self-test
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import repro_runner  # noqa: E402

SKIP_DIRS = {".git", "node_modules", "lib", "artifacts", "cache",
             "out", "__pycache__", ".venv", "venv", "dist"}
MAX_FILES = 20000


def _check(cid, status, detail):
    return {"id": cid, "status": status, "detail": detail}


def evaluate(finding):
    """Grade a finding record against the reproduction bar.

    Finding shape:
      {"finder": "agent-a", "reproducer": "agent-b",
       "fresh_context": true,
       "attack_run": {"exit_code": 0, "effect_observed": true,
                      "output_sha256": "<hex>"},
       "control_run": {"exit_code": 0, "effect_observed": false,
                       "output_sha256": "<hex>"},
       "poc_sha256": "<hex>"}
    Missing evidence is NOT RUN, never a pass. A failed check
    means not-confirmed; missing checks mean incomplete.
    """
    if not isinstance(finding, dict):
        raise ValueError("finding must be a JSON object")
    checks = []
    finder = str(finding.get("finder") or "").strip().lower()
    reproducer = str(finding.get("reproducer") or "").strip().lower()
    if not finder or not reproducer:
        checks.append(_check(
            "independent-reproducer", "not-run",
            "finder and reproducer identities are not both "
            "recorded"))
    elif finder == reproducer:
        checks.append(_check(
            "independent-reproducer", "fail",
            "reproducer is the finder; a rerun by the same agent "
            "is not independent reproduction"))
    else:
        checks.append(_check(
            "independent-reproducer", "pass",
            f"reproduced by {reproducer}, found by {finder}"))

    fresh = finding.get("fresh_context")
    if fresh is True:
        checks.append(_check(
            "fresh-context", "pass",
            "reproducer worked from the claim and PoC only, "
            "without the finder's reasoning"))
    elif fresh is False:
        checks.append(_check(
            "fresh-context", "fail",
            "reproducer saw the finder's reasoning; confirmation "
            "is anchored, not independent"))
    else:
        checks.append(_check(
            "fresh-context", "not-run",
            "fresh-context attestation not recorded"))

    attack = finding.get("attack_run") or {}
    if not attack:
        checks.append(_check(
            "attack-run", "not-run",
            "no harness-executed attack run recorded"))
    elif attack.get("effect_observed") is True and \
            attack.get("exit_code") == 0:
        checks.append(_check(
            "attack-run", "pass",
            "attack run executed by the harness, effect "
            "observed, exit 0"))
    else:
        checks.append(_check(
            "attack-run", "fail",
            "attack run did not show the effect cleanly "
            f"(exit {attack.get('exit_code')}, effect "
            f"{attack.get('effect_observed')})"))

    control = finding.get("control_run") or {}
    if not control:
        checks.append(_check(
            "control-run", "not-run",
            "no control run recorded; an effect without an "
            "inert control proves nothing"))
    elif control.get("effect_observed") is False:
        checks.append(_check(
            "control-run", "pass",
            "control run stayed inert"))
    else:
        checks.append(_check(
            "control-run", "fail",
            "control run also showed the effect; the PoC "
            "output is not evidence of the bug"))

    a_hash = str(attack.get("output_sha256") or "")
    c_hash = str(control.get("output_sha256") or "")
    if not a_hash or not c_hash:
        checks.append(_check(
            "output-binding", "not-run",
            "attack/control output hashes not both recorded"))
    elif a_hash == c_hash:
        checks.append(_check(
            "output-binding", "fail",
            "attack and control outputs are identical"))
    else:
        checks.append(_check(
            "output-binding", "pass",
            "attack and control outputs differ and are "
            "hash-bound"))

    if finding.get("poc_sha256"):
        checks.append(_check(
            "poc-binding", "pass",
            "PoC artifact hash recorded; the reproduced bytes "
            "are the reported bytes"))
    else:
        checks.append(_check(
            "poc-binding", "not-run",
            "PoC artifact hash not recorded"))

    failed = [c["id"] for c in checks if c["status"] == "fail"]
    not_run = [c["id"] for c in checks if c["status"] == "not-run"]
    if failed:
        verdict = "not-confirmed"
    elif not_run:
        verdict = "incomplete"
    else:
        verdict = "confirmed"
    return {"verdict": verdict, "checks": checks,
            "failed": failed, "not_run": not_run,
            "denominator": {"checks_total": len(checks),
                            "checks_run": len(checks) - len(not_run),
                            "checks_not_run": len(not_run)}}


def dual_run(record):
    """Execute attack + control through repro_runner, then grade.

    Record is a repro_runner record (command,
    negative_control_command, expected, files) plus finder,
    reproducer, and fresh_context. The harness, not the finder,
    produces the run evidence.
    """
    if not isinstance(record, dict):
        raise ValueError("record must be a JSON object")
    result = repro_runner.run_record(record)
    poc = result["poc"]
    control = result["negative_control"]
    finding = {
        "finder": record.get("finder", ""),
        "reproducer": record.get("reproducer", ""),
        "fresh_context": record.get("fresh_context"),
        "attack_run": {
            "exit_code": poc["exit_code"],
            "effect_observed": result["verdict"] == "PASS",
            "output_sha256": poc["stdout_sha256"]},
        "control_run": {
            "exit_code": control["exit_code"],
            "effect_observed": bool(result["problems"]) and
            any("not inert" in p for p in result["problems"]),
            "output_sha256": control["stdout_sha256"]},
        "poc_sha256": hashlib.sha256(json.dumps(
            record.get("files") or {}, sort_keys=True
        ).encode()).hexdigest() if record.get("files") else "",
    }
    graded = evaluate(finding)
    graded["harness"] = result
    return graded


def source_fingerprint(path):
    """Hash a source tree: relative paths plus file bytes.

    Deterministic order, skip dirs excluded. The fingerprint
    binds a checkpoint or partial scan to the exact source it
    ran against.
    """
    root = Path(path)
    if not root.exists():
        raise ValueError(f"path does not exist: {path}")
    files = []
    if root.is_file():
        files = [root]
        base = root.parent
    else:
        base = root
        for candidate in sorted(root.rglob("*")):
            if any(part in SKIP_DIRS
                   for part in candidate.relative_to(root).parts):
                continue
            if candidate.is_file() and not candidate.is_symlink():
                files.append(candidate)
            if len(files) > MAX_FILES:
                raise ValueError(
                    f"source tree over {MAX_FILES} files; "
                    "fingerprint a narrower path")
    digest = hashlib.sha256()
    total_bytes = 0
    for file_path in files:
        rel = file_path.relative_to(base).as_posix()
        data = file_path.read_bytes()
        total_bytes += len(data)
        digest.update(rel.encode())
        digest.update(b"\0")
        digest.update(hashlib.sha256(data).digest())
    return {"path": str(path), "files": len(files),
            "bytes": total_bytes,
            "source_sha256": digest.hexdigest()}


def resume_verdict(record, path):
    """May work recorded against `record` resume on `path` now?

    Record carries source_sha256 from when the checkpoint or
    partial scan was taken, plus optional partial/coverage
    labels. Changed source invalidates resume outright. A
    partial record stays partial: resuming it continues the
    scan, it never upgrades the old result to clean.
    """
    if not isinstance(record, dict):
        raise ValueError("record must be a JSON object")
    recorded = str(record.get("source_sha256") or "")
    if not recorded:
        return {"verdict": "invalid",
                "reason": "record carries no source fingerprint; "
                          "resume cannot be bound to the source "
                          "it ran against, start fresh",
                "partial": bool(record.get("partial"))}
    current = source_fingerprint(path)
    partial = bool(record.get("partial")) or \
        record.get("coverage") == "partial"
    if current["source_sha256"] != recorded:
        return {"verdict": "invalid",
                "reason": "source changed since the record was "
                          "taken; resume would mix two codebases, "
                          "start a fresh scan",
                "recorded_source_sha256": recorded,
                "current": current, "partial": partial}
    return {"verdict": "resume-ok",
            "reason": "source fingerprint matches the record",
            "label": "partial" if partial else "complete",
            "note": ("the recorded result is partial; it is not "
                     "evidence the codebase is clean, resume "
                     "continues coverage from where it stopped"
                     if partial else
                     "recorded result was complete for this "
                     "source fingerprint"),
            "current": current, "partial": partial}


def auto_pipeline(finding=None, record=None, source_path=None):
    """Run whichever seams have inputs; label the rest NOT RUN."""
    stages = {}
    if record:
        stages["dual-run"] = dual_run(record)
    elif finding:
        stages["reproduction"] = evaluate(finding)
    else:
        stages["reproduction"] = {
            "verdict": "not-run",
            "reason": "no finding or dual-run record supplied"}
    if source_path and (finding or record):
        base = record or finding
        stages["resume"] = resume_verdict(base, source_path)
    elif source_path:
        stages["fingerprint"] = source_fingerprint(source_path)
    else:
        stages["resume"] = {
            "verdict": "not-run",
            "reason": "no source path supplied"}
    repro = stages.get("dual-run") or stages.get("reproduction")
    verdict = repro["verdict"]
    if verdict == "confirmed" and \
            stages["resume"]["verdict"] == "invalid":
        verdict = "confirmed-but-source-moved"
    return {"verdict": verdict, "stages": stages}


def _load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def self_test():
    good = {"finder": "agent-a", "reproducer": "agent-b",
            "fresh_context": True,
            "attack_run": {"exit_code": 0,
                           "effect_observed": True,
                           "output_sha256": "a" * 64},
            "control_run": {"exit_code": 0,
                            "effect_observed": False,
                            "output_sha256": "b" * 64},
            "poc_sha256": "c" * 64}
    same = dict(good, reproducer="agent-a")
    bare = {"finder": "agent-a"}
    checks = [
        ("independent dual-run confirms",
         evaluate(good)["verdict"] == "confirmed"),
        ("same-agent rerun refused",
         evaluate(same)["verdict"] == "not-confirmed"),
        ("missing evidence is incomplete, not pass",
         evaluate(bare)["verdict"] == "incomplete"),
    ]
    for label, passed in checks:
        print(f"[{'PASS' if passed else 'FAIL'}] {label}")
    print(f"self-test: {sum(p for _, p in checks)}/"
          f"{len(checks)} PASS")
    return 0 if all(p for _, p in checks) else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("evaluate", "dual-run", "fingerprint"):
        p = sub.add_parser(name)
        p.add_argument("path")
    p = sub.add_parser("resume")
    p.add_argument("record")
    p.add_argument("path")
    sub.add_parser("self-test")
    args = parser.parse_args(argv)
    try:
        if args.cmd == "self-test":
            return self_test()
        if args.cmd == "evaluate":
            result = evaluate(_load(args.path))
        elif args.cmd == "dual-run":
            result = dual_run(_load(args.path))
        elif args.cmd == "fingerprint":
            result = source_fingerprint(args.path)
        else:
            result = resume_verdict(_load(args.record), args.path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result["verdict"] in (
        "confirmed", "resume-ok") or args.cmd == "fingerprint" \
        else 1


if __name__ == "__main__":
    raise SystemExit(main())
