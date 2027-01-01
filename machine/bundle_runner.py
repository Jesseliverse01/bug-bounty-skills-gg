#!/usr/bin/env python3
"""Gated local runner connecting the PoC bundle to the proof harness.

The bundle in ``artex073.py`` packages a finding; this module is the
runner it was missing. It executes the hunter's own attack PoC and
nearest legitimate control twice each, argv-only with no shell, an
allowlisted interpreter, a scrubbed environment, an isolated temp
workdir, a timeout, and an output cap. Scope and the engagement
marker are validated fail-closed. Loopback/lab posture runs by
default; a non-loopback scope needs recorded owner approval in the
bundle, otherwise the result is a plan with proof NOT RUN and
nothing is executed.

Verified needs the attack oracle marker confirmed in both rounds
and the control inert in both rounds. The run record is written
back into the bundle manifest and rehashed; claimed severity is
copied verbatim and submit stays the owner's decision. Stdlib only.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import artex073  # noqa: E402
import proof_harness  # noqa: E402

ALLOWED_INTERPRETERS = {"python3", "python", "forge"}
SHELL_META = re.compile(r"[;&|`$<>\n\r\\]")
SECRET_VALUE = re.compile(
    r"(?i)(bearer\s+\S+|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,})")
ENGAGEMENT_ID = re.compile(r"^[A-Za-z0-9_-]{6,64}$")
OUTPUT_CAP = 65536
DEFAULT_TIMEOUT = 10
MAX_TIMEOUT = 60
ROUNDS = 2


def _hash(obj):
    if isinstance(obj, bytes):
        raw = obj
    elif isinstance(obj, str):
        raw = obj.encode()
    else:
        raw = json.dumps(obj, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()


def _is_loopback(host):
    host = str(host or "").strip().lower().rstrip(".")
    if host in ("localhost", "lab", "loopback") or host.endswith(
            (".local", ".lab", ".localhost")):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _scope_hosts(bundle):
    scope = bundle.get("scope") or {}
    hosts = scope.get("hosts") or scope.get("scope_hosts") or []
    if scope.get("target"):
        hosts = list(hosts) + [scope["target"]]
    if bundle.get("target"):
        hosts = list(hosts) + [bundle["target"]]
    return [str(h).strip().lower() for h in hosts if str(h).strip()]


def _validate_argv(argv, placeholder):
    """Return an error string, or None when the argv is runnable."""
    if not isinstance(argv, list) or not argv:
        return "argv must be a non-empty list"
    if not all(isinstance(a, str) and a for a in argv):
        return "argv entries must be non-empty strings"
    interp = Path(argv[0]).name
    if interp not in ALLOWED_INTERPRETERS:
        return f"interpreter not allowlisted: {interp}"
    if interp == "forge" and (len(argv) < 2 or argv[1] != "test"):
        return "forge argv must start with: forge test"
    for arg in argv:
        if SHELL_META.search(arg):
            return "shell metacharacter in argv refused"
        if SECRET_VALUE.search(arg):
            return "secret value in argv refused"
        if arg.startswith("/") and arg != argv[0]:
            return "absolute path in argv refused"
    if placeholder not in argv and interp != "forge":
        return f"argv must reference {placeholder}"
    return None


def _safe_name(name, fallback):
    base = Path(str(name or fallback)).name
    return base if base and base not in (".", "..") else fallback


def _run_once(argv, workdir, timeout, marker):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
           "HOME": str(workdir), "TMPDIR": str(workdir),
           "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
    started = time.monotonic()
    timed_out = False
    try:
        proc = subprocess.run(argv, cwd=str(workdir), env=env,
                              shell=False, timeout=timeout,
                              stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT)
        raw, exit_code = proc.stdout or b"", proc.returncode
    except subprocess.TimeoutExpired as exc:
        raw, exit_code, timed_out = exc.stdout or b"", None, True
    except OSError as exc:
        raw, exit_code = str(exc).encode(), None
    duration_ms = int((time.monotonic() - started) * 1000)
    truncated = len(raw) > OUTPUT_CAP
    capped = raw[:OUTPUT_CAP]
    return {"exit_code": exit_code,
            "stdout_sha256": _hash(capped),
            "stdout_bytes": len(raw),
            "truncated": truncated,
            "timed_out": timed_out,
            "duration_ms": duration_ms,
            "marker_found": marker.encode() in capped}


def _plan(bundle, reason, posture):
    finding = bundle.get("finding") or {}
    return {"verdict": "planned", "state": "lead", "proof": "NOT RUN",
            "reason": reason, "network_posture": posture,
            "executed": False, "findings": 0,
            "claimed_severity": finding.get("claimed_severity"),
            "severity_preserved": True,
            "submit": "owner-decision-only"}


def _rejected(bundle, reason):
    finding = (bundle or {}).get("finding") or {}
    return {"verdict": "rejected", "state": "lead", "proof": "NOT RUN",
            "reason": reason, "executed": False, "findings": 0,
            "claimed_severity": finding.get("claimed_severity"),
            "severity_preserved": True,
            "submit": "owner-decision-only"}


def bundle_run(bundle):
    """Run attack + control twice; write the record into the manifest."""
    bundle = bundle or {}
    finding = bundle.get("finding") or {}
    if not finding.get("title"):
        return _rejected(bundle, "finding title required")
    poc = bundle.get("poc") or {}
    control = bundle.get("control") or {}
    if not poc.get("content") or not control.get("content"):
        return _rejected(bundle, "poc and control content required")
    engagement = bundle.get("engagement") or {}
    engagement_id = str(engagement.get("id")
                        or engagement.get("engagement_id") or "")
    if not ENGAGEMENT_ID.match(engagement_id):
        return _rejected(bundle, "engagement id required, fail-closed")
    if engagement.get("marker_installed") is not True:
        return _rejected(bundle,
                         "engagement marker not installed, fail-closed")
    hosts = _scope_hosts(bundle)
    if not hosts:
        return _rejected(bundle, "named scope hosts required, fail-closed")
    posture = ("loopback-lab" if all(_is_loopback(h) for h in hosts)
               else "non-loopback")
    if posture == "non-loopback":
        approval = bundle.get("owner_approval") or {}
        approved = approval.get("approved") is True and \
            str(approval.get("target") or "").lower() in hosts and \
            bool(approval.get("approver"))
        if not approved:
            return _plan(bundle,
                         "non-loopback scope needs recorded owner "
                         "approval naming the target", posture)
    marker = str(bundle.get("oracle_marker") or "POC-CONFIRMED")
    attack_argv = poc.get("argv") or ["python3", "{poc}"]
    control_argv = control.get("argv") or ["python3", "{control}"]
    for argv, placeholder in ((attack_argv, "{poc}"),
                              (control_argv, "{control}")):
        error = _validate_argv(argv, placeholder)
        if error:
            return _rejected(bundle, error)
    timeout = bundle.get("timeout_s") or DEFAULT_TIMEOUT
    timeout = max(1, min(MAX_TIMEOUT, int(timeout)))
    runs = []
    with tempfile.TemporaryDirectory(prefix="vulnexgg-bundle-") as tmp:
        workdir = Path(tmp)
        poc_path = workdir / _safe_name(poc.get("name"), "poc.py")
        control_path = workdir / _safe_name(control.get("name"),
                                            "control.py")
        if poc_path == control_path:
            control_path = workdir / ("control-" + control_path.name)
        poc_path.write_text(str(poc["content"]), encoding="utf-8")
        control_path.write_text(str(control["content"]),
                                encoding="utf-8")
        for kind, argv, path, placeholder in (
                ("attack", attack_argv, poc_path, "{poc}"),
                ("control", control_argv, control_path, "{control}")):
            resolved = [str(path) if a == placeholder else a
                        for a in argv]
            for round_no in range(1, ROUNDS + 1):
                record = _run_once(resolved, workdir, timeout, marker)
                runs.append({"kind": kind, "round": round_no, **record})
    attack_runs = [r for r in runs if r["kind"] == "attack"]
    control_runs = [r for r in runs if r["kind"] == "control"]
    attack_confirmed = all(r["marker_found"] and r["exit_code"] == 0
                           and not r["timed_out"] for r in attack_runs)
    control_inert = all(not r["marker_found"] and not r["timed_out"]
                        for r in control_runs)
    output_hash = _hash([r["stdout_sha256"] for r in attack_runs])
    verified = bool(attack_confirmed and control_inert)
    script_hash = _hash([poc["content"], control["content"]])
    harness_grade = proof_harness.dual_run({
        "severity": finding.get("claimed_severity"),
        "script_hash": script_hash,
        "attack": {"script_hash": script_hash, "runner": "harness",
                   "marker": marker if attack_confirmed else None,
                   "exit_code": attack_runs[-1]["exit_code"],
                   "output_hash": attack_runs[-1]["stdout_sha256"]},
        "control": {"script_hash": script_hash, "runner": "harness",
                    "marker": marker if not control_inert else None,
                    "exit_code": control_runs[-1]["exit_code"],
                    "legitimate_request": True,
                    "output_hash": control_runs[-1]["stdout_sha256"]}})
    run_record = {
        "runner": "gated-local", "rounds": ROUNDS,
        "oracle_marker": marker, "network_posture": posture,
        "scope_hosts": hosts, "engagement_id": engagement_id,
        "attack_confirmed": attack_confirmed,
        "control_inert": control_inert,
        "output_hash": output_hash, "script_hash": script_hash,
        "runs": runs, "proof_harness": harness_grade.get("verdict"),
    }
    packaged = artex073.poc_bundle({**bundle,
                                    "run_record": run_record})
    manifest = packaged["manifest"]
    manifest["run_record"] = run_record
    manifest["state"] = "verified" if verified else "lead"
    manifest["proof"] = "recorded" if verified else "NOT RUN"
    manifest.pop("manifest_sha256", None)
    manifest["manifest_sha256"] = _hash(manifest)
    reason = None
    if not verified:
        reason = ("attack not confirmed in both rounds"
                  if not attack_confirmed else
                  "control not inert in both rounds")
    return {"verdict": "verified" if verified else "lead",
            "state": manifest["state"], "proof": manifest["proof"],
            "reason": reason, "executed": True,
            "network_posture": posture,
            "findings": 1 if verified else 0,
            "claimed_severity": finding.get("claimed_severity"),
            "severity_preserved": True,
            "run_record": run_record, "manifest": manifest,
            "report_md": packaged["report_md"],
            "submit": "owner-decision-only"}


def bundle_verify_record(bundle):
    """Grade a manifest's run record; tampering breaks the hash."""
    bundle = bundle or {}
    manifest = bundle.get("manifest") or bundle
    claimed = manifest.get("claimed_severity")
    base = {"claimed_severity": claimed, "severity_preserved": True,
            "submit": "owner-decision-only"}
    stored = manifest.get("manifest_sha256")
    body = {k: v for k, v in manifest.items()
            if k != "manifest_sha256"}
    if not stored or _hash(body) != stored:
        return {**base, "verdict": "rejected", "state": "lead",
                "proof": "NOT RUN", "findings": 0,
                "reason": "manifest hash mismatch, record tampered "
                          "or incomplete"}
    run = manifest.get("run_record") or {}
    runs = run.get("runs") or []
    attack = [r for r in runs if r.get("kind") == "attack"]
    control = [r for r in runs if r.get("kind") == "control"]
    checks = {
        "manifest_hash": True,
        "attack_rounds": len(attack) >= ROUNDS,
        "control_rounds": len(control) >= ROUNDS,
        "attack_confirmed": bool(run.get("attack_confirmed")) and
        all(r.get("marker_found") and r.get("exit_code") == 0
            for r in attack),
        "control_inert": bool(run.get("control_inert")) and
        all(not r.get("marker_found") for r in control),
        "output_hashed": len(str(run.get("output_hash") or "")) == 64,
        "engagement_named": bool(run.get("engagement_id")),
    }
    verified = all(checks.values())
    return {**base, "verdict": "verified" if verified else "lead",
            "state": "verified" if verified else "lead",
            "proof": "recorded" if verified else "NOT RUN",
            "findings": 1 if verified else 0, "checks": checks}


COMMANDS = {"run": bundle_run, "verify": bundle_verify_record}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=sorted(COMMANDS))
    parser.add_argument("bundle", nargs="?", default="-")
    args = parser.parse_args(argv)
    raw = sys.stdin.read() if args.bundle == "-" else \
        Path(args.bundle).read_text(encoding="utf-8")
    print(json.dumps(COMMANDS[args.command](json.loads(raw or "{}")),
                     indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
