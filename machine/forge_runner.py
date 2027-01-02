#!/usr/bin/env python3
"""Forge runner: the fork proof actually runs, gated.

Foundry's forge is an external binary, never vendored. The
doctor finds it on PATH or in the foundryup home and reports
NOT RUN with the install step when it is absent, instead of
pretending a plan was a proof. A run is argv-only, scope
fail-closed, timeout and output capped, and recorded with
exit code, pass and fail counts, duration, and an output
hash. Fork mode needs the RPC endpoint as an env var name
only, a pinned block, and a recorded owner approval; the
endpoint value is resolved at exec time and never written
into the record. Grading needs the attack test passing and
the inert control failing, both with output hashes, or the
claim stays a lead. No mainnet order path exists here:
forge test only, never forge script broadcast.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

SECRET = re.compile(
    r"(?i)(api[_-]?key|access[_-]?token|private[_-]?key|password)"
    r"\s*[:=]\s*\S+|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|gh[pousr]_[A-Za-z0-9]{20,}")
ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{2,63}$")
IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
SHELL_META = re.compile(r"[;|&$`<>\\\n]")
INSTALL_HINT = ("curl -L https://foundry.paradigm.xyz | bash "
                "&& foundryup")
DEFAULT_TIMEOUT = 600
OUTPUT_CAP = 200_000


def _hash(obj):
    raw = json.dumps(obj, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()


def _secret(obj):
    return bool(SECRET.search(json.dumps(obj, default=str)))


def _reject(reason):
    return {"verdict": "rejected", "reason": reason,
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def find_forge(bundle=None):
    """PATH first, then the foundryup home the installer uses."""
    bundle = bundle or {}
    explicit = bundle.get("forge_path")
    if explicit:
        path = Path(str(explicit)).expanduser()
        return str(path) if path.is_file() else None
    found = shutil.which("forge")
    if found:
        return found
    home_bin = Path.home() / ".foundry" / "bin" / "forge"
    return str(home_bin) if home_bin.is_file() else None


def doctor(bundle=None):
    """Binary present and versioned, or NOT RUN plus install."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; names only")
    forge = find_forge(bundle)
    if not forge:
        return {"verdict": "missing", "forge": None,
                "version": None, "proof": "NOT RUN",
                "install": INSTALL_HINT, "findings": 0,
                "submit": "owner-decision-only"}
    try:
        proc = subprocess.run([forge, "--version"],
                              capture_output=True, text=True,
                              timeout=30)
        version = (proc.stdout or proc.stderr).strip().splitlines()
        version = version[0] if version else None
        ok = proc.returncode == 0 and bool(version)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"verdict": "broken", "forge": forge,
                "version": None, "error": type(exc).__name__,
                "proof": "NOT RUN", "install": INSTALL_HINT,
                "findings": 0, "submit": "owner-decision-only"}
    return {"verdict": "ready" if ok else "broken",
            "forge": forge, "version": version,
            "on_path": shutil.which("forge") == forge,
            "proof": "binary-recorded" if ok else "NOT RUN",
            "findings": 0, "submit": "owner-decision-only"}


def _scope(bundle):
    scope = bundle.get("scope") or []
    if isinstance(scope, str):
        scope = [scope]
    return [str(s).strip() for s in scope if str(s).strip()]


def plan(bundle):
    """Argv-only run plan; fork mode is approval and pin gated."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; names only")
    if not _scope(bundle):
        return _reject("empty scope refuses; name the target")
    project = str(bundle.get("project") or "").strip()
    if not project or SHELL_META.search(project):
        return _reject("project path missing or unsafe")
    mode = str(bundle.get("mode") or "local").lower()
    if mode not in ("local", "fork"):
        return _reject("mode must be local or fork")
    contract = bundle.get("match_contract")
    function = bundle.get("match_test")
    for label, value in (("match_contract", contract),
                         ("match_test", function)):
        if value and not IDENT.match(str(value)):
            return _reject(f"{label} must be a plain identifier")
    argv = ["forge", "test", "-vv"]
    if contract:
        argv += ["--match-contract", str(contract)]
    if function:
        argv += ["--match-test", str(function)]
    record = {"mode": mode, "project": project,
              "scope": _scope(bundle)}
    if mode == "fork":
        rpc_env = str(bundle.get("rpc_env") or "")
        if not ENV_NAME.match(rpc_env):
            return _reject(
                "fork needs rpc_env as an env var name only")
        block = bundle.get("fork_block")
        if not isinstance(block, int) or block <= 0:
            return _reject("fork needs a pinned fork_block")
        if not bundle.get("owner_approved"):
            return _reject(
                "fork dials an RPC; recorded owner approval "
                "required")
        argv += ["--fork-url", f"${rpc_env}",
                 "--fork-block-number", str(block)]
        record.update({"rpc_env": rpc_env, "fork_block": block})
    timeout = int(bundle.get("timeout_s") or DEFAULT_TIMEOUT)
    timeout = max(10, min(timeout, 3600))
    return {"verdict": "planned", "argv": argv, **record,
            "timeout_s": timeout, "broadcast": False,
            "proof": "NOT RUN", "findings": 0,
            "submit": "owner-decision-only"}


def _counts(output):
    passed = len(re.findall(r"\[PASS\]", output))
    failed = len(re.findall(r"\[FAIL", output))
    return passed, failed


def run(bundle):
    """Execute the plan and record it; missing binary is NOT RUN."""
    bundle = bundle or {}
    planned = plan(bundle)
    if planned["verdict"] != "planned":
        return planned
    doc = doctor(bundle)
    if doc["verdict"] != "ready":
        return {"verdict": "not-run", "reason": "forge missing",
                "doctor": doc, "plan": planned,
                "proof": "NOT RUN", "findings": 0,
                "submit": "owner-decision-only"}
    project = Path(planned["project"]).expanduser()
    if not (project / "foundry.toml").is_file():
        return _reject("project has no foundry.toml")
    argv = [doc["forge"]] + planned["argv"][1:]
    if planned["mode"] == "fork":
        rpc = os.environ.get(planned["rpc_env"])
        if not rpc:
            return {"verdict": "not-run",
                    "reason": f"{planned['rpc_env']} is not set",
                    "plan": planned, "proof": "NOT RUN",
                    "findings": 0,
                    "submit": "owner-decision-only"}
        argv = [rpc if a == f"${planned['rpc_env']}" else a
                for a in argv]
    env = {k: v for k, v in os.environ.items()
           if k in ("PATH", "HOME", "TMPDIR", "LANG", "TERM")}
    started = time.monotonic()
    try:
        proc = subprocess.run(argv, cwd=project, env=env,
                              capture_output=True, text=True,
                              timeout=planned["timeout_s"])
        output = (proc.stdout + proc.stderr)[:OUTPUT_CAP]
        exit_code = proc.returncode
        timed_out = False
    except subprocess.TimeoutExpired as exc:
        output = ((exc.stdout or b"").decode(errors="replace")
                  if isinstance(exc.stdout, bytes)
                  else (exc.stdout or ""))[:OUTPUT_CAP]
        exit_code, timed_out = None, True
    duration = round(time.monotonic() - started, 3)
    passed, failed = _counts(output)
    record = {"mode": planned["mode"],
              "project": planned["project"],
              "scope": planned["scope"],
              "argv": planned["argv"],
              "forge_version": doc["version"],
              "exit_code": exit_code, "timed_out": timed_out,
              "passed": passed, "failed": failed,
              "duration_s": duration,
              "output_sha256": hashlib.sha256(
                  output.encode()).hexdigest(),
              "output_tail": output[-2000:]}
    if planned["mode"] == "fork":
        record.update({"rpc_env": planned["rpc_env"],
                       "fork_block": planned["fork_block"]})
    ok = exit_code == 0 and passed > 0 and failed == 0
    return {"verdict": "ran", "ok": ok, "record": record,
            "record_hash": _hash(record),
            "proof": "run-recorded", "findings": 0,
            "submit": "owner-decision-only"}


def grade(bundle):
    """Attack passing plus control failing, or it stays a lead."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; names only")
    attack = bundle.get("attack") or {}
    control = bundle.get("control") or {}
    claimed = bundle.get("claimed_severity")
    reasons = []
    for label, rec in (("attack", attack), ("control", control)):
        if not rec.get("output_sha256"):
            reasons.append(f"{label} has no output hash")
        if rec.get("exit_code") is None:
            reasons.append(f"{label} did not run to completion")
    if attack.get("exit_code") not in (0, None):
        reasons.append("attack test did not pass")
    if not attack.get("passed"):
        reasons.append("attack record shows no passing test")
    if control.get("exit_code") == 0:
        reasons.append("inert control passed; not inert")
    if bundle.get("mode") == "fork":
        blocks = {attack.get("fork_block"),
                  control.get("fork_block")}
        if len(blocks) != 1 or None in blocks:
            reasons.append(
                "fork attack and control must share one "
                "pinned block")
    proven = not reasons
    return {"verdict": "proven" if proven else "lead",
            "reasons": reasons,
            "claimed_severity": claimed,
            "severity_note": "claimed severity kept verbatim",
            "proof": "fork-proof-recorded" if proven
                     else "NOT RUN",
            "findings": 1 if proven else 0,
            "submit": "owner-decision-only"}


def auto_pipeline(bundle):
    bundle = bundle or {}
    parts = {"doctor": doctor(bundle), "plan": plan(bundle)}
    if bundle.get("attack") or bundle.get("control"):
        parts["grade"] = grade(bundle)
    return {"verdict": "pipelined", **parts,
            "record_hash": _hash(parts),
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=[
        "doctor", "plan", "run", "grade", "auto"])
    parser.add_argument("--bundle", required=False,
                        help="path to JSON bundle")
    args = parser.parse_args(argv)
    bundle = {}
    if args.bundle:
        with open(args.bundle, encoding="utf-8") as handle:
            bundle = json.load(handle)
    fn = {"doctor": doctor, "plan": plan, "run": run,
          "grade": grade, "auto": auto_pipeline}[args.command]
    print(json.dumps(fn(bundle), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
