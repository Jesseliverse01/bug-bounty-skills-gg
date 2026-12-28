#!/usr/bin/env python3
"""Proof capsules and machine oracles.

Idea adapted from 0xSteph/pentest-ai (MIT): a model never awards
itself "verified". A named oracle re-runs the exploit request and
its negative control, and only the recorded difference counts.
A proof capsule bundles the finding, the oracle recipe, evidence
hashes, and the verdict so anyone can replay it later. Replay is
the trust mechanism; the capsule is unsigned on purpose.

Stdlib only. Every replayed request passes scopeguard first and
fails closed. Mutating methods need explicit approval.

Usage:
  proof_capsule.py verify recipe.json --scope scope.txt
  proof_capsule.py build finding.json recipe.json --scope scope.txt \
      --out capsule.json
  proof_capsule.py replay capsule.json --scope scope.txt
"""
import argparse
import hashlib
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scopeguard import Scope  # noqa: E402

MUTATING = {"POST", "PUT", "PATCH", "DELETE"}


def _fetch(req, scope, approve_mutating=False, timeout=10):
    method = str(req.get("method", "GET")).upper()
    url = str(req["url"])
    decision = scope.check(url)
    if not decision.allowed:
        raise ValueError(f"out of scope: {decision.reason}")
    if method in MUTATING and not approve_mutating:
        raise ValueError("mutating oracle request needs approval")
    headers = {str(k): str(v) for k, v in
               (req.get("headers") or {}).items()
               if k.lower() not in ("cookie", "authorization")}
    request = urllib.request.Request(url, method=method,
                                     headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            body = resp.read(65536).decode("utf-8", "replace")
            return {"status": resp.status, "body": body}
    except urllib.error.HTTPError as exc:
        return {"status": exc.code,
                "body": exc.read(65536).decode("utf-8", "replace")}


def oracle_status_diff(exploit, control, expect=None):
    """Verified when exploit succeeds where the control is denied."""
    expect = expect or {}
    ok_status = expect.get("exploit_status", 200)
    denied = expect.get("control_status_in", [401, 403, 404])
    return (exploit["status"] == ok_status
            and control["status"] in denied)


def oracle_body_marker(exploit, control, expect=None):
    """Verified when a marker appears only in the exploit body."""
    marker = str((expect or {}).get("marker", ""))
    return bool(marker) and marker in exploit["body"] \
        and marker not in control["body"]


ORACLES = {"status_diff": oracle_status_diff,
           "body_marker": oracle_body_marker}


def oracle_verify(recipe, scope_file, approve_mutating=False, runs=2):
    """Re-run exploit vs control `runs` times; verdict is earned."""
    name = str(recipe.get("oracle", "status_diff"))
    if name not in ORACLES:
        return {"ok": False, "verified": False,
                "reason": f"unknown oracle {name}"}
    scope = Scope.from_file(scope_file)
    successes = 0
    observations = []
    for _ in range(max(1, int(runs))):
        exploit = _fetch(recipe["exploit"], scope, approve_mutating)
        control = _fetch(recipe["control"], scope, approve_mutating)
        hit = ORACLES[name](exploit, control, recipe.get("expect"))
        successes += 1 if hit else 0
        observations.append({
            "exploit_status": exploit["status"],
            "control_status": control["status"],
            "exploit_sha256": hashlib.sha256(
                exploit["body"].encode()).hexdigest(),
            "control_sha256": hashlib.sha256(
                control["body"].encode()).hexdigest(),
            "oracle_hit": hit})
    verified = successes == max(1, int(runs))
    return {"ok": True, "oracle": name, "runs": max(1, int(runs)),
            "successes": successes, "verified": verified,
            "observations": observations}


def _evidence_hashes(finding, base):
    hashes = {}
    for item in finding.get("evidence") or []:
        path = Path(str(item))
        if not path.is_absolute():
            path = base / path
        if "session" in path.name.lower() or \
                "cookie" in path.name.lower():
            raise ValueError(f"evidence refused: {item}")
        hashes[str(item)] = hashlib.sha256(
            path.read_bytes()).hexdigest()
    return hashes


def build_capsule(finding, recipe, scope_file, out,
                  approve_mutating=False):
    verdict = oracle_verify(recipe, scope_file, approve_mutating)
    capsule = {
        "capsule_version": 1,
        "created_at": int(time.time()),
        "finding": {k: finding.get(k) for k in
                    ("title", "target", "impact", "cwe",
                     "negative_control", "reproduction")},
        "recipe": recipe,
        "evidence_sha256": _evidence_hashes(
            finding, Path.cwd()),
        "verdict": verdict,
        "replay": "proof_capsule.py replay capsule.json "
                  "--scope scope.txt",
    }
    capsule["capsule_sha256"] = hashlib.sha256(json.dumps(
        {k: v for k, v in capsule.items()},
        sort_keys=True).encode()).hexdigest()
    Path(out).write_text(json.dumps(capsule, indent=2))
    return {"ok": True, "out": str(out),
            "verified": verdict["verified"],
            "capsule_sha256": capsule["capsule_sha256"]}


def replay_capsule(capsule_file, scope_file,
                   approve_mutating=False):
    capsule = json.loads(Path(capsule_file).read_text())
    stored = capsule.pop("capsule_sha256", "")
    digest = hashlib.sha256(json.dumps(
        capsule, sort_keys=True).encode()).hexdigest()
    if digest != stored:
        return {"ok": False, "verified": False,
                "reason": "capsule hash mismatch, tampered"}
    verdict = oracle_verify(capsule["recipe"], scope_file,
                            approve_mutating)
    return {"ok": True, "verified": verdict["verified"],
            "original_verified":
                capsule["verdict"]["verified"],
            "verdict": verdict}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("verify", "replay"):
        p = sub.add_parser(name)
        p.add_argument("file")
        p.add_argument("--scope", required=True)
        p.add_argument("--approve-mutating", action="store_true")
    p = sub.add_parser("build")
    p.add_argument("finding")
    p.add_argument("recipe")
    p.add_argument("--scope", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--approve-mutating", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.cmd == "verify":
            recipe = json.loads(Path(args.file).read_text())
            result = oracle_verify(recipe, args.scope,
                                   args.approve_mutating)
        elif args.cmd == "replay":
            result = replay_capsule(args.file, args.scope,
                                    args.approve_mutating)
        else:
            finding = json.loads(Path(args.finding).read_text())
            recipe = json.loads(Path(args.recipe).read_text())
            result = build_capsule(finding, recipe, args.scope,
                                   args.out, args.approve_mutating)
    except (ValueError, KeyError, OSError) as exc:
        print(json.dumps({"ok": False, "reason": str(exc)}))
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result.get("verified") else 1


if __name__ == "__main__":
    sys.exit(main())
