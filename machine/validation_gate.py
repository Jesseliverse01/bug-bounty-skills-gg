#!/usr/bin/env python3
"""Validation gate: a finding does not enter REPORT.md on a hunch.

Concept adapted from shinthink/blitzstrike (MIT): a scan hit is a
hypothesis, a live test with a negative control is the verdict, and
nothing is reported until validation confirms it. Implementation here
is original and offline: it checks the finding record, it does not
touch any target.

Usage:
  validation_gate.py check findings.json --scope scope.txt
  validation_gate.py check findings.json --scope scope.txt --json
  validation_gate.py self-test

findings.json: {"findings": [finding, ...]} or a bare list.
Each finding needs:
  title              non-empty
  target             URL/host, must pass scopeguard against --scope
  reproduction       list of concrete steps (at least 2), or a string
                     with at least 2 lines
  negative_control   what was tried that stayed inert / did not fire
  evidence           list of existing local file paths (at least 1);
                     session/cookie files are refused as evidence
  dupe_checked       true, with dupe_note saying where it was checked
  impact             demonstrated impact, not just observation
Optional: severity (defaults to "defer to triage"; a claimed
severity needs severity_basis), cwe, validation_label.

Validation labels are two tiers, and the tier is earned, not
claimed (pattern adapted from Monesgoda/AgntX-Hunter, MIT):
  poc_verified    the PoC ran once with a negative control and
                  evidence on disk. This is the default tier.
  replay_stable   the PoC replayed at least twice with identical
                  evidence hashes. Needs a replay record:
                  {"replay": {"count": 2, "evidence_sha256": "..."}}
                  where the hash matches an evidence file. A
                  finding that only fired once does not get to
                  call itself stable.

Kill-list (standalone, always rejected here): missing security
headers, self-XSS, open redirect alone, SSRF DNS callback only,
GraphQL introspection alone, version banner alone. A chained finding
can pass by setting chained_impact to the demonstrated next step.

Exit: 0 all findings pass, 1 at least one blocked, 2 bad input.
"""
import hashlib
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scopeguard import Scope, ScopeError  # noqa: E402

KILL_LIST = [
    ("missing security header", ("missing header", "missing security header",
                                 "no csp", "no hsts", "x-frame-options")),
    ("self-xss", ("self-xss", "self xss")),
    ("open redirect alone", ("open redirect",)),
    ("ssrf dns-only", ("ssrf dns", "dns callback only", "dns-only ssrf")),
    ("graphql introspection alone", ("graphql introspection",)),
    ("version banner alone", ("version disclosure", "banner disclosure",
                              "outdated version banner")),
]

REQUIRED_TEXT = ("title", "target", "negative_control", "impact")
VALIDATION_LABELS = ("poc_verified", "replay_stable")


def _steps(value):
    if isinstance(value, list):
        return [str(s).strip() for s in value if str(s).strip()]
    if isinstance(value, str):
        return [s.strip() for s in value.splitlines() if s.strip()]
    return []


def check_finding(finding, scope, base_dir):
    """Return list of blocking reasons; empty list means pass."""
    reasons = []
    if not isinstance(finding, dict):
        return ["finding is not an object"]
    for field in REQUIRED_TEXT:
        if not str(finding.get(field, "")).strip():
            reasons.append(f"missing {field}")
    target = str(finding.get("target", "")).strip()
    if target:
        decision = scope.check(target)
        if not decision.allowed:
            reasons.append(f"target out of scope: {decision.reason}")
    steps = _steps(finding.get("reproduction"))
    if len(steps) < 2:
        reasons.append("reproduction needs at least 2 concrete steps")
    evidence = finding.get("evidence") or []
    if not isinstance(evidence, list) or not evidence:
        reasons.append("evidence needs at least 1 local file path")
    else:
        for item in evidence:
            name = str(item)
            lowered = Path(name).name.lower()
            if "session" in lowered or "cookie" in lowered:
                reasons.append(f"evidence refused (session/cookie file): {name}")
                continue
            path = Path(name)
            if not path.is_absolute():
                path = base_dir / path
            if not path.is_file():
                reasons.append(f"evidence file not found: {name}")
            elif path.stat().st_size == 0:
                reasons.append(f"evidence file is empty: {name}")
    if finding.get("dupe_checked") is not True:
        reasons.append("dupe_checked must be true before reporting")
    elif not str(finding.get("dupe_note", "")).strip():
        reasons.append("dupe_note must say where the dupe check ran")
    severity = str(finding.get("severity", "")).strip().lower()
    if severity and severity != "defer to triage" \
            and not str(finding.get("severity_basis", "")).strip():
        reasons.append("claimed severity needs severity_basis "
                       "(or leave severity as defer to triage)")
    label = str(finding.get("validation_label",
                            "poc_verified")).strip().lower()
    if label not in VALIDATION_LABELS:
        reasons.append(f"validation_label {label!r} is not one of "
                       f"{VALIDATION_LABELS}")
    elif label == "replay_stable":
        replay = finding.get("replay") or {}
        count = replay.get("count") if isinstance(replay, dict) else None
        claimed = str(replay.get("evidence_sha256", "")).lower() \
            if isinstance(replay, dict) else ""
        if not isinstance(count, int) or count < 2:
            reasons.append("replay_stable needs replay.count >= 2 "
                           "(one run is poc_verified, not stable)")
        evidence_hashes = set()
        for item in evidence if isinstance(evidence, list) else []:
            path = Path(str(item))
            if not path.is_absolute():
                path = base_dir / path
            if path.is_file():
                evidence_hashes.add(hashlib.sha256(
                    path.read_bytes()).hexdigest())
        if not claimed or claimed not in evidence_hashes:
            reasons.append("replay_stable needs replay.evidence_sha256 "
                           "matching an evidence file on disk")
    text = " ".join(str(finding.get(k, "")) for k in
                    ("title", "impact", "class", "type")).lower()
    chained = str(finding.get("chained_impact", "")).strip()
    for label, needles in KILL_LIST:
        if any(n in text for n in needles) and not chained:
            reasons.append(f"kill-list standalone: {label} "
                           "(set chained_impact if it chains to real impact)")
            break
    return reasons


def check_findings(findings, scope, base_dir):
    results = []
    for finding in findings:
        reasons = check_finding(finding, scope, base_dir)
        results.append({
            "title": str(finding.get("title", "<untitled>"))
                     if isinstance(finding, dict) else "<invalid>",
            "pass": not reasons,
            "validation_label": str(
                finding.get("validation_label", "poc_verified")
                ).strip().lower() if isinstance(finding, dict)
            else "poc_verified",
            "reasons": reasons,
        })
    return results


def load_findings(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    findings = data.get("findings") if isinstance(data, dict) else data
    if not isinstance(findings, list):
        raise ValueError("findings must be a list")
    return findings


def cmd_check(argv):
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    findings_path = Path(argv[1])
    scope_path = None
    as_json = "--json" in argv
    if "--scope" in argv:
        idx = argv.index("--scope")
        if idx + 1 < len(argv):
            scope_path = argv[idx + 1]
    if not scope_path:
        print("error: --scope scope.txt is required (no scope, no report)",
              file=sys.stderr)
        return 2
    try:
        scope = Scope.from_file(scope_path)
        findings = load_findings(findings_path)
    except (OSError, ValueError, ScopeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    results = check_findings(findings, scope, findings_path.resolve().parent)
    passed = sum(1 for r in results if r["pass"])
    if as_json:
        print(json.dumps({"passed": passed, "blocked": len(results) - passed,
                          "results": results}, indent=2))
    else:
        for r in results:
            if r["pass"]:
                print(f"[PASS] {r['title']}")
            else:
                print(f"[BLOCKED] {r['title']}")
                for reason in r["reasons"]:
                    print(f"  - {reason}")
        print(f"gate: {passed}/{len(results)} pass")
    return 0 if passed == len(results) else 1


def cmd_self_test():
    with tempfile.TemporaryDirectory(prefix="gg-gate-") as tmp:
        work = Path(tmp)
        (work / "evidence.txt").write_text(
            "attacker account read victim invoice 1002 (dummy lab)\n",
            encoding="utf-8")
        scope = Scope.from_text("*.example.test\n!admin.example.test\n")
        good = {
            "title": "Cross-account invoice read (dummy lab)",
            "target": "https://api.example.test/invoices/1002",
            "reproduction": ["login as attacker", "GET /invoices/1002"],
            "negative_control": "own invoice list only shows attacker rows; "
                                "logged-out request returns 401",
            "evidence": ["evidence.txt"],
            "dupe_checked": True,
            "dupe_note": "dupe-index + disclosed reports searched, no match",
            "impact": "victim invoice body returned to attacker account",
        }
        cases = [
            ("complete finding passes", good, True),
            ("no evidence blocked", {**good, "evidence": []}, False),
            ("missing evidence file blocked",
             {**good, "evidence": ["nope.txt"]}, False),
            ("session file as evidence blocked",
             {**good, "evidence": ["session.json"]}, False),
            ("out of scope blocked",
             {**good, "target": "https://evil.test/invoices/1"}, False),
            ("excluded subdomain blocked",
             {**good, "target": "https://admin.example.test/x"}, False),
            ("no negative control blocked",
             {**good, "negative_control": ""}, False),
            ("one-step reproduction blocked",
             {**good, "reproduction": ["just try it"]}, False),
            ("dupe not checked blocked",
             {**good, "dupe_checked": False}, False),
            ("kill-list standalone blocked",
             {**good, "title": "Missing security header on api"}, False),
            ("kill-list chained passes",
             {**good, "title": "Open redirect chained to OAuth code theft",
              "chained_impact": "redirect_uri chain steals auth code"}, True),
            ("severity without basis blocked",
             {**good, "severity": "critical"}, False),
        ]
        import hashlib as _hashlib
        evidence_hash = _hashlib.sha256(
            (work / "evidence.txt").read_bytes()).hexdigest()
        cases += [
            ("poc_verified label passes",
             {**good, "validation_label": "poc_verified"}, True),
            ("unknown label blocked",
             {**good, "validation_label": "confirmed"}, False),
            ("replay_stable without replay record blocked",
             {**good, "validation_label": "replay_stable"}, False),
            ("replay_stable with one run blocked",
             {**good, "validation_label": "replay_stable",
              "replay": {"count": 1,
                         "evidence_sha256": evidence_hash}}, False),
            ("replay_stable with wrong hash blocked",
             {**good, "validation_label": "replay_stable",
              "replay": {"count": 3,
                         "evidence_sha256": "0" * 64}}, False),
            ("replay_stable earned passes",
             {**good, "validation_label": "replay_stable",
              "replay": {"count": 2,
                         "evidence_sha256": evidence_hash}}, True),
        ]
        failures = 0
        for label, finding, want_pass in cases:
            reasons = check_finding(finding, scope, work)
            ok = (not reasons) == want_pass
            print(f"[{'PASS' if ok else 'FAIL'}] {label}"
                  + ("" if ok else f" -- reasons={reasons}"))
            failures += 0 if ok else 1
        print(f"self-test: {len(cases) - failures}/{len(cases)} PASS")
        return 0 if failures == 0 else 1


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    if argv[1] == "check":
        return cmd_check(argv[1:])
    if argv[1] == "self-test":
        return cmd_self_test()
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
