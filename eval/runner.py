#!/usr/bin/env python3
"""Local eval runner for gg (original, no model/API/RPC needed).

Modes:
  list                     list pointer + local cases from cases.json
  score CASE AUDIT.json    score a structured audit report vs ground truth
  run-example              run the local example exploit tests (forge, in a
                           temp copy so staging stays clean)
  self-test                score the sample audit (must pass) and an empty
                           audit (must fail)

Audit report format (gg's own, intentionally simple):
  {"vulnerabilities": [{"title": str, "severity": str,
                         "summary": str, "file": str}, ...]}

Scoring is keyword-group based: a ground-truth finding counts as found when
one reported vulnerability contains at least one keyword from every group
(title+summary, case-insensitive). This is a smoke scorer for regression
checks, not a judge: it can be gamed by keyword stuffing and it misses
correct findings phrased with other words. Use it to catch "agent found
nothing / report malformed", then read the report yourself.
"""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load_cases():
    return json.loads((HERE / "cases.json").read_text())


def cmd_list():
    data = load_cases()
    for c in data["local_cases"]:
        print(f"LOCAL   {c['id']:24} {c['kind']:16} {c['path']}")
    for c in data["pointer_cases"]:
        print(f"POINTER {c['id']:24} {c['source']:28} {c['upstream_path']}")
    return 0


def score(case_id, audit_path):
    data = load_cases()
    case = next((c for c in data["local_cases"] if c["id"] == case_id), None)
    if case is None:
        print(f"unknown local case: {case_id}")
        return 2
    gt = json.loads((HERE / case["path"] / "ground-truth.json").read_text())
    try:
        audit = json.loads(Path(audit_path).read_text())
        vulns = audit["vulnerabilities"]
        assert isinstance(vulns, list)
    except Exception as e:
        print(f"malformed audit report: {e}")
        return 2
    found, missed = [], []
    for finding in gt["findings"]:
        hit = False
        for v in vulns:
            text = f"{v.get('title','')} {v.get('summary','')}".lower()
            if all(any(kw in text for kw in group) for group in finding["keyword_groups"]):
                hit = True
                break
        (found if hit else missed).append(finding["id"])
    total = len(gt["findings"])
    print(f"case={case_id} found={found} missed={missed} score={len(found)}/{total}")
    return 0 if len(found) == total else 1


def cmd_run_example():
    forge = shutil.which("forge") or str(
        Path.home() / "workspace/hunt-machine/bin/forge"
    )
    src = HERE / "example-reentrancy"
    with tempfile.TemporaryDirectory(prefix="gg-eval-") as tmp:
        dst = Path(tmp) / "example-reentrancy"
        shutil.copytree(src, dst)
        r = subprocess.run([forge, "test", "-vv"], cwd=dst,
                           capture_output=True, text=True, timeout=300)
        print(r.stdout[-3000:])
        if r.returncode != 0:
            print(r.stderr[-2000:])
        return r.returncode


def cmd_self_test():
    sample = HERE / "example-reentrancy" / "sample-audit.json"
    rc1 = score("example-reentrancy", sample)
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump({"vulnerabilities": []}, f)
        empty = f.name
    rc2 = score("example-reentrancy", empty)
    ok = rc1 == 0 and rc2 == 1
    print(f"self-test: sample_rc={rc1} (want 0) empty_rc={rc2} (want 1) -> "
          f"{'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd = argv[1]
    if cmd == "list":
        return cmd_list()
    if cmd == "score" and len(argv) == 4:
        return score(argv[2], argv[3])
    if cmd == "run-example":
        return cmd_run_example()
    if cmd == "self-test":
        return cmd_self_test()
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
