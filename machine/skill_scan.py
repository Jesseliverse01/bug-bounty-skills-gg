#!/usr/bin/env python3
"""Static SkillSpector scan of the curated skills, with baseline.

SkillSpector (NVIDIA/SkillSpector, Apache-2.0, pinned v2.14.0)
scans agent skills for malicious patterns before they are trusted.
Here it runs static only (--no-llm, no API key, no spend) over
skills/curated/, one skill at a time because the upstream baseline
does not support recursive multi-skill scans. Findings already
reviewed as false positives are suppressed through
machine/skillspector-baseline.yaml, scoped by rule id and skill,
each with its reason. Anything new surfaces and fails the run.

The scanner is an external tool, never vendored. It installs into
machine/.cache/skillspector-venv/ (gitignored) from the pinned
upstream tag on first use. Its dependency tree is heavy
(langgraph/langchain and friends), which is exactly why it stays
out of the repo and out of CI. Set SKILLSPECTOR_BIN to reuse an
existing install.

Usage:
  skill_scan.py              # scan skills/curated with baseline
  skill_scan.py --no-baseline  # raw findings, nothing suppressed
  skill_scan.py --path skills/curated/dupe-check

Exit 0 when no active (unbaselined) findings, 1 when active
findings exist, 2 on install/scan error. Raw reports land in
machine/.cache/skillspector/ and are never committed; a report can
quote skill text, and quoted text does not belong in git history
by accident.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
CACHE = HERE / ".cache"
VENV = CACHE / "skillspector-venv"
REPORTS = CACHE / "skillspector"
BASELINE = HERE / "skillspector-baseline.yaml"
PINNED = "git+https://github.com/NVIDIA/SkillSpector.git@v2.14.0"


def ensure_binary():
    env_bin = os.environ.get("SKILLSPECTOR_BIN")
    if env_bin:
        return env_bin
    binary = VENV / "bin" / "skillspector"
    if binary.is_file():
        return str(binary)
    print(f"installing SkillSpector v2.14.0 into {VENV} "
          "(one-time, heavy dependency tree)", file=sys.stderr)
    CACHE.mkdir(parents=True, exist_ok=True)
    subprocess.run([sys.executable, "-m", "venv", str(VENV)],
                   check=True)
    subprocess.run([str(VENV / "bin" / "pip"), "install", "-q",
                    PINNED], check=True)
    return str(binary)


def parse_baseline(path=BASELINE):
    """Parse the small rule subset this repo writes: id, path glob
    naming the skill, reason. No YAML dependency for three fields."""
    rules = []
    current = None
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        match = re.match(r'-\s+id:\s*"([^"]+)"', stripped)
        if match:
            current = {"id": match.group(1)}
            rules.append(current)
            continue
        match = re.match(r'(path|reason):\s*"([^"]+)"', stripped)
        if match and current is not None:
            current[match.group(1)] = match.group(2)
    return rules


def baseline_for(skill_name, rules, tmpdir):
    """Per-skill baseline file: upstream matches path against the
    file inside the skill, so the skill scoping happens here."""
    mine = [r for r in rules
            if skill_name in r.get("path", "")]
    if not mine:
        return None
    lines = ["version: 2", 'scanner_version: "2.14.0"', "rules:"]
    for rule in mine:
        lines.append(f'  - id: "{rule["id"]}"')
        lines.append('    path: "SKILL.md"')
        reason = rule.get("reason", "reviewed").replace('"', "'")
        lines.append(f'    reason: "{reason}"')
    path = Path(tmpdir) / f"baseline-{skill_name}.yaml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def scan_skill(binary, skill_dir, baseline_path, report_path):
    cmd = [binary, "scan", str(skill_dir), "--no-llm",
           "--format", "json", "--output", str(report_path)]
    if baseline_path:
        cmd += ["--baseline", str(baseline_path)]
    proc = subprocess.run(cmd, capture_output=True, text=True,
                          timeout=600)
    if proc.returncode != 0 or not report_path.is_file():
        raise RuntimeError(
            f"scan {skill_dir.name} failed "
            f"(exit {proc.returncode}): "
            f"{(proc.stderr or proc.stdout).strip()[:300]}")
    return json.loads(report_path.read_text(encoding="utf-8"))


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Static SkillSpector scan of curated skills.")
    parser.add_argument("--path", default=str(REPO / "skills"
                                              / "curated"),
                        help="skill dir, or a directory of skills")
    parser.add_argument("--no-baseline", action="store_true")
    args = parser.parse_args(argv)
    root = Path(args.path)
    if (root / "SKILL.md").is_file():
        skill_dirs = [root]
    else:
        skill_dirs = sorted(p for p in root.iterdir()
                            if (p / "SKILL.md").is_file())
    if not skill_dirs:
        print(f"error: no skills under {root}", file=sys.stderr)
        return 2
    try:
        binary = ensure_binary()
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"error: SkillSpector install failed: {exc}",
              file=sys.stderr)
        return 2
    rules = [] if args.no_baseline else parse_baseline()
    REPORTS.mkdir(parents=True, exist_ok=True)
    severity = Counter()
    suppressed = 0
    active_rows = []
    with tempfile.TemporaryDirectory(prefix="gg-skillscan-") as tmp:
        for skill_dir in skill_dirs:
            baseline_path = baseline_for(skill_dir.name, rules, tmp)
            report = REPORTS / f"{skill_dir.name}.json"
            try:
                data = scan_skill(binary, skill_dir, baseline_path,
                                  report)
            except (RuntimeError, ValueError,
                    subprocess.TimeoutExpired) as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            suppressed += data.get("suppressed_count", 0)
            for issue in data.get("issues", []):
                severity[issue.get("severity", "?")] += 1
                active_rows.append(
                    (skill_dir.name, issue.get("id"),
                     issue.get("severity"),
                     issue.get("category"),
                     (issue.get("location") or {}).get("start_line")))
    print(f"skills scanned: {len(skill_dirs)} (static, --no-llm)")
    print(f"suppressed by reviewed baseline: {suppressed}")
    total = sum(severity.values())
    print(f"active findings: {total} "
          + " ".join(f"{k}={severity[k]}" for k in
                     ("CRITICAL", "HIGH", "MEDIUM", "LOW")
                     if severity[k]))
    for row in active_rows:
        print(f"  ACTIVE {row[0]} {row[1]} {row[2]} {row[3]} "
              f"line {row[4]}")
    if total:
        print("review each active finding; baseline it with a "
              "reason in machine/skillspector-baseline.yaml only "
              "after reading the flagged line")
        return 1
    print("skill scan: PASS (no unreviewed findings)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
