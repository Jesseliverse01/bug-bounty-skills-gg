#!/usr/bin/env python3
"""One command for the whole local test suite.

python tools-ci/run_tests.py            machine tests + release-qa
python tools-ci/run_tests.py --coverage same, under coverage, gated report

The coverage report is part of the gate: if the report itself fails or
total coverage drops below the fail_under floor in pyproject.toml
(override with --coverage-fail-under N), this exits nonzero.
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SUITES = [
    ["-m", "unittest", "discover", "-s", "machine/tests"],
    ["-m", "unittest", "discover", "-s", "release-qa"],
    # Blind benchmark regression gate: pack integrity plus the
    # shipped baseline must not drop under its recorded numbers.
    ["eval/blind_regression.py", "check"],
    # Agent quality benchmark regression gate: disclosed pack
    # integrity, strong above weak, regression lock blocks.
    ["eval/quality_regression.py", "check"],
    ["labs/value-wave/run_lab.py"],
    ["labs/privy-wallet/run_lab.py"],
    ["labs/agent-guard/run_lab.py"],
    ["labs/tool-execution/run_lab.py"],
    ["labs/proof-harness/run_lab.py"],
    ["labs/autonomous-graph/run_lab.py"],
    ["labs/orchestrator/run_lab.py"],
    ["labs/drain-web3/run_lab.py"],
    ["labs/workflow-web2/run_lab.py"],
    ["labs/recon-delta/run_lab.py"],
    ["labs/artex073/run_lab.py"],
    ["labs/bundle-runner/run_lab.py"],
    ["labs/web2-checks/run_lab.py"],
    ["labs/skill-governance/run_lab.py"],
    ["labs/chain-aggregation/run_lab.py"],
    ["labs/loop-readiness/run_lab.py"],
    ["labs/forge-runner/run_lab.py"],
    ["labs/recorded-seams/run_lab.py"],
]


def _run(cmd):
    print("+", " ".join(cmd), flush=True)
    return subprocess.run(cmd, cwd=ROOT).returncode


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    coverage = "--coverage" in argv
    fail_under = None
    if "--coverage-fail-under" in argv:
        idx = argv.index("--coverage-fail-under")
        try:
            fail_under = float(argv[idx + 1])
        except (IndexError, ValueError):
            print("--coverage-fail-under needs a number", file=sys.stderr)
            return 2
    failed = 0
    if coverage:
        failed += _run([sys.executable, "-m", "coverage", "erase"]) != 0
    for suite in SUITES:
        cmd = [sys.executable]
        if coverage:
            cmd += ["-m", "coverage", "run", "--append"]
        cmd += suite
        failed += _run(cmd) != 0
    if coverage:
        report = [sys.executable, "-m", "coverage", "report"]
        if fail_under is not None:
            report += [f"--fail-under={fail_under}"]
        if _run(report) != 0:
            print("coverage gate FAILED (report error or below floor)")
            failed += 1
    print("FAIL" if failed else "ALL SUITES PASS")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
