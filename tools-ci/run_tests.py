#!/usr/bin/env python3
"""One command for the whole local test suite.

python tools-ci/run_tests.py            machine tests + release-qa
python tools-ci/run_tests.py --coverage same, under coverage, prints report
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SUITES = [
    ["-m", "unittest", "discover", "-s", "machine/tests"],
    ["-m", "unittest", "discover", "-s", "release-qa"],
]


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    coverage = "--coverage" in argv
    failed = 0
    for suite in SUITES:
        cmd = [sys.executable]
        if coverage:
            cmd += ["-m", "coverage", "run", "--append"]
        cmd += suite
        print("+", " ".join(cmd), flush=True)
        failed += subprocess.run(cmd, cwd=ROOT).returncode != 0
    if coverage:
        subprocess.run([sys.executable, "-m", "coverage", "report"], cwd=ROOT)
    print("FAIL" if failed else "ALL SUITES PASS")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
