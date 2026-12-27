#!/usr/bin/env python3
"""Dependency audit: pip-audit over the pinned dev requirements when
available, plus a pin check that requirements-dev.txt, constraints.txt,
and pyproject dev extras agree. Runtime itself has zero dependencies.
"""

import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PIN = re.compile(r"^([A-Za-z0-9_.-]+)==([0-9][^\s;]*)$", re.M)


def pins(path):
    return dict(PIN.findall(path.read_text()))


def main():
    problems = []
    dev = pins(ROOT / "requirements-dev.txt")
    constraints = pins(ROOT / "constraints.txt")
    for name, version in dev.items():
        if constraints.get(name) != version:
            problems.append(f"{name}: dev {version} != constraints {constraints.get(name)}")
    pyproject = (ROOT / "pyproject.toml").read_text()
    for name, version in dev.items():
        if f'"{name}=={version}"' not in pyproject:
            problems.append(f"{name}=={version} missing from pyproject dev extras")
    for problem in problems:
        print(problem)
    audit = shutil.which("pip-audit") or (
        str(Path(sys.executable).with_name("pip-audit"))
        if Path(sys.executable).with_name("pip-audit").exists()
        else None
    )
    if audit:
        result = subprocess.run(
            [audit, "-r", str(ROOT / "requirements-dev.txt")], capture_output=True, text=True
        )
        print((result.stdout or result.stderr).strip()[-2000:])
        if result.returncode != 0:
            problems.append("pip-audit reported vulnerabilities")
    else:
        print(
            "pip-audit not installed; pin check only "
            "(pip install pip-audit for the vulnerability scan)"
        )
    print("dependency audit:", "FAIL" if problems else "PASS")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
