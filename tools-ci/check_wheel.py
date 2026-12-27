#!/usr/bin/env python3
"""Build wheel + sdist and verify their contents.

Checks the console entry point, machine package modules, package data,
and that no cache, skill tree, or secret-looking file rides along.
"""

import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FORBIDDEN = (".cache/", "skills/", "__pycache__", ".env", "id_rsa")
REQUIRED_WHEEL = (
    "machine/vulnexgg_cli.py",
    "machine/autonomous.py",
    "machine/observability.py",
    "machine/daemon.py",
)


def build(outdir):
    cmd = [sys.executable, "-m", "build", "--wheel", "--sdist", "--outdir", str(outdir)]
    result = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stdout[-2000:], result.stderr[-2000:], file=sys.stderr)
        raise SystemExit("build failed; is `build` installed? pip install build")
    return sorted(Path(outdir).iterdir())


def check(artifacts):
    problems = []
    for artifact in artifacts:
        if artifact.suffix == ".whl":
            names = zipfile.ZipFile(artifact).namelist()
            entry = [n for n in names if n.endswith("entry_points.txt")]
            if not entry:
                problems.append(f"{artifact.name}: no entry_points.txt")
            else:
                text = zipfile.ZipFile(artifact).read(entry[0]).decode()
                if "vulnexgg" not in text:
                    problems.append(f"{artifact.name}: vulnexgg script missing")
            for required in REQUIRED_WHEEL:
                if required not in names:
                    problems.append(f"{artifact.name}: missing {required}")
        else:
            names = tarfile.open(artifact).getnames()
            if not any(n.endswith("pyproject.toml") for n in names):
                problems.append(f"{artifact.name}: pyproject.toml missing")
            if not any(n.endswith("CHANGELOG.md") for n in names):
                problems.append(f"{artifact.name}: CHANGELOG.md missing")
        for name in names:
            if any(bad in name for bad in FORBIDDEN):
                problems.append(f"{artifact.name}: forbidden content {name}")
        print(f"{artifact.name}: {len(names)} files")
    return problems


def main():
    with tempfile.TemporaryDirectory() as tmp:
        problems = check(build(Path(tmp)))
    for problem in problems:
        print(problem)
    print("wheel/sdist contents:", "FAIL" if problems else "PASS")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
