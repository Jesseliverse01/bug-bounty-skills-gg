#!/usr/bin/env python3
"""Reproducible-build proof: build the wheel twice under a fixed
SOURCE_DATE_EPOCH and compare SHA-256. Exit 1 when hashes differ.
"""

import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EPOCH = "1700000000"


def build_once(outdir):
    env = {**os.environ, "SOURCE_DATE_EPOCH": EPOCH, "PYTHONHASHSEED": "0", "ZERO_AR_DATE": "1"}
    cmd = [sys.executable, "-m", "build", "--wheel", "--outdir", str(outdir)]
    result = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stdout[-2000:], result.stderr[-2000:], file=sys.stderr)
        raise SystemExit("build failed; is `build` installed? pip install build")
    wheel = next(Path(outdir).glob("*.whl"))
    return wheel.name, hashlib.sha256(wheel.read_bytes()).hexdigest()


def main():
    with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
        name_a, hash_a = build_once(Path(a))
        name_b, hash_b = build_once(Path(b))
    print(f"build 1 {name_a} sha256 {hash_a}")
    print(f"build 2 {name_b} sha256 {hash_b}")
    ok = name_a == name_b and hash_a == hash_b
    print("reproducible:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
