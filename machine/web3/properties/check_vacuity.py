#!/usr/bin/env python3
"""Vacuity check for the property corpus.

Two directions, both required:
1. Halmos proves every check in HalmosChecks.
2. Halmos FAILS every twin in VacuityChecks, where the same
   assumptions are followed by assert(false). A counterexample there
   means the assumptions are satisfiable, so the real proof is not
   vacuous. If a twin passes, the matching check proves nothing.

Works in a temp copy so build artifacts never land in the repo.
Needs forge and halmos on PATH, or in ~/workspace/hunt-machine/bin.
No account or API key is used.
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_tool(name):
    found = shutil.which(name)
    if found:
        return found
    candidate = Path.home() / "workspace" / "hunt-machine" / "bin" / name
    return str(candidate) if candidate.exists() else None


def run(cmd, cwd):
    env = dict(os.environ)
    env["PATH"] = str(Path.home() / "workspace" / "hunt-machine" / "bin") \
        + os.pathsep + env.get("PATH", "")
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True,
                          text=True, timeout=600)


def main():
    forge, halmos = find_tool("forge"), find_tool("halmos")
    if not forge or not halmos:
        print(f"SKIPPED vacuity check: forge={forge} halmos={halmos} "
              "(install Foundry and Halmos to run this)")
        return 0
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "properties"
        shutil.copytree(HERE, work,
                        ignore=shutil.ignore_patterns("out", "cache", "corpus-*"))
        build = run([forge, "build", "--force"], work)
        assert build.returncode == 0, build.stdout + build.stderr

        real = run([halmos, "--contract", "HalmosChecks"], work)
        print(real.stdout[-2000:])
        assert real.returncode == 0, "HalmosChecks did not prove"
        print("halmos HalmosChecks: PASS (all checks proven)")

        twins = run([halmos, "--contract", "VacuityChecks"], work)
        print(twins.stdout[-3000:])
        # Every twin must fail with a counterexample. Halmos exits
        # nonzero and prints FAIL per function.
        assert twins.returncode != 0, \
            "vacuity twins passed: assumptions may be unsatisfiable"
        for name in ("fee_split", "percent_split", "allowance_spend", "clamp_bounds"):
            assert name in twins.stdout, f"twin missing from output: {name}"
        fails = twins.stdout.count("[FAIL]")
        assert fails >= 4, f"expected 4 vacuity counterexamples, saw {fails}"
        print(f"halmos VacuityChecks: {fails} counterexamples found, "
              "assumptions are satisfiable, proofs are not vacuous")
    print("PASS vacuity check")
    return 0


if __name__ == "__main__":
    sys.exit(main())
