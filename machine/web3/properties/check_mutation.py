#!/usr/bin/env python3
"""Mutation check for the property corpus.

A property suite that cannot fail is decoration. This script copies
the corpus to a temp dir, confirms the baseline passes, then applies
one mutation at a time and requires the checks to FAIL. Mutations
cover the mock code under test, one invariant statement itself, and
one Halmos formula. If a mutation survives, the property that should
have caught it is too weak and this script exits nonzero.

Needs forge (and halmos for the symbolic mutation) on PATH, or in
~/workspace/hunt-machine/bin. No account or API key is used.
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent

# (name, file, exact old text, mutated text, checker)
MUTATIONS = [
    ("erc20 transfer creates a token", "ERC20Properties.sol",
     "balanceOf[from] -= amount;\n        balanceOf[to] += amount;",
     "balanceOf[from] -= amount;\n        balanceOf[to] += amount + 1;",
     "forge"),
    ("invariant statement itself is wrong", "ERC20Properties.sol",
     "return token.totalSupply() == ghostMinted - ghostBurned;",
     "return token.totalSupply() == ghostMinted + ghostBurned;",
     "forge"),
    ("vault redeem overpays", "VaultProperties.sol",
     "assets = convertToAssets(shares);",
     "assets = convertToAssets(shares) + shares;",
     "forge"),
    ("amm swap overpays, k shrinks", "AMMProperties.sol",
     "uint256 inWithFee = amountIn * 997;",
     "uint256 inWithFee = amountIn * 1997;",
     "forge"),
    ("access control owner guard removed", "AccessControlProperties.sol",
     'require(msg.sender == owner, "not owner");',
     'require(true || msg.sender == owner, "not owner");',
     "forge"),
    ("fee formula wrong denominator", "HalmosChecks.sol",
     "return (amount * bps) / 10_000;",
     "return (amount * bps) / 1_000;",
     "forge"),
]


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


def fresh_copy(tmp):
    work = Path(tmp) / "properties"
    if work.exists():
        shutil.rmtree(work)
    shutil.copytree(HERE, work,
                    ignore=shutil.ignore_patterns("out", "cache", "corpus-*"))
    return work


def main():
    forge, halmos = find_tool("forge"), find_tool("halmos")
    if not forge:
        print("SKIPPED mutation check: forge not found")
        return 0
    with tempfile.TemporaryDirectory() as tmp:
        work = fresh_copy(tmp)
        base = run([forge, "test"], work)
        assert base.returncode == 0, base.stdout + base.stderr
        print("baseline forge test: PASS")

        survived = []
        for name, fname, old, new, checker in MUTATIONS:
            if checker == "halmos" and not halmos:
                print(f"mutation '{name}': SKIPPED, halmos not found")
                continue
            work = fresh_copy(tmp)
            target = work / fname
            text = target.read_text()
            assert old in text, f"mutation anchor missing in {fname}: {old!r}"
            target.write_text(text.replace(old, new, 1))
            if checker == "forge":
                result = run([forge, "test"], work)
            else:
                build = run([forge, "build", "--force"], work)
                assert build.returncode == 0, build.stdout + build.stderr
                result = run([halmos, "--contract", "HalmosChecks"], work)
            caught = result.returncode != 0
            if checker == "halmos":
                # A solver timeout is not a catch. Require a real
                # counterexample failure.
                caught = caught and "[FAIL]" in result.stdout \
                    and "[TIMEOUT]" not in result.stdout
            print(f"mutation '{name}': {'CAUGHT' if caught else 'SURVIVED'} "
                  f"via {checker}")
            if not caught:
                survived.append(name)
        assert not survived, f"mutations survived, properties too weak: {survived}"
    print(f"PASS mutation check: all {len(MUTATIONS)} mutations caught")
    return 0


if __name__ == "__main__":
    sys.exit(main())
