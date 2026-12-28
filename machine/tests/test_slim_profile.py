#!/usr/bin/env python3
"""Local tests for the slim/full install profiles. No network.

Run:  python3 machine/tests/test_slim_profile.py
Covers the contract in slim_profile_check.py (slim subset of
full, opt-ins out of slim, size estimates) and install.sh itself
through --dry-run, which must resolve a profile and install
nothing. Exit 0 = all checks passed, 1 = a check failed.
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

MACHINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(MACHINE))

import slim_profile_check as spc  # noqa: E402

FAILURES = []


def check(label, condition, detail=""):
    status = "PASS" if condition else "FAIL"
    print(f"[{status}] {label}"
          + (f" -- {detail}" if detail and not condition else ""))
    if not condition:
        FAILURES.append(label)


def dry_run(*args, **env):
    """install.sh --dry-run in a scratch HUNT_MACHINE_HOME."""
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp) / "hunt-machine"
        full_env = {k: v for k, v in os.environ.items()
                    if not k.startswith(("INSTALL_", "SKIP_", "GO_"))}
        full_env.update(env, HUNT_MACHINE_HOME=str(home))
        r = subprocess.run(
            ["bash", str(MACHINE / "install.sh"), *args, "--dry-run"],
            capture_output=True, text=True, env=full_env)
        return r, home.exists()


def field(out, name):
    for line in out.splitlines():
        if line.startswith(name + "="):
            return line.split("=", 1)[1]
    return None


def main():
    # Contract invariants, straight from the module.
    check("contract invariants hold", spc.check_invariants() == [],
          str(spc.check_invariants()))
    check("install.sh matches the contract",
          spc.check_install_sh() == [], str(spc.check_install_sh()))
    slim, full = set(spc.tools("slim")), set(spc.tools("full"))
    check("slim tools are a strict subset of full", slim < full)
    check("heavy tools stay out of slim",
          not slim & {"nuclei", "halmos", "kr", "heimdall",
                      "echidna", "medusa", "slither", "blitzstrike",
                      "clairvoyance", "graphql-cop"})
    check("recon core stays in slim",
          {"subfinder", "httpx", "katana", "ffuf", "sqlmap",
           "dalfox", "interactsh-client"} <= slim)
    s = spc.estimate_mb("slim")
    f = spc.estimate_mb("full")
    check("slim estimate below full, installed and peak",
          s[1] < f[0] and s[3] < f[3], f"slim={s} full={f}")
    check("opt-in adds to the full estimate",
          spc.estimate_mb("full", ["mythril"])[0]
          == f[0] + spc.OPT_INS["mythril"]["est_mb"])
    try:
        spc.estimate_mb("slim", ["wake"])
        check("opt-in on slim is refused", False)
    except ValueError:
        check("opt-in on slim is refused", True)
    # Drift detection actually bites.
    drifted = (MACHINE / "install.sh").read_text().replace(
        'SLIM_SKIP_SECTIONS="templates,', 'SLIM_SKIP_SECTIONS="')
    check("drift in install.sh is caught",
          spc.check_install_sh(drifted) != [])

    # install.sh resolution through --dry-run.
    r, created = dry_run()
    check("default profile is slim",
          r.returncode == 0 and field(r.stdout, "profile") == "slim",
          r.stdout + r.stderr)
    check("dry-run installs nothing", not created)
    check("dry-run slim tools match contract",
          field(r.stdout, "tools") == ",".join(spc.tools("slim")))
    check("dry-run prints the PATH note",
          "PATH note" in r.stdout and "export PATH=" in r.stdout)

    r, _ = dry_run("--profile", "full")
    check("--profile full resolves full with all 27 tools",
          field(r.stdout, "profile") == "full"
          and field(r.stdout, "tools") == ",".join(spc.tools("full")))
    r, _ = dry_run("--profile=full")
    check("--profile=full form works",
          field(r.stdout, "profile") == "full")
    r, _ = dry_run(INSTALL_PROFILE="full")
    check("INSTALL_PROFILE=full works",
          field(r.stdout, "profile") == "full")
    r, _ = dry_run("--profile", "slim", INSTALL_PROFILE="full")
    check("flag beats INSTALL_PROFILE",
          field(r.stdout, "profile") == "slim")
    r, _ = dry_run(INSTALL_SLIM="1")
    check("legacy INSTALL_SLIM=1 means slim",
          field(r.stdout, "profile") == "slim")
    r, _ = dry_run(INSTALL_SLIM="0")
    check("legacy INSTALL_SLIM=0 means full",
          field(r.stdout, "profile") == "full")
    r, _ = dry_run("--profile", "full", INSTALL_SLIM="1")
    check("flag beats legacy INSTALL_SLIM, with a note",
          field(r.stdout, "profile") == "full"
          and "wins over INSTALL_SLIM" in r.stdout)

    r, created = dry_run("--profile", "bogus")
    check("unknown profile exits 2 and installs nothing",
          r.returncode == 2 and not created, r.stdout + r.stderr)
    r, _ = dry_run("--nonsense")
    check("unknown argument exits 2", r.returncode == 2)

    r, _ = dry_run(INSTALL_MYTHRIL="1", INSTALL_TOOLCHAINS="1")
    check("heavy opt-ins are noted and skipped on slim",
          "INSTALL_MYTHRIL=1 ignored on slim" in r.stdout
          and "INSTALL_TOOLCHAINS=1 ignored on slim" in r.stdout
          and "mythril" in (field(r.stdout, "skip_sections") or ""))

    r = subprocess.run(
        [sys.executable, str(MACHINE / "slim_profile_check.py")],
        capture_output=True, text=True)
    check("slim_profile_check.py exits 0", r.returncode == 0,
          r.stdout + r.stderr)

    print(f"\n{len(FAILURES)} failure(s)")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
