#!/usr/bin/env python3
"""Profile contract for machine/install.sh: slim (default) vs full.

One place that says which tools each profile installs, which
sections slim skips, and roughly how much disk each profile needs.
install.sh carries the same lists in shell variables; `--check`
(the default) parses install.sh and fails if the two drift apart,
if slim stops being a strict subset of full, if a heavy opt-in
leaks into slim, or if the size estimates stop making sense.

Size basis, stated plainly because estimates rot: binary sizes
measured on the installed hunt-machine 2026-12-28 (nuclei 191 MB,
katana 98 MB, httpx 71 MB, subfinder 41 MB, interactsh-client
38 MB, dalfox 37 MB, shuffledns 35 MB, gitleaks 22 MB, kr 15 MB,
heimdall 14 MB, ffuf 14 MB, gau 13 MB, waybackurls 9 MB,
gotator 3 MB, anew 3 MB, massdns under 1 MB) and the fresh-install
proof in machine/FRESH-INSTALL.md (full: 636 MB of binaries,
88 MB of nuclei templates, 7.5 GB hunt-machine before cache
cleanup, most of it Go module and build cache). Venv and npm
sizes are ranges, not measurements. Treat every number here as
an order-of-magnitude budget, not a promise.

Usage:
    python3 machine/slim_profile_check.py            # verify contract
    python3 machine/slim_profile_check.py --profile slim
    python3 machine/slim_profile_check.py --json
Exit 0 = contract holds, 1 = drift or a broken invariant.
No network, no installs, reads install.sh only.
"""

import argparse
import json
import re
import sys
from pathlib import Path

INSTALL_SH = Path(__file__).resolve().parent / "install.sh"

# Heavy opt-ins. Never in slim, and not in full either until the
# matching INSTALL_* variable is set on purpose. Sizes from the
# install.sh header where measured there.
OPT_INS = {
    "hevm": {"env": "INSTALL_HEVM", "est_mb": 60},
    "multiformal": {"env": "INSTALL_MULTI_FORMAL", "est_mb": 400},
    "wake": {"env": "INSTALL_WAKE", "est_mb": 238},
    "scribble": {"env": "INSTALL_SCRIBBLE", "est_mb": 92},
    "mythril": {"env": "INSTALL_MYTHRIL", "est_mb": 624},
    "toolchains": {"env": "INSTALL_TOOLCHAINS", "est_mb": 4000},
}

# Sections are the SKIP_SECTIONS names install.sh already knows.
# Slim skips whole sections here, plus two single tools inside
# sections it keeps: halmos (python) and kr (releases).
SLIM_SKIP_SECTIONS = [
    "templates", "heimdall", "graphql", "formal", "blitzstrike",
] + sorted(OPT_INS)

PROFILES = {
    "slim": {
        "summary": "Recon and web core. Default. No web3/formal, "
                   "no GraphQL lane, no blitzstrike, no nuclei.",
        "go_tools": [
            "subfinder", "httpx", "shuffledns", "katana", "ffuf",
            "gotator", "gau", "anew", "waybackurls", "dalfox",
            "interactsh-client",
        ],
        "python_tools": ["dnsgen", "sqlmap", "arjun"],
        "other_tools": ["massdns", "gitleaks"],
        "skip_sections": SLIM_SKIP_SECTIONS,
        "skipped_single_tools": ["nuclei", "halmos", "kr", "heimdall",
                                 "clairvoyance", "graphql-cop",
                                 "echidna", "medusa", "crytic-compile",
                                 "slither", "blitzstrike"],
        # Installed after cache cleanup / peak while building.
        "est_installed_mb": (450, 700),
        "est_peak_mb": (2500, 5000),
        "min_free_gb": 4,
    },
    "full": {
        "summary": "The pre-profile default install. Everything "
                   "slim has, plus nuclei and templates, halmos, "
                   "kr, heimdall, the GraphQL lane, formal "
                   "fuzzers, slither, and blitzstrike. Heavy "
                   "opt-ins still need their INSTALL_* variable.",
        "go_tools": [
            "subfinder", "httpx", "nuclei", "shuffledns", "katana",
            "ffuf", "gotator", "gau", "anew", "waybackurls",
            "dalfox", "interactsh-client",
        ],
        "python_tools": ["dnsgen", "sqlmap", "arjun", "halmos"],
        "other_tools": ["massdns", "heimdall", "kr", "gitleaks",
                        "clairvoyance", "graphql-cop", "echidna",
                        "medusa", "crytic-compile", "slither",
                        "blitzstrike"],
        "skip_sections": [],
        "skipped_single_tools": [],
        "est_installed_mb": (1100, 1600),
        "est_peak_mb": (6000, 8500),
        "min_free_gb": 8,
    },
}


def tools(profile):
    p = PROFILES[profile]
    return p["go_tools"] + p["python_tools"] + p["other_tools"]


def estimate_mb(profile, opt_ins=()):
    """(installed_low, installed_high, peak_low, peak_high) in MB.

    Opt-ins only count on full; asking for one on slim is a
    contract error, mirroring install.sh where slim wins and the
    opt-in is skipped with a printed note.
    """
    if profile not in PROFILES:
        raise ValueError(f"unknown profile: {profile}")
    unknown = [o for o in opt_ins if o not in OPT_INS]
    if unknown:
        raise ValueError(f"unknown opt-in(s): {', '.join(unknown)}")
    if opt_ins and profile == "slim":
        raise ValueError("slim takes no opt-ins; use --profile full")
    p = PROFILES[profile]
    extra = sum(OPT_INS[o]["est_mb"] for o in opt_ins)
    return (p["est_installed_mb"][0] + extra,
            p["est_installed_mb"][1] + extra,
            p["est_peak_mb"][0] + extra,
            p["est_peak_mb"][1] + extra)


def _shell_list(text, var):
    """Package/tool names from a VAR="a\\nb" block in install.sh."""
    m = re.search(rf'^{var}="([^"]*)"', text, re.M)
    if not m:
        return None
    return [line.strip() for line in m.group(1).splitlines()
            if line.strip()]


def _go_tool_names(packages):
    names = []
    for pkg in packages:
        base = pkg.split("@")[0].rstrip("/").rsplit("/", 1)[-1]
        if re.fullmatch(r"v[0-9]+", base):
            base = pkg.split("@")[0].rstrip("/").rsplit("/", 2)[-2]
        names.append(base)
    return names


def check_install_sh(text=None):
    """Return a list of contract violations; empty means it holds."""
    if text is None:
        text = INSTALL_SH.read_text(encoding="utf-8")
    problems = []

    slim_pkgs = _shell_list(text, "SLIM_GO_PACKAGES")
    full_pkgs = _shell_list(text, "FULL_GO_PACKAGES")
    if slim_pkgs is None:
        problems.append("install.sh has no SLIM_GO_PACKAGES block")
    if full_pkgs is None:
        problems.append("install.sh has no FULL_GO_PACKAGES block")
    if slim_pkgs is not None and _go_tool_names(slim_pkgs) != \
            PROFILES["slim"]["go_tools"]:
        problems.append(
            f"slim Go tools drift: install.sh "
            f"{_go_tool_names(slim_pkgs)} != contract "
            f"{PROFILES['slim']['go_tools']}")
    if full_pkgs is not None and _go_tool_names(full_pkgs) != \
            PROFILES["full"]["go_tools"]:
        problems.append(
            f"full Go tools drift: install.sh "
            f"{_go_tool_names(full_pkgs)} != contract "
            f"{PROFILES['full']['go_tools']}")

    m = re.search(r'^SLIM_SKIP_SECTIONS="([^"]*)"', text, re.M)
    if not m:
        problems.append("install.sh has no SLIM_SKIP_SECTIONS line")
    elif sorted(m.group(1).split(",")) != sorted(SLIM_SKIP_SECTIONS):
        problems.append(
            f"slim skip sections drift: install.sh {m.group(1)} "
            f"!= contract {','.join(SLIM_SKIP_SECTIONS)}")

    if "--profile" not in text:
        problems.append("install.sh does not mention --profile")
    if "export PATH=" not in text or "PATH note" not in text:
        problems.append("install.sh lost the PATH note")
    return problems


def check_invariants():
    problems = []
    slim, full = set(tools("slim")), set(tools("full"))
    if not slim < full:
        problems.append(f"slim tools not a strict subset of full: "
                        f"extra={sorted(slim - full)}")
    overlap = slim & set(PROFILES["slim"]["skipped_single_tools"])
    if overlap:
        problems.append(f"slim both installs and skips {sorted(overlap)}")
    missing = full - slim - set(PROFILES["slim"]["skipped_single_tools"])
    if missing:
        problems.append(f"full-only tools unaccounted in slim skip "
                        f"list: {sorted(missing)}")
    leaked = [o for o in OPT_INS
              if o not in PROFILES["slim"]["skip_sections"]]
    if leaked:
        problems.append(f"opt-ins not skipped by slim: {leaked}")
    s_lo, s_hi, s_plo, s_phi = estimate_mb("slim")
    f_lo, f_hi, f_plo, f_phi = estimate_mb("full")
    if not (s_hi < f_lo and s_phi < f_phi and s_plo < f_plo):
        problems.append("size estimates no longer show slim < full")
    for name, p in PROFILES.items():
        for key in ("est_installed_mb", "est_peak_mb"):
            lo, hi = p[key]
            if not (0 < lo < hi):
                problems.append(f"{name} {key} range broken: {(lo, hi)}")
    try:
        estimate_mb("slim", ["mythril"])
        problems.append("estimate_mb allowed an opt-in on slim")
    except ValueError:
        pass
    return problems


def describe(profile):
    p = PROFILES[profile]
    lo, hi, plo, phi = estimate_mb(profile)
    lines = [
        f"profile={profile}",
        f"summary={p['summary']}",
        f"tools={','.join(tools(profile))}",
        f"tool_count={len(tools(profile))}",
        f"skip_sections={','.join(p['skip_sections']) or 'none'}",
        f"opt_ins={'none (slim wins)' if profile == 'slim' else 'explicit INSTALL_* only'}",
        f"est_installed_mb={lo}-{hi}",
        f"est_peak_mb={plo}-{phi}",
        f"min_free_gb={p['min_free_gb']}",
    ]
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--profile", choices=sorted(PROFILES),
                    help="print one profile instead of checking")
    ap.add_argument("--json", action="store_true",
                    help="print both profiles as JSON")
    ap.add_argument("--check", action="store_true",
                    help="verify the contract (the default)")
    args = ap.parse_args(argv)

    if args.json:
        out = {name: {**p, "tools": tools(name),
                      "est_installed_mb": list(p["est_installed_mb"]),
                      "est_peak_mb": list(p["est_peak_mb"])}
               for name, p in PROFILES.items()}
        out["opt_ins"] = OPT_INS
        print(json.dumps(out, indent=2))
        return 0
    if args.profile:
        print(describe(args.profile))
        return 0

    problems = check_invariants() + check_install_sh()
    for name in ("slim", "full"):
        print(describe(name))
        print()
    if problems:
        for problem in problems:
            print(f"FAIL {problem}")
        return 1
    print("PASS slim is a strict subset of full, opt-ins stay out "
          "of slim, estimates hold, install.sh matches the contract")
    return 0


if __name__ == "__main__":
    sys.exit(main())
