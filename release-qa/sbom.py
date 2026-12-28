#!/usr/bin/env python3
"""Release evidence: SBOM, package hashes, build provenance.

Usage:
    python release-qa/sbom.py --dist dist --out release-evidence
    python release-qa/sbom.py --verify release-evidence

Writes into --out:
    sbom.cdx.json        CycloneDX 1.5 SBOM (runtime + dev components)
    SHA256SUMS           sha256 of every file in --dist
    provenance.json      in-toto-style statement binding subject hashes
                         to the git commit, builder, and build inputs

--verify rehashes the dist files named in SHA256SUMS (pass --dist too)
and checks the provenance subjects match. Exit 0 ok, 1 mismatch,
2 usage or IO error. No network, no project import.
"""

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PIN = re.compile(r"^([A-Za-z0-9_.-]+)==([0-9][^\s;]*)", re.M)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def project_meta():
    text = (ROOT / "pyproject.toml").read_text()
    name = re.search(r'^name = "([^"]+)"', text, re.M).group(1)
    version = re.search(r'^version = "([^"]+)"', text, re.M).group(1)
    return name, version


def components():
    """Runtime has zero dependencies; dev toolchain is the inventory."""
    out = []
    req = ROOT / "requirements-dev.txt"
    for name, version in PIN.findall(req.read_text()):
        out.append({
            "type": "library",
            "name": name,
            "version": version,
            "scope": "optional",
            "purl": f"pkg:pypi/{name.lower()}@{version}",
            "properties": [{"name": "vulnexgg:scope", "value": "dev-toolchain"}],
        })
    return out


def git_commit():
    try:
        return subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=ROOT,
            capture_output=True, text=True, timeout=10,
        ).stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def dist_files(dist):
    return sorted(p for p in Path(dist).iterdir() if p.is_file())


def generate(dist, out):
    name, version = project_meta()
    files = dist_files(dist)
    if not files:
        print(f"no files in {dist}", file=sys.stderr)
        return 2
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    hashes = {p.name: sha256(p) for p in files}
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "component": {
                "type": "application", "name": name, "version": version,
                "purl": f"pkg:pypi/{name}@{version}",
            },
            "properties": [
                {"name": "vulnexgg:runtime-dependencies", "value": "none"},
                {"name": "vulnexgg:git-commit", "value": git_commit()},
            ],
        },
        "components": components(),
    }
    (out / "sbom.cdx.json").write_text(json.dumps(sbom, indent=2) + "\n")
    (out / "SHA256SUMS").write_text(
        "".join(f"{h}  {n}\n" for n, h in sorted(hashes.items()))
    )
    provenance = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {"name": n, "digest": {"sha256": h}} for n, h in sorted(hashes.items())
        ],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://github.com/Jesseliverse01/vulnexgg/release-qa",
                "externalParameters": {"name": name, "version": version},
                "resolvedDependencies": [
                    {"uri": "git+https://github.com/Jesseliverse01/vulnexgg",
                     "digest": {"gitCommit": git_commit()}},
                    {"uri": "file:pyproject.toml",
                     "digest": {"sha256": sha256(ROOT / "pyproject.toml")}},
                    {"uri": "file:requirements-dev.txt",
                     "digest": {"sha256": sha256(ROOT / "requirements-dev.txt")}},
                ],
            },
            "runDetails": {"builder": {"id": "release-qa/sbom.py (local)"}},
        },
    }
    (out / "provenance.json").write_text(json.dumps(provenance, indent=2) + "\n")
    print(f"SBOM + SHA256SUMS + provenance for {len(files)} file(s) -> {out}")
    return 0


def verify(dist, out):
    out = Path(out)
    problems = []
    sums = {}
    for line in (out / "SHA256SUMS").read_text().splitlines():
        h, _, n = line.partition("  ")
        sums[n.strip()] = h.strip()
    for name, expected in sums.items():
        target = Path(dist) / name
        if not target.exists():
            problems.append(f"missing {name}")
        elif sha256(target) != expected:
            problems.append(f"hash mismatch {name}")
    prov = json.loads((out / "provenance.json").read_text())
    subjects = {s["name"]: s["digest"]["sha256"] for s in prov["subject"]}
    if subjects != sums:
        problems.append("provenance subjects differ from SHA256SUMS")
    sbom = json.loads((out / "sbom.cdx.json").read_text())
    if sbom.get("bomFormat") != "CycloneDX" or not sbom.get("components"):
        problems.append("SBOM malformed or empty")
    for problem in problems:
        print(problem, file=sys.stderr)
    print("release evidence:", "FAIL" if problems else "OK")
    return 1 if problems else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", default="dist")
    parser.add_argument("--out", default="release-evidence")
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args(argv)
    try:
        return verify(args.dist, args.out) if args.verify else generate(
            args.dist, args.out)
    except (OSError, ValueError, KeyError) as exc:
        print(exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
