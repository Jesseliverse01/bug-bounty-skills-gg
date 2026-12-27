#!/usr/bin/env python3
"""Fetch the pinned Bitsec / Dickson Wu Web3 audit corpus release.

The dataset is not committed to this repo. Finding titles and body
text stay the publishers' copyright, and the release is tens of
megabytes. This script downloads a pinned release into a gitignored
cache, verifies every asset against the release CHECKSUMS.sha256,
and cross-checks those checksums against machine/bitsec-manifest.json
when the manifest carries them, so a swapped checksum file is caught
too.

Source: DicksonWu654/web3-audit-corpus v1.3.0 (the Bitsec-AI fork
carries the same data). Code upstream is MIT, derived metadata and
annotations are CC BY 4.0 with attribution to Dickson Wu, and quoted
finding text remains the publishers' copyright. See LICENSES.md.

Usage:
  fetch_bitsec_corpus.py              # download + verify into cache
  fetch_bitsec_corpus.py --verify     # verify cache only, no network
  fetch_bitsec_corpus.py --counts     # verify + count rows locally
  fetch_bitsec_corpus.py --cache DIR  # override cache directory

Cache defaults to machine/.cache/bitsec/ (gitignored). Exit 0 on
success, 1 on checksum or count mismatch, 2 on download/usage error.
"""
import argparse
import csv
import gzip
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
MANIFEST = HERE / "bitsec-manifest.json"
DEFAULT_CACHE = HERE / ".cache" / "bitsec"
VERSION = "v1.3.0"
BASE = ("https://github.com/DicksonWu654/web3-audit-corpus"
        f"/releases/download/{VERSION}")
ASSETS = [
    "CHECKSUMS.sha256",
    "findings.csv.gz",
    "engagements.csv",
    "reports.csv",
    "firms.csv",
    "release_summary.json",
    "LICENSE-DATA.md",
]


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download(url, dest):
    tmp = dest.with_suffix(dest.suffix + ".part")
    req = urllib.request.Request(
        url, headers={"User-Agent": "vulnexgg fetch"})
    with urllib.request.urlopen(req, timeout=120) as resp, \
            open(tmp, "wb") as out:
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            out.write(chunk)
    tmp.replace(dest)


def parse_checksums(text):
    sums = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and len(parts[0]) == 64:
            sums[parts[1].lstrip("*")] = parts[0].lower()
    return sums


def load_manifest():
    if MANIFEST.is_file():
        return json.loads(MANIFEST.read_text(encoding="utf-8"))
    return {}


def verify(cache):
    """Return (problems, checksums). Every pinned asset must exist,
    match CHECKSUMS.sha256, and match the manifest when recorded."""
    problems = []
    sums_path = cache / "CHECKSUMS.sha256"
    if not sums_path.is_file():
        return [f"missing {sums_path} (run without --verify first)"], {}
    sums = parse_checksums(sums_path.read_text(encoding="utf-8"))
    manifest = load_manifest()
    pinned = manifest.get("sha256", {})
    if manifest.get("version") not in (None, VERSION):
        problems.append(
            f"manifest version {manifest.get('version')} != {VERSION}")
    for name in ASSETS:
        if name == "CHECKSUMS.sha256":
            continue
        path = cache / name
        if not path.is_file():
            problems.append(f"missing asset {name}")
            continue
        actual = sha256_of(path)
        if name not in sums:
            problems.append(f"{name} not listed in CHECKSUMS.sha256")
        elif actual != sums[name]:
            problems.append(f"{name} sha256 mismatch vs CHECKSUMS.sha256")
        if name in pinned and actual != pinned[name]:
            problems.append(f"{name} sha256 mismatch vs manifest pin")
    return problems, sums


def counts(cache):
    """Count rows locally. Findings stream from the gzip CSV; the
    formal count is rows flagged selected_for_stats when present."""
    result = {}
    findings = cache / "findings.csv.gz"
    total = formal = 0
    firms = set()
    with gzip.open(findings, "rt", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        result["finding_columns"] = reader.fieldnames
        for row in reader:
            total += 1
            if str(row.get("selected_for_stats", "")).lower() in (
                    "true", "1", "t", "yes"):
                formal += 1
            if row.get("firm_id"):
                firms.add(row["firm_id"])
    result["findings"] = total
    result["findings_selected_for_stats"] = formal
    result["firms_in_findings"] = len(firms)
    for name, key in (("engagements.csv", "engagements"),
                      ("reports.csv", "reports"),
                      ("firms.csv", "firms")):
        with open(cache / name, encoding="utf-8", newline="") as fh:
            result[key] = sum(1 for _ in csv.DictReader(fh))
    summary_path = cache / "release_summary.json"
    if summary_path.is_file():
        result["release_summary"] = json.loads(
            summary_path.read_text(encoding="utf-8"))
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cache", default=str(DEFAULT_CACHE))
    parser.add_argument("--verify", action="store_true",
                        help="verify the cache only, no network")
    parser.add_argument("--counts", action="store_true",
                        help="also count rows in the cached dataset")
    parser.add_argument("--force", action="store_true",
                        help="re-download even when assets exist")
    args = parser.parse_args(argv)
    cache = Path(args.cache)
    cache.mkdir(parents=True, exist_ok=True)
    if not args.verify:
        for name in ASSETS:
            dest = cache / name
            if dest.is_file() and not args.force and name != "CHECKSUMS.sha256":
                print(f"cached  {name} ({dest.stat().st_size} bytes)")
                continue
            print(f"fetch   {BASE}/{name}")
            try:
                download(f"{BASE}/{name}", dest)
            except Exception as exc:  # network error is a hard stop
                print(f"error: download {name} failed: {exc}",
                      file=sys.stderr)
                return 2
            print(f"done    {name} ({dest.stat().st_size} bytes)")
    problems, sums = verify(cache)
    for name in ASSETS:
        if name in sums:
            print(f"sha256  {name}  {sums[name]}")
    if problems:
        for problem in problems:
            print(f"FAIL {problem}", file=sys.stderr)
        return 1
    print(f"verify: PASS ({VERSION}, cache {cache})")
    if args.counts:
        print(json.dumps(counts(cache), indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
