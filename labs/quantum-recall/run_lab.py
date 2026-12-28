#!/usr/bin/env python3
"""Quantum recall lab: automation against local fixtures.

Runs machine/quantum_recall.py end to end on a vulnerable and a
safe-shaped vault fixture, twice on the vulnerable one so the
episodic recall path is exercised, plus a mocked address fetch.
Local and deterministic; no network, no transaction, no submit.
"""
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import quantum_recall as qr  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def run():
    with tempfile.TemporaryDirectory() as tmp:
        mem = str(Path(tmp) / "mem.jsonl")
        vuln = qr.run_audit(str(FIXTURES / "vulnerable"),
                            episodic_path=mem)
        again = qr.run_audit(str(FIXTURES / "vulnerable"),
                             episodic_path=mem)
        safe = qr.run_audit(str(FIXTURES / "safe"))
        metadata = json.dumps({"sources": {
            "Vault.sol": {"content":
                          (FIXTURES / "safe" / "Vault.sol")
                          .read_text()}},
            "output": {"abi": [{"type": "function",
                                "name": "verify"}]}}).encode()
        fetched = qr.run_audit("0x" + "22" * 20, chain="hyperevm",
                               fetcher=lambda url: metadata)
        offline = qr.run_audit(
            "0x" + "33" * 20, chain=999,
            fetcher=lambda url: (_ for _ in ()).throw(
                LookupError("offline")))
    checks = {
        "vulnerable_fails": vuln["verdict"] == "fail",
        "rip7212_caught": "precompile_assumption" in vuln["failed"],
        "recall_remembers": again["recall_before"]["episodes"] == 2,
        "safe_not_fail": safe["verdict"] != "fail",
        "safe_denominator_named": "/" in safe["denominator"],
        "address_fetch_works": fetched["origin"].startswith(
            "sourcify"),
        "abi_seen": fetched["abi_functions"] == ["verify"],
        "offline_is_incomplete": offline["verdict"] == "incomplete"
        and "source-fetch" in offline["not_run"],
        "read_only": not (vuln["tx_sent"] or vuln["submitted"]),
    }
    return {"ok": all(checks.values()), "checks": checks,
            "vulnerable_failed": vuln["failed"],
            "safe_verdict": safe["verdict"],
            "safe_denominator": safe["denominator"]}


def main():
    result = run()
    print(json.dumps(result, indent=2))
    print("PASS" if result["ok"] else "FAIL")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
