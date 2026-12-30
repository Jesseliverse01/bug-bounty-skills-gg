#!/usr/bin/env python3
"""Lab: canary evidence, sandbox scope, masked lessons."""
import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]
                       / "machine"))
import evidence_verifier as ev


def main():
    plan = ev.canary_plan("idor", "lab-hunt")
    proven = ev.verify_evidence({
        "class": "idor", "severity": "High",
        "expected_hash": plan["expected_hash"],
        "observed": {"owner_account": "a",
                     "attacker_account": "b",
                     "private_value_hash":
                         plan["expected_hash"]},
        "negative_control": {"denied": True}})
    refuted = ev.verify_evidence({
        "class": "ssrf", "expected_hash": "x",
        "observed": {"token_hash": "y", "callback_count": 1},
        "negative_control": {"callback_count": 0}})
    sandbox = ev.sandbox_plan(
        {"scope_hosts": ["app.example.com"]})
    allowed = ev.command_check(
        sandbox, ["curl", "https://app.example.com/api"])
    blocked = ev.command_check(
        sandbox, ["curl", "https://evil.test/"])
    lesson = ev.lesson_record({
        "class": "idor",
        "text": "profile swap on https://app.example.com "
                "with sk-abcdefgh12345678",
        "signals": ["profile", "api"],
        "evidence_verdict": "proven"})
    recall = ev.recall_lessons(
        [lesson["lesson"]], "profile api surface")
    ok = (proven["verdict"] == "proven"
          and proven["severity"] == "High"
          and refuted["verdict"] == "refuted"
          and sandbox["validation"]["verdict"] == "valid"
          and allowed["verdict"] == "allowed"
          and blocked["verdict"] == "blocked"
          and lesson["verdict"] == "stored"
          and "example.com" not in lesson["lesson"]["text"]
          and recall["verdict"] == "recalled")
    print(json.dumps({
        "lab": "evidence-verifier",
        "verdict": "PASS" if ok else "FAIL",
        "idor": proven["verdict"],
        "ssrf_mismatch": refuted["verdict"],
        "sandbox": sandbox["validation"]["verdict"],
        "command_allowed": allowed["verdict"],
        "command_blocked": blocked["verdict"],
        "lesson": lesson["verdict"],
        "recall": recall["verdict"]}, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
