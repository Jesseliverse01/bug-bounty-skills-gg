#!/usr/bin/env python3
"""Lab: gated tool execution on local fixtures only.

Empty scope refuses, shell strings refuse, intrusive tools
ask for the owner, a missing binary is NOT RUN, cache keys
bind scope and version, and recorded output stays leads.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import tool_execution as te  # noqa: E402

SANDBOX = {"validated": True, "plan_id": "sbx-lab"}


def main():
    catalog = te.catalog()
    assert catalog["count"] == 23, catalog["count"]

    empty_scope = te.execution_plan({
        "tool": "httpx", "target": "https://app.example.com",
        "scope_hosts": [], "sandbox": SANDBOX})
    assert empty_scope["ok"] is False, empty_scope

    shell = te.execution_plan({
        "tool": "httpx", "target": "https://app.example.com",
        "scope_hosts": ["example.com"], "sandbox": SANDBOX,
        "command": "httpx -u x; id"})
    assert shell["ok"] is False, shell

    intrusive = te.execution_plan({
        "tool": "sqlmap",
        "target": "https://app.example.com/?id=1",
        "scope_hosts": ["example.com"], "sandbox": SANDBOX})
    assert intrusive["ok"] is False, intrusive

    plan = te.execution_plan({
        "tool": "httpx", "target": "https://app.example.com",
        "scope_hosts": ["example.com"], "sandbox": SANDBOX})
    assert plan["ok"] is True, plan
    assert plan["shell"] is False

    doctor = te.doctor({"tools": ["httpx", "nuclei"],
                        "present": ["httpx"]})
    assert doctor["not_run"] == ["nuclei"], doctor

    key_a = te.cache_key(["example.com"], "httpx", "1.0",
                         plan["argv"])
    key_b = te.cache_key(["other.com"], "httpx", "1.0",
                         plan["argv"])
    assert key_a != key_b

    record = te.process_record({
        "plan": plan,
        "result": {"status": "completed", "exit_code": 0,
                   "stdout": "ok"},
        "records": [{"title": "Thing", "severity": "High"}]})
    assert record["findings"] == 0, record
    assert record["proof"] == "NOT RUN", record
    assert record["leads"][0]["claimed_severity"] == "High"

    auto = te.auto_pipeline({})
    assert auto["denominator"] == 5
    assert len(auto["not_run"]) == 3
    print("tool-execution lab PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
