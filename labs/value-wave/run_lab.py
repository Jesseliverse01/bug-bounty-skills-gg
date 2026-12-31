#!/usr/bin/env python3
"""Lab: value wave lanes on local fixtures only.

External tool plan stays in scope, output stays a lead,
semantic dupe catches reworded root cause, compaction pins
scope and NOT RUN, the graph fits one page, the recorded
pipeline keeps NOT RUN in the denominator and refuses a
submit stage, routing is honest about unmeasured defaults.
"""
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import hunt_value as hv  # noqa: E402


def main():
    catalog = hv.tool_catalog()
    assert catalog["count"] == 13, catalog
    assert hv.tool_catalog("web3")["count"] == 5

    plan = hv.tool_plan("nuclei", "https://app.example.com",
                        ["app.example.com"])
    assert plan["ok"] and plan["shell"] is False, plan
    assert plan["sandbox_required"] is True
    refused = hv.tool_plan("nuclei", "https://evil.example.net",
                           ["app.example.com"])
    assert refused["ok"] is False, refused

    leads = hv.normalize_leads("nuclei", [
        {"template-id": "CVE-2021-44228",
         "matched-at": "https://app.example.com/login",
         "info": {"name": "Log4Shell", "severity": "critical"}}])
    assert leads["count"] == 1 and leads["findings"] == 0
    assert leads["leads"][0]["claimed_severity"] == "critical"
    assert leads["leads"][0]["status"] == "lead-unverified"

    dupe = hv.semantic_dupe(
        {"title": "Unauthenticated attacker can drain vault "
                  "balance via missing-check on withdraw"},
        [{"title": "Anyone can withdraw vault funds, "
                   "unchecked withdrawal drains balance"},
         {"title": "Stored XSS in profile name parameter"}])
    assert dupe["verdict"] in ("duplicate-likely",
                               "differentiate"), dupe
    assert dupe["auto_skip"] is False
    assert dupe["matches"][0]["score"] > \
        dupe["matches"][1]["score"]

    compact = hv.compact_context([
        {"kind": "scope", "text": "scope app.example.com only"},
        {"kind": "note", "text": "proof lane NOT RUN yet"},
        {"kind": "note", "text": "x" * 500},
        {"kind": "note", "text": "critical lead in authz"}],
        budget_chars=200)
    assert compact["pinned_count"] == 2, compact
    assert compact["dropped_count"] >= 1
    assert compact["total_events"] == 4

    graph = hv.surface_graph({
        "hosts": ["app.example.com"],
        "endpoints": ["https://app.example.com/login"],
        "lanes_tried": ["nuclei"], "lanes_open": ["dalfox"],
        "leads": leads["leads"],
        "decisions": ["hunt authz home first"]})
    assert graph["hosts"] == 1 and graph["leads"] == 1
    assert "lead-unverified" in graph["page"]

    pipe = hv.recorded_pipeline({"stages": {
        "precheck": {"status": "done"},
        "draft": {"status": "done"}}})
    assert pipe["done"] == 2 and pipe["not_run"] == 7, pipe
    assert pipe["stops_at"] == "draft"
    assert hv.recorded_pipeline(
        {"stages": {"submit": {"status": "done"}}})["ok"] \
        is False

    with tempfile.TemporaryDirectory() as tmp:
        ledger = str(Path(tmp) / "stages.jsonl")
        assert hv.record_stage(ledger, "precheck", "done",
                               "corpus checked")["ok"]
        assert hv.record_stage(ledger, "draft", "done")["ok"]
        assert hv.verify_ledger(ledger)["records"] == 2
        assert hv.record_stage(
            str(ROOT / "stages.jsonl"), "draft",
            "done")["ok"] is False

    route = hv.model_route("brain")
    assert route["basis"] == "default-unmeasured", route
    measured = hv.model_route(
        "brain", {"model-a": 0.9, "model-b": 0.7})
    assert measured["model"] == "model-a"
    assert measured["basis"] == "measured benchmark score"

    auto = hv.auto_pipeline({})
    assert auto["plan"]["status"] == "NOT RUN"
    assert auto["pipeline"]["not_run"] == 9
    print("value-wave lab PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
