"""Stitching tests: gates wired, locks held, lanes reachable."""
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import episodic_memory  # noqa: E402
import hunt  # noqa: E402
import mcp_server  # noqa: E402
import outcome_ledger  # noqa: E402
import race  # noqa: E402
import stitch  # noqa: E402
import submission_tracker  # noqa: E402


def _state(tmp_path, lanes=("auth", "idor")):
    state = hunt.new_state("example.test", planned_lanes=list(lanes))
    artifact = tmp_path / "a.json"
    artifact.write_text("{}")
    return state, str(artifact)


def _test_honesty_and_dedup_gates_block_report(tmp_path):
    state, artifact = _state(tmp_path)
    hunt.record_pre_hunt(state, skip_reason="gate test fixture")
    for _phase in ("recon", "hypothesis", "hunt", "validate"):
        hunt.advance(state, artifacts=[artifact], note="zero ok",
                     base_dir=str(tmp_path))
        hunt.add_coverage(state, "auth", "covered", "ran")
    # peer-review needs dedup recorded first
    try:
        hunt.advance(state, artifacts=[artifact], note="zero",
                     base_dir=str(tmp_path))
        raise AssertionError("dedup gate did not block")
    except hunt.GateRefusal as exc:
        assert "dedup" in str(exc)
    hunt.record_dedup(state, "", skip_reason="self-hosted, no corpus")
    hunt.advance(state, artifacts=[artifact], note="zero",
                 base_dir=str(tmp_path))
    assert state["current_phase"] == "peer-review"
    # report needs every planned lane labeled; idor is not
    try:
        hunt.advance(state, artifacts=[artifact],
                     base_dir=str(tmp_path))
        raise AssertionError("honesty gate did not block")
    except hunt.GateRefusal as exc:
        assert "honesty" in str(exc)
    hunt.add_coverage(state, "idor", "uncovered", "no second account")
    hunt.record_repro(state, skip_reason="no finding to reproduce")
    hunt.advance(state, artifacts=[artifact], base_dir=str(tmp_path))
    assert state["current_phase"] == "report"
    report = hunt.render_report(state, str(tmp_path))
    assert "NOT RUN: idor" in report
    assert "Platform dedup" in report


def _test_heartbeat_and_events_file(tmp_path):
    state, _ = _state(tmp_path)
    path = tmp_path / "hunt.json"
    stitch.heartbeat(state, "progress", "recon half done",
                     state_path=str(path), now=1000)
    assert stitch.heartbeat_status(state, now=1100)["stale"] is False
    assert stitch.heartbeat_status(state, now=99999)["stale"] is True
    events = (tmp_path / "hunt.events.jsonl").read_text()
    assert json.loads(events)["hunt_id"] == state["hunt_id"]


def _test_locked_jsonl_concurrent(tmp_path):
    path = tmp_path / "log.jsonl"
    threads = [threading.Thread(
        target=lambda i=i: [stitch.append_jsonl(path, {"i": i, "j": j})
                            for j in range(20)])
        for i in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    lines = path.read_text().splitlines()
    assert len(lines) == 100
    assert all(json.loads(line) for line in lines)


def _test_atomic_write_unique_tmp(tmp_path):
    path = tmp_path / "s.json"
    stitch.atomic_write_json(path, {"a": 1})
    stitch.atomic_write_json(path, {"a": 2})
    assert json.loads(path.read_text()) == {"a": 2}
    assert not list(tmp_path.glob("*.tmp"))


def _test_uniform_redaction():
    assert "hunter2" not in stitch.redact_text("password=hunter2")
    assert "abc123" not in stitch.redact_text("Bearer abc123def456")
    obj = stitch.redact_obj({"note": "token=xyz789", "n": 3})
    assert "xyz789" not in obj["note"] and obj["n"] == 3


def _test_hunt_id_unified_and_redacted(tmp_path):
    ledger = tmp_path / "outcomes.jsonl"
    entry = outcome_ledger.record(str(ledger), {
        "class": "idor", "verdict": "duplicate",
        "hunt_id": "h-1", "note": "password=hunter2"})
    assert entry["hunt_id"] == "h-1"
    assert "hunter2" not in entry["note"]
    mem = tmp_path / "mem.jsonl"
    episodic_memory.record(str(mem), "example.test", "dead_end",
                           "clean, token=xyz789", hunt_id="h-1")
    episodic_memory.record(str(mem), "example.test", "surface",
                           "other hunt", hunt_id="h-2")
    got = episodic_memory.recall(str(mem), "example.test",
                                 hunt_id="h-1")
    assert got["episodes"] == 1
    assert "xyz789" not in got["dead_ends"][0]
    tracker = submission_tracker.validate({
        "program": "p", "report_id": "1", "submitted": "2026-12-28",
        "hunt_id": "h-1", "note": "secret=abc"})
    assert tracker["hunt_id"] == "h-1"
    assert "abc" not in tracker["note"].split("=")[-1]


def _test_skill_router_and_preset():
    assert stitch.validate_preset_refs()["ok"] is True
    routed = stitch.route_skills("hunt", "idor api auth", limit=5)
    names = [r["name"] for r in routed["routed"]]
    assert any("idor" in n for n in names)
    assert all(r["depth"] in ("thin", "standard", "deep")
               for r in routed["routed"])
    quality = stitch.quality_summary()
    assert quality["thin"] + quality["standard"] + \
        quality["deep"] == quality["skills"]


def _test_lane_registry_phases():
    assert "evidence_media" in stitch.lanes_for_phase("validate")
    assert "origin_waf" in stitch.lanes_for_phase("recon")
    for lane in stitch.LANE_REGISTRY.values():
        assert (stitch.ROOT / lane["module"]).is_file()


def _test_race_rate_limit_verdict():
    verdict = race.rate_limit_verdict(
        [{"status": 429}, {"status": 200}])
    assert verdict["inconclusive"] is True
    assert race.rate_limit_verdict(
        [{"status": 200}])["inconclusive"] is False


def _test_mcp_core_lanes():
    for name in ("honesty_check", "platform_dedup_check",
                 "platform_dedup_search", "dns_health",
                 "auth_session_health", "idor_judge",
                 "race_rate_limit", "skill_route",
                 "preset_validate", "lane_registry",
                 "heartbeat_status", "hunt_plan", "repeat_plan_check", "hunt_record",
                 "hunt_dedup_record", "episodic_record"):
        assert name in mcp_server.TOOLS, name
    assert not any("submit" in n for n in mcp_server.TOOLS)
    reply = mcp_server.handle({
        "method": "tools/call", "id": 1,
        "params": {"name": "honesty_check", "arguments": {
            "state": {"planned_lanes": ["auth"],
                      "coverage": [{"area": "auth",
                                    "status": "covered",
                                    "note": "ran"}]}}}})
    assert reply["result"]["isError"] is False


def _test_repeat_deeper_and_record_gate(tmp_path):
    eps = [{"kind": "decision", "text": "plan",
            "meta": {"planned_lanes": ["auth", "idor"], "depth": 2}},
           {"kind": "dead_end", "text": "idor clean on orders",
            "meta": {}}]
    shallow = stitch.repeat_plan_check(eps, ["auth", "idor"], 2)
    assert shallow["ok"] is False
    assert any("dead end" in p for p in shallow["problems"])
    assert stitch.repeat_plan_check(eps, ["auth", "race"], 2)["ok"]
    assert stitch.repeat_plan_check(eps, ["auth"], 3)["ok"]
    assert stitch.repeat_plan_check([], ["auth"], 1)["ok"]
    # complete refuses until episode+outcome recorded
    state, artifact = _state(tmp_path)
    state["current_phase"] = "retest"
    state["phases"]["retest"]["status"] = "active"
    try:
        hunt.complete(state, artifacts=[artifact],
                      base_dir=str(tmp_path))
        raise AssertionError("record gate did not block")
    except hunt.GateRefusal as exc:
        assert "auto-record" in str(exc)
    hunt.auto_record(state, str(tmp_path / "ep.jsonl"),
                     str(tmp_path / "out.jsonl"),
                     "duplicate", "idor", "closed")
    hunt.complete(state, artifacts=[artifact],
                  base_dir=str(tmp_path))
    assert state["status"] == "completed"
    episodes = episodic_memory.load(str(tmp_path / "ep.jsonl"))
    assert episodes[0]["hunt_id"] == state["hunt_id"]
    assert episodes[0]["meta"]["planned_lanes"] == ["auth", "idor"]


class StitchTests(unittest.TestCase):
    def test_repeat_deeper_and_record_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            _test_repeat_deeper_and_record_gate(Path(tmp))

    def test_honesty_and_dedup_gates_block_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            _test_honesty_and_dedup_gates_block_report(Path(tmp))
    def test_heartbeat_and_events_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            _test_heartbeat_and_events_file(Path(tmp))
    def test_locked_jsonl_concurrent(self):
        with tempfile.TemporaryDirectory() as tmp:
            _test_locked_jsonl_concurrent(Path(tmp))
    def test_atomic_write_unique_tmp(self):
        with tempfile.TemporaryDirectory() as tmp:
            _test_atomic_write_unique_tmp(Path(tmp))
    def test_uniform_redaction(self):
        _test_uniform_redaction()
    def test_hunt_id_unified_and_redacted(self):
        with tempfile.TemporaryDirectory() as tmp:
            _test_hunt_id_unified_and_redacted(Path(tmp))
    def test_skill_router_and_preset(self):
        _test_skill_router_and_preset()
    def test_lane_registry_phases(self):
        _test_lane_registry_phases()
    def test_race_rate_limit_verdict(self):
        _test_race_rate_limit_verdict()
    def test_mcp_core_lanes(self):
        _test_mcp_core_lanes()
