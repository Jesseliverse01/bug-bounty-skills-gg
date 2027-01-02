#!/usr/bin/env python3
"""Lab: the four recorded seams, exercised end to end.

HAR ingest redacts and counts, the tool lane really execs a
stub catalog binary under the plan gate, the dupe fetch runs
against a fixture transport (no live call), and the coverage
margin grades thin as thin. Nothing dials a hunt target.
"""
import json
import stat
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import recorded_seams as rs  # noqa: E402


def main():
    har = {"log": {"entries": [
        {"request": {"method": "GET",
                     "url": "https://app.example.com/api/me"
                            "?token=sekretvalue",
                     "headers": [{"name": "Authorization",
                                  "value": "Bearer sekretvalue"}]},
         "response": {"status": 200}},
        {"request": {"method": "GET",
                     "url": "https://tracker.other.net/x",
                     "headers": []},
         "response": {"status": 200}},
    ]}}
    out = rs.har_record({"scope_hosts": ["example.com"],
                         "own_account": True, "har": har})
    assert out["verdict"] == "recorded", out
    assert "sekretvalue" not in json.dumps(out)
    assert out["record"]["dropped_out_of_scope"] == 1
    print(f"har recorded hash={out['session_hash'][:12]} "
          f"redacted={out['record']['redacted_values']}")

    with tempfile.TemporaryDirectory() as tmp:
        stub = Path(tmp) / "semgrep"
        stub.write_text("#!/bin/sh\necho '{\"results\": []}'\n")
        stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
        run = rs.tool_run({
            "tool": "semgrep", "target": "labs/recorded-seams",
            "scope_hosts": ["example.com"],
            "sandbox": {"validated": True, "plan_id": "sbx-lab"},
            "tool_path": str(stub)})
    assert run["verdict"] == "ran", run
    assert run["record"]["exit_code"] == 0
    print(f"tool run recorded "
          f"hash={run['record']['output_sha256'][:12]}")

    def transport(url, token_env):
        return [{"number": 1, "title": "known reorg issue",
                 "state": "open"}]

    fetched = rs.dupe_fetch(
        {"repos": ["o/r"], "execute_fetch": True,
         "owner_approved": True,
         "fetched_at": "2027-01-02T00:00:00+00:00"},
        transport=transport)
    assert fetched["verdict"] == "fetched", fetched
    status = rs.dupe_status(
        {"corpus": fetched["corpus"],
         "fetched_at": fetched["fetched_at"],
         "now": "2027-01-02T12:00:00+00:00"})
    assert status["verdict"] == "complete", status
    print(f"dupe corpus fetched count={fetched['count']} "
          f"hash={fetched['corpus_hash'][:12]}")

    margin = rs.coverage_margin({
        "total_percent": 90.75, "floor": 90,
        "files": {"machine/a.py": {"percent": 61}}})
    assert margin["verdict"] == "thin", margin
    print(f"coverage margin {margin['margin_points']} points "
          f"below={margin['below_count']}")
    print("recorded-seams lab PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
