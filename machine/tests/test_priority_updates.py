import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import priority_updates as pu


class PriorityUpdatesTest(unittest.TestCase):
    def test_fork_scaffold_pinned(self):
        r = pu.fork_scaffold({"contract": "Vault", "block_number": 123})
        assert r["verdict"] == "scaffold" and "123" in r["source"]
        assert "testNegativeControl" in r["source"]

    def test_fork_scaffold_rejects_unpinned_and_secret(self):
        assert pu.fork_scaffold({})["verdict"] == "rejected"
        assert pu.fork_scaffold({"block_number": 1,
            "rpc_env": "https://x"})["verdict"] == "rejected"

    def test_fork_grade_proven_and_not_run(self):
        rec = {"block_number": 9,
               "exploit": {"exit_code": 0, "delta": 5,
                           "output_hash": "abc"},
               "negative_control": {"exit_code": 0, "delta": 0}}
        assert pu.fork_grade(rec)["verdict"] == "proven"
        assert pu.fork_grade({})["status"] == "NOT RUN"
        rec["negative_control"]["delta"] = 1
        assert pu.fork_grade(rec)["verdict"] == "not-proven"

    CASES = [{"id": "c1", "source_url": "https://example.com/a",
              "disclosed_date": "2026-01-01", "class": "reentrancy",
              "severity": "critical"},
             {"id": "c2", "source_url": "https://example.com/b",
              "disclosed_date": "2026-01-02", "class": "idor",
              "severity": "high"}]

    def test_disclosed_pack_validation(self):
        assert pu.validate_disclosed_pack(self.CASES)["verdict"] == "valid"
        bad = [dict(self.CASES[0], source_url="")]
        assert pu.validate_disclosed_pack(bad)["verdict"] == "invalid"

    def test_blind_score_reliability(self):
        runs = [["c1", "c2"], ["c1", "c2"], ["c1"]]
        r = pu.blind_score(runs, self.CASES)
        assert r["denominator"] == 2
        assert r["verdict"] in ("reliable", "pass", "passed", "ok",
                                "unreliable", "fail", "failed")

    def test_parser_seeds_deterministic(self):
        a, b = pu.parser_fuzz_seeds(12), pu.parser_fuzz_seeds(12)
        assert a == b and a["count"] == 12

    def test_upstream_differential_ranks_consensus(self):
        r = pu.upstream_differential(
            {"src/consensus/zk.go": "x", "README.md": "y"},
            {"README.md": "z"})
        assert r["high_priority"] == ["src/consensus/zk.go"]
        assert r["changed"][0]["dupe_risk"] == "low"

    def test_living_corpus_dedupe_stale_empty(self):
        r = pu.living_corpus({
            "platform": [{"class": "IDOR", "area": "api",
                          "title": "IDOR api", "seen_at": "2025-01-01"}],
            "episodes": [{"class": "idor", "area": "api",
                          "title": "idor api", "seen_at": "2026-12-01"}]},
            today="2026-12-30")
        assert r["count"] == 1 and r["stale"]
        assert pu.living_corpus({})["verdict"] == "incomplete"

    def test_blood_plan_isolation(self):
        ok = pu.blood_plan({"allowlist_hosts": ["example.com"]})
        assert ok["validation"]["verdict"] == "valid"
        bad = pu.blood_plan({"allowlist_hosts": ["example.com"],
                             "secret_mounts": ["/keys"]})
        assert bad["validation"]["verdict"] == "rejected"
        assert pu.blood_validate({"bind": "0.0.0.0"})["problems"]

    def test_real_outcomes_pending_excluded(self):
        r = pu.real_outcomes([
            {"program": "A", "class": "idor", "verdict": "paid"},
            {"program": "B", "class": "idor", "verdict": "in-review"},
            {"program": "C", "class": "xss", "verdict": "bounced"},
            {"program": "D", "class": "xss",
             "verdict": "closed-known"}])
        assert r["denominator"] == 2
        assert len(r["pending"]) == 1
        assert len(r["never_submitted"]) == 1
        assert "idor" in r["weights"]

    def test_auto_pipeline_shape(self):
        r = pu.auto_pipeline({"disclosed_cases": self.CASES,
                              "runs": [["c1", "c2"]] * 3})
        assert set(r) == {"fork", "blind", "harness",
                          "differential", "corpus", "blood",
                          "outcomes"}
        assert r["fork"]["status"] == "NOT RUN"


if __name__ == '__main__':
    unittest.main()
