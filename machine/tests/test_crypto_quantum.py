"""Crypto-quantum wave: crypto proof, GitHub dupe corpus,
fuzz lane, Ethereum hunt workflow. Fixture/local only."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import crypto_proof  # noqa: E402
import ethereum_hunt  # noqa: E402
import fuzz_lane  # noqa: E402
import github_dupe_corpus  # noqa: E402
import mcp_server  # noqa: E402


class CryptoProofTest(unittest.TestCase):
    def test_forgery_verified_two_rounds(self):
        out = crypto_proof.grade_rounds({
            "proof_type": "signature-forgery",
            "claimed_severity": "Critical",
            "rounds": [
                {"attack_confirmed": True,
                 "control_inert": True},
                {"attack_confirmed": True,
                 "control_inert": True}]})
        self.assertEqual(out["verdict"], "verified")
        self.assertEqual(out["findings"], 1)
        self.assertEqual(out["claimed_severity"], "Critical")
        self.assertTrue(out["output_hash"])

    def test_no_rounds_is_not_run(self):
        out = crypto_proof.grade_rounds(
            {"proof_type": "signature-forgery"})
        self.assertEqual(out["verdict"], "not-run")
        self.assertEqual(out["proof"], "NOT RUN")
        self.assertEqual(out["findings"], 0)

    def test_control_not_inert_inconclusive(self):
        out = crypto_proof.grade_rounds({
            "proof_type": "verification-bypass",
            "rounds": [
                {"attack_confirmed": True,
                 "control_inert": False},
                {"attack_confirmed": True,
                 "control_inert": True}]})
        self.assertEqual(out["verdict"], "inconclusive")
        self.assertEqual(out["findings"], 0)

    def test_single_round_is_lead(self):
        out = crypto_proof.grade_rounds({
            "proof_type": "signature-forgery",
            "rounds": [{"attack_confirmed": True,
                        "control_inert": True}]})
        self.assertEqual(out["verdict"], "lead")

    def test_attack_never_confirms_refuted(self):
        out = crypto_proof.grade_rounds({
            "proof_type": "signature-forgery",
            "rounds": [{"attack_confirmed": False,
                        "control_inert": True}]})
        self.assertEqual(out["verdict"], "refuted")

    def test_unknown_proof_type_rejected(self):
        out = crypto_proof.grade_rounds(
            {"proof_type": "vibes", "rounds": [{}]})
        self.assertEqual(out["verdict"], "rejected")

    def test_key_reuse_confirmed(self):
        out = crypto_proof.check_key_reuse({"signatures": [
            {"key_id": "val-1", "index": 7,
             "message_hash": "aa"},
            {"key_id": "val-1", "index": 7,
             "message_hash": "bb"},
            {"key_id": "val-1", "index": 8,
             "message_hash": "cc"}]})
        self.assertEqual(out["verdict"], "reuse-confirmed")
        self.assertEqual(len(out["reused"]), 1)
        self.assertEqual(out["reused"][0]["index"], 7)

    def test_same_message_replay_is_not_reuse(self):
        out = crypto_proof.check_key_reuse({"signatures": [
            {"key_id": "val-1", "index": 7,
             "message_hash": "aa"},
            {"key_id": "val-1", "index": 7,
             "message_hash": "aa"}]})
        self.assertEqual(out["verdict"], "no-reuse")

    def test_key_reuse_no_records_not_run(self):
        out = crypto_proof.check_key_reuse({})
        self.assertEqual(out["verdict"], "not-run")

    def test_verification_bypass_confirmed(self):
        out = crypto_proof.check_verification_bypass({
            "cases": [{"id": "tampered", "accepted": True},
                      {"id": "wrong-domain",
                       "accepted": False}],
            "controls": [{"id": "honest", "accepted": True}]})
        self.assertEqual(out["verdict"], "bypass-confirmed")
        self.assertEqual(out["accepted_invalid"], 1)

    def test_bypass_without_control_inconclusive(self):
        out = crypto_proof.check_verification_bypass({
            "cases": [{"id": "tampered", "accepted": True}]})
        self.assertEqual(out["verdict"], "inconclusive")

    def test_no_bypass_refuted(self):
        out = crypto_proof.check_verification_bypass({
            "cases": [{"id": "tampered", "accepted": False}],
            "controls": [{"id": "honest", "accepted": True}]})
        self.assertEqual(out["verdict"], "no-bypass")

    def test_vectors_divergence(self):
        out = crypto_proof.run_vectors({
            "vectors": [
                {"id": "v1", "input": "a", "expected": "1"},
                {"id": "v2", "input": "b", "expected": "2"}],
            "results": {"v1": "1", "v2": "9"}})
        self.assertEqual(out["verdict"], "divergence")
        self.assertEqual(out["divergences"][0]["id"], "v2")

    def test_vectors_conformant(self):
        out = crypto_proof.run_vectors(
            {"vectors": [{"id": "v1", "expected": "1"}]},
            impl=lambda _input: "1")
        self.assertEqual(out["verdict"], "conformant")

    def test_vectors_not_run_without_results(self):
        out = crypto_proof.run_vectors(
            {"vectors": [{"id": "v1", "expected": "1"}]})
        self.assertEqual(out["verdict"], "not-run")
        self.assertEqual(out["not_run"], ["v1"])

    def test_vectors_partial_incomplete(self):
        out = crypto_proof.run_vectors({
            "vectors": [{"id": "v1", "expected": "1"},
                        {"id": "v2", "expected": "2"}],
            "results": {"v1": "1"}})
        self.assertEqual(out["verdict"], "incomplete")

    def test_auto_routes_by_type(self):
        out = crypto_proof.auto_pipeline({
            "proof_type": "one-time-key-reuse",
            "signatures": [
                {"index": 1, "message_hash": "a"},
                {"index": 1, "message_hash": "b"}]})
        self.assertEqual(out["verdict"], "reuse-confirmed")
        out = crypto_proof.auto_pipeline(
            {"proof_type": "nope"})
        self.assertEqual(out["verdict"], "rejected")


class GithubDupeCorpusTest(unittest.TestCase):
    RECORDS = [
        {"repo": "ethereum/lean-xmss", "number": 12,
         "kind": "issue", "state": "open",
         "title": "XMSS index reuse after restart",
         "body": "state file written after signing allows "
                 "one-time key reuse",
         "url": "https://example.invalid/12"},
        {"repo": "ethereum/lean-xmss", "number": 12,
         "kind": "issue", "title": "duplicate record"},
        {"repo": "bad/record"},
        {"repo": "sigp/lighthouse", "number": 99,
         "kind": "pr", "state": "open",
         "title": "Fix attestation timing edge case"}]

    def test_ingest_dedupes_and_counts_malformed(self):
        out = github_dupe_corpus.ingest(
            {"records": self.RECORDS})
        self.assertEqual(out["verdict"], "ingested")
        self.assertEqual(out["count"], 2)
        self.assertEqual(out["malformed"], 1)

    def test_known_match_blocks_draft(self):
        out = github_dupe_corpus.check({
            "records": self.RECORDS,
            "candidate": {
                "title": "XMSS one-time key index reuse "
                         "after restart",
                "body": "state written after signing"}})
        self.assertEqual(out["verdict"], "known-issue-match")
        self.assertTrue(out["draft_blocked"])
        self.assertEqual(out["matches"][0]["id"],
                         "ethereum/lean-xmss#12")

    def test_no_match_clears(self):
        out = github_dupe_corpus.check({
            "records": self.RECORDS,
            "candidate": {
                "title": "Vyper transient storage codegen "
                         "miscompile"}})
        self.assertEqual(out["verdict"], "no-known-match")
        self.assertFalse(out["draft_blocked"])

    def test_empty_corpus_incomplete_blocks(self):
        out = github_dupe_corpus.check({
            "records": [],
            "candidate": {"title": "anything"}})
        self.assertEqual(out["verdict"], "incomplete")
        self.assertTrue(out["draft_blocked"])

    def test_candidate_title_required(self):
        out = github_dupe_corpus.check({"records": []})
        self.assertEqual(out["verdict"], "rejected")


class FuzzLaneTest(unittest.TestCase):
    def test_plan_within_budget(self):
        out = fuzz_lane.plan_campaign({
            "target": "ethrex", "target_kind": "el-client",
            "harness": "differential block import",
            "differential": ["geth"],
            "seeds": ["block-a", "block-b"],
            "minutes_cap": 30, "executions_cap": 50000,
            "cost_cap": 10.0, "estimated_cost": 2.0,
            "estimated_tokens": 0})
        self.assertEqual(out["verdict"], "planned")
        self.assertEqual(
            out["reservation"]["verdict"], "reserved")
        self.assertEqual(out["plan"]["seeds"], 2)

    def test_unknown_cost_stops(self):
        out = fuzz_lane.plan_campaign({
            "target": "ethrex", "target_kind": "el-client",
            "harness": "differential block import"})
        self.assertEqual(out["verdict"], "not-run")

    def test_heavy_needs_owner_approval(self):
        out = fuzz_lane.plan_campaign({
            "target": "geth", "target_kind": "el-client",
            "harness": "state transition fuzz",
            "minutes_cap": 600, "estimated_cost": 1.0})
        self.assertEqual(out["verdict"], "not-run")
        self.assertTrue(out["plan"]["heavy"])
        out = fuzz_lane.plan_campaign({
            "target": "geth", "target_kind": "el-client",
            "harness": "state transition fuzz",
            "minutes_cap": 600, "estimated_cost": 1.0,
            "owner_compute_approval": True})
        self.assertEqual(out["verdict"], "planned")

    def test_budget_cap_stop(self):
        out = fuzz_lane.plan_campaign({
            "target": "solc", "target_kind": "compiler",
            "harness": "optimizer differential",
            "cost_cap": 1.0, "estimated_cost": 5.0})
        self.assertEqual(out["verdict"], "budget-stop")

    def test_no_harness_not_run(self):
        out = fuzz_lane.plan_campaign({
            "target": "solc", "target_kind": "compiler",
            "estimated_cost": 1.0})
        self.assertEqual(out["verdict"], "not-run")

    def test_bad_target_rejected(self):
        out = fuzz_lane.plan_campaign({"target": "x"})
        self.assertEqual(out["verdict"], "rejected")

    def test_triage_divergence_lead(self):
        out = fuzz_lane.triage({"results": [
            {"input_id": "in-1", "crashed": ["ethrex"],
             "diverged": [], "control_clean": True},
            {"input_id": "in-2",
             "crashed": ["ethrex", "geth"],
             "control_clean": False},
            {"input_id": "in-3", "crashed": [],
             "diverged": [], "control_clean": True}]})
        self.assertEqual(out["verdict"], "triaged")
        self.assertEqual(len(out["leads"]), 1)
        self.assertEqual(out["noise"], 1)
        self.assertEqual(out["findings"], 0)

    def test_triage_no_results_not_run(self):
        out = fuzz_lane.triage({})
        self.assertEqual(out["verdict"], "not-run")


class EthereumHuntTest(unittest.TestCase):
    def test_profile_records_program(self):
        out = ethereum_hunt.profile()
        profile = out["profile"]
        self.assertEqual(
            profile["rewards_usd_cap"]["critical"], 1000000)
        self.assertEqual(
            profile["multipliers"]["post-quantum"]
            ["until"], "2027-01-07T23:59:00Z")
        self.assertFalse(profile["known_issues_eligible"])
        self.assertIn(
            "Slash >50% of validators",
            profile["severity_criteria_verbatim"]
            ["critical"])
        self.assertIn("Ethrex",
                      profile["scope"]["el_clients"])
        self.assertIn("Grandine",
                      profile["scope"]["cl_clients"])

    def test_ranking_deadline_first(self):
        out = ethereum_hunt.rank_targets(
            {"deadline_first": True})
        deadlines = [t["deadline"] for t in out["targets"]]
        self.assertIsNotNone(deadlines[0])
        self.assertIsNone(deadlines[-1])

    def test_plan_fragments_and_gates(self):
        out = ethereum_hunt.plan(
            {"target": "leanxmss-spec-vs-rust"})
        self.assertEqual(out["verdict"], "planned")
        self.assertGreaterEqual(len(out["fragments"]), 4)
        gates = " ".join(out["gates"])
        self.assertIn("dupe corpus", gates)
        self.assertIn("no submit path", gates)
        self.assertEqual(out["proof"], "NOT RUN")

    def test_plan_unknown_target_rejected(self):
        out = ethereum_hunt.plan({"target": "nope"})
        self.assertEqual(out["verdict"], "rejected")

    def test_auto_actions(self):
        self.assertEqual(
            ethereum_hunt.auto_pipeline(
                {"action": "profile"})["verdict"], "profile")
        self.assertEqual(
            ethereum_hunt.auto_pipeline(
                {"action": "rank"})["verdict"], "ranked")
        self.assertEqual(
            ethereum_hunt.auto_pipeline({})["verdict"],
            "planned")


class McpWiringTest(unittest.TestCase):
    def test_tool_count_and_new_tools(self):
        self.assertEqual(len(mcp_server.TOOLS), 333)
        for name in ("crypto_proof", "test_vectors",
                     "github_dupe_ingest", "github_dupe_check",
                     "fuzz_campaign_plan", "fuzz_lane_triage",
                     "ethereum_profile", "ethereum_rank",
                     "ethereum_plan"):
            self.assertIn(name, mcp_server.TOOLS)
        self.assertNotIn("submit", mcp_server.TOOLS)

    def test_skills_exist(self):
        root = Path(__file__).resolve().parents[2]
        for name in ("hash-based-signature-audit",
                     "vrf-audit",
                     "spec-vs-code-differential",
                     "ethereum-protocol-hunting",
                     "compiler-differential-hunting",
                     "post-quantum-migration-audit"):
            path = root / "skills" / "curated" / name / \
                "SKILL.md"
            self.assertTrue(path.exists(), name)
            text = path.read_text()
            self.assertIn(f"name: {name}", text)


if __name__ == "__main__":
    unittest.main()
