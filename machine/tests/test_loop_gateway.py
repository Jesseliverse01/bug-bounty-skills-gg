"""Tests for the self-learning loop, exact-endpoint scope,
validation labels, and the Bitsec loader shape. Offline: the
Bitsec test builds a tiny fake cache, never the real dataset."""
import csv
import gzip
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

MACHINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(MACHINE))

import dupe_predict  # noqa: E402
import self_learn  # noqa: E402
from scopeguard import Scope  # noqa: E402
from validation_gate import check_finding  # noqa: E402


class TestExactEndpoint(unittest.TestCase):
    def setUp(self):
        self.scope = Scope.from_text(
            "api.example.test\n"
            "endpoint: GET https://api.example.test/v1/invoices\n"
            "!endpoint: POST https://api.example.test/v1/invoices\n")

    def test_exact_match_passes(self):
        self.assertTrue(self.scope.check_endpoint(
            "GET", "https://api.example.test/v1/invoices").allowed)

    def test_sibling_and_prefix_refused(self):
        for url in ("https://api.example.test/v1/invoices/1",
                    "https://api.example.test/v1/invoicesXYZ",
                    "https://api.example.test/v1"):
            self.assertFalse(
                self.scope.check_endpoint("GET", url).allowed, url)

    def test_method_and_scheme_must_match(self):
        self.assertFalse(self.scope.check_endpoint(
            "POST", "https://api.example.test/v1/invoices").allowed)
        self.assertFalse(self.scope.check_endpoint(
            "GET", "http://api.example.test/v1/invoices").allowed)

    def test_host_scope_still_required(self):
        self.assertFalse(self.scope.check_endpoint(
            "GET", "https://other.example.test/v1/invoices").allowed)

    def test_no_endpoint_rules_keeps_host_behaviour(self):
        scope = Scope.from_text("*.example.test\n")
        self.assertTrue(scope.check_endpoint(
            "DELETE", "https://api.example.test/anything").allowed)


class TestSelfLearn(unittest.TestCase):
    def test_cards_only_from_dev(self):
        cases = self_learn.runner.load_cases()
        dev_ids = {c["id"] for c in
                   self_learn.subsets(cases)["dev"]}
        for card in self_learn.mint_cards(cases):
            for cid in card["evidence_case_ids"]:
                self.assertIn(cid, dev_ids)

    def test_allowlist_candidate_passes_gate(self):
        cases = self_learn.runner.load_cases()
        cards = self_learn.load_cards()
        self.assertTrue(cards, "cards.json must exist")
        passed = [self_learn.gate_candidate(c, cases)
                  for c in self_learn.candidates(cards)]
        winners = [r for ok, r in passed if ok]
        self.assertEqual(len(winners), 1)
        self.assertEqual(winners[0]["root_cause"],
                         "exact-allowlist-guard-unrecognized")
        self.assertEqual(winners[0]["eval_hurt"], 0)

    def test_round_two_improves_dev_not_held_out(self):
        cases = self_learn.runner.load_cases()
        parts = self_learn.subsets(cases)
        dev_before = self_learn.score_split(parts["dev"], False)
        dev_after = self_learn.score_split(parts["dev"], True)
        held_before = self_learn.score_split(parts["held-out"], False)
        held_after = self_learn.score_split(parts["held-out"], True)
        self.assertLess(dev_after["fp"], dev_before["fp"])
        self.assertGreaterEqual(held_after["detection_rate"],
                                held_before["detection_rate"])
        self.assertLessEqual(held_after["false_positive_rate"],
                             held_before["false_positive_rate"])


class TestValidationLabels(unittest.TestCase):
    def test_replay_stable_needs_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            evidence = Path(tmp) / "evidence.txt"
            evidence.write_text("lab proof\n", encoding="utf-8")
            finding = {
                "title": "Cross-account invoice read (lab)",
                "target": "https://api.example.test/invoices/1",
                "reproduction": ["login as attacker",
                                 "GET /invoices/1"],
                "negative_control": "own invoices only",
                "evidence": ["evidence.txt"],
                "dupe_checked": True,
                "dupe_note": "dupe-index searched",
                "impact": "victim invoice returned",
                "validation_label": "replay_stable",
            }
            scope = Scope.from_text("api.example.test\n")
            reasons = check_finding(finding, scope, Path(tmp))
            self.assertTrue(any("replay" in r for r in reasons))
            finding["replay"] = {
                "count": 2,
                "evidence_sha256": hashlib.sha256(
                    evidence.read_bytes()).hexdigest(),
            }
            self.assertEqual(
                check_finding(finding, scope, Path(tmp)), [])


class TestBitsecLoader(unittest.TestCase):
    def test_prefilter_and_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp)
            rows = [
                {"finding_uid": "a1", "engagement_id": "e1",
                 "report_id": "r1", "firm_id": "firm-a",
                 "title": "Vault share accounting desync on fee",
                 "severity": "high",
                 "vuln_group": "logic_accounting",
                 "vuln_leaf": "logic_accounting.balance_shares",
                 "body_text": "share price drifts after fees"},
                {"finding_uid": "b1", "engagement_id": "e2",
                 "report_id": "r2", "firm_id": "firm-b",
                 "title": "Missing event on admin change",
                 "severity": "low", "vuln_group": "code_quality",
                 "vuln_leaf": "code_quality.events",
                 "body_text": "no event emitted"},
            ]
            with gzip.open(cache / "findings.csv.gz", "wt",
                           encoding="utf-8", newline="") as fh:
                writer = csv.DictWriter(fh, fieldnames=list(rows[0]))
                writer.writeheader()
                writer.writerows(rows)
            (cache / "engagements.csv").write_text(
                "engagement_id,project\ne1,VaultProj\ne2,Other\n",
                encoding="utf-8")
            (cache / "reports.csv").write_text(
                "report_id,url\nr1,https://example.test/r1\n"
                "r2,https://example.test/r2\n", encoding="utf-8")
            (cache / "firms.csv").write_text(
                "firm_id,name\nfirm-a,Firm A\nfirm-b,Firm B\n",
                encoding="utf-8")
            result = dupe_predict.bitsec_predict(
                "vault share accounting desync fee", cache=cache)
            self.assertEqual(result["neighbours"][0]["id"], "a1")
            meta = result["neighbours"][0]["meta"]
            self.assertEqual(meta["firm"], "Firm A")
            self.assertEqual(meta["project"], "VaultProj")
            self.assertEqual(meta["url"],
                             "https://example.test/r1")
            json.dumps(result)  # neighbours stay serializable


if __name__ == "__main__":
    unittest.main()


class TestChainPlanAndEvidence(unittest.TestCase):
    def test_cvss_and_chain(self):
        import chain_plan
        self.assertEqual(chain_plan.cvss31(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        )["base_score"], 9.8)
        plan = chain_plan.plan_chain([
            {"id": "b", "depends_on": ["a"],
             "validation_label": "poc_verified", "minutes": 5},
            {"id": "a", "validation_label": "replay_stable",
             "minutes": 5}])
        self.assertEqual([s["id"] for s in plan["steps"]],
                         ["a", "b"])
        fp = chain_plan.fingerprint(
            {"X-Powered-By": "Express"}, "/api/v1", [6379])
        self.assertTrue(fp["technologies"] and fp["services"])

    def test_evidence_steps_packets_enrichment(self):
        import evidence
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "f.json"
            src.write_text(json.dumps({"findings": [{
                "title": "Lab IDOR", "severity": "high",
                "description": "victim invoice read",
                "cvss_vector":
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "impact": "invoice disclosed",
                "fix": "owner check on read",
                "steps": [{
                    "action": "read victim invoice",
                    "phase": "actions-on-objective",
                    "request": "GET /invoices/2\n"
                               "Authorization: Bearer labtoken123",
                    "response": "HTTP/1.1 200 OK"}]}]}),
                encoding="utf-8")
            findings, notes = evidence.findings_from_json(src, 10)
            out = Path(tmp) / "pack"
            evidence.write_pack(findings, notes, out, "lab")
            summary = list(out.rglob("summary.md"))[0].read_text()
            self.assertIn("CVSS: 7.5", summary)
            self.assertIn("Kill-chain delivery", summary)
            self.assertIn("packets/step-1-request.txt", summary)
            blob = "".join(f.read_text() for f in out.rglob("*")
                           if f.is_file())
            self.assertNotIn("labtoken123", blob)
            index = json.loads((out / "index.json").read_text())
            step = index["findings"][0]["steps"][0]
            self.assertTrue(step["request_sha256"])
