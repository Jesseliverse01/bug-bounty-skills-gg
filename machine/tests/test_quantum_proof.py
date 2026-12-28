"""Tests for the quantum proof stage."""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import quantum_proof as qp  # noqa: E402
import quantum_system as qs  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
VULN = {"exact_length_enforced": False, "hybrid": "either",
        "binds_nonce": False, "binds_chain_id": False,
        "context_bound": False, "binds_amount": False,
        "registration_pop_required": False}


def fake_runner(accepted):
    def runner(poc_dir, fork_url=None):
        is_ref = str(poc_dir).endswith("reference")
        lines = []
        for test, attack in qp.TEST_NAMES.items():
            ok = attack in ("honest_control",
                            "negative_control") or (
                attack in accepted and not is_ref)
            lines.append(f"[{'PASS' if ok else 'FAIL'}] {test}()")
        return {"cmd": "forge test -vv", "exit_code": 0,
                "output": "\n".join(lines)}
    return runner


class ProofTest(unittest.TestCase):
    def test_poc_bundle_written_and_hashed(self):
        with tempfile.TemporaryDirectory() as tmp:
            poc = qp.build_poc(VULN, tmp)
            self.assertTrue((Path(tmp) / "test/Proof.t.sol")
                            .exists())
            self.assertEqual(len(poc["files"]), 5)
            self.assertFalse(poc["flags"]["hybrid_both"])

    def test_unknown_spec_defaults_safe(self):
        flags = qp.spec_flags({})
        self.assertTrue(all(flags.values()))

    def test_upgrade_requires_controls_and_differential(self):
        base = {"status": "run", "results": {
            "honest_control": "accepted",
            "negative_control": "accepted",
            "field_swap_amount": "accepted"}}
        diff = qp.differential_oracle(
            base["results"],
            {"field_swap_amount": "rejected"})
        self.assertEqual(qp.upgrade(None, base, diff)["level"],
                         "proven")
        no_neg = {"status": "run", "results": {
            "honest_control": "accepted",
            "field_swap_amount": "accepted"}}
        self.assertEqual(
            qp.upgrade(None, no_neg, diff)["level"],
            "potential")
        self.assertEqual(qp.upgrade(None, None)["level"],
                         "potential")
        agree = qp.differential_oracle(base["results"],
                                       base["results"])
        self.assertEqual(
            qp.upgrade(None, base, agree)["level"],
            "potential")

    def test_leg_drop_masks_pq_attacks(self):
        results = {"honest_control": "accepted",
                   "negative_control": "accepted",
                   "hybrid_leg_drop": "accepted",
                   "field_swap_amount": "accepted",
                   "weak_key_registration": "accepted"}
        diff = {"over_acceptance": [
            "hybrid_leg_drop", "field_swap_amount",
            "weak_key_registration"]}
        verdict = qp.upgrade(
            None, {"status": "run", "results": results}, diff)
        self.assertEqual(verdict["proven_attacks"],
                         ["hybrid_leg_drop",
                          "weak_key_registration"])
        self.assertEqual(verdict["masked_by_leg_drop"],
                         ["field_swap_amount"])

    def test_run_proof_injected_runner(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = qp.run_proof(
                VULN, out_dir=tmp,
                runner=fake_runner({"hybrid_leg_drop"}))
            self.assertEqual(bundle["level"], "proven")
            self.assertTrue(Path(
                bundle["provenance_path"]).exists())
            self.assertTrue(bundle["evidence_sha256"])
            self.assertFalse(bundle["tx_sent"])
            safe = qp.run_proof(
                qp.REFERENCE_SPEC,
                out_dir=str(Path(tmp) / "safe"),
                runner=fake_runner(set()))
            self.assertEqual(safe["level"], "potential")

    def test_no_forge_stays_potential(self):
        original = qp.find_forge
        qp.find_forge = lambda: None
        try:
            with tempfile.TemporaryDirectory() as tmp:
                bundle = qp.run_proof(VULN, out_dir=tmp)
            self.assertEqual(bundle["status"], "not-run")
            self.assertEqual(bundle["level"], "potential")
        finally:
            qp.find_forge = original

    def test_vector_runner_over_acceptance_and_pin(self):
        good = hashlib.sha256(b"hi").hexdigest()
        doc = {"testGroups": [{"tests": [
            {"tcId": 1, "msg": b"hi".hex(), "sig": good,
             "result": "valid"},
            {"tcId": 2, "msg": b"hi".hex(), "sig": "00" * 32,
             "result": "invalid"}]}]}
        raw = json.dumps(doc).encode()
        pin = hashlib.sha256(raw).hexdigest()
        self.assertTrue(qp.run_vectors(
            doc, pinned_sha256=pin, raw=raw)["ok"])
        refused = qp.run_vectors(doc, pinned_sha256="0" * 64,
                                 raw=raw)
        self.assertEqual(refused["status"], "refused")
        lax = qp.run_vectors(doc, verifier=lambda m, s: True)
        self.assertEqual(lax["over_acceptance"], [2])
        self.assertFalse(lax["ok"])

    def test_condor_adapter_self_test(self):
        self.assertTrue(qp.condor_self_test()["ok"])

    def test_falcon_boundary_and_weak_keys(self):
        cases = qp.falcon_boundary_cases("Falcon-512")["cases"]
        lengths = {c["length"] for c in cases}
        self.assertTrue({665, 666, 667, 896, 897, 898}
                        <= lengths)
        names = {k["name"] for k in qp.degenerate_weak_keys()}
        self.assertIn("zero", names)

    def test_system_stage_order_includes_proof(self):
        self.assertEqual(
            qs.STAGES,
            ("detect", "recall", "fetch", "audit", "mutate",
             "proof", "verdict", "record", "next_plan"))
        fixture = (ROOT / "labs/quantum-recall/fixtures"
                   / "vulnerable")
        result = qs.run_system(str(fixture))
        self.assertIn("proof", result["stages"])
        self.assertIn(result["finding_level"],
                      ("potential", "proven"))
        if result["proof"]["status"] == "run":
            self.assertEqual(result["finding_level"], "proven")


    def test_cli_and_vector_file(self):
        good = hashlib.sha256(b"hi").hexdigest()
        doc = {"testGroups": [{"tests": [
            {"tcId": 1, "msg": b"hi".hex(), "sig": good,
             "result": "valid"}]}]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vectors.json"
            path.write_text(json.dumps(doc))
            pin = hashlib.sha256(
                path.read_bytes()).hexdigest()
            self.assertEqual(qp.main(
                ["wycheproof", str(path),
                 "--pinned-sha256", pin]), 0)
            self.assertEqual(qp.main(
                ["cctv", str(path),
                 "--pinned-sha256", "0" * 64]), 1)
            self.assertEqual(qp.main(
                ["poc", "--spec-json", "{}",
                 "--out", str(Path(tmp) / "poc")]), 0)
        self.assertEqual(qp.main(["condor-self-test"]), 0)
        self.assertEqual(
            qp.falcon_boundary_cases("Nope")["status"],
            "not-run")


if __name__ == "__main__":
    unittest.main()
