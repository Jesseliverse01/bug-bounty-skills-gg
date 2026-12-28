"""Tests for the quantum audit machine and its wiring."""
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import quantum_audit as qa  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


class DetectTest(unittest.TestCase):
    def test_detects_families_params_hybrid(self):
        surface = qa.detect_surface(
            "hybrid X25519 + ML-KEM-768, ML-DSA-44 via liboqs")
        self.assertTrue(surface["quantum_surface"])
        self.assertTrue(surface["hybrid"])
        self.assertEqual(surface["parameter_sets"],
                         ["ML-DSA-44", "ML-KEM-768"])
        self.assertIn("quantum-security-hunting",
                      surface["routed_skills"])

    def test_legacy_names_and_signals(self):
        surface = qa.detect_surface(
            "dilithium and kyber with fallback negotiation")
        self.assertEqual(len(surface["legacy_names"]), 2)
        self.assertTrue(surface["risk_signals"])

    def test_no_surface_no_route(self):
        surface = qa.detect_surface("plain REST API with JWT")
        self.assertFalse(surface["quantum_surface"])
        self.assertEqual(surface["routed_skills"], [])

    def test_solana_vault_routes_specialist(self):
        skills = qa.routed_skills("solana vault pinocchio ml-dsa")
        self.assertIn("solana-signature-vault-audit", skills)

    def test_detect_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "a.py").write_text(
                "use ML-DSA-65 signatures\n")
            Path(tmp, "b.py").write_text("nothing here\n")
            Path(tmp, "c.bin").write_bytes(b"\xff\xfe\x00\x01")
            result = qa.detect_tree(tmp)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["files_with_surface"]), 1)
        self.assertIn("ML-DSA-65", result["parameter_sets"])

    def test_detect_tree_missing(self):
        self.assertFalse(qa.detect_tree("/nonexistent-xyz")["ok"])


class ArtifactTest(unittest.TestCase):
    def test_exact_sizes_pass(self):
        result = qa.check_artifact(qa.example()["artifact"])
        self.assertTrue(result["ok"])
        self.assertEqual(result["checks_not_run"], [])

    def test_truncated_signature_fails(self):
        result = qa.check_artifact(
            {"parameter_set": "ML-DSA-44", "signature_len": 64})
        self.assertFalse(result["ok"])
        self.assertIn("signature-length",
                      [f["check"] for f in result["findings"]
                       if not f["ok"]])

    def test_hex_artifact_canonical(self):
        sig = bytes(range(256)) * 9 + bytes(116)
        self.assertEqual(len(sig), 2420)
        result = qa.check_artifact(
            {"parameter_set": "ML-DSA-44",
             "signature_hex": sig.hex()})
        checks = {f["check"]: f["ok"] for f in result["findings"]}
        self.assertTrue(checks["signature-canonical"])

    def test_trailing_bytes_fail_canonical(self):
        sig = bytes([7]) * 2452
        result = qa.check_artifact(
            {"parameter_set": "ML-DSA-44",
             "signature_hex": "0x" + sig.hex(),
             "trailing_bytes_allowed": True})
        checks = {f["check"]: f["ok"] for f in result["findings"]}
        self.assertFalse(checks["signature-canonical"])

    def test_unknown_parameter_set(self):
        result = qa.check_artifact({"parameter_set": "DILITHIUM2"})
        self.assertFalse(result["ok"])
        self.assertIn("sizes", result["checks_not_run"])

    def test_context_and_binding_gaps(self):
        result = qa.check_artifact({
            "parameter_set": "ML-KEM-768",
            "ciphertext_len": 1088, "public_key_len": 1184,
            "secret_key_len": 2400, "shared_secret_len": 32,
            "context": "a", "expected_context": "b",
            "signed_fields": ["amount"],
            "required_fields": ["amount", "nonce"]})
        failed = {f["check"] for f in result["findings"]
                  if not f["ok"]}
        self.assertEqual(failed,
                         {"context-binding", "message-binding"})

    def test_slh_dsa_sizes(self):
        meta = qa.PARAMETER_SETS["SLH-DSA-SHAKE-128s"]
        self.assertEqual(meta["signature"], 7856)


class ConfigTest(unittest.TestCase):
    def test_downgrade_and_leg_removal(self):
        result = qa.check_config({
            "minimum_parameter_set": "ML-DSA-65",
            "negotiated_parameter_set": "ML-DSA-44",
            "hybrid_required_legs": ["x25519", "ml-kem-768"],
            "hybrid_present_legs": ["x25519"],
            "classical_fallback_allowed": True})
        failed = {f["check"] for f in result["findings"]
                  if not f["ok"]}
        self.assertEqual(failed, {"downgrade", "hybrid-legs",
                                  "classical-fallback"})

    def test_safe_config_passes(self):
        result = qa.check_config(qa.example()["config"])
        self.assertTrue(result["ok"])

    def test_empty_config_not_run_denominator(self):
        result = qa.check_config({})
        self.assertEqual(result["denominator"], 4)
        self.assertEqual(len(result["checks_not_run"]), 4)


class MutationTest(unittest.TestCase):
    def test_sweep_safe_rejects_lax_accepts(self):
        sweep = qa.mutation_sweep("ML-DSA-65")
        self.assertEqual(sweep["safe_rejected"],
                         sweep["attack_count"])
        self.assertTrue(sweep["honest_accepted"])
        for name in ("truncated", "context-swap",
                     "hybrid-leg-dropped", "parameter-downgrade"):
            self.assertIn(name, sweep["vulnerable_accepted"])

    def test_sweep_rejects_kem(self):
        self.assertFalse(qa.mutation_sweep("ML-KEM-768")["ok"])


class AuditAndWiringTest(unittest.TestCase):
    def test_audit_verdicts(self):
        self.assertEqual(qa.audit(qa.example())["verdict"],
                         "pass")
        bad = qa.audit({"artifact": {
            "parameter_set": "ML-DSA-44", "signature_len": 1}})
        self.assertEqual(bad["verdict"], "fail")

    def test_lab_fixtures(self):
        lab_path = ROOT / "labs" / "quantum-audit" / "run_lab.py"
        spec = importlib.util.spec_from_file_location(
            "quantum_lab", lab_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertTrue(module.run()["ok"])

    def test_mcp_tools_registered_no_submit(self):
        import mcp_server
        for name in ("quantum_detect", "quantum_check",
                     "quantum_mutate", "quantum_wycheproof",
                     "quantum_tvla", "quantum_cbom"):
            self.assertIn(name, mcp_server.TOOLS)
        self.assertNotIn("submit", mcp_server.TOOLS)
        reply = mcp_server.handle({
            "method": "tools/call", "id": 1,
            "params": {"name": "quantum_detect",
                       "arguments": {"text": "ML-DSA-44 vault"}}})
        payload = json.loads(
            reply["result"]["content"][0]["text"])
        self.assertTrue(payload["quantum_surface"])

    def test_router_lifts_quantum_lane(self):
        from stitch import LANE_REGISTRY, route_skills
        self.assertIn("quantum_audit", LANE_REGISTRY)
        routed = route_skills(
            "hunt", "ml-dsa post-quantum signature vault solana")
        names = [entry["name"] for entry in routed["routed"]]
        self.assertIn("quantum-security-hunting", names[:5])
        self.assertIn("solana-signature-vault-audit", names[:5])

    def test_preset_and_docs_wired(self):
        preset = (ROOT / "skills" / "curated"
                  / "bug-bounty-preset-gacor"
                  / "SKILL.md").read_text()
        self.assertIn("quantum-security-hunting", preset)
        self.assertIn("quantum_audit.py", preset)
        machine_readme = (ROOT / "machine"
                          / "README.md").read_text()
        self.assertIn("quantum_audit.py", machine_readme)

    def test_wycheproof_gate_and_slh_gap(self):
        doc = {"algorithm": "ML-DSA-44", "testGroups": [
            {"tests": [{"tcId": 1, "result": "valid"},
                       {"tcId": 2, "result": "invalid"},
                       {"tcId": 3, "result": "acceptable"}]}]}
        gate = qa.wycheproof_gate(
            doc, verifier=lambda t: t["result"] != "invalid")
        self.assertEqual(gate["verdict"], "pass")
        self.assertIn("Apache-2.0", gate["attribution"])
        schema_only = qa.wycheproof_gate(doc)
        self.assertEqual(schema_only["verdict"], "warn")
        self.assertIn("NOT RUN", schema_only["execution"])
        gap = qa.wycheproof_gate(
            {"algorithm": "SLH-DSA-SHA2-128s", "testGroups": [
                {"tests": [{"tcId": 1, "result": "valid"}]}]})
        self.assertIn("NOT RUN", gap["coverage"])
        empty = qa.wycheproof_gate({"algorithm": "ML-KEM-768"})
        self.assertEqual(empty["verdict"], "fail")

    def test_tvla_leak_and_inconclusive(self):
        leak = qa.tvla([100 + i % 3 for i in range(60)],
                       [130 + i % 3 for i in range(60)])
        self.assertEqual(leak["verdict"], "leak")
        self.assertGreater(abs(leak["t_statistic"]), 4.5)
        self.assertIn("kyberslash", leak["taxonomy"])
        self.assertIn("gofetch", leak["taxonomy"])
        small = qa.tvla([1, 2], [3, 4])
        self.assertEqual(small["verdict"], "inconclusive")
        same = qa.tvla([100 + i % 5 for i in range(60)],
                       [100 + i % 5 for i in range(60)])
        self.assertEqual(same["verdict"], "no-evidence")

    def test_probes_cbom_formal_faults(self):
        probes = qa.hybrid_downgrade_probes(
            {"hybrid_required_legs": ["x25519", "ml-kem-768"]})
        names = [p["probe"] for p in probes["probes"]]
        self.assertIn("strip-ml-kem-768-leg", names)
        self.assertIn("classical-only-fallback", names)
        cbom = qa.cbom_readiness([
            {"name": "tls", "algorithm": "X25519"},
            {"name": "kem", "algorithm": "ML-KEM-768",
             "hybrid": True},
            {"name": "old", "algorithm": "Kyber768"}])
        self.assertEqual(cbom["denominator"], 3)
        self.assertEqual(cbom["migration_queue"][0]["name"],
                         "tls")
        formal = qa.formal_checklist(
            {"constant-time": "proven", "randomness": "claimed"})
        states = {i["item"]: i["state"] for i in formal["items"]}
        self.assertEqual(states["constant-time"], "proven")
        self.assertEqual(states["memory-safety"], "unknown")
        self.assertIn("fault-injection",
                      qa.fault_plan()["taxonomy"])

    def test_audit_integrates_delta_sections(self):
        spec = qa.example()
        spec["tvla"] = {"a": [100 + i % 3 for i in range(60)],
                        "b": [200 + i % 3 for i in range(60)]}
        result = qa.audit(spec)
        self.assertEqual(result["verdict"], "fail")
        self.assertIn("tvla-leak", result["failed_checks"])
        self.assertIn("downgrade_probes", result)

    def test_cli_self_test_and_detect(self):
        self.assertEqual(qa.main(["self-test"]), 0)
        self.assertEqual(
            qa.main(["detect", "--text", "ML-KEM-768"]), 0)
        self.assertEqual(
            qa.main(["mutate", "--parameter-set", "ML-DSA-44"]),
            0)


if __name__ == "__main__":
    unittest.main()


def test_top1_deltas():
    assert qa.classical_exposure("RSA ECDSA")["verdict"] == "fail"
    assert qa.classical_exposure(
        "ML-DSA-44 only")["verdict"] == "pass"
    assert qa.hndl_score(10, 5, 12)["band"] == "critical"
    assert qa.hndl_score(1, 1, 20)["band"] == "monitor"
    assert qa.acvp_gate({})["verdict"] == "warn"
    doc = {"testGroups": [{"tests": [
        {"tcId": 1, "result": "valid"}]}]}
    assert qa.acvp_gate(doc, runner=lambda t: True)[
        "verdict"] == "pass"
    assert qa.ct_source_lint(
        "if (secret) x();")["count"] >= 1
    assert qa.rng_check(
        {"entropy_source": "getrandom"})["verdict"] == "pass"
    assert qa.rng_check({})["verdict"] == "fail"
    assert qa.tls_ssh_probe_plan()["count"] == 6
    out = qa.audit({**qa.example(),
                    "hndl": {"lifetime": 10, "migration": 5,
                             "threat": 12}})
    assert out["hndl"]["band"] == "critical"
