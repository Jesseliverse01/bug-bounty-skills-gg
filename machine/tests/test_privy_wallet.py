import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import privy_wallet as pw  # noqa: E402

EVM = "0x" + "ab" * 20
SOL = "11111111111111111111111111111111"
SIGNER = {
    "chains": ["eip155:11155111"],
    "contracts": ["0x" + "cd" * 20],
    "methods": ["transfer"],
    "max_value_usd": 5,
    "expires_at": "2027-01-02T00:00:00+07:00",
}


def plan_bundle(**over):
    bundle = {
        "mode": "embedded-email",
        "target_url": "https://app.example.com/login",
        "scope_hosts": ["app.example.com"],
        "chain": "eip155:11155111",
        "test_account": True,
    }
    bundle.update(over)
    return bundle


class CatalogTests(unittest.TestCase):
    def test_catalog_modes_and_hard_stops(self):
        out = pw.catalog()
        self.assertTrue(out["ok"])
        self.assertEqual(out["count"], 7)
        names = {m["mode"] for m in out["modes"]}
        self.assertTrue({"embedded-email", "external-evm",
                         "external-solana", "session-signer",
                         "server-wallet"} <= names)
        for entry in out["modes"]:
            self.assertIn("KYC", entry["hard_stops"])
            for env in entry["env_names"]:
                self.assertRegex(env, r"^[A-Z][A-Z0-9_]+$")
        one = pw.catalog("embedded-email")
        self.assertIn("one-time code entry", one["hard_stops"])
        self.assertFalse(pw.catalog("nope")["ok"])


class PlanTests(unittest.TestCase):
    def test_embedded_email_plan_ok_not_run(self):
        out = pw.connect_plan(plan_bundle(wallet_address=EVM))
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["status"], "NOT RUN")
        self.assertEqual(out["env_names"],
                         {"privy_app_id_env": "PRIVY_APP_ID"})
        self.assertFalse(out["mainnet"])

    def test_plan_fail_closed_scope_and_test_account(self):
        self.assertFalse(pw.connect_plan(plan_bundle(
            target_url="https://evil.example.net"))["ok"])
        self.assertFalse(pw.connect_plan(plan_bundle(
            scope_hosts=[]))["ok"])
        self.assertFalse(pw.connect_plan(plan_bundle(
            test_account=False))["ok"])
        self.assertFalse(pw.connect_plan(plan_bundle(
            mode="nope"))["ok"])
        self.assertFalse(pw.connect_plan(None)["ok"])
        self.assertFalse(pw.connect_plan(plan_bundle(
            chain=""))["ok"])
        self.assertFalse(pw.connect_plan(plan_bundle(
            wallet_address="not-an-address"))["ok"])

    def test_secret_values_refused_env_names_only(self):
        out = pw.connect_plan(plan_bundle(otp="123456"))
        self.assertFalse(out["ok"])
        self.assertIn("otp", " ".join(out["problems"]))
        out = pw.connect_plan(plan_bundle(
            note="key 0x" + "11" * 32))
        self.assertFalse(out["ok"])
        out = pw.connect_plan(plan_bundle(
            privy_app_id_env="not a name"))
        self.assertFalse(out["ok"])
        out = pw.connect_plan(plan_bundle(
            nested={"app_secret": "value"}))
        self.assertFalse(out["ok"])

    def test_external_and_solana_address_family(self):
        out = pw.connect_plan(plan_bundle(
            mode="external-solana", chain="solana:devnet",
            wallet_address=SOL))
        self.assertTrue(out["ok"], out)
        out = pw.connect_plan(plan_bundle(
            mode="external-evm", wallet_address=SOL))
        self.assertFalse(out["ok"])

    def test_session_signer_needs_owner_and_bounds(self):
        base = plan_bundle(mode="session-signer",
                           session_signer=SIGNER)
        self.assertFalse(pw.connect_plan(base)["ok"])
        base["owner_approved"] = True
        out = pw.connect_plan(base)
        self.assertTrue(out["ok"], out)
        self.assertEqual(
            out["env_names"]["privy_authorization_key_env"],
            "PRIVY_AUTHORIZATION_KEY")
        wild = dict(SIGNER, contracts=["*"])
        self.assertFalse(pw.connect_plan(plan_bundle(
            mode="session-signer", owner_approved=True,
            session_signer=wild))["ok"])
        self.assertFalse(pw.connect_plan(plan_bundle(
            mode="session-signer", owner_approved=True))["ok"])

    def test_server_wallet_and_mainnet_need_owner(self):
        self.assertFalse(pw.connect_plan(plan_bundle(
            mode="server-wallet"))["ok"])
        self.assertTrue(pw.connect_plan(plan_bundle(
            mode="server-wallet", owner_approved=True))["ok"])
        self.assertFalse(pw.connect_plan(plan_bundle(
            chain="eip155:1"))["ok"])
        self.assertTrue(pw.connect_plan(plan_bundle(
            chain="eip155:1", owner_approved=True))["ok"])


class SignGateTests(unittest.TestCase):
    def test_message_sign_allowed(self):
        out = pw.sign_gate({"kind": "message",
                            "chain": "eip155:11155111"})
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["decision"], "allow")
        self.assertFalse(out["requires_owner"])

    def test_value_mainnet_and_approval_need_owner(self):
        tx = {"kind": "transaction", "chain": "eip155:1",
              "value_usd": 10, "contract": "0x" + "cd" * 20,
              "scope_contracts": ["0x" + "cd" * 20]}
        out = pw.sign_gate(tx)
        self.assertFalse(out["ok"])
        self.assertTrue(out["requires_owner"])
        tx["owner_approved"] = True
        self.assertTrue(pw.sign_gate(tx)["ok"])
        self.assertFalse(pw.sign_gate(dict(
            tx, contract="0x" + "ef" * 20))["ok"])
        self.assertFalse(pw.sign_gate(dict(
            tx, scope_contracts=[]))["ok"])

    def test_unlimited_approval_refused(self):
        out = pw.sign_gate({
            "kind": "approval", "chain": "eip155:11155111",
            "contract": "0x" + "cd" * 20,
            "scope_contracts": ["0x" + "cd" * 20],
            "unlimited": True, "owner_approved": True})
        self.assertFalse(out["ok"])
        self.assertIn("unlimited", " ".join(out["reasons"]))

    def test_signer_bounds_enforced(self):
        req = {"kind": "transaction",
               "chain": "eip155:11155111", "value_usd": 3,
               "contract": "0x" + "cd" * 20,
               "scope_contracts": ["0x" + "cd" * 20],
               "method": "transfer", "session_signer": SIGNER,
               "owner_approved": True}
        self.assertTrue(pw.sign_gate(req)["ok"])
        self.assertFalse(pw.sign_gate(
            dict(req, value_usd=50))["ok"])
        self.assertFalse(pw.sign_gate(
            dict(req, method="approve"))["ok"])
        self.assertFalse(pw.sign_gate(
            dict(req, chain="eip155:8453"))["ok"])
        grant = {"kind": "session_signer_grant",
                 "chain": "eip155:11155111",
                 "session_signer": SIGNER,
                 "owner_approved": True}
        self.assertTrue(pw.sign_gate(grant)["ok"])
        self.assertFalse(pw.sign_gate(
            dict(grant, owner_approved=False))["ok"])

    def test_gate_rejects_secrets_and_bad_input(self):
        self.assertFalse(pw.sign_gate(
            {"kind": "message", "chain": "x",
             "private_key": "abc"})["ok"])
        self.assertFalse(pw.sign_gate(
            {"kind": "nope", "chain": "x"})["ok"])
        self.assertFalse(pw.sign_gate(None)["ok"])
        self.assertFalse(pw.sign_gate(
            {"kind": "message", "chain": "x",
             "value_usd": -1})["ok"])
        out = pw.sign_gate({"kind": "typed_data",
                            "chain": "eip155:11155111"})
        self.assertTrue(out["warnings"])


class EvidenceTests(unittest.TestCase):
    def record(self, **over):
        rec = {"mode": "embedded-email",
               "target_host": "app.example.com",
               "chain": "eip155:11155111",
               "wallet_address": EVM,
               "privy_user_id": "did:privy:abcdef1234567890",
               "recorded_at": "2027-01-01T02:00:00+07:00"}
        rec.update(over)
        return rec

    def test_evidence_masks_and_hashes(self):
        out = pw.evidence_record(self.record(
            signature_hash="sha256:abc"))
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["connect_status"], "recorded")
        self.assertEqual(out["proof_status"], "recorded")
        self.assertIn("***",
                      out["record"]["privy_user_id_masked"])
        self.assertEqual(len(out["record_hash"]), 64)

    def test_evidence_not_run_without_proof(self):
        out = pw.evidence_record(self.record())
        self.assertTrue(out["ok"])
        self.assertEqual(out["proof_status"], "NOT RUN")
        bad = pw.evidence_record(self.record(
            wallet_address="nope"))
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["connect_status"], "NOT RUN")
        self.assertFalse(pw.evidence_record(
            self.record(otp="123456"))["ok"])
        self.assertFalse(pw.evidence_record(None)["ok"])
        masked = pw.evidence_record(self.record(
            privy_user_id="tester@example.com"))
        self.assertEqual(
            masked["record"]["privy_user_id_masked"],
            "t***@example.com")


class AutoCliTests(unittest.TestCase):
    def test_auto_pipeline_not_run_stages(self):
        out = pw.auto_pipeline({})
        self.assertEqual(out["catalog"]["count"], 7)
        self.assertEqual(out["plan"]["status"], "NOT RUN")
        self.assertEqual(out["sign_gate"]["status"], "NOT RUN")
        self.assertEqual(out["evidence"]["status"], "NOT RUN")
        full = pw.auto_pipeline({
            "plan": plan_bundle(),
            "sign_request": {"kind": "message",
                             "chain": "eip155:11155111"}})
        self.assertTrue(full["plan"]["ok"])
        self.assertTrue(full["sign_gate"]["ok"])

    def test_cli_all_commands(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "bundle.json"
            bundle.write_text(json.dumps(plan_bundle()))
            req = Path(tmp) / "req.json"
            req.write_text(json.dumps(
                {"kind": "message",
                 "chain": "eip155:11155111"}))
            rec = Path(tmp) / "rec.json"
            rec.write_text(json.dumps({
                "mode": "external-evm",
                "target_host": "app.example.com",
                "chain": "eip155:11155111",
                "wallet_address": EVM,
                "recorded_at": "2027-01-01T02:00:00+07:00"}))
            for argv in (["catalog"],
                         ["catalog", "--mode", "external-evm"],
                         ["plan", str(bundle)],
                         ["sign-gate", str(req)],
                         ["evidence", str(rec)],
                         ["auto"], ["auto", str(bundle)]):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    code = pw.main(argv)
                self.assertEqual(code, 0, argv)
                json.loads(buf.getvalue())
            bad = Path(tmp) / "bad.json"
            bad.write_text(json.dumps({"mode": "nope"}))
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(pw.main(["plan", str(bad)]), 2)


if __name__ == "__main__":
    unittest.main()
