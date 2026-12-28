"""Tests for the solana-signature-vault lab model and skill wiring."""
import importlib.util
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "labs" / "solana-signature-vault" / "run_lab.py"
SKILL = (ROOT / "skills" / "curated" / "solana-signature-vault-audit"
         / "SKILL.md")


def _load_lab():
    spec = importlib.util.spec_from_file_location("sig_vault_lab", LAB)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SignatureVaultLabTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = _load_lab()

    def test_all_cases_safe_rejects_and_legit_passes(self):
        cases = self.lab.run_cases()
        self.assertEqual(len(cases), 10)
        for case in cases:
            self.assertTrue(case["safe_rejects_attack"], case["case"])
            self.assertTrue(case["safe_accepts_legit"], case["case"])

    def test_vulnerable_model_accepts_the_glue_attacks(self):
        cases = {c["case"]: c for c in self.lab.run_cases()}
        for name in ("truncated-ml-dsa-signature",
                     "ml-dsa-context-replay",
                     "sysvar-instruction-substitution",
                     "pda-account-substitution",
                     "order-replay",
                     "close-reopen-old-order",
                     "token-program-substitution",
                     "amount-fee-overflow"):
            self.assertTrue(cases[name]["vulnerable_accepts_attack"],
                            name)
        # Amount binding holds even in the vulnerable model: the
        # signed message covers the amount, so swapping it breaks
        # both signatures. Recorded honestly, not forced.
        self.assertFalse(
            cases["amount-swapped-after-signing"]
            ["vulnerable_accepts_attack"])

    def test_mutation_sweep_rejects_everything_but_seed(self):
        sweep = self.lab.mutation_sweep()
        self.assertEqual(sweep["rejected"], sweep["mutations"])
        self.assertTrue(sweep["honest_accepted"])

    def test_mldsa_strict_length_and_context(self):
        lab = self.lab
        sig = lab.mldsa_sign(b"k", b"msg", b"ctx")
        self.assertEqual(len(sig), lab.MLDSA_SIG_LEN)
        self.assertTrue(lab.mldsa_verify(b"k", b"msg", sig, b"ctx"))
        self.assertFalse(lab.mldsa_verify(b"k", b"msg", sig[:64], b"ctx"))
        self.assertFalse(lab.mldsa_verify(b"k", b"msg", sig, b"other"))

    def test_skill_wired_into_preset_and_index(self):
        preset = (ROOT / "skills" / "curated"
                  / "bug-bounty-preset-gacor" / "SKILL.md").read_text()
        self.assertIn("solana-signature-vault-audit", preset)
        index = (ROOT / "INDEX.md").read_text()
        self.assertIn("curated/solana-signature-vault-audit", index)
        self.assertTrue(SKILL.exists())

    def test_router_surfaces_skill_for_solana_vault(self):
        from stitch import route_skills
        routed = route_skills(
            "hunt", "solana signature vault ml-dsa pinocchio")["routed"]
        names = [entry["name"] for entry in routed]
        self.assertIn("solana-signature-vault-audit", names)


if __name__ == "__main__":
    unittest.main()
