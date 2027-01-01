import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import broken_link as bl  # noqa: E402
import mcp_server  # noqa: E402

PAGE = {"url": "https://shop.example/login",
        "html": '<script src="https://old.example.net/app.js"></script>'
                '<link rel="stylesheet" '
                'href="https://css.example.org/s.css">'
                '<iframe src="https://frame.example.io/f"></iframe>'
                '<img src="https://img.example.dev/i.png">'
                '<a href="https://nav.example.com/p">x</a>'
                '<form action="https://pay.example.co.id/go"></form>'
                '<script>fetch("https://api.example.app/v1")</script>'
                '<script src="/local.js"></script>'}


class BrokenLink(unittest.TestCase):
    def test_extract_trust_classes_and_local_skipped(self):
        out = bl.extract({"pages": [PAGE]})
        trusts = {r["kind"]: r["trust"] for r in out["refs"]}
        self.assertEqual(trusts["script src"], "executable")
        self.assertEqual(trusts["stylesheet"], "passive")
        self.assertEqual(trusts["iframe src"], "active")
        self.assertEqual(trusts["img src"], "passive")
        self.assertEqual(trusts["a href"], "navigation")
        self.assertEqual(trusts["form action"], "active")
        self.assertEqual(trusts["inline fetch"], "active")
        self.assertTrue(all("local.js" not in r["url"]
                            for r in out["refs"]))
        form = [r for r in out["refs"]
                if r["kind"] == "form action"][0]
        self.assertEqual(form["domain"], "example.co.id")

    def test_extract_empty_not_run_not_clean(self):
        out = bl.extract({})
        self.assertEqual(out["status"], "NOT RUN")
        self.assertIn("not clean", out["reason"])

    def test_fixture_ranking_and_severity_verbatim(self):
        out = bl.fixture()
        self.assertEqual(out["findings"], 0)
        top = out["candidates"][0]
        self.assertEqual(top["trust"], "executable")
        self.assertEqual(top["domain"], "example.net")
        self.assertEqual(top["claimed_severity"], "High")
        self.assertEqual(out["claimed_severity"], "High")
        kinds = [c["trust"] for c in out["candidates"]]
        self.assertEqual(kinds[-1], "navigation")
        self.assertTrue(all(c["domain"] != "example.dev"
                            for c in out["candidates"]))
        self.assertEqual(len(out["unknown"]), 1)
        self.assertEqual(out["unknown"][0]["live_check"], "NOT RUN")

    def test_unknown_never_clean_or_available(self):
        out = bl.assess({"pages": [PAGE], "domain_records": {}})
        self.assertEqual(out["leads"], 0)
        self.assertTrue(out["unknown"])
        self.assertTrue(all(u["state"] == "unknown"
                            for u in out["unknown"]))

    def test_available_needs_evidence(self):
        bundle = {"pages": [PAGE], "domain_records": {
            "example.net": {"available": True}}}
        out = bl.assess(bundle)
        self.assertTrue(all(c["domain"] != "example.net"
                            for c in out["candidates"]))

    def test_expiry_days_states(self):
        for days, state in [(10, "expiring_soon"),
                            (-5, "expired_grace"),
                            (-60, "pending_delete")]:
            out = bl.assess({"pages": [PAGE], "domain_records": {
                "example.net": {"expires_days": days}}})
            self.assertEqual(out["candidates"][0]["state"], state)

    def test_guards_suppress_parked_and_cdn(self):
        page = {"url": "https://shop.example/",
                "html": '<script src="https://x.parked.example.net/'
                        'a.js"></script><script src="https://cdn.'
                        'cloudfront.net/b.js"></script>'}
        out = bl.assess({"pages": [page], "domain_records": {
            "example.net": {"state": "expired_grace",
                            "parked": True},
            "cloudfront.net": {"state": "expired_grace"}}})
        self.assertEqual(out["leads"], 0)
        self.assertEqual(len(out["suppressed"]), 2)

    def test_cname_dangling_routed_to_takeover(self):
        out = bl.assess({"pages": [PAGE], "domain_records": {
            "example.net": {"cname_dangling": True,
                            "state": "expired_grace"}}})
        self.assertEqual(len(out["routed"]), 1)
        self.assertEqual(out["routed"][0]["route"],
                         "subdomain-takeover")
        self.assertTrue(all(c["domain"] != "example.net"
                            for c in out["candidates"]))

    def test_proof_plan_arms_auto_register(self):
        out = bl.proof_plan({
            "pages": [PAGE], "claimed_severity": "High",
            "domain_records": {
                "example.net": {"state": "available_candidate",
                                "evidence": "registrar record"}}})
        plan = out["plans"][0]
        self.assertNotIn("auto-register the domain",
                         plan["blocked"])
        self.assertIn("owner-armed", plan["auto_register"])
        self.assertEqual(plan["status"], "NOT RUN")
        self.assertEqual(plan["claimed_severity"], "High")

    def _register_bundle(self, **config):
        base = {"armed": True, "max_price": 20,
                "currency": "USD",
                "allowlist": ["example.net"]}
        base.update(config)
        return {"pages": [PAGE], "claimed_severity": "High",
                "domain_records": {
                    "example.net": {
                        "state": "available_candidate",
                        "evidence": "registrar record"}},
                "auto_register": base}

    def _transport(self, price="11.08", avail="yes",
                   premium="no", create_status="SUCCESS"):
        calls = []

        def call(method, url, headers, body):
            calls.append((method, url, headers, body))
            if "checkDomain" in url:
                return 200, {"status": "SUCCESS", "response": {
                    "avail": avail, "price": price,
                    "premium": premium}}
            return 200, {"status": create_status,
                         "orderId": "ord-1",
                         "requestId": "req-1"}

        return call, calls

    def test_register_armed_within_cap_executes(self):
        call, calls = self._transport()
        out = bl.register(
            self._register_bundle(), transport=call,
            environ={"PORKBUN_API_KEY": "pk-test",
                     "PORKBUN_SECRET_API_KEY": "sk-test"})
        self.assertEqual(out["status"], "registered")
        self.assertEqual(out["quoted_price"], "11.08")
        self.assertEqual(out["order_id"], "ord-1")
        self.assertEqual(out["claimed_severity"], "High")
        self.assertEqual(out["ledger"]["status"], "registered")
        self.assertNotIn("sk-test", str(out))
        self.assertEqual(len(calls), 2)
        self.assertIn("checkDomain/example.net", calls[0][1])
        self.assertIn("domain/create/example.net", calls[1][1])
        self.assertEqual(calls[1][3]["cost"], 1108)
        self.assertEqual(calls[1][3]["agreeToTerms"], "yes")
        self.assertFalse(calls[1][3]["dryRun"])

    def test_register_above_cap_and_premium_abort(self):
        env = {"PORKBUN_API_KEY": "pk",
               "PORKBUN_SECRET_API_KEY": "sk"}
        call, calls = self._transport(price="25.00")
        out = bl.register(self._register_bundle(),
                          transport=call, environ=env)
        self.assertEqual(out["status"], "above_cap")
        self.assertEqual(len(calls), 1)
        call, calls = self._transport(premium="yes")
        out = bl.register(self._register_bundle(),
                          transport=call, environ=env)
        self.assertEqual(out["status"], "premium")
        self.assertEqual(len(calls), 1)
        call, _ = self._transport(avail="no")
        out = bl.register(self._register_bundle(),
                          transport=call, environ=env)
        self.assertEqual(out["status"], "not_available")

    def test_register_unarmed_unknown_and_missing_env(self):
        bundle = self._register_bundle(armed=False)
        out = bl.register(bundle)
        self.assertEqual(out["status"], "not_armed")
        self.assertIn("armed=true", out["reason"])
        bundle = self._register_bundle()
        bundle["domain_records"] = {}
        bundle["domain"] = "example.net"
        out = bl.register(bundle, environ={})
        self.assertEqual(out["status"], "NOT RUN")
        self.assertIn("unknown stays unknown", out["reason"])
        out = bl.register(self._register_bundle(), environ={})
        self.assertEqual(out["status"], "NOT RUN")
        self.assertIn("PORKBUN_API_KEY", out["reason"])

    def test_register_idempotent_and_dry_run(self):
        bundle = self._register_bundle()
        bundle["owned_domains"] = ["example.net"]
        call, calls = self._transport()
        out = bl.register(bundle, transport=call, environ={})
        self.assertEqual(out["status"], "already_registered")
        self.assertTrue(out["idempotent"])
        self.assertEqual(calls, [])
        call, calls = self._transport()
        out = bl.register(
            self._register_bundle(dry_run=True), transport=call,
            environ={"PORKBUN_API_KEY": "pk",
                     "PORKBUN_SECRET_API_KEY": "sk"})
        self.assertEqual(out["status"], "dry_run")
        self.assertTrue(calls[1][3]["dryRun"])

    def test_register_allowlist_and_candidate_id(self):
        env = {"PORKBUN_API_KEY": "pk",
               "PORKBUN_SECRET_API_KEY": "sk"}
        out = bl.register(
            self._register_bundle(allowlist=["other.example"]),
            environ=env)
        self.assertEqual(out["status"], "not_allowlisted")
        assessed = bl.assess(self._register_bundle())
        cand = assessed["candidates"][0]
        self.assertTrue(cand["candidate_id"])
        self.assertEqual(cand["evidence"], "registrar record")
        bundle = self._register_bundle(
            allowlist=[], candidate_ids=[cand["candidate_id"]])
        bundle["candidate_id"] = cand["candidate_id"]
        call, _ = self._transport()
        out = bl.register(bundle, transport=call, environ=env)
        self.assertEqual(out["status"], "registered")
        self.assertEqual(out["candidate_id"],
                         cand["candidate_id"])

    def test_register_errors_ledger_and_bad_config(self):
        env = {"PORKBUN_API_KEY": "pk",
               "PORKBUN_SECRET_API_KEY": "sk"}
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Path(tmp) / "nested" / "ledger.jsonl"
            call, _ = self._transport(create_status="ERROR")
            out = bl.register(
                self._register_bundle(ledger_path=str(ledger)),
                transport=call, environ=env)
            self.assertEqual(out["status"], "registrar_error")
            saved = json.loads(ledger.read_text().strip())
            self.assertEqual(saved["status"], "registrar_error")
            self.assertEqual(saved["credential_env"],
                             ["PORKBUN_API_KEY",
                              "PORKBUN_SECRET_API_KEY"])
            self.assertNotIn("sk", ledger.read_text()
                             .replace("PORKBUN_SECRET_API_KEY", ""))

        def boom(method, url, headers, body):
            raise OSError("offline")

        out = bl.register(self._register_bundle(),
                          transport=boom, environ=env)
        self.assertEqual(out["status"], "registrar_error")
        self.assertIn("OSError", out["reason"])
        for config, status in [
                ({"registrar": "other"}, "unsupported"),
                ({"currency": "IDR"}, "unsupported"),
                ({"max_price": "nope"}, "not_armed"),
                ({"api_key_env": "not a name"}, "not_armed")]:
            out = bl.register(self._register_bundle(**config),
                              environ=env)
            self.assertEqual(out["status"], status)
        bundle = self._register_bundle()
        bundle["candidate"] = {
            "domain": "example.net",
            "state": "available_candidate",
            "evidence": "registrar record",
            "guards": ["reserved name"]}
        out = bl.register(bundle, environ=env)
        self.assertEqual(out["status"], "reserved")
        self.assertEqual(bl.register("nope")["status"], "rejected")

    def test_auto_and_mcp_wiring(self):
        out = bl.auto_pipeline({"pages": [PAGE]})
        self.assertEqual(out["findings"], 0)
        self.assertEqual(out["register"]["status"], "not_armed")
        self.assertEqual(len(mcp_server.TOOLS), 268)
        for name in ("broken_link_extract", "broken_link_assess",
                     "broken_link_proof", "broken_link_register",
                     "broken_link_fixture", "broken_link_auto"):
            self.assertIn(name, mcp_server.TOOLS)


if __name__ == "__main__":
    unittest.main()
