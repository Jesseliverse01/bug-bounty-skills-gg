import sys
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

    def test_proof_plan_stops_before_purchase(self):
        out = bl.proof_plan({
            "pages": [PAGE], "claimed_severity": "High",
            "domain_records": {
                "example.net": {"state": "available_candidate",
                                "evidence": "registrar record"}}})
        plan = out["plans"][0]
        self.assertIn("buy or register the domain", plan["out_of_scope"])
        self.assertNotIn("broken_link_register", mcp_server.TOOLS)
        self.assertEqual(plan["status"], "NOT RUN")
        self.assertEqual(plan["claimed_severity"], "High")

    def test_auto_and_mcp_wiring(self):
        out = bl.auto_pipeline({"pages": [PAGE]})
        self.assertEqual(out["findings"], 0)
        self.assertEqual(len(mcp_server.TOOLS), 311)
        for name in ("broken_link_extract", "broken_link_assess",
                     "broken_link_proof", "broken_link_fixture",
                     "broken_link_auto"):
            self.assertIn(name, mcp_server.TOOLS)


if __name__ == "__main__":
    unittest.main()
