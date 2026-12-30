import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ad_protocol_audit as ad  # noqa: E402
import mcp_server  # noqa: E402
import stitch  # noqa: E402

WEAK_HOST = {
    "host": "dc1",
    "smb": {"signing_required": False, "smb1_enabled": True},
    "ldap": {"signing_required": False,
             "channel_binding": "never",
             "anonymous_bind": True},
    "kerberos": {"rc4_enabled": True, "accounts": [
        {"name": "svc-sql", "preauth_required": False,
         "spn": True, "privileged": True,
         "encryption_types": ["rc4"]}]},
    "ntlm": {"ntlmv1_enabled": True, "epa_required": False},
    "name_resolution": {"llmnr_enabled": True,
                        "nbtns_enabled": False},
    "delegation": {"unconstrained": ["app01"],
                   "constrained_to_any": []}}


class AdProtocolTest(unittest.TestCase):
    def test_weak_is_relay_surface(self):
        result = ad.audit_spec({"hosts": [WEAK_HOST]})
        self.assertEqual(result["verdict"], "relay-surface")
        self.assertEqual(result["relay_chain"]["level"],
                         "possible")
        checks = {f["check"] for f in result["findings"]}
        self.assertTrue({"smb-signing", "ldap-signing",
                         "ldap-channel-binding",
                         "kerberos-preauth", "ntlm-version",
                         "name-resolution-fallback",
                         "delegation"} <= checks)
        self.assertTrue(all(f["level"] == "potential"
                            for f in result["findings"]))

    def test_no_capture_leg_no_chain(self):
        host = dict(WEAK_HOST)
        host["name_resolution"] = {"llmnr_enabled": False,
                                   "nbtns_enabled": False}
        result = ad.audit_spec({"hosts": [host]})
        self.assertEqual(result["verdict"], "hardening-gaps")
        self.assertIsNone(result["relay_chain"])

    def test_hardened_clean(self):
        result = ad.audit_spec({"hosts": [{
            "host": "dc1",
            "smb": {"signing_required": True,
                    "smb1_enabled": False},
            "ldap": {"signing_required": True,
                     "channel_binding": "always",
                     "anonymous_bind": False},
            "kerberos": {"rc4_enabled": False, "accounts": [
                {"name": "svc", "preauth_required": True,
                 "spn": True, "privileged": False,
                 "encryption_types": ["aes256"]}]},
            "ntlm": {"ntlmv1_enabled": False,
                     "epa_required": True},
            "name_resolution": {"llmnr_enabled": False,
                                "nbtns_enabled": False},
            "delegation": {"unconstrained": [],
                           "constrained_to_any": []}}]})
        self.assertEqual(result["verdict"], "no-gaps-seen")
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["denominator"]["not_run"], [])

    def test_partial_spec_incomplete_denominator(self):
        result = ad.audit_spec({"hosts": [{
            "host": "ws1",
            "smb": {"signing_required": True}}]})
        self.assertEqual(result["verdict"], "incomplete")
        not_run = {n["check"] for n in
                   result["denominator"]["not_run"]}
        self.assertIn("ldap-signing", not_run)
        self.assertIn("kerberos-preauth", not_run)

    def test_empty_incomplete(self):
        self.assertEqual(ad.audit_spec({})["verdict"],
                         "incomplete")
        self.assertEqual(ad.auto_pipeline({})["verdict"],
                         "incomplete")

    def test_channel_binding_when_supported_low(self):
        result = ad.audit_spec({"hosts": [{
            "host": "dc1",
            "ldap": {"channel_binding": "when_supported"}}]})
        bands = [f["band"] for f in result["findings"]
                 if f["check"] == "ldap-channel-binding"]
        self.assertEqual(bands, ["low"])

    def test_scan_text_signals_and_absence(self):
        result = ad.scan_text(
            "SMB signing disabled\nLLMNR enabled\n")
        checks = {f["check"] for f in result["findings"]}
        self.assertEqual(checks, {"smb-signing",
                                  "name-resolution-fallback"})
        not_run = {n["check"] for n in
                   result["denominator"]["not_run"]}
        self.assertIn("ldap-signing", not_run)
        self.assertEqual(ad.scan_text("nothing here")
                         ["verdict"], "none-seen")

    def test_auto_pipeline_denominator(self):
        result = ad.auto_pipeline({"spec": {"hosts": [
            WEAK_HOST]}})
        self.assertEqual(result["verdict"], "relay-surface")
        self.assertEqual(result["denominator"]["stages_run"],
                         ["audit"])
        self.assertEqual(
            result["denominator"]["not_run"][0]["stage"],
            "scan")

    def test_mcp_and_stitch_wiring(self):
        for name in ("ad_audit", "ad_scan", "ad_auto"):
            self.assertIn(name, mcp_server.TOOLS)
        self.assertEqual(len(mcp_server.TOOLS), 171)
        self.assertIn("ad_protocol_audit",
                      stitch.LANE_REGISTRY)


if __name__ == "__main__":
    unittest.main()
