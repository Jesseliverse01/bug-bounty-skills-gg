#!/usr/bin/env python3
"""Lab: weak vs hardened AD configuration fixtures.

Detection only. Fixtures are observed-configuration specs;
nothing is probed, relayed, roasted, or extracted.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]
                       / "machine"))
import ad_protocol_audit as ad  # noqa: E402

WEAK = {"hosts": [{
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
                        "nbtns_enabled": True},
    "delegation": {"unconstrained": ["app01"],
                   "constrained_to_any": []}}]}

HARDENED = {"hosts": [{
    "host": "dc1",
    "smb": {"signing_required": True, "smb1_enabled": False},
    "ldap": {"signing_required": True,
             "channel_binding": "always",
             "anonymous_bind": False},
    "kerberos": {"rc4_enabled": False, "accounts": [
        {"name": "svc-sql", "preauth_required": True,
         "spn": True, "privileged": False,
         "encryption_types": ["aes256", "aes128"]}]},
    "ntlm": {"ntlmv1_enabled": False, "epa_required": True},
    "name_resolution": {"llmnr_enabled": False,
                        "nbtns_enabled": False},
    "delegation": {"unconstrained": [],
                   "constrained_to_any": []}}]}

RECON = ("dc1: SMB signing disabled\n"
         "ldap channel binding: never\n"
         "svc-sql pre-authentication not required\n")


def main():
    weak = ad.audit_spec(WEAK)
    hard = ad.audit_spec(HARDENED)
    scan = ad.scan_text(RECON)
    auto = ad.auto_pipeline({"spec": WEAK, "text": RECON})
    checks = {
        "weak_is_relay_surface":
            weak["verdict"] == "relay-surface",
        "chain_possible_not_proven":
            weak["relay_chain"]["level"] == "possible",
        "hardened_clean": hard["verdict"] == "no-gaps-seen",
        "hardened_no_findings": hard["findings"] == [],
        "scan_flags_three": len(scan["findings"]) == 3,
        "auto_relay_surface": auto["verdict"] == "relay-surface",
        "empty_incomplete":
            ad.audit_spec({})["verdict"] == "incomplete",
    }
    print(json.dumps({"checks": checks,
                      "weak_findings": len(weak["findings"])},
                     indent=2))
    if not all(checks.values()):
        print("LAB FAIL")
        return 1
    print("LAB PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
