#!/usr/bin/env python3
"""Lab: Privy connect wallet lane on local fixtures only.

Embedded email plan stays in scope and NOT RUN until an
evidence record lands, secret values and one-time codes are
refused, a session signer grant needs owner approval and
bounded scope, value signatures stop for the owner, and
evidence masks the Privy user id while keeping the wallet
address.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import privy_wallet as pw  # noqa: E402

EVM = "0x" + "ab" * 20
CONTRACT = "0x" + "cd" * 20
SIGNER = {
    "chains": ["eip155:11155111"],
    "contracts": [CONTRACT],
    "methods": ["transfer"],
    "max_value_usd": 5,
    "expires_at": "2027-01-02T00:00:00+07:00",
}


def main():
    assert pw.catalog()["count"] == 7
    plan = pw.connect_plan({
        "mode": "embedded-email",
        "target_url": "https://app.example.com/login",
        "scope_hosts": ["app.example.com"],
        "chain": "eip155:11155111",
        "test_account": True,
        "wallet_address": EVM,
    })
    assert plan["ok"] and plan["status"] == "NOT RUN", plan
    assert "one-time code entry" in plan["hard_stops"]

    refused = pw.connect_plan({
        "mode": "embedded-email",
        "target_url": "https://app.example.com",
        "scope_hosts": ["app.example.com"],
        "chain": "eip155:11155111",
        "test_account": True,
        "otp": "123456",
    })
    assert refused["ok"] is False, refused

    grant = pw.connect_plan({
        "mode": "session-signer",
        "target_url": "https://app.example.com",
        "scope_hosts": ["app.example.com"],
        "chain": "eip155:11155111",
        "test_account": True,
        "session_signer": SIGNER,
    })
    assert grant["ok"] is False, grant
    grant["problems"] = []
    approved = pw.connect_plan({
        "mode": "session-signer",
        "target_url": "https://app.example.com",
        "scope_hosts": ["app.example.com"],
        "chain": "eip155:11155111",
        "test_account": True,
        "owner_approved": True,
        "session_signer": SIGNER,
    })
    assert approved["ok"], approved

    gate = pw.sign_gate({
        "kind": "transaction", "chain": "eip155:1",
        "value_usd": 10, "contract": CONTRACT,
        "scope_contracts": [CONTRACT],
    })
    assert gate["decision"] == "block", gate
    assert gate["requires_owner"] is True

    evidence = pw.evidence_record({
        "mode": "embedded-email",
        "target_host": "app.example.com",
        "chain": "eip155:11155111",
        "wallet_address": EVM,
        "privy_user_id": "did:privy:abcdef1234567890",
        "signature_hash": "sha256:abc",
        "recorded_at": "2027-01-01T02:00:00+07:00",
    })
    assert evidence["ok"], evidence
    assert evidence["proof_status"] == "recorded"
    assert "***" in evidence["record"]["privy_user_id_masked"]

    auto = pw.auto_pipeline({})
    assert auto["plan"]["status"] == "NOT RUN"
    print("privy-wallet lab PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
