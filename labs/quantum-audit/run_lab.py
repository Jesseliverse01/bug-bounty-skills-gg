#!/usr/bin/env python3
"""Quantum audit lab: vulnerable and safe fixtures, one machine.

Runs machine/quantum_audit.py against a deliberately vulnerable
post-quantum configuration and a safe twin, plus the mutation
sweep. Deterministic, local, no real keys or targets. The toy
signatures are keyed hashes; what transfers is the check shape.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]
                       / "machine"))
import quantum_audit  # noqa: E402

VULNERABLE = {
    "surface_text": "dilithium signatures, kyber key exchange, "
                    "hybrid fallback negotiation, liboqs",
    "artifact": {
        "parameter_set": "ML-DSA-44",
        "signature_len": 64,
        "public_key_len": 1312,
        "context": "other-protocol",
        "expected_context": "vault",
        "signed_fields": ["amount"],
        "required_fields": ["amount", "destination", "nonce"],
    },
    "config": {
        "allowed_parameter_sets": ["ML-DSA-44", "DILITHIUM2"],
        "minimum_parameter_set": "ML-DSA-65",
        "negotiated_parameter_set": "ML-DSA-44",
        "hybrid_required_legs": ["x25519", "ml-kem-768"],
        "hybrid_present_legs": ["x25519"],
        "classical_fallback_allowed": True,
    },
}

SAFE = quantum_audit.example()


def run():
    vulnerable = quantum_audit.audit(VULNERABLE)
    safe = quantum_audit.audit(SAFE)
    sweep = quantum_audit.mutation_sweep("ML-DSA-65")
    checks = {
        "vulnerable_fails": vulnerable["verdict"] == "fail",
        "vulnerable_catches_downgrade":
            "downgrade" in vulnerable["failed_checks"],
        "vulnerable_catches_leg_removal":
            "hybrid-legs" in vulnerable["failed_checks"],
        "vulnerable_catches_context":
            "context-binding" in vulnerable["failed_checks"],
        "vulnerable_catches_binding":
            "message-binding" in vulnerable["failed_checks"],
        "legacy_names_flagged":
            bool(vulnerable["surface"]["legacy_names"]),
        "safe_passes": safe["verdict"] == "pass",
        "sweep_rejects_all":
            sweep["safe_rejected"] == sweep["attack_count"],
        "sweep_honest_accepted": sweep["honest_accepted"],
        "downgrade_mutation_present":
            "parameter-downgrade" in sweep["mutations"],
    }
    return {"ok": all(checks.values()), "checks": checks,
            "vulnerable_failed": vulnerable["failed_checks"],
            "safe_verdict": safe["verdict"],
            "sweep": {k: sweep[k] for k in
                      ("parameter_set", "safe_rejected",
                       "attack_count", "vulnerable_accepted")}}


def main():
    result = run()
    print(json.dumps(result, indent=2))
    print("PASS" if result["ok"] else "FAIL")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
