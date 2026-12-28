#!/usr/bin/env python3
"""Quantum proof lab: vulnerable spec must prove, safe spec
must stay potential. Without forge both stay potential and the
lab says so instead of pretending."""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]
                       / "machine"))
import quantum_proof as qp  # noqa: E402

VULN = {"exact_length_enforced": False, "hybrid": "either",
        "binds_nonce": False, "binds_chain_id": False,
        "context_bound": False, "binds_amount": False,
        "registration_pop_required": False,
        "scheme": "Falcon-512"}
SAFE = dict(qp.REFERENCE_SPEC)


def main():
    with tempfile.TemporaryDirectory() as tmp:
        vuln = qp.run_proof(VULN, out_dir=str(Path(tmp) / "v"))
        safe = qp.run_proof(SAFE, out_dir=str(Path(tmp) / "s"))
        print("vulnerable:", vuln["status"], vuln["level"],
              vuln["upgrade"].get("proven_attacks"))
        print("safe:", safe["status"], safe["level"],
              safe["upgrade"]["reason"])
        print("evidence:", vuln["evidence_sha256"][:16],
              safe["evidence_sha256"][:16])
        assert Path(vuln["provenance_path"]).exists()
        if vuln["status"] == "run":
            assert vuln["level"] == "proven"
            assert safe["level"] == "potential"
            assert vuln["differential"]["over_acceptance"]
        else:
            assert vuln["level"] == "potential"
            print("forge missing: proof NOT RUN, potential kept")
    print("quantum-proof lab PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
