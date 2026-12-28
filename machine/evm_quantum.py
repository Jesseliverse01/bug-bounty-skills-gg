#!/usr/bin/env python3
"""EVM post-quantum vault audit extension.

Ethereum has no live PQ signature precompile on L1 today. The
drafts are EIP-8051 (ML-DSA-44, expanded key), EIP-8052
(Falcon-512 split precompiles), EIP-8355 (ML-DSA standard
encodings, declined for Hegota) and the EIP-8141 frame roadmap
with a hash-based native verifier. RIP-7212 is P-256, classical,
not post-quantum. So every EVM quantum vault today verifies in
Solidity/Yul at 0.5M-5M gas, or trusts a chain-specific
precompile whose address and pricing differ per chain.

That glue is where the bugs live: a verifier contract that
accepts truncated signatures, a UserOp hash that does not bind
chainId, a 7702 delegation the classical key still controls, a
hybrid where either leg alone moves funds, a proxy admin that
is one ECDSA key.

Stdlib only, no network, no real keys. Checks take a spec dict
describing the vault design; unknown fields are NOT RUN, never
silently passed.
"""
from __future__ import annotations

import json
import sys

# Draft precompile facts, stated as of Dec 2026. None live on L1.
PRECOMPILES = {
    "EIP-8051": {"scheme": "ML-DSA-44", "gas": 4500,
                 "status": "draft",
                 "note": "expanded 20512-byte public key"},
    "EIP-8052": {"scheme": "Falcon-512", "gas": 3000,
                 "status": "draft",
                 "note": "hash-to-point 1000 + core 2000"},
    "EIP-8355": {"scheme": "ML-DSA-44/65/87", "gas": 6500,
                 "status": "declined-hegota",
                 "note": "standard encodings, +6/word"},
    "RIP-7212": {"scheme": "P-256", "gas": 3450,
                 "status": "live-l2",
                 "note": "classical, NOT post-quantum"},
}
# Solidity verifier cost bands (author measurements, ZKNox et al).
SOLIDITY_GAS = {"Falcon-512": (447047, 4818843),
                "ML-DSA-44": (790000, 1600000),
                "SLH-DSA-128s": (350000, 350000)}

CHECKS = (
    "precompile_assumption", "verifier_exact_length",
    "userop_binding", "replay_cross_chain", "hybrid_both_legs",
    "eip7702_classical_control", "proxy_admin_classical",
    "key_rotation_revocation", "create2_pubkey_binding",
    "gas_griefing_verify", "paymaster_downgrade",
    "context_domain_separation",
)


def _f(check, ok, detail, severity="high"):
    return {"check": check, "ok": ok, "detail": detail,
            "severity": severity}


def audit(spec):
    """spec keys (all optional, missing = NOT RUN):
    scheme, verifier ('solidity'|'precompile'|'chain-precompile'),
    precompile (name), exact_length_enforced, aa ('4337'|'7702'|
    '8141'|None), binds_chain_id, binds_entrypoint, binds_nonce,
    hybrid ('both'|'either'|None), classical_key_controls,
    proxy_admin ('ecdsa'|'pq'|'none'), key_rotation,
    revocation, create2_binds_pubkey, verify_gas,
    paymaster_can_downgrade, context_bound.
    """
    spec = dict(spec or {})
    findings, not_run = [], []

    def need(check, *keys):
        if any(k not in spec for k in keys):
            not_run.append(check)
            return False
        return True

    if need("precompile_assumption", "verifier"):
        v = spec["verifier"]
        if v == "precompile":
            name = spec.get("precompile", "")
            info = PRECOMPILES.get(name)
            if info is None:
                findings.append(_f(
                    "precompile_assumption", False,
                    f"unknown precompile {name!r}; no PQ "
                    "precompile is live on Ethereum L1"))
            elif info["scheme"] == "P-256":
                findings.append(_f(
                    "precompile_assumption", False,
                    "RIP-7212 is P-256 classical, not PQ"))
            elif info["status"] != "live-l1":
                findings.append(_f(
                    "precompile_assumption", False,
                    f"{name} is {info['status']}; assuming it "
                    "exists on the target chain is the bug"))
            else:
                findings.append(_f("precompile_assumption", True,
                                   "live precompile"))
        elif v == "chain-precompile":
            findings.append(_f(
                "precompile_assumption", True,
                "chain-specific precompile; verify address, "
                "input layout and gas on that chain, they are "
                "not portable", "medium"))
        else:
            findings.append(_f(
                "precompile_assumption", True,
                "Solidity/Yul verifier; cost band "
                f"{SOLIDITY_GAS.get(spec.get('scheme'), '?')} gas",
                "medium"))

    if need("verifier_exact_length", "exact_length_enforced"):
        findings.append(_f(
            "verifier_exact_length",
            bool(spec["exact_length_enforced"]),
            "signature and public key lengths enforced exactly"
            if spec["exact_length_enforced"] else
            "truncated or padded signatures may parse; "
            "Falcon/ML-DSA parsers must reject non-canonical "
            "lengths"))

    if need("userop_binding", "aa"):
        if spec["aa"] == "4337":
            missing = [k for k in ("binds_chain_id",
                                   "binds_entrypoint",
                                   "binds_nonce")
                       if not spec.get(k)]
            findings.append(_f(
                "userop_binding", not missing,
                "UserOp hash binds chain, entrypoint, nonce"
                if not missing else
                f"unbound fields {missing}: signature replays "
                "across chains, entrypoints or nonce reuse"))
        else:
            findings.append(_f("userop_binding", True,
                               f"aa={spec['aa']}, no 4337 UserOp",
                               "medium"))

    if need("replay_cross_chain", "binds_chain_id"):
        findings.append(_f(
            "replay_cross_chain", bool(spec["binds_chain_id"]),
            "chainId inside signed payload"
            if spec["binds_chain_id"] else
            "same vault on two chains accepts one signature "
            "twice; HyperEVM/Base/Arbitrum deployments share "
            "addresses via CREATE2"))

    if need("hybrid_both_legs", "hybrid"):
        h = spec["hybrid"]
        findings.append(_f(
            "hybrid_both_legs", h in (None, "both"),
            "both legs required" if h == "both" else
            "either-leg hybrid: breaking the classical key "
            "alone moves funds, PQ leg is decoration"
            if h == "either" else "no hybrid"))

    if need("eip7702_classical_control", "aa"):
        bad = spec["aa"] == "7702" and spec.get(
            "classical_key_controls", True)
        findings.append(_f(
            "eip7702_classical_control", not bad,
            "7702 delegation stays ECDSA-controlled; a leaked "
            "or quantum-broken classical key re-delegates or "
            "drains regardless of the PQ verifier"
            if bad else "no classical-control delegation"))

    if need("proxy_admin_classical", "proxy_admin"):
        bad = spec["proxy_admin"] == "ecdsa"
        findings.append(_f(
            "proxy_admin_classical", not bad,
            "upgrade admin is one ECDSA key: PQ vault behind a "
            "classical proxy is classical"
            if bad else f"proxy_admin={spec['proxy_admin']}"))

    if need("key_rotation_revocation", "key_rotation",
            "revocation"):
        ok = bool(spec["key_rotation"] and spec["revocation"])
        findings.append(_f(
            "key_rotation_revocation", ok,
            "rotation and revocation both present" if ok else
            "no rotation/revocation path: one leaked PQ key "
            "is permanent, and a broken scheme cannot be "
            "deprecated"))

    if need("create2_pubkey_binding", "create2_binds_pubkey"):
        findings.append(_f(
            "create2_pubkey_binding",
            bool(spec["create2_binds_pubkey"]),
            "counterfactual address commits to the PQ pubkey"
            if spec["create2_binds_pubkey"] else
            "funded counterfactual address can be claimed "
            "with a different key at deploy time"))

    if need("gas_griefing_verify", "verify_gas"):
        gas = int(spec["verify_gas"])
        findings.append(_f(
            "gas_griefing_verify", gas <= 2000000,
            f"verify costs {gas} gas; bundler/paymaster "
            "simulation griefing and validation gas limits "
            "decide whether ops land at all"
            if gas > 2000000 else f"verify {gas} gas",
            "medium"))

    if need("paymaster_downgrade", "paymaster_can_downgrade"):
        findings.append(_f(
            "paymaster_downgrade",
            not spec["paymaster_can_downgrade"],
            "paymaster or bundler policy can substitute a "
            "classical-only path"
            if spec["paymaster_can_downgrade"] else
            "no downgrade path via paymaster"))

    if need("context_domain_separation", "context_bound"):
        findings.append(_f(
            "context_domain_separation",
            bool(spec["context_bound"]),
            "context/domain string bound into signed message"
            if spec["context_bound"] else
            "signature valid in one app/context replays in "
            "another vault using the same key"))

    failed = [f for f in findings if not f["ok"]]
    return {"ok": not failed and not not_run,
            "verdict": ("fail" if failed else
                        "incomplete" if not_run else "pass"),
            "findings": findings, "failed": failed,
            "not_run": not_run,
            "denominator": f"{len(findings)}/{len(CHECKS)} "
                           "checks run"}


def example():
    return {
        "vulnerable": {
            "scheme": "Falcon-512", "verifier": "precompile",
            "precompile": "RIP-7212",
            "exact_length_enforced": False, "aa": "7702",
            "binds_chain_id": False, "binds_entrypoint": False,
            "binds_nonce": True, "hybrid": "either",
            "classical_key_controls": True,
            "proxy_admin": "ecdsa", "key_rotation": False,
            "revocation": False, "create2_binds_pubkey": False,
            "verify_gas": 4818843,
            "paymaster_can_downgrade": True,
            "context_bound": False},
        "safe": {
            "scheme": "ML-DSA-44", "verifier": "solidity",
            "exact_length_enforced": True, "aa": "4337",
            "binds_chain_id": True, "binds_entrypoint": True,
            "binds_nonce": True, "hybrid": "both",
            "classical_key_controls": False,
            "proxy_admin": "none", "key_rotation": True,
            "revocation": True, "create2_binds_pubkey": True,
            "verify_gas": 1200000,
            "paymaster_can_downgrade": False,
            "context_bound": True},
    }


def self_test():
    ex = example()
    vuln, safe = audit(ex["vulnerable"]), audit(ex["safe"])
    empty = audit({})
    assert vuln["verdict"] == "fail" and len(vuln["failed"]) >= 8
    assert safe["verdict"] == "pass", safe
    assert empty["verdict"] == "incomplete" and empty["not_run"]
    return {"ok": True, "vulnerable_failed": len(vuln["failed"]),
            "safe": safe["verdict"]}


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "self-test":
        print(json.dumps(self_test(), indent=2))
        return 0
    if argv and argv[0] == "example":
        print(json.dumps(example(), indent=2))
        return 0
    if argv and argv[0] == "audit":
        spec = json.loads(argv[1]) if len(argv) > 1 else {}
        print(json.dumps(audit(spec), indent=2))
        return 0
    print(__doc__)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
