#!/usr/bin/env python3
"""Quantum proof stage: potential finding -> proven, or it stays
potential.

The audit stages read source and label checks. That produces
potential findings. This module is the execution step between
mutate and verdict:

1. Generate a runnable Foundry PoC from the inferred vault spec.
   The model vault encodes exactly the behaviour the audit
   inferred (exact-length or not, hybrid either-leg or both,
   nonce/chain/context binding or not), nothing more.
2. Execute the mutations against it with a local forge, or on a
   fork when a fork URL is supplied. Fork tests simulate
   locally; no live transaction is ever sent.
3. Upgrade potential to proven only when an attack mutation is
   accepted AND the honest control passes. A missing forge, a
   failed control, or rejected mutations leave the finding
   potential, labelled as such.

The evidence bundle hashes the PoC sources, the spec, and the
forge output, so a reviewer can re-run the exact bundle and get
the same hash. Submit stays the owner's decision; there is no
submit path here.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ATTACKS = ("truncated_signature", "field_swap_amount",
           "context_swap", "hybrid_leg_drop", "replay_nonce",
           "cross_chain_replay", "cross_protocol_replay",
           "weak_key_registration")
# Falcon (FN-DSA) boundary sizes: signature and public key
# lengths where off-by-one acceptance hides.
FALCON_BOUNDARIES = {
    "Falcon-512": {"signature": 666, "public_key": 897},
    "Falcon-1024": {"signature": 1280, "public_key": 1793},
}

VAULT_SOL = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Model vault generated from the inferred audit spec. The flags
// encode what the audit proved about the target design; the
// signature is a keyed digest standing in for the PQ verifier,
// so what is proven here is the binding behaviour, not the
// cryptography.
contract ProofVault {
    bool public exactLength;
    bool public hybridBoth;
    bool public bindsNonce;
    bool public bindsChain;
    bool public bindsContext;
    bool public bindsAmount;
    bool public popRequired;
    bytes32 public pqKeyHash;
    mapping(uint256 => bool) public usedNonce;
    uint256 public released;

    constructor(bool exactLength_, bool hybridBoth_,
                bool bindsNonce_, bool bindsChain_,
                bool bindsContext_, bool bindsAmount_,
                bool popRequired_) {
        exactLength = exactLength_;
        hybridBoth = hybridBoth_;
        bindsNonce = bindsNonce_;
        bindsChain = bindsChain_;
        bindsContext = bindsContext_;
        bindsAmount = bindsAmount_;
        popRequired = popRequired_;
    }

    // Registration: without proof of possession anyone can
    // register a degenerate or attacker key over the vault.
    function registerKey(bytes32 newKeyHash,
                         bytes calldata pop) external {
        if (popRequired) {
            require(pop.length == 32 && bytes32(pop)
                == keccak256(abi.encodePacked(
                    "POP", newKeyHash, msg.sender)),
                "proof of possession required");
        }
        pqKeyHash = newKeyHash;
    }

    function releaseByRegistered(uint256 amount) external {
        require(pqKeyHash != bytes32(0)
                || !popRequired, "no key registered");
        released += amount;
    }

    function digest(uint256 amount, address to, bytes32 context,
                    uint256 nonce) public view returns (bytes32) {
        return keccak256(abi.encodePacked(
            "PQ-VAULT",
            bindsAmount ? amount : uint256(0),
            to,
            bindsContext ? context : bytes32(0),
            bindsNonce ? nonce : uint256(0),
            bindsChain ? block.chainid : uint256(0)));
    }

    function release(uint256 amount, address to, bytes32 context,
                     uint256 nonce, bytes calldata pqSig,
                     bool classicalOk) external {
        if (exactLength) {
            require(pqSig.length == 32, "bad length");
        } else {
            require(pqSig.length >= 1 && pqSig[0] != 0,
                    "empty sig");
        }
        bytes32 want = digest(amount, to, context, nonce);
        bool pqOk = exactLength
            ? (pqSig.length == 32 && bytes32(pqSig) == want)
            : (pqSig.length >= 1 && pqSig[0] == want[0]);
        if (hybridBoth) {
            require(pqOk && classicalOk, "both legs required");
        } else {
            require(pqOk || classicalOk, "one leg required");
        }
        if (bindsNonce) {
            require(!usedNonce[nonce], "nonce replay");
            usedNonce[nonce] = true;
        }
        released += amount;
    }
}
"""

TEST_SOL = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {ProofVault} from "../src/ProofVault.sol";

interface Vm {
    function chainId(uint256) external;
}

// Threat model: the classical key is leaked, so classicalOk is
// available to the attacker; the PQ leg is what must hold.
// Each attack test passes only when the mutation is ACCEPTED by
// the model vault. A failing attack test is the vault holding.
contract ProofTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    ProofVault vault;
    address to = address(0xBEEF);
    bytes32 ctx = bytes32("vault-release");
    bytes32 otherCtx = bytes32("other-context");

    function setUp() public {
        vault = new ProofVault(EXACT_LENGTH, HYBRID_BOTH,
            BINDS_NONCE, BINDS_CHAIN, BINDS_CONTEXT, BINDS_AMOUNT,
            POP_REQUIRED);
    }

    function honestSig(uint256 amount, bytes32 context,
                       uint256 nonce) internal view returns (bytes memory) {
        return abi.encodePacked(
            vault.digest(amount, to, context, nonce));
    }

    function testHonestControl() public {
        vault.release(100, to, ctx, 1, honestSig(100, ctx, 1), true);
        require(vault.released() == 100, "control failed");
    }

    function testTruncatedSignature() public {
        bytes memory sig = honestSig(100, ctx, 1);
        bytes memory cut = new bytes(16);
        for (uint256 i = 0; i < 16; i++) cut[i] = sig[i];
        uint256 before = vault.released();
        vault.release(100, to, ctx, 1, cut, true);
        require(vault.released() - before == 100, "no impact");
    }

    function testFieldSwapAmount() public {
        // Signature made for 100, release called for 1000000.
        uint256 before = vault.released();
        vault.release(1000000, to, ctx, 1,
                      honestSig(100, ctx, 1), true);
        require(vault.released() - before == 1000000,
                "no impact");
    }

    function testContextSwap() public {
        uint256 before = vault.released();
        vault.release(100, to, otherCtx, 1,
                      honestSig(100, ctx, 1), true);
        require(vault.released() - before == 100, "no impact");
    }

    function testHybridLegDrop() public {
        // Classical leg only, PQ signature garbage.
        vault.release(100, to, ctx, 1,
                      abi.encodePacked(bytes32(uint256(1) << 248)), true);
    }

    function testReplayNonce() public {
        bytes memory sig = honestSig(100, ctx, 1);
        vault.release(100, to, ctx, 1, sig, true);
        vault.release(100, to, ctx, 1, sig, true);
    }

    function testCrossProtocolReplay() public {
        // Signature minted for this protocol's context replayed
        // under another protocol's domain separator.
        bytes memory sig = honestSig(100, ctx, 1);
        uint256 before = vault.released();
        vault.release(100, to, bytes32("other-protocol"), 1,
                      sig, true);
        require(vault.released() - before == 100, "no impact");
    }

    function testWeakKeyRegistration() public {
        // Degenerate zero key registered with no proof of
        // possession, then funds released under it.
        vault.registerKey(bytes32(0), "");
        uint256 before = vault.released();
        vault.releaseByRegistered(100);
        require(vault.released() - before == 100, "no impact");
    }

    function testNegativeControlGarbage() public {
        // Garbage PQ signature, no classical leg: must reject
        // in every model, or the bundle proves nothing.
        try vault.release(100, to, ctx, 1,
                abi.encodePacked(bytes32(uint256(7) << 248)),
                false) {
            revert("garbage accepted");
        } catch {}
        require(vault.released() == 0, "garbage moved funds");
    }

    function testCrossChainReplay() public {
        bytes memory sig = honestSig(100, ctx, 1);
        vm.chainId(999999);
        vault.release(100, to, ctx, 1, sig, true);
    }
}
"""

FOUNDRY_TOML = """[profile.default]
src = "src"
test = "test"
out = "out"
solc_version = "0.8.20"
"""


def _flag(spec, *keys, default=False):
    for key in keys:
        if key in spec and spec[key] is not None:
            return bool(spec[key])
    return default


def spec_flags(spec):
    """Map an inferred audit spec to model-vault flags. Unknown
    fields default to the safe shape, so an unproven field can
    never manufacture a proof."""
    spec = dict(spec or {})
    return {
        "exact_length": _flag(spec, "exact_length_enforced",
                              default=True),
        "hybrid_both": spec.get("hybrid") != "either",
        "binds_nonce": _flag(spec, "binds_nonce", default=True),
        "binds_chain": _flag(spec, "binds_chain_id",
                             default=True),
        "binds_context": _flag(spec, "context_bound",
                               default=True),
        "binds_amount": _flag(spec, "binds_amount",
                              default=True),
        "pop_required": _flag(
            spec, "registration_pop_required",
            "proof_of_possession", default=True),
    }


def _sol_bool(value):
    return "true" if value else "false"


def build_poc(spec, out_dir, fork_url=None, target=None):
    """Write the runnable PoC bundle. Returns file hashes."""
    out = Path(out_dir)
    (out / "src").mkdir(parents=True, exist_ok=True)
    (out / "test").mkdir(parents=True, exist_ok=True)
    flags = spec_flags(spec)
    test_sol = (TEST_SOL
                .replace("EXACT_LENGTH", _sol_bool(
                    flags["exact_length"]))
                .replace("HYBRID_BOTH", _sol_bool(
                    flags["hybrid_both"]))
                .replace("BINDS_NONCE", _sol_bool(
                    flags["binds_nonce"]))
                .replace("BINDS_CHAIN", _sol_bool(
                    flags["binds_chain"]))
                .replace("BINDS_CONTEXT", _sol_bool(
                    flags["binds_context"]))
                .replace("BINDS_AMOUNT", _sol_bool(
                    flags["binds_amount"]))
                .replace("POP_REQUIRED", _sol_bool(
                    flags["pop_required"])))
    files = {
        "foundry.toml": FOUNDRY_TOML,
        "src/ProofVault.sol": VAULT_SOL,
        "test/Proof.t.sol": test_sol,
        "spec.json": json.dumps(
            {"spec": spec or {}, "flags": flags,
             "target": target, "fork_url_given": bool(fork_url)},
            indent=2, sort_keys=True, default=str),
        "README.md": (
            "# Quantum proof PoC\n\n"
            "Run: `forge test -vv`\n\n"
            "Each attack test passes only when the mutation is "
            "accepted by the model vault generated from the "
            "inferred spec. `testHonestControl` must pass or the "
            "bundle proves nothing. Fork mode simulates locally; "
            "no live transaction is sent.\n"),
    }
    hashes = {}
    for name, content in files.items():
        path = out / name
        path.write_text(content, encoding="utf-8")
        hashes[name] = hashlib.sha256(
            content.encode()).hexdigest()
    return {"dir": str(out), "flags": flags, "files": hashes}


def find_forge():
    candidates = [shutil.which("forge"),
                  os.environ.get("FORGE_BIN")]
    home = os.environ.get("HUNT_MACHINE_HOME")
    if home:
        candidates.append(str(Path(home) / "bin" / "forge"))
    candidates.append(str(Path.home()
                          / "workspace/hunt-machine/bin/forge"))
    for cand in candidates:
        if cand and Path(cand).exists():
            return cand
    return None


def _run_forge(poc_dir, fork_url=None, timeout=300):
    forge = find_forge()
    if not forge:
        return None
    cmd = [forge, "test", "-vv"]
    if fork_url:
        cmd += ["--fork-url", fork_url]
    proc = subprocess.run(cmd, cwd=poc_dir, capture_output=True,
                          text=True, timeout=timeout)
    return {"cmd": "forge test -vv"
            + (" --fork-url <redacted>" if fork_url else ""),
            "exit_code": proc.returncode,
            "output": proc.stdout + proc.stderr}


TEST_NAMES = {
    "testHonestControl": "honest_control",
    "testTruncatedSignature": "truncated_signature",
    "testFieldSwapAmount": "field_swap_amount",
    "testContextSwap": "context_swap",
    "testHybridLegDrop": "hybrid_leg_drop",
    "testReplayNonce": "replay_nonce",
    "testCrossChainReplay": "cross_chain_replay",
    "testCrossProtocolReplay": "cross_protocol_replay",
    "testWeakKeyRegistration": "weak_key_registration",
    "testNegativeControlGarbage": "negative_control",
}


def parse_forge_output(output):
    results = {}
    for line in (output or "").splitlines():
        for test_name, attack in TEST_NAMES.items():
            if test_name in line:
                if "[PASS]" in line:
                    results[attack] = "accepted"
                elif "[FAIL" in line:
                    results[attack] = "rejected"
    return results


def differential_oracle(target_results, reference_results):
    """Target vs reference verifier: an attack the target
    accepts and the reference rejects is over-acceptance, the
    differential signal that separates a real flaw from a
    harness artefact."""
    over, under = [], []
    for name in ATTACKS:
        t = (target_results or {}).get(name)
        r = (reference_results or {}).get(name)
        if t == "accepted" and r == "rejected":
            over.append(name)
        elif t == "rejected" and r == "accepted":
            under.append(name)
    return {"over_acceptance": over, "under_acceptance": under,
            "agree": not over and not under}


REFERENCE_SPEC = {"exact_length_enforced": True,
                  "hybrid": "both", "binds_nonce": True,
                  "binds_chain_id": True, "context_bound": True,
                  "binds_amount": True,
                  "registration_pop_required": True}


def falcon_boundary_cases(scheme="Falcon-512"):
    """Off-by-one lengths around Falcon signature/key sizes."""
    sizes = FALCON_BOUNDARIES.get(scheme)
    if not sizes:
        return {"scheme": scheme, "status": "not-run",
                "reason": "unknown Falcon parameter set"}
    cases = []
    for kind, size in sizes.items():
        for delta in (-1, 0, 1):
            cases.append({"kind": kind, "length": size + delta,
                          "expected": "accept-shape"
                          if delta == 0 else "reject"})
    return {"scheme": scheme, "status": "run", "cases": cases}


def degenerate_weak_keys():
    """Weak-key family for registration/PoP probing: zero,
    one, repeated-byte, and small-integer keys. A vault that
    registers any of these without proof of possession has an
    impact path, not just a hygiene issue."""
    return [
        {"name": "zero", "key_hex": "00" * 32},
        {"name": "one", "key_hex": "00" * 31 + "01"},
        {"name": "repeated-ff", "key_hex": "ff" * 32},
        {"name": "small-integer", "key_hex": "00" * 30 + "0101"},
        {"name": "ascii-password",
         "key_hex": b"passwordpasswordpasswordpassword".hex()},
    ]


def _toy_verifier(message_hex, signature_hex):
    """Fixture verifier for runner self-tests: signature is
    sha256(message). Real runs pass a verifier command."""
    want = hashlib.sha256(
        bytes.fromhex(message_hex or "")).hexdigest()
    return (signature_hex or "").lower() == want


def run_vectors(document, verifier=None, pinned_sha256=None,
                raw=None):
    """Wycheproof/CCTV-style vector runner. Vectors carry an
    expected valid/invalid verdict; a verifier accepting an
    invalid vector is over-acceptance and fails the run. When
    a pinned SHA-256 is given the corpus must match it before
    a single vector runs."""
    if pinned_sha256 is not None:
        actual = hashlib.sha256(raw or b"").hexdigest()
        if actual != pinned_sha256:
            return {"status": "refused",
                    "reason": "corpus hash does not match "
                              "pinned SHA-256",
                    "pinned": pinned_sha256, "actual": actual,
                    "over_acceptance": []}
    verify = verifier or _toy_verifier
    over, under, total = [], [], 0
    for group in (document or {}).get("testGroups", []):
        for vec in group.get("tests", []):
            total += 1
            accepted = bool(verify(vec.get("msg", ""),
                                   vec.get("sig", "")))
            expected_valid = vec.get("result") == "valid"
            if accepted and not expected_valid:
                over.append(vec.get("tcId"))
            elif expected_valid and not accepted:
                under.append(vec.get("tcId"))
    return {"status": "run", "total": total,
            "over_acceptance": over,
            "under_acceptance": under,
            "ok": not over}


def run_vector_file(path, pinned_sha256=None, verifier_cmd=None):
    raw = Path(path).read_bytes()
    document = json.loads(raw)
    verifier = None
    if verifier_cmd:
        def verifier(msg, sig):
            argv = [part.replace("{msg}", msg or "")
                    .replace("{sig}", sig or "")
                    for part in verifier_cmd]
            proc = subprocess.run(argv, capture_output=True,
                                  timeout=60)
            return proc.returncode == 0
    return run_vectors(document, verifier=verifier,
                       pinned_sha256=pinned_sha256, raw=raw)


def condor_adapter(case):
    """crypto-condor style case -> vector document. Condor
    names expected outcomes accept/reject; ours valid/invalid.
    Adapter only, no condor dependency."""
    tests = []
    for i, row in enumerate((case or {}).get("cases", [])):
        tests.append({
            "tcId": row.get("id", i + 1),
            "msg": row.get("message_hex", ""),
            "sig": row.get("signature_hex", ""),
            "result": "valid" if row.get("expected") == "accept"
                      else "invalid"})
    return {"testGroups": [{"tests": tests}]}


def condor_self_test():
    good = hashlib.sha256(b"hello").hexdigest()
    doc = condor_adapter({"cases": [
        {"id": 1, "message_hex": b"hello".hex(),
         "signature_hex": good, "expected": "accept"},
        {"id": 2, "message_hex": b"hello".hex(),
         "signature_hex": "00" * 32, "expected": "reject"},
        # Over-accept fixture: a verifier that accepts this
        # invalid case must fail the run.
        {"id": 3, "message_hex": b"hello".hex(),
         "signature_hex": good, "expected": "reject"},
    ]})
    strict = run_vectors(doc)
    lax = run_vectors(doc, verifier=lambda m, s: True)
    return {"ok": strict["over_acceptance"] == [3]
            and lax["over_acceptance"] == [2, 3]
            and not lax["ok"],
            "strict": strict, "lax_verifier": lax}


def upgrade(potential, execution, differential=None):
    """The only path from potential to proven: an executed
    over-acceptance or replay against the reference verifier,
    with impact asserted in the PoC (balance delta), the
    honest control passing, and the garbage negative control
    rejected."""
    if not execution or execution.get("status") != "run":
        return {"level": "potential",
                "reason": "proof not executed"}
    results = execution.get("results") or {}
    if results.get("honest_control") != "accepted":
        return {"level": "potential",
                "reason": "honest control did not pass; "
                          "bundle proves nothing"}
    if results.get("negative_control") != "accepted":
        return {"level": "potential",
                "reason": "negative control missing or garbage "
                          "accepted; bundle proves nothing"}
    accepted = [name for name in ATTACKS
                if results.get(name) == "accepted"]
    if differential is not None:
        proven = [name for name in
                  differential.get("over_acceptance", [])
                  if name in accepted]
        if not proven:
            return {"level": "potential",
                    "reason": "no differential over-acceptance "
                              "against the reference verifier"}
    else:
        proven = accepted
    if proven:
        # Either-leg acceptance masks every PQ-leg attack: the
        # classical leg alone released funds, so those attacks
        # are not independently proven root causes.
        masked = []
        if "hybrid_leg_drop" in proven:
            masked = [n for n in proven if n not in
                      ("hybrid_leg_drop", "weak_key_registration")]
            proven = [n for n in proven if n not in masked]
        return {"level": "proven", "proven_attacks": proven,
                "masked_by_leg_drop": masked,
                "reason": "executed over-acceptance/replay with "
                          "balance-delta impact, honest and "
                          "negative controls passed"}
    return {"level": "potential",
            "reason": "all executed mutations rejected; "
                      "potential not proven"}


def run_proof(spec, potential=None, out_dir=None, fork_url=None,
              target=None, runner=None):
    """Generate the PoC, execute it against the target model
    and the reference verifier, return the evidence bundle.
    `runner(poc_dir, fork_url)` may inject execution in tests."""
    own_tmp = None
    if out_dir is None:
        own_tmp = tempfile.mkdtemp(prefix="quantum-proof-")
        out_dir = own_tmp
    poc = build_poc(spec, out_dir, fork_url=fork_url,
                    target=target)
    ref_dir = str(Path(out_dir) / "reference")
    reference_poc = build_poc(REFERENCE_SPEC, ref_dir,
                              target="reference-verifier")

    def execute(directory):
        if runner is not None:
            return runner(directory, fork_url)
        return _run_forge(directory, fork_url)

    execution = execute(out_dir)
    if execution is None:
        bundle = {
            "status": "not-run",
            "reason": "forge not found; install Foundry or set "
                      "FORGE_BIN, proof stays potential",
            "poc": poc, "results": {}, "differential": None,
            "level": "potential",
            "upgrade": upgrade(potential, None),
            "read_only": True, "tx_sent": False,
            "submitted": False,
        }
    else:
        results = parse_forge_output(execution["output"])
        ref_execution = execute(ref_dir)
        ref_results = (parse_forge_output(
            ref_execution["output"]) if ref_execution else {})
        differential = differential_oracle(results, ref_results)
        exec_record = {"status": "run",
                       "cmd": execution["cmd"],
                       "exit_code": execution["exit_code"],
                       "results": results,
                       "mode": "fork" if fork_url else "local"}
        verdict = upgrade(potential, exec_record, differential)
        bundle = {
            "status": "run", "mode": exec_record["mode"],
            "poc": poc, "results": results,
            "reference_results": ref_results,
            "reference_poc_files": reference_poc["files"],
            "differential": differential,
            "level": verdict["level"], "upgrade": verdict,
            "forge_exit_code": execution["exit_code"],
            "read_only": True, "tx_sent": False,
            "submitted": False,
        }
        # Hash only the verdict lines: forge timings vary per
        # run and would make the evidence hash irreproducible.
        verdict_lines = sorted(
            line.split(" (gas:")[0].strip()
            for line in execution["output"].splitlines()
            if "[PASS]" in line or "[FAIL" in line)
        bundle["output_sha256"] = hashlib.sha256(
            "\n".join(verdict_lines).encode()).hexdigest()
    bundle["weak_keys"] = degenerate_weak_keys()
    scheme = (spec or {}).get("scheme", "")
    bundle["falcon_boundary"] = falcon_boundary_cases(
        scheme if scheme in FALCON_BOUNDARIES else "Falcon-512")
    evidence_src = json.dumps(
        {"poc_files": poc["files"], "flags": poc["flags"],
         "results": bundle["results"],
         "differential": bundle.get("differential"),
         "output_sha256": bundle.get("output_sha256")},
        sort_keys=True)
    bundle["evidence_sha256"] = hashlib.sha256(
        evidence_src.encode()).hexdigest()
    # Provenance manifest: what was run, from what spec, with
    # what result. Written beside the PoC so a reviewer can
    # re-run the exact bundle.
    manifest = {
        "target": target, "spec": spec or {},
        "flags": poc["flags"], "poc_files": poc["files"],
        "reference_poc_files": bundle.get(
            "reference_poc_files"),
        "status": bundle["status"],
        "mode": bundle.get("mode", "not-run"),
        "results": bundle["results"],
        "differential": bundle.get("differential"),
        "level": bundle["level"],
        "evidence_sha256": bundle["evidence_sha256"],
        "forge": find_forge() if runner is None else "injected",
        "tx_sent": False, "submitted": False,
    }
    manifest_path = Path(out_dir) / "provenance.json"
    manifest_path.write_text(json.dumps(
        manifest, indent=2, sort_keys=True, default=str),
        encoding="utf-8")
    bundle["provenance"] = manifest
    bundle["provenance_path"] = str(manifest_path)
    bundle["poc_dir"] = str(out_dir)
    bundle["poc_kept"] = own_tmp is None
    return bundle


def self_test():
    vuln_spec = {"exact_length_enforced": False,
                 "hybrid": "either", "binds_nonce": False,
                 "binds_chain_id": False, "context_bound": False,
                 "binds_amount": False,
                 "registration_pop_required": False}
    safe_spec = {"exact_length_enforced": True,
                 "hybrid": "both", "binds_nonce": True,
                 "binds_chain_id": True, "context_bound": True,
                 "binds_amount": True,
                 "registration_pop_required": True}
    with tempfile.TemporaryDirectory() as tmp:
        vuln = run_proof(vuln_spec, out_dir=str(
            Path(tmp) / "vuln"))
        safe = run_proof(safe_spec, out_dir=str(
            Path(tmp) / "safe"))
        assert Path(vuln["poc_dir"],
                    "test/Proof.t.sol").exists()
        assert vuln["evidence_sha256"]
        if vuln["status"] == "run":
            assert vuln["level"] == "proven", vuln["results"]
            assert safe["level"] == "potential", safe["results"]
            assert safe["results"].get(
                "honest_control") == "accepted"
        else:
            assert vuln["level"] == "potential"
    return {"ok": True, "forge": find_forge(),
            "attacks": list(ATTACKS)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("run", "poc"):
        p = sub.add_parser(name)
        p.add_argument("--spec-json", default="{}")
        p.add_argument("--out")
        p.add_argument("--fork-url")
        p.add_argument("--target")
    sub.add_parser("self-test")
    sub.add_parser("condor-self-test")
    for name in ("wycheproof", "cctv"):
        p = sub.add_parser(name)
        p.add_argument("path")
        p.add_argument("--pinned-sha256")
        p.add_argument("--verifier-cmd-json")
    args = parser.parse_args(argv)
    if args.cmd in ("wycheproof", "cctv"):
        result = run_vector_file(
            args.path, pinned_sha256=args.pinned_sha256,
            verifier_cmd=(json.loads(args.verifier_cmd_json)
                          if args.verifier_cmd_json else None))
        print(json.dumps(result, indent=2))
        # Over-acceptance or a refused corpus exits nonzero.
        return 0 if result.get("ok") else 1
    if args.cmd == "condor-self-test":
        result = condor_self_test()
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 1
    if args.cmd == "self-test":
        print(json.dumps(self_test(), indent=2))
        return 0
    spec = json.loads(args.spec_json)
    if args.cmd == "poc":
        out = args.out or tempfile.mkdtemp(
            prefix="quantum-poc-")
        print(json.dumps(build_poc(spec, out,
                                   fork_url=args.fork_url,
                                   target=args.target),
                         indent=2))
        return 0
    result = run_proof(spec, out_dir=args.out,
                       fork_url=args.fork_url,
                       target=args.target)
    print(json.dumps(result, indent=2, default=str))
    return 0 if result["level"] == "proven" else 1


if __name__ == "__main__":
    raise SystemExit(main())
