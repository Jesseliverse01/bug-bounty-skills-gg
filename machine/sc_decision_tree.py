#!/usr/bin/env python3
"""Smart-contract audit decision tree, enforced as a checklist.

The classic classes are the ones that pay and the ones that get
skipped while a hunter chases the exotic bug: an initializer that
runs twice, ecrecover returning address(0), a cached domain
separator. This module turns the routing order into code. It
scans Solidity source for seven surfaces, in a fixed order, and
emits the mandatory checks for every surface it finds:

    proxy -> external call -> token/ETH -> signature ->
    randomness -> DeFi -> CREATE2

Each check starts NOT RUN. A surface the pattern scan does not
see is reported not-detected, never proven absent: inheritance,
libraries, and inline assembly hide surface from regexes, and
the denominator says so. Results come back through apply_results
and the audit is complete only when every emitted check carries
pass, fail, or a written not-applicable reason. Unresolved
checks stay listed by id, so coverage cannot be claimed from
memory.

Pattern order adapted own-written after yaklang/hack-skills
smart-contract-vulnerabilities (MIT); no text copied. Stdlib
only, no network, no transactions.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SKIP_DIRS = {"node_modules", "lib", "artifacts", "cache", ".git",
             "out", "broadcast"}
MAX_EVIDENCE = 3

# Fixed routing order. Detection patterns are deliberately wide:
# a false surface costs one checklist, a missed surface costs
# the finding.
SURFACES = [
    {
        "id": "proxy",
        "label": "Proxy and upgrade",
        "patterns": [r"delegatecall", r"ERC1967", r"UUPSUpgradeable",
                     r"TransparentUpgradeableProxy", r"initializer",
                     r"upgradeTo", r"implementation\(\)"],
        "skills": ["quillshield-proxy-upgrade-safety",
                   "sc-audit-orchestrator"],
        "checks": [
            ("proxy-storage-layout",
             "Compare proxy and implementation storage slots; a "
             "write to implementation slot 0 must not land on the "
             "proxy owner or implementation pointer."),
            ("proxy-initializer-once",
             "Initializer cannot run twice and the implementation "
             "contract itself is initialized or disabled, so "
             "nobody takes it over directly."),
            ("proxy-selector-collision",
             "Enumerate selectors on both sides; an admin selector "
             "colliding with an implementation function reroutes "
             "calls."),
            ("proxy-upgrade-authority",
             "Upgrade authority is who the docs say it is, with "
             "timelock or multisig where promised, and no "
             "unprotected upgrade path."),
        ],
    },
    {
        "id": "external-call",
        "label": "External calls and reentrancy",
        "patterns": [r"\.call\s*[\{(]", r"\.call\.value",
                     r"transferFrom\s*\(", r"safeTransfer",
                     r"onERC721Received", r"onERC1155Received",
                     r"tokensReceived", r"receive\s*\(\s*\)\s*external"],
        "skills": ["quillshield-reentrancy-pattern-analysis",
                   "quillshield-external-call-safety"],
        "checks": [
            ("call-cei-order",
             "State is updated before every external call "
             "(checks-effects-interactions) on all entry points, "
             "not just the obvious withdraw."),
            ("call-cross-function",
             "A callback cannot re-enter a sibling function that "
             "reads the same stale balance or share state."),
            ("call-read-only",
             "View functions read during a callback (virtual "
             "price, exchange rate) cannot return a manipulated "
             "intermediate value to a dependent protocol."),
            ("call-return-checked",
             "Low-level call return values are checked; a failed "
             "transfer cannot be booked as paid."),
        ],
    },
    {
        "id": "token-eth",
        "label": "Token and ETH handling",
        "patterns": [r"msg\.value", r"address\(this\)\.balance",
                     r"selfdestruct", r"unchecked\s*\{",
                     r"totalSupply", r"\.transfer\s*\(",
                     r"approve\s*\("],
        "skills": ["quillshield-input-arithmetic-safety",
                   "lending-accounting-desync"],
        "checks": [
            ("token-arithmetic",
             "Unchecked blocks, narrowing casts, and "
             "multiply-before-divide cannot overflow with "
             "user-influenced values."),
            ("token-force-send",
             "Logic keyed on address(this).balance survives "
             "force-sent ETH via selfdestruct or coinbase."),
            ("token-fee-rebase",
             "Fee-on-transfer, rebasing, and callback tokens "
             "cannot desync booked amounts from received amounts."),
            ("token-allowance-race",
             "Allowance changes cannot be front-run to spend "
             "both the old and the new approval."),
        ],
    },
    {
        "id": "signature",
        "label": "Signatures and replay",
        "patterns": [r"ecrecover", r"ECDSA\.recover", r"EIP712",
                     r"DOMAIN_SEPARATOR", r"permit\s*\(",
                     r"SignatureChecker", r"isValidSignature"],
        "skills": ["quillshield-signature-replay-analysis",
                   "sc-audit-orchestrator"],
        "checks": [
            ("sig-nonce",
             "Every signed action carries a nonce that is "
             "incremented on use; the same signature cannot "
             "execute twice."),
            ("sig-domain-chain",
             "Domain separator binds chain id and verifying "
             "contract, and is not cached across a fork that "
             "changes chain id."),
            ("sig-zero-address",
             "ecrecover failure returning address(0) cannot pass "
             "an owner or signer comparison."),
            ("sig-malleability",
             "Signature malleability (s-value flip) cannot "
             "bypass a used-signature registry keyed on bytes."),
        ],
    },
    {
        "id": "randomness",
        "label": "Randomness",
        "patterns": [r"block\.timestamp", r"blockhash\s*\(",
                     r"block\.prevrandao", r"block\.difficulty",
                     r"keccak256\(abi\.encodePacked\(block"],
        "skills": ["sc-audit-orchestrator", "web3-bug-classes"],
        "checks": [
            ("rand-source",
             "No payout, mint, or winner selection depends on "
             "timestamp, blockhash, or prevrandao values a "
             "validator or caller can predict or nudge."),
            ("rand-commit-reveal",
             "Commit-reveal enforces reveal timeout and bond, "
             "so aborting an unfavourable reveal costs more "
             "than it saves."),
            ("rand-same-block",
             "Randomness is not derived and consumed in the "
             "same block by the party who profits from it."),
        ],
    },
    {
        "id": "defi",
        "label": "DeFi composition",
        "patterns": [r"flashLoan", r"getReserves", r"slot0\s*\(",
                     r"latestRoundData", r"getPrice",
                     r"swapExact", r"addLiquidity", r"oracle"],
        "skills": ["quillshield-oracle-flashloan-analysis",
                   "web3-oracle-data-feeds",
                   "lending-accounting-desync"],
        "checks": [
            ("defi-spot-price",
             "No valuation reads a spot pool price that one "
             "flash-loaned block can move."),
            ("defi-oracle-staleness",
             "Oracle answers check staleness, round completeness, "
             "and sequencer uptime where the chain has one."),
            ("defi-flashloan-state",
             "Governance, rewards, and collateral checks cannot "
             "be satisfied with flash-loaned balance inside one "
             "transaction."),
            ("defi-mev-slippage",
             "Swaps and liquidations bound slippage and deadline "
             "so sandwiching cannot extract the margin."),
        ],
    },
    {
        "id": "create2",
        "label": "CREATE2 and deterministic addresses",
        "patterns": [r"create2", r"CREATE2", r"computeAddress",
                     r"Clones\.cloneDeterministic"],
        "skills": ["sc-audit-orchestrator", "web3-bug-classes"],
        "checks": [
            ("create2-prefund",
             "A predicted address cannot be pre-funded or "
             "pre-approved, then deployed with different code "
             "than the funder expected."),
            ("create2-salt-binding",
             "Salt binds the intended owner and parameters, so "
             "nobody front-runs deployment with their own init "
             "arguments."),
            ("create2-metamorphic",
             "Selfdestruct plus redeploy at the same address "
             "cannot swap code under existing approvals or "
             "balances."),
        ],
    },
]

SURFACE_IDS = [s["id"] for s in SURFACES]
CHECK_IDS = [c[0] for s in SURFACES for c in s["checks"]]


def _iter_sol_files(path):
    p = Path(path)
    if p.is_file():
        return [p]
    if not p.is_dir():
        return []
    return sorted(f for f in p.rglob("*.sol")
                  if not SKIP_DIRS & set(f.parts))


def scan_text(text, source="<text>"):
    """Detect surfaces in one source blob, with line evidence."""
    lines = text.splitlines()
    found = {}
    for surface in SURFACES:
        evidence = []
        for pattern in surface["patterns"]:
            rx = re.compile(pattern)
            for i, line in enumerate(lines, 1):
                if rx.search(line):
                    evidence.append({
                        "source": source, "line": i,
                        "text": line.strip()[:160]})
                    if len(evidence) >= MAX_EVIDENCE:
                        break
            if len(evidence) >= MAX_EVIDENCE:
                break
        if evidence:
            found[surface["id"]] = evidence
    return found


def scan_source(path):
    """Scan a .sol file or tree; emit the ordered checklist."""
    files = _iter_sol_files(path)
    merged = {}
    for f in files:
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for sid, evidence in scan_text(text, str(f)).items():
            slot = merged.setdefault(sid, [])
            for item in evidence:
                if len(slot) < MAX_EVIDENCE:
                    slot.append(item)
    return build_checklist(merged, files_scanned=len(files))


def build_checklist(found, files_scanned=0):
    surfaces = []
    checks = []
    for surface in SURFACES:
        evidence = found.get(surface["id"], [])
        detected = bool(evidence)
        surfaces.append({
            "id": surface["id"],
            "label": surface["label"],
            "status": "detected" if detected else "not-detected",
            "evidence": evidence,
            "skills": surface["skills"] if detected else [],
            "note": ("" if detected else
                     "pattern scan only; inheritance, libraries, "
                     "and assembly can hide this surface, so "
                     "not-detected is not proven absent"),
        })
        if detected:
            for check_id, text in surface["checks"]:
                checks.append({
                    "id": check_id,
                    "surface": surface["id"],
                    "check": text,
                    "status": "NOT RUN",
                })
    return {
        "files_scanned": files_scanned,
        "routing_order": SURFACE_IDS,
        "surfaces": surfaces,
        "checks": checks,
        "denominator": {
            "surfaces_total": len(SURFACES),
            "surfaces_detected": sum(
                1 for s in surfaces if s["status"] == "detected"),
            "checks_total": len(checks),
            "checks_not_run": len(checks),
        },
    }


def apply_results(checklist, results):
    """Fold auditor results in; complete only when none unresolved.

    results maps check id to {"status": pass|fail|na,
    "note": str}. A not-applicable verdict needs a written
    reason. Unknown ids are reported, never silently dropped.
    """
    results = results or {}
    known = {c["id"] for c in checklist["checks"]}
    unknown = sorted(set(results) - known)
    resolved, unresolved, failed = [], [], []
    for check in checklist["checks"]:
        entry = results.get(check["id"])
        status = (entry or {}).get("status", "")
        note = (entry or {}).get("note", "")
        if status == "pass":
            check["status"] = "pass"
            resolved.append(check["id"])
        elif status == "fail":
            check["status"] = "fail"
            resolved.append(check["id"])
            failed.append(check["id"])
        elif status == "na" and note.strip():
            check["status"] = "na"
            check["note"] = note
            resolved.append(check["id"])
        else:
            check["status"] = "NOT RUN"
            if status == "na":
                check["note"] = ("na without a written reason "
                                 "does not resolve the check")
            unresolved.append(check["id"])
    checklist["denominator"]["checks_not_run"] = len(unresolved)
    return {
        "complete": not unresolved and not unknown,
        "resolved": resolved,
        "unresolved": unresolved,
        "failed": failed,
        "unknown_ids": unknown,
        "checklist": checklist,
    }


def auto_pipeline(path):
    """Scan, route, checklist, verdict in one call."""
    checklist = scan_source(path)
    detected = [s["id"] for s in checklist["surfaces"]
                if s["status"] == "detected"]
    skills = []
    for surface in checklist["surfaces"]:
        for name in surface["skills"]:
            if name not in skills:
                skills.append(name)
    if checklist["files_scanned"] == 0:
        verdict = "incomplete"
        reason = "no .sol files found at the given path"
    elif not detected:
        verdict = "no-surface-detected"
        reason = ("pattern scan found none of the seven "
                  "surfaces; that is not proof of absence, "
                  "read the code before claiming coverage")
    else:
        verdict = "checklist-ready"
        reason = (f"{len(detected)} surfaces routed in fixed "
                  f"order, {len(checklist['checks'])} checks "
                  "NOT RUN until apply_results resolves them")
    return {
        "stages": ["scan", "route", "checklist", "verdict"],
        "verdict": verdict,
        "reason": reason,
        "detected_surfaces": detected,
        "routed_skills": skills,
        "checklist": checklist,
    }


_VULN_FIXTURE = """
contract Vault is UUPSUpgradeable {
    function initialize() public initializer {}
    function withdraw() external {
        (bool ok,) = msg.sender.call{value: 1 ether}("");
        require(ok);
    }
    function kill() external { selfdestruct(payable(msg.sender)); }
    function claim(bytes32 h, uint8 v, bytes32 r, bytes32 s) external {
        require(ecrecover(h, v, r, s) == owner);
    }
    function draw() external view returns (uint) {
        return uint(blockhash(block.number - 1)) % 10;
    }
    function poke() external { pool.flashLoan(1 ether); }
    function deploy(bytes32 salt) external {
        bytes memory code = type(Child).creationCode;
        assembly { let a := create2(0, add(code, 32), mload(code), salt) }
    }
}
"""

_CLEAN_FIXTURE = """
contract Counter {
    uint256 public count;
    function bump() external { count += 1; }
}
"""


def self_test():
    found = scan_text(_VULN_FIXTURE)
    assert set(found) == set(SURFACE_IDS), found.keys()
    checklist = build_checklist(found, files_scanned=1)
    assert checklist["denominator"]["checks_total"] == len(CHECK_IDS)
    results = {cid: {"status": "pass"} for cid in CHECK_IDS}
    results["sig-zero-address"] = {"status": "fail"}
    results["rand-source"] = {"status": "na"}
    outcome = apply_results(checklist, results)
    assert outcome["complete"] is False
    assert outcome["failed"] == ["sig-zero-address"]
    assert outcome["unresolved"] == ["rand-source"]
    clean = build_checklist(scan_text(_CLEAN_FIXTURE),
                            files_scanned=1)
    assert clean["denominator"]["surfaces_detected"] == 0
    assert clean["checks"] == []
    return {"ok": True, "surfaces": SURFACE_IDS,
            "checks": len(CHECK_IDS)}


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Smart-contract decision-tree checklist")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("scan", "auto"):
        p = sub.add_parser(name)
        p.add_argument("path")
    sub.add_parser("self-test")
    args = parser.parse_args(argv)
    if args.cmd == "self-test":
        print(json.dumps(self_test(), indent=2))
    elif args.cmd == "scan":
        print(json.dumps(scan_source(args.path), indent=2))
    else:
        print(json.dumps(auto_pipeline(args.path), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
