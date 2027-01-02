#!/usr/bin/env python3
"""Ethereum Foundation hunt workflow: profile, rank, fragment.

The program profile is recorded from the program page so the
hunt plans against the program's own words: scope, reward
caps, multipliers with their deadlines, and the severity
criteria quoted verbatim. Claimed severity is never re-rated
here; the profile exists so a claim can cite the criterion it
meets, or defer to the panel.

Target ranking follows surface size, multiplier, and audit
depth, in that order. The post-quantum pre-registration
contracts are a small surface under a five-times multiplier
with a hard deadline. Newer clients on the Glamsterdam
branches have had fewer eyes than the incumbents. The leanXMSS
spec against its Rust implementation is the deepest water and
the slowest. Compiler differential is the cheapest compute.

The plan fragments the chosen target for the spore swarm, one
fragment per client or spec area, and names the gates each
fragment passes: known-issue dupe corpus first, crypto or
differential proof in two rounds, judge advisory only, draft
stops with the owner. Testing is local testnet and fixture
only. There is no submit path here, on purpose.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

PROFILE = {
    "program": "Ethereum Foundation Bug Bounty",
    "source": "https://ethereum.org/bug-bounty/",
    "verified": "2027-01-02",
    "submission_fee": "none stated on the program page",
    "payout": "ETH; proof of identity required for reward "
              "eligibility, anonymous submission allowed "
              "without reward eligibility",
    "testing": "local running testnets only",
    "poc_required": True,
    "known_issues_eligible": False,
    "rewards_usd_cap": {"low": 2000, "medium": 10000,
                        "high": 50000, "critical": 1000000},
    "multipliers": {
        "post-quantum": {
            "factor": 5.0,
            "until": "2027-01-07T23:59:00Z",
            "targets": ["lean-xmss-specs", "eth-xmss-vrf",
                        "EIP-8483 pre-registration contracts"]},
        "glamsterdam": {
            "phases": [
                {"factor": 0.5,
                 "window": "release candidate post until "
                           "Sepolia upgrade",
                 "severities": ["medium", "high",
                                "critical"]},
                {"factor": 2.0,
                 "window": "24h after Sepolia finalizes "
                           "until Hoodi upgrade",
                 "severities": ["low", "medium", "high",
                                "critical"]},
                {"factor": 1.5,
                 "window": "Hoodi upgrade until one week "
                           "before mainnet upgrade",
                 "severities": ["low", "medium", "high",
                                "critical"]}]}},
    "scope": {
        "specs": ["execution layer spec",
                  "consensus layer spec"],
        "el_clients": ["Besu", "Erigon", "Ethrex", "Geth",
                       "Nethermind", "Reth"],
        "cl_clients": ["Grandine", "Lighthouse", "Lodestar",
                       "Nimbus", "Prysm", "Teku"],
        "compilers": ["Solidity", "Vyper"],
        "contracts": ["Beacon Chain Deposit Contract",
                      "EIP-8483 pre-registration contracts"],
        "dependencies": ["C-KZG-4844", "go-eth-kzg"],
        "post_quantum": ["lean-xmss-specs", "eth-xmss-vrf"]},
    "out_of_scope": [
        "infrastructure (webpages, DNS, email)",
        "ERC-20 contract bugs",
        "ENS bugs",
        "bugs requiring a publicly exposed JSON-RPC or "
        "Beacon API",
        "EngineAPI (trusted, not meant to be exposed)",
        "typographical errors", "tests",
        "high-effort single-peer DoS",
        "publicly known issues",
        "anything without direct mainnet impact"],
    "severity_criteria_verbatim": {
        "low": ["Slash >0.01% of validators",
                "Trivially cause network splits affecting "
                ">0.01% of the network",
                "Be able to bring down >0.01% of the network "
                "by sending a single network packet or an "
                "onchain transaction"],
        "medium": ["Slash >1% of validators",
                   "Trivially cause network splits affecting "
                   ">5% of the network",
                   "Be able to bring down >5% of the network "
                   "by sending a single network packet or an "
                   "onchain transaction"],
        "high": ["Slash >33% of validators",
                 "Trivially cause network splits affecting "
                 ">33% of the network",
                 "Be able to bring down >33% of the network "
                 "by sending a single onchain transaction"],
        "critical": [
            "Slash >50% of validators",
            "Exploit an EIP/specification or client bug to "
            "easily create an infinite amount of ETH which "
            "is finalized by the network",
            "Steal ETH from all EOAs",
            "Burn ETH from all EOAs",
            "Take down the entire network by sending a "
            "single malicious onchain transaction that ends "
            "up crashing all clients"]},
}

TARGETS = [
    {"id": "eip-8483-contracts",
     "title": "EIP-8483 pre-registration contracts (sys-asm)",
     "surface": "small", "multiplier": 5.0,
     "deadline": "2027-01-07T23:59:00Z",
     "lane": "post-quantum-migration-audit",
     "proof": "crypto proof harness: registration "
              "manipulation or verification bypass, two "
              "rounds, local fixture",
     "fragments": ["validator contract registration path",
                   "builder contract registration path",
                   "key commitment and replay handling",
                   "downgrade to classical key paths"]},
    {"id": "ethrex-grandine-glamsterdam",
     "title": "Ethrex and Grandine on Glamsterdam branches",
     "surface": "medium", "multiplier": "0.5-2.0 by phase",
     "deadline": None,
     "lane": "ethereum-protocol-hunting",
     "proof": "differential fuzzing against an incumbent "
              "client, divergence graded in two rounds",
     "fragments": ["Ethrex Glamsterdam EL changes",
                   "Grandine Glamsterdam CL changes",
                   "spec test vectors on both",
                   "p2p message handling divergence"]},
    {"id": "leanxmss-spec-vs-rust",
     "title": "leanXMSS spec against eth-xmss-vrf (Rust)",
     "surface": "deep", "multiplier": 5.0,
     "deadline": "2027-01-07T23:59:00Z",
     "lane": "hash-based-signature-audit",
     "proof": "test-vector divergence, one-time key reuse, "
              "or verification bypass, two rounds",
     "fragments": ["WOTS+ chain and checksum handling",
                   "Merkle authentication path verification",
                   "state and index management across restarts",
                   "leanVRF proof generation and verification",
                   "parameter set conformance spec vs code"]},
    {"id": "compiler-differential",
     "title": "Solidity and Vyper compiler differential",
     "surface": "medium", "multiplier": 1.0,
     "deadline": None,
     "lane": "compiler-differential-hunting",
     "proof": "miscompile reproduced: source semantics vs "
              "emitted bytecode behavior, two rounds",
     "fragments": ["Solidity optimizer on/off differential",
                   "Vyper codegen edge cases",
                   "ABI encoder/decoder boundary inputs",
                   "inline assembly interaction with optimizer"]},
    {"id": "kzg-dependencies",
     "title": "C-KZG-4844 and go-eth-kzg",
     "surface": "small", "multiplier": 1.0,
     "deadline": None,
     "lane": "spec-vs-code-differential",
     "proof": "verification bypass or test-vector "
              "divergence, two rounds",
     "fragments": ["blob proof verification edge cases",
                   "trusted setup parsing",
                   "batch verification compensating errors"]},
]


def profile(bundle=None):
    """Return the recorded program profile."""
    return {"verdict": "profile", "profile": PROFILE,
            "proof": "NOT RUN", "findings": 0,
            "submit": "owner-decision-only"}


def rank_targets(bundle=None):
    """Rank targets; deadline pressure first when asked."""
    bundle = bundle or {}
    targets = [dict(t) for t in TARGETS]
    if bundle.get("deadline_first"):
        targets.sort(key=lambda t: (t["deadline"] is None,
                                    t["deadline"] or ""))
    return {"verdict": "ranked", "targets": targets,
            "ranking_basis": "surface size, multiplier, audit "
                             "depth; deadline pressure first "
                             "when requested",
            "proof": "NOT RUN", "findings": 0,
            "submit": "owner-decision-only"}


def plan(bundle=None):
    """Fragment one target into a spore-swarm-ready hunt plan."""
    bundle = bundle or {}
    target_id = str(bundle.get("target") or
                    "eip-8483-contracts")
    target = next((t for t in TARGETS
                   if t["id"] == target_id), None)
    if target is None:
        return {"verdict": "rejected",
                "reason": f"unknown target {target_id!r}; "
                          "known: " + ", ".join(
                              t["id"] for t in TARGETS),
                "proof": "NOT RUN", "findings": 0,
                "submit": "owner-decision-only"}
    fragments = [{"id": f"{target_id}-{index + 1}",
                  "title": title, "lane": target["lane"]}
                 for index, title in
                 enumerate(target["fragments"])]
    return {
        "verdict": "planned",
        "target": target,
        "objective": f"Ethereum Foundation hunt: "
                     f"{target['title']}",
        "fragments": fragments,
        "gates": [
            "known-issue dupe corpus check before hunt and "
            "before draft (github_dupe_corpus)",
            "proof in two rounds, attack confirmed and "
            "control inert (crypto_proof / fuzz_lane triage)",
            "severity claimed verbatim against the program "
            "criteria in the profile, or defer to the panel",
            "judge rubric advisory only, never a truth gate",
            "local testnet and fixture only, no mainnet "
            "testing",
            "draft stops with the owner; no submit path"],
        "worker": "hybrid_worker under granted L1/L2/L3, "
                  "spore_swarm harvests the fragments, "
                  "receipts record every attempt",
        "proof": "NOT RUN", "findings": 0,
        "submit": "owner-decision-only"}


def auto_pipeline(bundle=None):
    bundle = bundle or {}
    action = str(bundle.get("action") or "plan")
    if action == "profile":
        return profile(bundle)
    if action == "rank":
        return rank_targets(bundle)
    return plan(bundle)


def _load(path):
    if path and path != "-":
        return json.loads(Path(path).read_text())
    return json.loads(sys.stdin.read() or "{}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("profile", "rank", "plan", "auto"):
        cmd = sub.add_parser(name)
        cmd.add_argument("bundle", nargs="?", default="-")
    args = parser.parse_args(argv)
    bundle = _load(args.bundle)
    handler = {"profile": profile, "rank": rank_targets,
               "plan": plan, "auto": auto_pipeline}[args.command]
    print(json.dumps(handler(bundle), indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
