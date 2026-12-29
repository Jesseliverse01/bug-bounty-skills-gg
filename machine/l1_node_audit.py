#!/usr/bin/env python3
"""L1 node consensus audit lane, deterministic and local.

A Bitcoin-style L1 is not a smart contract with a daemon attached.
The payable surfaces are consensus state transitions (UTXO set,
script and Taproot verification, issuance, reorg), peer message
parsing and mempool policy, any proof system that gates work or
block validity, stateful hash signatures, light-client filters,
and wallet key handling. A fork adds one more question that decides
where time goes: which code is new, and which code is inherited
from an upstream whose known bugs may already be public.

This module grades an observed-configuration spec, scans source
text already in hand for surface signals, classifies a fork against
its upstream by content hash, and emits a regtest plus P2P fuzz
harness plan with deterministic seed cases. It opens no sockets,
sends no peer messages, mines nothing, and proves nothing by
itself: findings stay potential until reproduced on a private
regtest or simnet the hunter controls, with a negative control.
Checks that were not observed are NOT RUN in the denominator,
never a pass, and a clean scan is never proof a node is clean.

Surface list own-written after the public scope shape of
Bitcoin-fork L1 bounty policies (node, proof-of-work circuits,
stateful signatures, wallet, light client); no code or text taken
from any target. Stdlib only, no network.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

# Each check: id, lane, spec key, values that mean the unsafe
# shape was observed, severity band if observed, and the reason
# it matters. A missing key is NOT RUN. Any other value passes
# the observed check, which is weaker than proving the code.
CHECKS = [
    # UTXO and consensus state transition
    ("utxo-double-spend", "utxo", "utxo_spent_check_atomic",
     (False,), "critical",
     "spent-output check and UTXO removal must be one atomic "
     "state transition, or the same output spends twice"),
    ("utxo-coinbase-maturity", "utxo", "coinbase_maturity_enforced",
     (False,), "high",
     "immature coinbase outputs must not be spendable"),
    ("utxo-value-overflow", "utxo", "value_sum_overflow_checked",
     (False,), "critical",
     "input and output value sums need checked arithmetic "
     "against the money-supply bound"),
    ("issuance-schedule", "issuance", "subsidy_schedule_bound",
     (False,), "critical",
     "block subsidy must be bound to height and schedule, "
     "including any proof-of-work certificate reward leg"),
    ("reorg-utxo-restore", "reorg", "reorg_restores_utxo_exactly",
     (False,), "critical",
     "disconnecting blocks must restore the exact prior UTXO "
     "set, including spent outputs and coinbase state"),
    ("reorg-depth-bound", "reorg", "reorg_depth_bounded",
     (False,), "high",
     "unbounded reorg work lets a peer pin the node in "
     "validation loops"),
    # Script and Taproot
    ("script-sighash-binding", "script", "sighash_binds_all_fields",
     (False,), "critical",
     "the signature hash must bind amounts, script, sequence, "
     "and annex or extension data the fork adds"),
    ("taproot-key-path", "script", "taproot_tweak_verified",
     (False,), "critical",
     "key-path spends must verify the tweaked output key, "
     "not the internal key"),
    ("taproot-script-path", "script", "tapleaf_merkle_verified",
     (False,), "critical",
     "script-path spends must verify the tapleaf merkle "
     "proof and control block parity"),
    ("script-resource-limits", "script", "script_limits_enforced",
     (False,), "high",
     "script size, opcode count, and sigops limits keep "
     "validation cost bounded"),
    # P2P and mempool
    ("p2p-message-length", "p2p", "p2p_length_capped_before_alloc",
     (False,), "high",
     "peer message length must be capped before allocation, "
     "never trusted from the header"),
    ("p2p-checksum", "p2p", "p2p_checksum_verified",
     (False,), "medium",
     "message checksum and magic must be verified before "
     "the payload reaches a handler"),
    ("p2p-handler-panic", "p2p", "p2p_handler_panic_contained",
     (False,), "high",
     "a malformed peer message must not panic the daemon; "
     "handlers recover or validate before indexing"),
    ("mempool-policy-split", "mempool",
     "mempool_policy_not_consensus", (False,), "high",
     "mempool policy rejection and consensus validity are "
     "different verdicts; conflating them splits nodes"),
    ("mempool-eviction", "mempool", "mempool_bounded_eviction",
     (False,), "medium",
     "an unbounded mempool is a memory exhaustion surface "
     "for any unauthenticated peer"),
    # Proof-of-work proof system (Plonky2/STARK shape)
    ("zkpow-public-inputs", "zk-pow", "zkpow_binds_header_and_work",
     (False,), "critical",
     "the proof's public inputs must bind block header, "
     "target or work claim, and miner or payout identity; "
     "an unbound proof replays across blocks"),
    ("zkpow-verifier-gate", "zk-pow", "zkpow_verifier_failure_rejects",
     (False,), "critical",
     "verifier error, timeout, or missing cache must reject "
     "the block, never fall through to accept"),
    ("zkpow-ffi-boundary", "zk-pow", "zkpow_ffi_lengths_checked",
     (False,), "high",
     "proof bytes crossing a Go/Rust/C FFI boundary need "
     "length and ownership checks on both sides"),
    ("zkpow-fri-params", "zk-pow", "zkpow_soundness_params_pinned",
     (False,), "high",
     "FRI blowup, query count, and grinding bits set the "
     "soundness level; they must be pinned, not negotiated "
     "by the prover"),
    # Stateful hash signatures (XMSS shape)
    ("xmss-index-state", "xmss", "xmss_index_never_reused",
     (False,), "critical",
     "a stateful signature index must never repeat; reuse "
     "after crash, restore, or clone is key compromise"),
    ("xmss-state-persistence", "xmss",
     "xmss_state_written_before_sign", (False,), "critical",
     "the next index must be durably persisted before the "
     "signature is released, not after"),
    ("xmss-parameter-set", "xmss", "xmss_params_match_verifier",
     (False,), "high",
     "tree height, hash function, and Winternitz parameter "
     "must match between signer and verifier exactly"),
    # Light client and wallet
    ("spv-filter-omission", "spv", "spv_filter_omission_checked",
     (False,), "high",
     "compact block filters need an omission check; a "
     "lying peer must not hide wallet-relevant outputs"),
    ("spv-header-chain", "spv", "spv_headers_pow_verified",
     (False,), "high",
     "the light client must verify header proof-of-work "
     "and difficulty transitions itself"),
    ("wallet-coin-selection", "wallet",
     "wallet_change_output_verified", (False,), "high",
     "change outputs and fee calculation are where wallet "
     "funds leak without any consensus bug"),
    ("wallet-rpc-auth", "wallet", "wallet_rpc_authenticated",
     (False,), "medium",
     "wallet RPC must require authentication and bind "
     "locally by default; note some programs exclude "
     "authenticated-RPC findings, so grade reachability"),
]

LANES = sorted({c[1] for c in CHECKS})

# Source signals: surface detection only. A hit says read here,
# never that a bug exists. Patterns are deliberately plain so a
# reviewer can see exactly what fired.
SIGNALS = [
    ("go-unsafe", r"\bunsafe\.(Pointer|Slice|String)\b", "ffi"),
    ("cgo-boundary", r"import\s+\"C\"|C\.\w+\(", "ffi"),
    ("rust-unsafe", r"\bunsafe\s*\{", "ffi"),
    ("panic-call", r"\bpanic\s*\(", "p2p"),
    ("unbounded-alloc", r"make\(\[\]byte,\s*\w*[Ll]en\w*\)",
     "p2p"),
    ("unchecked-index", r"\b\w+\[\w+\s*:\s*\w+\]", "p2p"),
    ("xmss-surface", r"(?i)\bxmss\b", "xmss"),
    ("plonky2-surface", r"(?i)\bplonky2\b|\bstarky\b|\bfri\b",
     "zk-pow"),
    ("taproot-surface", r"(?i)\btaproot\b|\btapleaf\b|"
     r"\bschnorr\b", "script"),
    ("utxo-surface", r"(?i)\butxo\b|\bcoinbase\b|\breorg\b",
     "utxo"),
    ("spv-surface", r"(?i)\bneutrino\b|\bcfilter\b|"
     r"compact\s+filter", "spv"),
    ("mempool-surface", r"(?i)\bmempool\b|\btxpool\b",
     "mempool"),
]

CONSENSUS_PATH = re.compile(
    r"(?i)(consensus|chain|block|tx|script|utxo|mempool|peer|"
    r"wire|zk|proof|xmss|wallet|spv|filter|pow|mining)")


def audit_spec(spec):
    """Grade an observed-configuration spec.

    spec is a flat dict of observation keys to values, or a dict
    with an "observations" member. Missing keys are NOT RUN.
    """
    spec = spec or {}
    obs = spec.get("observations", spec)
    if not isinstance(obs, dict):
        obs = {}
    findings, not_run, passed = [], [], []
    for cid, lane, key, bad, band, why in CHECKS:
        if key not in obs:
            not_run.append(cid)
            continue
        if obs[key] in bad:
            findings.append({
                "id": cid, "lane": lane, "key": key,
                "observed": obs[key], "band": band,
                "level": "potential", "why": why,
                "proof": "reproduce on private regtest/simnet "
                         "with a negative control before "
                         "calling this a finding",
            })
        else:
            passed.append(cid)
    lanes_seen = sorted({f["lane"] for f in findings})
    if findings and any(f["band"] == "critical"
                        for f in findings):
        verdict = "critical-surface"
    elif findings:
        verdict = "hardening-gaps"
    elif not_run and len(not_run) == len(CHECKS):
        verdict = "incomplete"
    elif not_run:
        verdict = "no-gaps-seen-partial"
    else:
        verdict = "no-gaps-seen"
    return {
        "verdict": verdict,
        "findings": findings,
        "lanes_with_findings": lanes_seen,
        "denominator": {
            "checks_total": len(CHECKS),
            "checks_run": len(passed) + len(findings),
            "checks_passed": len(passed),
            "checks_not_run": not_run,
            "lanes": LANES,
        },
        "note": "potential only; observed configuration is "
                "not execution proof, and NOT RUN checks are "
                "not passes",
    }


def scan_text(text, name=""):
    """Flag surface signals in source or recon text in hand."""
    text = text or ""
    hits = []
    for label, pattern, lane in SIGNALS:
        for match in re.finditer(pattern, text):
            line = text.count("\n", 0, match.start()) + 1
            hits.append({"signal": label, "lane": lane,
                         "file": name, "line": line})
            break  # one hit per signal per file is enough
    return {"file": name, "hits": hits,
            "lanes": sorted({h["lane"] for h in hits})}


def scan_path(path):
    """Scan a source tree (Go, Rust, C) for surface signals."""
    root = Path(path) if path else None
    if not root or not root.exists():
        return {"status": "NOT RUN",
                "reason": "no source path",
                "denominator": {"files_scanned": 0}}
    exts = {".go", ".rs", ".c", ".h", ".cpp", ".hpp"}
    files = [root] if root.is_file() else sorted(
        p for p in root.rglob("*")
        if p.is_file() and p.suffix in exts
        and ".git" not in p.parts and "vendor" not in p.parts)
    per_file, lanes = [], set()
    for f in files[:2000]:
        try:
            text = f.read_text(encoding="utf-8",
                               errors="replace")
        except OSError:
            continue
        result = scan_text(text, str(f.relative_to(root))
                           if root.is_dir() else f.name)
        if result["hits"]:
            per_file.append(result)
            lanes.update(result["lanes"])
    return {
        "status": "RUN",
        "files_with_signals": per_file,
        "lanes": sorted(lanes),
        "denominator": {
            "files_scanned": len(files[:2000]),
            "files_total": len(files),
            "truncated": len(files) > 2000,
        },
        "note": "signals say read here; absence of a signal "
                "is not proof the surface is absent",
    }


def _hash_map(files):
    """{path: sha256} from {path: content-or-hash} input."""
    out = {}
    for path, value in (files or {}).items():
        text = str(value)
        if re.fullmatch(r"[0-9a-fA-F]{64}", text):
            out[str(path)] = text.lower()
        else:
            out[str(path)] = hashlib.sha256(
                text.encode()).hexdigest()
    return out


def differential(upstream, fork):
    """Classify fork files against upstream by content hash.

    Inherited files carry upstream-dupe risk: a bug there may
    already be public and worth less or nothing under fork
    bounty rules. New and modified consensus-path files are
    where audit time pays.
    """
    up, fk = _hash_map(upstream), _hash_map(fork)
    if not up and not fk:
        return {"status": "NOT RUN",
                "reason": "no upstream or fork file map",
                "denominator": {"files_total": 0}}
    inherited, modified, new, removed = [], [], [], []
    for path in sorted(fk):
        if path not in up:
            new.append(path)
        elif up[path] == fk[path]:
            inherited.append(path)
        else:
            modified.append(path)
    for path in sorted(up):
        if path not in fk:
            removed.append(path)
    priority = [p for p in modified + new
                if CONSENSUS_PATH.search(p)]
    return {
        "status": "RUN",
        "inherited": inherited,
        "modified": modified,
        "new": new,
        "removed": removed,
        "audit_priority": sorted(priority),
        "denominator": {
            "files_total": len(set(up) | set(fk)),
            "inherited": len(inherited),
            "modified": len(modified),
            "new": len(new),
            "removed": len(removed),
        },
        "note": "inherited code is upstream-dupe risk; new "
                "and modified consensus paths are the "
                "payable surface. Hash equality is not "
                "semantic equality after a rebase",
    }


P2P_COMMANDS = ("version", "verack", "inv", "getdata", "tx",
                "block", "headers", "getheaders", "addr",
                "ping", "pong", "filterload", "getcfilters",
                "cfilter", "cfheaders", "sendcmpct", "cmpctblock")


def fuzz_cases(seed="l1", count=16):
    """Deterministic malformed P2P seed cases, data only.

    Cases are byte strings a local harness feeds its own node
    on regtest. Nothing here opens a socket. Mutations cover
    the classic parser killers: lying length, truncated
    payload, bad checksum, oversized inventory count, and
    unknown command.
    """
    cases = []
    for i in range(max(0, min(int(count), 256))):
        digest = hashlib.sha256(
            f"{seed}:{i}".encode()).digest()
        command = P2P_COMMANDS[digest[0] % len(P2P_COMMANDS)]
        kind = ("lying-length", "truncated", "bad-checksum",
                "oversized-count", "unknown-command",
                "valid-shape")[i % 6]
        payload = digest[1:17]
        declared = len(payload)
        if kind == "lying-length":
            declared = 0xFFFFFFFF
        elif kind == "truncated":
            payload = payload[:3]
        elif kind == "oversized-count":
            payload = b"\xff" * 9 + payload
        name = command if kind != "unknown-command" \
            else "unknowncmd"
        header = name.encode().ljust(12, b"\x00")[:12]
        frame = header + declared.to_bytes(4, "little") \
            + (b"\x00" * 4 if kind == "bad-checksum"
               else hashlib.sha256(payload).digest()[:4]) \
            + payload
        cases.append({
            "id": f"case-{i:03d}", "command": name,
            "kind": kind, "frame_hex": frame.hex(),
            "declared_length": declared,
            "actual_payload": len(payload),
            "expect": "reject without panic, allocation "
                      "bounded by the length cap",
        })
    return {"seed": seed, "cases": cases,
            "denominator": {"cases": len(cases)},
            "note": "feed only to a node you control on "
                    "regtest/simnet; never to mainnet peers"}


def harness_plan(spec=None):
    """Regtest plus fuzz harness plan with honest NOT RUN."""
    spec = spec or {}
    binary = spec.get("node_binary", "")
    steps = [
        "build the node from the exact release tag in scope; "
        "record commit, Go/Rust/C toolchain versions, and "
        "proof-verifier cache state",
        "start two nodes on regtest/simnet with no mainnet "
        "peers; mine or generate blocks locally only",
        "reproduce the candidate state transition (spend, "
        "reorg, proof acceptance, signature index) and "
        "capture pre/post UTXO set and tip hash",
        "run the negative control: the same input with the "
        "guard intact, or against upstream, must reject",
        "feed fuzz_cases frames to the local node's P2P "
        "parser; a panic or unbounded allocation is the "
        "signal, a clean reject is the control",
        "record seed, corpus, and exact commands so the "
        "triager replays byte-for-byte",
    ]
    return {
        "status": "RUN" if binary else "NOT RUN",
        "reason": "" if binary else
        "no node binary supplied; plan only, nothing executed",
        "network": "regtest/simnet/private only; mainnet "
                   "exploitation voids most L1 bounties",
        "steps": steps,
        "fuzz_targets": list(P2P_COMMANDS),
        "denominator": {"steps": len(steps),
                        "executed": 0},
    }


def auto_pipeline(bundle=None):
    """Audit, scan, differential, harness into one verdict."""
    bundle = bundle or {}
    stages, not_run = {}, []
    stages["audit"] = audit_spec(bundle.get("spec"))
    if stages["audit"]["denominator"]["checks_run"] == 0:
        not_run.append("audit")
    if bundle.get("path"):
        stages["scan"] = scan_path(bundle["path"])
    elif bundle.get("text"):
        stages["scan"] = scan_text(bundle["text"],
                                   bundle.get("name", ""))
    else:
        stages["scan"] = {"status": "NOT RUN",
                          "reason": "no path or text"}
    if stages["scan"].get("status") == "NOT RUN":
        not_run.append("scan")
    stages["differential"] = differential(
        bundle.get("upstream"), bundle.get("fork"))
    if stages["differential"]["status"] == "NOT RUN":
        not_run.append("differential")
    stages["harness"] = harness_plan(bundle.get("harness"))
    if stages["harness"]["status"] == "NOT RUN":
        not_run.append("harness")
    verdict = stages["audit"]["verdict"]
    if verdict == "incomplete" and len(not_run) == 4:
        verdict = "incomplete"
    return {
        "verdict": verdict,
        "stages": stages,
        "denominator": {
            "stages_total": 4,
            "stages_run": 4 - len(not_run),
            "stages_not_run": not_run,
            "checks_not_run":
                stages["audit"]["denominator"]
                ["checks_not_run"],
        },
        "note": "potential only until regtest reproduction "
                "with negative control; submit stays the "
                "owner's decision",
    }


def _load_json(path):
    if not path:
        return {}
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="L1 node consensus audit lane")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("audit")
    p.add_argument("spec")
    p = sub.add_parser("scan")
    p.add_argument("path")
    p = sub.add_parser("diff")
    p.add_argument("upstream")
    p.add_argument("fork")
    p = sub.add_parser("harness")
    p.add_argument("--binary", default="")
    p = sub.add_parser("fuzz")
    p.add_argument("--seed", default="l1")
    p.add_argument("--count", type=int, default=16)
    p = sub.add_parser("auto")
    p.add_argument("--spec", default="")
    p.add_argument("--path", default="")
    sub.add_parser("self-test")
    args = parser.parse_args(argv)
    if args.cmd == "audit":
        result = audit_spec(_load_json(args.spec))
    elif args.cmd == "scan":
        result = scan_path(args.path)
    elif args.cmd == "diff":
        result = differential(_load_json(args.upstream),
                              _load_json(args.fork))
    elif args.cmd == "harness":
        result = harness_plan({"node_binary": args.binary})
    elif args.cmd == "fuzz":
        result = fuzz_cases(args.seed, args.count)
    elif args.cmd == "auto":
        result = auto_pipeline({
            "spec": _load_json(args.spec),
            "path": args.path})
    else:
        weak = audit_spec({"observations": {
            "utxo_spent_check_atomic": False,
            "xmss_index_never_reused": False}})
        assert weak["verdict"] == "critical-surface", weak
        empty = audit_spec({})
        assert empty["verdict"] == "incomplete", empty
        diff = differential({"a/chain.go": "x"},
                            {"a/chain.go": "y",
                             "b/xmss.go": "z"})
        assert diff["audit_priority"], diff
        cases = fuzz_cases("t", 6)
        assert len(cases["cases"]) == 6, cases
        result = {"self_test": "PASS",
                  "checks": len(CHECKS), "lanes": LANES}
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
