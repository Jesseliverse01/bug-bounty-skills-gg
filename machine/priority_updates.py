#!/usr/bin/env python3
"""Six priority updates: proof, benchmark, harness, corpus,
browser isolation, and real-outcome ledger. Own-written,
deterministic, stdlib only. Nothing here dials a network,
runs a browser, or submits anything; callers supply records
and run generated scaffolds themselves.

1. Fork proof. Generate a pinned-block Foundry fork scaffold
   and grade run records with a differential oracle: exploit
   delta must move, negative control must stay inert, block
   must be pinned. No run records means NOT RUN, never proven.
2. Disclosed blind pack. Validate disclosed-case provenance
   (source, date, class, severity) and score repeated runs
   against ground truth with the 2-of-3 reliability rule.
3. Light harness. Deterministic offline parser fuzz seeds
   (length-prefix mutations) plus upstream differential
   ranking, no node build required.
4. Living dupe corpus. Merge known-issue records from
   platform dedup, past episodes, and the outcome ledger,
   dedupe them, flag stale sources, and emit records shaped
   for the pre-hunt gate.
5. Blood Browser optional lane. Emit and validate an
   isolated-container plan: no secrets, localhost only,
   token from env, scope allowlist, sanitized output.
   Chromium stays the evidence browser.
6. Real outcome ledger. Adapt real report states (sent,
   acknowledged, in review, closed known, duplicate, paid)
   into ledger weights; pending reports are excluded from
   the denominator, never counted as losses.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))


def _hash(obj):
    raw = json.dumps(obj, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()[:16]


# --- 1. Fork proof -------------------------------------------------

def fork_scaffold(spec):
    spec = spec or {}
    contract = str(spec.get("contract") or "Target")
    rpc_env = str(spec.get("rpc_env") or "FORK_RPC_URL")
    block = spec.get("block_number")
    assertions = spec.get("assertions") or [
        "assertGt(attacker.balance, balanceBefore);"]
    if not re.fullmatch(r"[A-Z][A-Z0-9_]*", rpc_env):
        return {"verdict": "rejected",
                "reason": "rpc_env must be an env var name, "
                          "never a URL or secret value"}
    if not block:
        return {"verdict": "rejected",
                "reason": "block_number must be pinned; "
                          "latest-block forks are not proof"}
    body = "\n        ".join(assertions)
    source = f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";

// Generated scaffold. Fill the exploit body, run with:
//   forge test --fork-url ${rpc_env} --fork-block-number {block}
contract ForkProofTest is Test {{
    address internal attacker = makeAddr("attacker");
    uint256 internal balanceBefore;

    function setUp() public {{
        vm.createSelectFork(vm.envString("{rpc_env}"), {block});
        balanceBefore = attacker.balance;
    }}

    function testExploit() public {{
        vm.startPrank(attacker);
        // TODO: exploit steps against {contract}
        vm.stopPrank();
        {body}
    }}

    function testNegativeControl() public {{
        // Same setup, exploit step removed: must stay inert.
        assertEq(attacker.balance, balanceBefore);
    }}
}}
"""
    return {"verdict": "scaffold", "contract": contract,
            "block_number": block, "rpc_env": rpc_env,
            "source": source, "source_hash": _hash(source),
            "status": "NOT RUN until forge output is recorded"}


def fork_grade(records):
    """Differential oracle over recorded fork runs."""
    records = records or {}
    exploit = records.get("exploit") or {}
    control = records.get("negative_control") or {}
    if not exploit or not control:
        return {"verdict": "incomplete", "status": "NOT RUN",
                "reason": "exploit and negative-control run "
                          "records are both required"}
    checks = {
        "block_pinned": bool(records.get("block_number")),
        "exploit_exit_zero": exploit.get("exit_code") == 0,
        "exploit_delta_moves":
            float(exploit.get("delta") or 0) != 0,
        "control_exit_zero": control.get("exit_code") == 0,
        "control_inert": float(control.get("delta") or 0) == 0,
        "output_hashed": bool(exploit.get("output_hash")),
    }
    proven = all(checks.values())
    return {"verdict": "proven" if proven else "not-proven",
            "checks": checks,
            "failed": [k for k, v in checks.items() if not v],
            "note": "proven means the recorded fork run moved "
                    "value with an inert control at a pinned "
                    "block; it is not a severity claim"}


# --- 2. Disclosed blind pack ---------------------------------------

SEVERITIES = ("critical", "high", "medium", "low")


def validate_disclosed_pack(cases):
    cases = cases or []
    problems = []
    for i, case in enumerate(cases):
        for field in ("id", "source_url", "disclosed_date",
                      "class", "severity"):
            if not case.get(field):
                problems.append(f"case {i}: missing {field}")
        sev = str(case.get("severity") or "").lower()
        if sev and sev not in SEVERITIES:
            problems.append(f"case {i}: bad severity {sev}")
        url = str(case.get("source_url") or "")
        if url and not url.startswith("https://"):
            problems.append(f"case {i}: source_url not https")
    crit_high = [c["id"] for c in cases
                 if str(c.get("severity", "")).lower()
                 in ("critical", "high") and c.get("id")]
    return {"verdict": "valid" if cases and not problems
            else "invalid",
            "cases": len(cases), "problems": problems,
            "critical_high_ids": crit_high,
            "note": "author-written cases do not belong here; "
                    "provenance is the point"}


def blind_score(runs, cases):
    pack = validate_disclosed_pack(cases)
    if pack["verdict"] != "valid":
        return {"verdict": "invalid-pack", "pack": pack}
    try:
        import auditor_trio
        norm = [r if isinstance(r, dict) else {"found": r}
                for r in (runs or [])]
        gate = auditor_trio.reliability_gate(
            norm, pack["critical_high_ids"])
    except Exception as exc:  # pragma: no cover
        gate = {"verdict": "error", "reason": str(exc)}
    return {"verdict": gate.get("verdict"), "reliability": gate,
            "pack_cases": pack["cases"],
            "denominator": len(pack["critical_high_ids"])}


# --- 3. Light harness ----------------------------------------------

def parser_fuzz_seeds(count=16):
    """Deterministic malformed length-prefixed message seeds."""
    seeds = []
    kinds = ("lying-length", "truncated", "oversized-count",
             "bad-checksum", "zero-length", "nested-length")
    for i in range(max(0, int(count))):
        kind = kinds[i % len(kinds)]
        payload = bytes([(i * 37) % 256]) * (4 + i % 8)
        if kind == "lying-length":
            raw = (len(payload) + 100).to_bytes(4, "little") \
                + payload
        elif kind == "truncated":
            raw = len(payload).to_bytes(4, "little") \
                + payload[:2]
        elif kind == "oversized-count":
            raw = b"\xff\xff\xff\xff" + payload
        elif kind == "bad-checksum":
            raw = len(payload).to_bytes(4, "little") + payload \
                + b"\x00\x00\x00\x00"
        elif kind == "zero-length":
            raw = b"\x00\x00\x00\x00" + payload
        else:
            inner = len(payload).to_bytes(4, "little") + payload
            raw = len(inner).to_bytes(4, "little") + inner
        seeds.append({"id": f"seed-{i}", "kind": kind,
                      "hex": raw.hex(),
                      "sha": hashlib.sha256(raw).hexdigest()[:12]})
    return {"seeds": seeds, "count": len(seeds),
            "status": "data only; feed to a parser function "
                      "offline, not a live node"}


CONSENSUS_HINTS = ("consensus", "chain", "block", "tx",
                   "mempool", "script", "pow", "zk", "xmss",
                   "wallet", "rpc", "p2p", "peer")


def upstream_differential(fork_manifest, upstream_manifest):
    """Rank changed/new files; consensus paths first."""
    fork = fork_manifest or {}
    upstream = upstream_manifest or {}
    rows = []
    for path in sorted(set(fork) | set(upstream)):
        if fork.get(path) == upstream.get(path):
            kind = "unchanged"
        elif path not in upstream:
            kind = "new-in-fork"
        elif path not in fork:
            kind = "removed"
        else:
            kind = "modified"
        if kind == "unchanged":
            continue
        low = path.lower()
        consensus = any(h in low for h in CONSENSUS_HINTS)
        rows.append({"path": path, "kind": kind,
                     "consensus_path": consensus,
                     "audit_priority":
                         "high" if consensus else "normal",
                     "dupe_risk": "low" if kind == "new-in-fork"
                     else "check-upstream"})
    rows.sort(key=lambda r: (not r["consensus_path"], r["path"]))
    return {"changed": rows, "changed_count": len(rows),
            "high_priority": [r["path"] for r in rows
                              if r["consensus_path"]],
            "note": "new consensus code is the paid surface; "
                    "modified upstream code carries dupe risk"}


# --- 4. Living dupe corpus -----------------------------------------

def _norm(text):
    return re.sub(r"[^a-z0-9]+", " ",
                  str(text or "").lower()).strip()


def living_corpus(sources, today=None, stale_days=90):
    """Merge known records from named sources, dedupe, flag age."""
    sources = sources or {}
    today = today or date.today().isoformat()
    merged, seen, stale = [], {}, []
    for source, records in sources.items():
        for rec in records or []:
            key = (_norm(rec.get("class")),
                   _norm(rec.get("area") or rec.get("title")))
            entry = {"class": rec.get("class", ""),
                     "area": rec.get("area", ""),
                     "title": rec.get("title", ""),
                     "source": source,
                     "seen_at": rec.get("seen_at", "")}
            if key in seen:
                seen[key].setdefault("also_in", []).append(source)
                continue
            seen[key] = entry
            merged.append(entry)
            seen_at = str(rec.get("seen_at") or "")
            if seen_at:
                try:
                    age = (date.fromisoformat(today)
                           - date.fromisoformat(seen_at)).days
                    if age > stale_days:
                        stale.append({"source": source,
                                      "age_days": age,
                                      "title": entry["title"]})
                except ValueError:
                    stale.append({"source": source,
                                  "age_days": None,
                                  "title": entry["title"]})
    return {"records": merged, "count": len(merged),
            "sources": sorted(sources), "stale": stale,
            "verdict": "ready" if merged else "incomplete",
            "note": "empty corpus is incomplete, never clean; "
                    "records feed pre_hunt_check directly"}


# --- 5. Blood Browser optional lane --------------------------------

def blood_plan(spec):
    spec = spec or {}
    hosts = spec.get("allowlist_hosts") or []
    plan = {
        "image": spec.get("image", "blood-browser:local"),
        "network": "isolated",
        "bind": "127.0.0.1",
        "port": int(spec.get("port") or 9333),
        "token_env": "BLOOD_TOKEN",
        "allowlist_hosts": hosts,
        "secret_mounts": spec.get("secret_mounts") or [],
        "output_sanitizer": True,
        "evidence_browser": "chromium",
        "role": "recon crawl/render only; final evidence "
                "screenshots come from Chromium",
    }
    plan["validation"] = blood_validate(plan)
    return plan


def blood_validate(plan):
    plan = plan or {}
    problems = []
    if plan.get("bind") != "127.0.0.1":
        problems.append("bind must be localhost only")
    if plan.get("secret_mounts"):
        problems.append("no secret mounts in an unaudited "
                        "browser container")
    if not plan.get("allowlist_hosts"):
        problems.append("scope allowlist required; egress "
                        "guard decides dialable hosts")
    if not plan.get("output_sanitizer"):
        problems.append("output must pass the sanitizer")
    if plan.get("network") != "isolated":
        problems.append("network must be isolated")
    return {"verdict": "valid" if not problems else "rejected",
            "problems": problems}


# --- 6. Real outcome ledger ----------------------------------------

REAL_VERDICTS = {
    "paid": "paid", "accepted": "accepted",
    "duplicate": "duplicate", "known-issue": "duplicate",
    "closed-known": "duplicate", "informative": "informative",
    "rejected": "rejected", "not-applicable": "not_applicable",
    "sent": "pending", "acknowledged": "pending",
    "in-review": "pending", "delivery-delayed": "pending",
    "bounced": "never-submitted", "never-submitted":
    "never-submitted",
}


def real_outcomes(reports):
    reports = reports or []
    rows, pending, never = [], [], []
    for rep in reports:
        raw = str(rep.get("verdict") or "").lower()
        mapped = REAL_VERDICTS.get(raw, "pending")
        row = {"program": rep.get("program", ""),
               "class": rep.get("class", ""),
               "severity": rep.get("severity", ""),
               "raw_verdict": raw, "ledger_verdict": mapped}
        if mapped == "pending":
            pending.append(row)
        elif mapped == "never-submitted":
            never.append(row)
        else:
            rows.append(row)
    by_class = {}
    for row in rows:
        slot = by_class.setdefault(row["class"],
                                   {"positive": 0, "total": 0})
        slot["total"] += 1
        if row["ledger_verdict"] in ("accepted", "paid"):
            slot["positive"] += 1
    weights = {}
    for cls, slot in by_class.items():
        rate = (slot["positive"] + 2) / (slot["total"] + 4)
        weights[cls] = round(min(1.3, max(0.7,
                                          0.7 + 0.6 * rate)), 3)
    return {"decided": rows, "pending": pending,
            "never_submitted": never,
            "denominator": len(rows),
            "weights": weights,
            "note": "pending and never-submitted reports are "
                    "excluded, not counted as losses"}


def auto_pipeline(bundle):
    bundle = bundle or {}
    return {
        "fork": fork_grade(bundle.get("fork_records")),
        "blind": blind_score(bundle.get("runs"),
                             bundle.get("disclosed_cases")),
        "harness": parser_fuzz_seeds(bundle.get("seed_count", 8)),
        "differential": upstream_differential(
            bundle.get("fork_manifest"),
            bundle.get("upstream_manifest")),
        "corpus": living_corpus(bundle.get("corpus_sources")),
        "blood": blood_plan(bundle.get("blood_spec")),
        "outcomes": real_outcomes(bundle.get("reports")),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("fork-scaffold", "fork-grade", "blind",
                 "seeds", "differential", "corpus", "blood",
                 "outcomes", "auto"):
        p = sub.add_parser(name)
        p.add_argument("input", nargs="?", default="-")
    args = parser.parse_args(argv)
    raw = sys.stdin.read() if args.input == "-" else \
        Path(args.input).read_text()
    data = json.loads(raw) if raw.strip() else {}
    fn = {"fork-scaffold": fork_scaffold, "fork-grade": fork_grade,
          "seeds": lambda d: parser_fuzz_seeds(
              d.get("count", 16)),
          "differential": lambda d: upstream_differential(
              d.get("fork"), d.get("upstream")),
          "corpus": lambda d: living_corpus(d.get("sources")),
          "blood": blood_plan, "outcomes": real_outcomes,
          "blind": lambda d: blind_score(d.get("runs"),
                                         d.get("cases")),
          "auto": auto_pipeline}[args.cmd]
    print(json.dumps(fn(data), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
