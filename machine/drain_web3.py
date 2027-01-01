#!/usr/bin/env python3
"""Web3 drain classes as taxonomy, invariants, and canary proof.

Own-written patterns informed by public incident taxonomies and
property-testing practice (DeFiHackLabs, crytic/properties,
pcaversaccio reentrancy catalogue, learn-evm-attacks, weird-erc20;
see LICENSES.md). No incident PoC, property text, checklist text,
or fixture code is copied. This module classifies records, ranks
drain homes from surface signals, plans invariant and fixture
checks, and grades fork canary records. It does not dial a chain,
run Foundry, move funds, or submit. A class match is a lead, proof
is NOT RUN until a pinned fork record shows attack delta with an
inert control, claimed severity stays verbatim, and submit remains
the owner's decision. Stdlib only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

SECRET = re.compile(
    r"(?i)(api[_-]?key|access[_-]?token|private[_-]?key|password)"
    r"\s*[:=]\s*\S+|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|gh[pousr]_[A-Za-z0-9]{20,}")
ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")
HASH64 = re.compile(r"^[0-9a-fA-F]{64}$")

# id, title, value path, signals, invariants, proof checks, sources
CLASSES = [
    ("reentrancy", "Reentrancy before state settles",
     "external call returns control before balance or shares update",
     ("reentrancy", "reenter", "withdraw before", "callback",
      "erc777", "erc721", "erc1155", "read-only reentrancy",
      "cross-function", "cross-contract"),
     ("one withdrawal debits once",
      "shares burned equal assets paid at settled price",
      "view price during callback equals settled price"),
     ("attack withdraw repeats in one transaction",
      "control withdraw once pays the same unit amount"),
     ("pcaversaccio/reentrancy-attacks",)),
    ("oracle-flash", "Oracle or spot price moved with flash capital",
     "borrow, mint, or liquidate against a price the attacker moved",
     ("oracle", "spot price", "twap", "flash loan", "flashloan",
      "price manipulation", "amm reserve", "stale price"),
     ("borrow power uses a price outside attacker control window",
      "collateral value after manipulation cannot exceed honest value",
      "stale or deviant feed pauses value exits"),
     ("fork attack moves price and exits value",
      "control at honest price cannot exit the same value"),
     ("SunWeb3Sec/DeFiHackLabs",)),
    ("share-inflation", "Vault share inflation and rounding",
     "donation or rounding makes later depositors mint too few shares",
     ("share inflation", "erc4626", "vault", "donation",
      "rounding", "first depositor", "virtual shares"),
     ("deposit then redeem never creates value from nothing",
      "donation cannot raise share price against next depositor",
      "totalAssets covers redeemable shares at quoted rate"),
     ("fork first-deposit donation steals later deposit",
      "control without donation redeems deposit within dust"),
     ("crytic/properties", "a16z/erc4626-tests")),
    ("access-upgrade", "Access control, initialize, and proxy upgrade",
     "anyone calls a value, mint, sweep, initialize, or upgrade path",
     ("access control", "onlyowner", "initialize", "initializer",
      "proxy", "uups", "upgrade", "delegatecall", "sweep",
      "arbitrary call", "timelock"),
     ("value exits require the recorded privileged role",
      "initialize runs once and only for the deployer path",
      "implementation change requires timelock and role"),
     ("fork stranger calls the value path",
      "control stranger call reverts after the fix shape"),
     ("theredguild/damn-vulnerable-defi",)),
    ("signature-replay", "Signature, permit, and replay",
     "one authorization spends more than once or on another domain",
     ("signature", "permit", "replay", "eip-712", "eip712",
      "nonce", "domain separator", "malleability", "ecrecover"),
     ("nonce consumes exactly one authorization",
      "domain binds chain, contract, spender, amount, deadline",
      "invalid or zero signer never authorizes value"),
     ("fork same signature spends twice or cross-domain",
      "control second spend reverts"),
     ("SunWeb3Sec/DeFiVulnLabs",)),
    ("bridge-message", "Bridge message accepted without lock",
     "mint or unlock follows a message never proven on source",
     ("bridge", "message", "merkle root", "validator", "quorum",
      "unlock", "mint on destination", "replay protection",
      "uninitialized bridge"),
     ("destination mint never exceeds source lock",
      "message hash consumes once per destination chain",
      "root or quorum proof binds amount, token, recipient"),
     ("fork forged or replayed message mints value",
      "control invalid proof reverts"),
     ("coinspect/learn-evm-attacks",)),
    ("accounting-invariant", "Accounting invariant desync",
     "internal totals drift from real balances until exits overpay",
     ("accounting", "invariant", "totalassets", "totalshares",
      "desync", "bad debt", "solvency", "interest accrual",
      "fee-on-transfer accounting"),
     ("assets held cover liabilities at every step",
      "sum of user balances equals accounted total",
      "fees and interest accrue once and only once"),
     ("fork sequence breaks solvency then exits value",
      "control honest sequence stays solvent"),
     ("crytic/properties", "SunWeb3Sec/DeFiHackLabs")),
    ("liquidation", "Healthy position liquidated or bad debt socialized",
     "collateral is seized below honest value or debt is left behind",
     ("liquidation", "liquidate", "collateral factor",
      "health factor", "bad debt", "seize", "close factor"),
     ("healthy position cannot be liquidated",
      "seized value never exceeds debt plus stated bonus",
      "liquidation leaves no unaccounted bad debt"),
     ("fork healthy account is seized at a discount",
      "control honest price liquidation reverts"),
     ("SunWeb3Sec/DeFiHackLabs", "coinspect/learn-evm-attacks")),
    ("weird-token", "Weird token callback and transfer semantics",
     "fee, rebasing, callback, blacklist, or pause breaks accounting",
     ("erc777", "fee-on-transfer", "rebasing", "blacklist",
      "pausable", "weird erc20", "transfer hook", "callback token",
      "non-standard erc20", "missing return"),
     ("credited amount equals amount actually received",
      "callback cannot reenter a value path mid-settlement",
      "paused or blacklisted token cannot trap honest exits silently"),
     ("fork fixture token over-credits or reenters",
      "control standard token settles exactly"),
     ("d-xo/weird-erc20",)),
    ("governance-flash", "Governance captured with borrowed votes",
     "flash votes pass and execute a treasury or parameter change",
     ("governance", "voting", "snapshot", "proposal", "treasury",
      "flash vote", "quorum", "execute before"),
     ("voting power is snapshotted before proposal creation",
      "execution waits the full timelock after quorum",
      "borrowed balance in one block cannot reach quorum"),
     ("fork flash votes execute treasury exit",
      "control without borrowed votes cannot execute"),
     ("SunWeb3Sec/DeFiHackLabs",)),
    ("decimal-crosschain", "Decimal and cross-chain amount scaling",
     "amount is scaled by the wrong power of ten between chains",
     ("decimals", "decimal", "scaling", "6 decimals",
      "18 decimals", "cross-chain amount", "usdt", "usdc"),
     ("value conserved across decimal conversion both ways",
      "round trip never mints more than locked",
      "token decimals are read, never assumed"),
     ("fork 6-to-18 path over-mints by the scale factor",
      "control matched decimals conserve value"),
     ("code-423n4 findings pattern", "d-xo/weird-erc20")),
    ("arbitrary-call", "Arbitrary call or approval drain",
     "contract executes attacker target and calldata with its funds",
     ("arbitrary call", "calldata", "approve", "allowance",
      "multicall", "batch", "router", "permit2", "sweep token"),
     ("external target and selector come from an allowlist",
      "approvals are exact, expiring, and spender-bound",
      "batch cannot mix a value exit with a fake deposit"),
     ("fork attacker calldata moves contract funds",
      "control allowlisted call cannot move funds to attacker"),
     ("theredguild/damn-vulnerable-defi",)),
]
BY_ID = {row[0]: row for row in CLASSES}
REENTRANCY_VARIANTS = (
    "classic same-function", "cross-function", "cross-contract",
    "read-only view during callback", "ERC777 tokensReceived",
    "ERC721 onERC721Received", "ERC1155 receiver hook",
    "native token receive fallback", "refund or liquidation callback",
    "governance or reward claim callback")
BRIDGE_CHECKS = (
    "source lock proof binds amount token recipient",
    "message hash single-use per destination",
    "root update requires quorum and delay",
    "uninitialized or zero root rejects",
    "validator set change is timelocked",
    "failed destination execution cannot replay as success",
    "decimal conversion conserves locked value",
    "pause stops mint before unlock mismatch grows")
WEIRD_FIXTURES = (
    ("fee-on-transfer", "credit received amount, not sent amount"),
    ("rebasing", "shares track balance change without free exit"),
    ("erc777-callback", "receiver hook cannot reenter settlement"),
    ("blacklist", "blocked holder path is explicit, funds accounted"),
    ("pausable", "pause cannot strand liabilities off-book"),
    ("missing-return", "non-standard transfer result is checked"),
    ("decimal-6", "scaling reads decimals, never assumes 18"),
    ("decimal-24", "scaling down cannot round value into existence"),
    ("double-entry", "two entry points cannot credit twice"),
    ("approval-race", "allowance change cannot be front-run into double spend"))


def _secret(obj):
    return bool(SECRET.search(json.dumps(obj, default=str)))


def _hash(obj):
    raw = json.dumps(obj, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()


def _text(obj):
    return json.dumps(obj, default=str).lower()


def _row(row):
    return {"id": row[0], "title": row[1], "value_path": row[2],
            "signals": list(row[3]), "invariants": list(row[4]),
            "proof_checks": list(row[5]), "sources": list(row[6]),
            "proof": "NOT RUN", "findings": 0}


def catalog(bundle=None):
    """Drain class catalogue; a match is a lead, never a finding."""
    bundle = bundle or {}
    if _secret(bundle):
        return {"verdict": "rejected", "reason": "secret value in bundle"}
    wanted = str(bundle.get("class") or "").lower()
    rows = [_row(r) for r in CLASSES
            if not wanted or wanted in (r[0], r[1].lower())]
    if wanted and not rows:
        return {"verdict": "rejected", "reason": "unknown drain class",
                "classes": sorted(BY_ID)}
    return {"verdict": "catalogued", "classes": rows,
            "denominator": len(rows), "proof": "NOT RUN",
            "findings": 0,
            "note": "class match is a lead; fork canary decides"}


def _classify(record):
    text = _text(record)
    scored = []
    for row in CLASSES:
        hits = [s for s in row[3] if s in text]
        if hits:
            scored.append((len(hits), row[0], hits))
    scored.sort(reverse=True)
    return scored


def taxonomy(bundle=None):
    """Classify incident or lead records into drain root causes.

    Empty corpus is incomplete, never clean. Fingerprint binds
    class, sink, and precondition for semantic dupe comparison.
    """
    bundle = bundle or {}
    if _secret(bundle):
        return {"verdict": "rejected", "reason": "secret value in bundle"}
    records = bundle.get("records") or bundle.get("incidents") or []
    if not records:
        return {"verdict": "incomplete", "status": "NOT RUN",
                "reason": "empty corpus is incomplete, not clean",
                "denominator": 0, "findings": 0}
    out, counts = [], {}
    for record in records:
        scored = _classify(record)
        primary = scored[0][1] if scored else "unclassified"
        counts[primary] = counts.get(primary, 0) + 1
        sink = str(record.get("sink") or record.get("function") or "")
        pre = str(record.get("precondition") or "")
        out.append({
            "id": record.get("id") or record.get("title"),
            "class": primary,
            "also": [row[1] for row in scored[1:4]],
            "signals": scored[0][2] if scored else [],
            "fingerprint": _hash({"class": primary,
                                  "sink": sink.lower(),
                                  "precondition": pre.lower()})[:16],
            "claimed_severity": record.get("severity"),
            "proof": "NOT RUN", "findings": 0})
    return {"verdict": "classified", "records": out,
            "counts": counts, "denominator": len(records),
            "unclassified": counts.get("unclassified", 0),
            "proof": "NOT RUN", "findings": 0}


def _scope(bundle):
    contracts = bundle.get("contracts") or bundle.get("scope") or []
    if isinstance(contracts, str):
        contracts = [contracts]
    bad = [c for c in contracts if not ADDRESS.match(str(c))]
    return [str(c) for c in contracts], bad


def invariant_plan(bundle=None):
    """Invariant property plan for a named in-scope contract set.

    Plan only: properties, handlers, and runner argv shapes for
    Foundry, Echidna, or Medusa. Nothing executes here.
    """
    bundle = bundle or {}
    if _secret(bundle):
        return {"verdict": "rejected", "reason": "secret value in bundle"}
    contracts, bad = _scope(bundle)
    if not contracts:
        return {"verdict": "rejected",
                "reason": "named contract scope required; "
                          "empty scope refuses"}
    if bad:
        return {"verdict": "rejected",
                "reason": "scope entries must be contract addresses",
                "bad": bad}
    surface = _text(bundle.get("surface") or bundle)
    ranked = rank({"surface": bundle.get("surface") or bundle})
    wanted = [str(x).lower() for x in bundle.get("classes") or []]
    chosen = [r for r in CLASSES
              if r[0] in wanted] or \
        [BY_ID[r["id"]] for r in ranked["ranked"][:5]]
    properties = []
    for row in chosen:
        for i, inv in enumerate(row[4], 1):
            properties.append({
                "name": f"invariant_{row[0].replace('-', '_')}_{i}",
                "class": row[0], "property": inv,
                "handler": "bounded actor sequence, honest control "
                           "interleaved", "status": "NOT RUN"})
    return {"verdict": "planned", "contracts": contracts,
            "chain": bundle.get("chain"),
            "classes": [r[0] for r in chosen],
            "properties": properties,
            "denominator": len(properties),
            "runners": {
                "foundry": ["forge", "test", "--match-test",
                            "invariant_"],
                "echidna": ["echidna", ".", "--contract",
                            "DrainProperties"],
                "medusa": ["medusa", "fuzz", "--config",
                           "medusa.json"]},
            "surface_hash": _hash(surface)[:16],
            "proof": "NOT RUN", "findings": 0,
            "next": "operator runs under sandbox; failing "
                    "invariant is a lead until fork canary"}


def checklist(bundle=None):
    """Variant checklist with NOT RUN denominator per item."""
    bundle = bundle or {}
    if _secret(bundle):
        return {"verdict": "rejected", "reason": "secret value in bundle"}
    kind = str(bundle.get("kind") or "reentrancy").lower()
    tables = {"reentrancy": REENTRANCY_VARIANTS,
              "bridge": BRIDGE_CHECKS}
    if kind == "weird-token":
        items = [{"item": name, "check": check, "status": "NOT RUN"}
                 for name, check in WEIRD_FIXTURES]
    elif kind in tables:
        items = [{"item": name, "status": "NOT RUN"}
                 for name in tables[kind]]
    elif kind in BY_ID:
        row = BY_ID[kind]
        items = ([{"item": s, "kind": "signal", "status": "NOT RUN"}
                  for s in row[3]] +
                 [{"item": s, "kind": "invariant", "status": "NOT RUN"}
                  for s in row[4]] +
                 [{"item": s, "kind": "proof", "status": "NOT RUN"}
                  for s in row[5]])
    else:
        return {"verdict": "rejected", "reason": "unknown checklist",
                "kinds": sorted([*tables, "weird-token", *BY_ID])}
    done = {str(x).lower() for x in bundle.get("done") or []}
    for item in items:
        if item["item"].lower() in done:
            item["status"] = "recorded"
    recorded = sum(1 for i in items if i["status"] == "recorded")
    return {"verdict": "mapped", "kind": kind, "items": items,
            "recorded": recorded, "denominator": len(items),
            "not_run": len(items) - recorded,
            "proof": "NOT RUN", "findings": 0}


def fixture_plan(bundle=None):
    """Weird-token fixture matrix; fixtures are plans, not code."""
    bundle = bundle or {}
    if _secret(bundle):
        return {"verdict": "rejected", "reason": "secret value in bundle"}
    contracts, bad = _scope(bundle)
    if bad:
        return {"verdict": "rejected",
                "reason": "scope entries must be contract addresses",
                "bad": bad}
    wanted = {str(x).lower() for x in bundle.get("fixtures") or []}
    rows = [{"fixture": name, "check": check,
             "control": "standard ERC20 settles exactly",
             "status": "NOT RUN"}
            for name, check in WEIRD_FIXTURES
            if not wanted or name in wanted]
    if wanted and not rows:
        return {"verdict": "rejected", "reason": "unknown fixture",
                "fixtures": [n for n, _ in WEIRD_FIXTURES]}
    return {"verdict": "planned", "contracts": contracts,
            "fixtures": rows, "denominator": len(rows),
            "proof": "NOT RUN", "findings": 0,
            "note": "fixture deviation is a lead; fork canary decides"}


def canary(bundle=None):
    """Grade a fork canary replay record, attack plus control.

    Confirmed needs pinned block, contract in named scope, attack
    value delta positive, control delta zero, and output hash.
    Missing pieces are NOT RUN, never clean. Severity verbatim.
    """
    bundle = bundle or {}
    record = bundle.get("record") or bundle
    if _secret(record):
        return {"verdict": "rejected", "reason": "secret value in record"}
    contracts, bad = _scope(record)
    target = str(record.get("contract") or "")
    missing = []
    if not contracts or bad:
        missing.append("named contract scope")
    if target and contracts and target not in contracts:
        return {"verdict": "rejected",
                "reason": "canary contract outside named scope",
                "findings": 0}
    if not target:
        missing.append("contract")
    if not record.get("pinned_block"):
        missing.append("pinned_block")
    if not HASH64.match(str(record.get("output_hash") or "")):
        missing.append("output_hash")
    attack = record.get("attack_delta")
    control = record.get("control_delta")
    if attack is None:
        missing.append("attack_delta")
    if control is None:
        missing.append("control_delta")
    base = {"class": record.get("class"),
            "contract": target or None,
            "pinned_block": record.get("pinned_block"),
            "claimed_severity": record.get("severity"),
            "severity_preserved": True, "findings": 0,
            "submit": "owner-decision-only"}
    if missing:
        return {**base, "verdict": "incomplete", "status": "NOT RUN",
                "missing": missing, "proof": "NOT RUN"}
    if float(attack) > 0 and float(control) == 0:
        return {**base, "verdict": "confirmed",
                "proof": "fork-canary",
                "attack_delta": attack, "control_delta": control,
                "next": "dual auditor and peer review, then draft; "
                        "submit is the owner's decision"}
    return {**base, "verdict": "refuted", "proof": "NOT RUN",
            "attack_delta": attack, "control_delta": control,
            "reason": "attack did not move value beyond control"}


def rank(bundle=None):
    """Rank drain homes from surface signals and value at risk."""
    bundle = bundle or {}
    if _secret(bundle):
        return {"verdict": "rejected", "reason": "secret value in bundle"}
    surface = bundle.get("surface") or bundle
    text = _text(surface)
    value = str(surface.get("value_at_risk") or "").lower() \
        if isinstance(surface, dict) else ""
    boost = {"critical": 3, "high": 2, "medium": 1}.get(value, 0)
    rows = []
    for row in CLASSES:
        hits = [s for s in row[3] if s in text]
        rows.append({"id": row[0], "title": row[1],
                     "signals": hits,
                     "score": len(hits) * 2 + (boost if hits else 0),
                     "invariants": list(row[4]),
                     "proof": "NOT RUN", "findings": 0})
    rows.sort(key=lambda r: (-r["score"], r["id"]))
    return {"verdict": "ranked", "ranked": rows,
            "denominator": len(rows),
            "matched": sum(1 for r in rows if r["signals"]),
            "proof": "NOT RUN", "findings": 0}


def auto_pipeline(bundle=None):
    """Catalogue, rank, plan invariants, checklist, grade canary."""
    bundle = bundle or {}
    if _secret(bundle):
        return {"verdict": "rejected", "reason": "secret value in bundle"}
    ranked = rank(bundle)
    top = ranked["ranked"][0]["id"] if ranked["ranked"] else None
    plan = invariant_plan(bundle) if bundle.get("contracts") else {
        "verdict": "incomplete", "status": "NOT RUN",
        "reason": "named contract scope required"}
    graded = canary(bundle["canary"]) if bundle.get("canary") else {
        "verdict": "incomplete", "status": "NOT RUN"}
    return {"verdict": "mapped", "top_class": top,
            "ranked": ranked["ranked"][:5],
            "invariant_plan": plan,
            "checklist": checklist({"kind": top}) if top else None,
            "fixtures": fixture_plan(bundle),
            "canary": graded,
            "proof": graded.get("proof", "NOT RUN"),
            "findings": 0, "submit": "owner-decision-only"}


FUNCS = {"catalog": catalog, "taxonomy": taxonomy,
         "invariant": invariant_plan, "checklist": checklist,
         "fixture": fixture_plan, "canary": canary, "rank": rank,
         "auto": auto_pipeline}


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("cmd", choices=FUNCS)
    parser.add_argument("file", nargs="?")
    args = parser.parse_args(argv)
    data = json.loads(Path(args.file).read_text()) if args.file else {}
    print(json.dumps(FUNCS[args.cmd](data), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
