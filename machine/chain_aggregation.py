#!/usr/bin/env python3
"""Chain aggregation: hold the draft, hunt the pairing gap.

Owner rule: when one gap is found, do not report it yet. Keep
hunting for a second gap that connects to it, because two
medium gaps chained across one trust boundary often make one
Critical. This module is the recorded form of that rule over
hunter-supplied lead records. A lead enters HELD, pairing
candidates are ranked by shared trust boundary and by
provides/requires capability links, chain search runs inside
a recorded budget, and the draft gate stays shut until the
search is recorded exhausted, a chain is assembled, or the
budget stops it. Aggregate severity is assessed from the
chain impact, never by adding lead severities, and every
lead's claimed severity is preserved verbatim beside it.
Offline and own-written: nothing here dials a target, and a
chain is a lead until proof stages confirm each link.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys

SECRET = re.compile(
    r"(?i)(api[_-]?key|access[_-]?token|private[_-]?key|password)"
    r"\s*[:=]\s*\S+|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|gh[pousr]_[A-Za-z0-9]{20,}")
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3,
                 "critical": 4}
# Chain impact markers: what the assembled chain reaches.
CRITICAL_MARKERS = {
    "fund-drain", "account-takeover", "rce", "auth-bypass-admin",
    "cross-tenant-data", "key-compromise", "consensus-break",
    "insolvency",
}
HIGH_MARKERS = {
    "privilege-escalation", "cross-tenant-write", "pii-bulk",
    "balance-manipulation", "session-hijack",
}
DEFAULT_BUDGET = {"rounds": 3, "probes": 12}


def _hash(obj):
    raw = json.dumps(obj, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()


def _secret(obj):
    return bool(SECRET.search(json.dumps(obj, default=str)))


def _reject(reason):
    return {"verdict": "rejected", "reason": reason,
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def _norm(text):
    return "-".join(re.findall(r"[a-z0-9]+", str(text).lower()))


def _set(row, key):
    return {_norm(v) for v in (row or {}).get(key) or [] if _norm(v)}


def _leads(bundle):
    rows = []
    for row in (bundle or {}).get("leads") or []:
        row = row or {}
        lead_id = str(row.get("id") or "").strip()
        if lead_id:
            rows.append((lead_id, row))
    return rows


def _scope(bundle):
    return {_norm(v) for v in (bundle or {}).get("scope") or []
            if _norm(v)}


def hold_leads(bundle):
    """Park leads HELD; drafting one lead alone is refused here."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; names only")
    scope = _scope(bundle)
    if not scope:
        return _reject("empty scope; fail-closed")
    held, dropped = [], []
    for lead_id, row in _leads(bundle):
        host = _norm(row.get("host"))
        entry = {"id": lead_id, "host": row.get("host"),
                 "bug_home": row.get("bug_home"),
                 "claimed_severity": row.get("claimed_severity"),
                 "severity_preserved": True,
                 "state": "held-for-chain-search"}
        if host and host not in scope:
            dropped.append({**entry, "state": "out-of-scope"})
        else:
            held.append(entry)
    if not held:
        return {"verdict": "incomplete", "reason": "no in-scope lead",
                "held": [], "dropped": dropped, "findings": 0,
                "proof": "NOT RUN"}
    return {"verdict": "held", "held": held, "dropped": dropped,
            "draft_allowed": False,
            "next": "chain search before any draft",
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def _pair_score(row_a, row_b):
    reasons = []
    score = 0.0
    if _norm(row_a.get("trust_boundary")) and (
            _norm(row_a.get("trust_boundary"))
            == _norm(row_b.get("trust_boundary"))):
        score += 3.0
        reasons.append("shared-trust-boundary")
    if _set(row_a, "provides") & _set(row_b, "requires"):
        score += 4.0
        reasons.append("a-provides-b-requires")
    if _set(row_b, "provides") & _set(row_a, "requires"):
        score += 4.0
        reasons.append("b-provides-a-requires")
    if _norm(row_a.get("host")) and (
            _norm(row_a.get("host")) == _norm(row_b.get("host"))):
        score += 1.0
        reasons.append("same-host")
    if _norm(row_a.get("bug_home")) and (
            _norm(row_a.get("bug_home"))
            != _norm(row_b.get("bug_home"))):
        score += 1.0
        reasons.append("different-bug-home")
    return score, reasons


def pair_candidates(bundle):
    """Rank lead pairs that could chain into a bigger impact."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; names only")
    leads = _leads(bundle)
    pairs = []
    for i, (id_a, row_a) in enumerate(leads):
        for id_b, row_b in leads[i + 1:]:
            score, reasons = _pair_score(row_a, row_b)
            if score >= 4.0:
                pairs.append({
                    "leads": [id_a, id_b], "score": score,
                    "reasons": reasons,
                    "claimed_severities": [
                        row_a.get("claimed_severity"),
                        row_b.get("claimed_severity")],
                    "severity_preserved": True,
                    "next_probe": "prove the connecting step",
                })
    pairs.sort(key=lambda p: (-p["score"], p["leads"]))
    return {"verdict": "ranked", "denominator": len(leads),
            "pairs": pairs,
            "unpaired": sorted(
                {i for i, _ in leads}
                - {x for p in pairs for x in p["leads"]}),
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def chain_search(bundle):
    """Recorded chain search inside a budget; stop is explicit."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; names only")
    budget = {**DEFAULT_BUDGET, **(bundle.get("budget") or {})}
    rounds = bundle.get("rounds") or []
    spent_probes = 0
    assembled, exhausted = [], []
    stop = None
    for index, round_row in enumerate(rounds):
        if index >= int(budget["rounds"]):
            stop = "round-budget"
            break
        probes = int((round_row or {}).get("probes") or 0)
        spent_probes += probes
        if spent_probes > int(budget["probes"]):
            stop = "probe-budget"
            break
        for chain in (round_row or {}).get("assembled") or []:
            assembled.append(chain)
        for lead_id in (round_row or {}).get("exhausted") or []:
            exhausted.append(str(lead_id))
    if stop is None and rounds:
        stop = "search-recorded"
    if not rounds:
        return {"verdict": "not-run", "stop": "no-rounds-recorded",
                "assembled": [], "exhausted": [],
                "budget": budget, "findings": 0,
                "proof": "NOT RUN",
                "submit": "owner-decision-only"}
    return {"verdict": "searched", "stop": stop,
            "rounds_run": min(len(rounds), int(budget["rounds"])),
            "probes_spent": spent_probes, "budget": budget,
            "assembled": assembled,
            "exhausted": sorted(set(exhausted)),
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def aggregate_impact(bundle):
    """Assess chain severity from reached impact, not lead sum."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; names only")
    chain = bundle.get("chain") or {}
    lead_ids = [str(x) for x in chain.get("leads") or []]
    by_id = dict(_leads(bundle))
    missing = [x for x in lead_ids if x not in by_id]
    if len(lead_ids) < 2 or missing:
        return {"verdict": "incomplete",
                "reason": "chain needs two known leads",
                "missing": missing, "findings": 0,
                "proof": "NOT RUN"}
    markers = _set(chain, "reaches")
    if markers & CRITICAL_MARKERS:
        assessed = "Critical"
    elif markers & HIGH_MARKERS:
        assessed = "High"
    elif markers:
        assessed = "Medium"
    else:
        assessed = None
    claimed = {x: by_id[x].get("claimed_severity")
               for x in lead_ids}
    proven_links = [str(x) for x in chain.get("proven_links")
                    or []]
    return {
        "verdict": "assessed" if assessed else "unmeasured",
        "chain": lead_ids,
        "reaches": sorted(markers),
        "assessed_severity": assessed,
        "claimed_severities": claimed,
        "severity_preserved": True,
        "basis": "chain impact reached, not lead severity sum",
        "links_proven": proven_links,
        "links_missing": [x for x in lead_ids
                          if x not in proven_links],
        "findings": 0,
        "proof": "NOT RUN" if len(proven_links) < len(lead_ids)
        else "links-recorded",
        "submit": "owner-decision-only",
    }


def draft_gate(bundle):
    """Draft opens only after recorded chain search resolves."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; names only")
    search = chain_search(bundle)
    lead_id = str(bundle.get("lead") or "")
    if search["verdict"] == "not-run":
        return {"verdict": "held", "lead": lead_id,
                "draft_allowed": False,
                "reason": "chain search not recorded yet; "
                          "hunt the pairing gap first",
                "findings": 0, "proof": "NOT RUN",
                "submit": "owner-decision-only"}
    in_chain = any(lead_id in [str(x) for x in
                               (c or {}).get("leads") or []]
                   for c in search["assembled"])
    if in_chain:
        return {"verdict": "chain-draft", "lead": lead_id,
                "draft_allowed": True, "as": "assembled chain",
                "findings": 0, "proof": "NOT RUN",
                "submit": "owner-decision-only"}
    if lead_id in search["exhausted"]:
        return {"verdict": "standalone-draft", "lead": lead_id,
                "draft_allowed": True,
                "as": "standalone after exhausted chain search",
                "findings": 0, "proof": "NOT RUN",
                "submit": "owner-decision-only"}
    if search["stop"] in ("round-budget", "probe-budget"):
        return {"verdict": "held", "lead": lead_id,
                "draft_allowed": False,
                "reason": "budget stopped search before this "
                          "lead resolved; owner decides extend "
                          "or draft standalone",
                "findings": 0, "proof": "NOT RUN",
                "submit": "owner-decision-only"}
    return {"verdict": "held", "lead": lead_id,
            "draft_allowed": False,
            "reason": "lead neither chained nor exhausted",
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def auto_pipeline(bundle):
    bundle = bundle or {}
    held = hold_leads(bundle)
    pairs = pair_candidates(bundle)
    search = chain_search(bundle)
    aggregate = aggregate_impact(bundle)
    gates = {lead_id: draft_gate({**bundle, "lead": lead_id})
             for lead_id, _ in _leads(bundle)}
    return {"verdict": "pipelined", "held": held,
            "pairs": pairs, "search": search,
            "aggregate": aggregate, "draft_gates": gates,
            "record_hash": _hash({"held": held, "pairs": pairs,
                                  "search": search}),
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=[
        "hold", "pair", "search", "aggregate", "gate", "auto"])
    parser.add_argument("--bundle", required=True,
                        help="path to JSON bundle")
    args = parser.parse_args(argv)
    with open(args.bundle, encoding="utf-8") as handle:
        bundle = json.load(handle)
    fn = {"hold": hold_leads, "pair": pair_candidates,
          "search": chain_search, "aggregate": aggregate_impact,
          "gate": draft_gate, "auto": auto_pipeline}[args.command]
    print(json.dumps(fn(bundle), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
