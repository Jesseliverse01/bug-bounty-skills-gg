#!/usr/bin/env python3
"""ARTEX-class methodology lanes, own-written Python. No panel, no server.

ARTEX (BaaRai/ARTEX, AGPL-3.0) runs a Go panel with a Postgres graph. Its
value to a hunt is not the panel: it is the discipline the panel enforces
on the agent. This module ports those rules as plain Python so a vulnexgg
hunt gets the same guard rails without standing up ARTEX.

Ported rules (compared against the ARTEX source, not copied):

  1. Fact provenance. A fact may only be recorded with an explicit source
     and confidence. A claim with source=inference can never prove a goal.
     ARTEX: agent/discovery_gate.go records facts with
     {"source": "tool_output", "confidence": "observed"}; prove_goal then
     rejects anything that is only inference.
  2. Goal proof. A goal counts as met only when a verified fact backs it.
     An unproven goal stays open; a partially proven one stays open too.
     ARTEX: prove_goal / goal_met in agent/toolcatalog.go.
  3. Capability ledger. An intent must declare what it gains (a capability
     or a fact). An intent that declares nothing is shadow-flagged rather
     than silently run. ARTEX: agent/capability.go, shadow capability
     ledger; ARTEX_CAPABILITY_STRICT=1 turns the warning into a block.
  4. Coverage frontier. Untested (asset, method) pairs are ranked, so the
     next test is chosen from the gap instead of from taste.
  5. Budget stop. A lane that hits its token or turn budget stops and
     writes back what it has; it does not keep spending.

Everything is stdlib only and file-backed, so it works on a 5 GB box with
no database. Nothing here grades a finding: it gates whether the agent is
allowed to claim progress, which is the part that stops a hunt from
talking itself into a conclusion.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "machine") not in sys.path:
    sys.path.insert(0, str(REPO / "machine"))

SOURCES = ("tool_output", "http_response", "file", "recon", "inference",
           "operator", "model")
CONFIDENCES = ("observed", "inferred")
# A fact that may prove a goal. inference never can, whatever the claim.
PROVING_SOURCES = ("tool_output", "http_response", "file", "recon")


def _sha(obj):
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, default=str).encode()
    ).hexdigest()[:16]


# ---------------------------------------------------------------- 1. facts
def record_fact(state, statement, source, confidence, evidence="",
                goal=None, verified=False):
    """Record one fact with its provenance. Fail closed on a bad claim.

    A fact with source=inference and confidence=observed is the exact
    thing ARTEX refuses: the observation was never made. It is rejected
    here instead of being stored and later believed.
    """
    if source not in SOURCES:
        return {"ok": False, "reason": f"source must be one of {SOURCES}"}
    if confidence not in CONFIDENCES:
        return {"ok": False, "reason": f"confidence must be one of {CONFIDENCES}"}
    if source == "inference" and confidence == "observed":
        return {"ok": False,
                "reason": "source=inference cannot be confidence=observed; "
                          "an inference is inferred, never observed"}
    if not str(statement).strip():
        return {"ok": False, "reason": "statement is empty"}
    fid = _sha({"statement": statement, "source": source, "goal": goal})
    facts = state.setdefault("facts", {})
    if fid in facts:
        return {"ok": True, "id": fid, "duplicate": True,
                "fact": facts[fid]}
    fact = {
        "id": fid,
        "statement": str(statement).strip(),
        "source": source,
        "confidence": confidence,
        "evidence": evidence,
        "goal": goal,
        "verified": bool(verified) and source in PROVING_SOURCES
                    and confidence == "observed",
    }
    facts[fid] = fact
    return {"ok": True, "id": fid, "duplicate": False, "fact": fact}


def facts(state, goal=None, only_verified=False):
    out = list(state.get("facts", {}).values())
    if goal is not None:
        out = [f for f in out if f.get("goal") == goal]
    if only_verified:
        out = [f for f in out if f.get("verified")]
    return sorted(out, key=lambda f: f["id"])


# ------------------------------------------------------------ 2. goal proof
def add_goal(state, goal, description=""):
    goals = state.setdefault("goals", {})
    if goal not in goals:
        goals[goal] = {"goal": goal, "description": description,
                       "met": False, "proved_by": []}
    return goals[goal]


def prove_goal(state, goal, fact_id=None):
    """Mark a goal met only when a verified fact proves it.

    Without a fact_id the strongest verified fact for that goal is used.
    No verified fact means the goal stays open: a goal is not "probably"
    met, and an unverified inference is not a proof.
    """
    g = state.setdefault("goals", {}).get(goal)
    if g is None:
        return {"ok": False, "reason": "unknown goal"}
    pool = [f for f in state.get("facts", {}).values()
            if f.get("goal") == goal and f.get("verified")]
    if fact_id is not None:
        pool = [f for f in pool if f["id"] == fact_id]
    if not pool:
        return {"ok": False, "reason": "no verified fact proves this goal; "
                                       "goal stays open"}
    g["met"] = True
    g["proved_by"] = sorted({f["id"] for f in pool})
    return {"ok": True, "goal": goal, "met": True, "proved_by": g["proved_by"]}


def goal_status(state):
    goals = state.get("goals", {})
    return {"total": len(goals),
            "met": sum(1 for g in goals.values() if g.get("met")),
            "open": [g["goal"] for g in goals.values() if not g.get("met")]}


# --------------------------------------------------------- 3. capability
def declare_capability(state, intent, capability, evidence="",
                       confidence="observed", verified=False):
    """Register a capability an intent gains, with its evidence.

    An intent that declares no capability is the ARTEX shadow case: the
    work may be running without anything to show for it. declare() keeps
    the declaration; check_intent() is what flags a bare intent.
    """
    if confidence not in CONFIDENCES:
        return {"ok": False, "reason": f"confidence must be one of {CONFIDENCES}"}
    caps = state.setdefault("capabilities", {})
    cid = _sha({"intent": intent, "capability": capability})
    cap = caps.get(cid) or {"id": cid, "intent": intent, "capability": capability,
                            "holder": "", "verb": "", "object": "",
                            "status": "required", "evidence": "",
                            "confidence": confidence, "verified": False,
                            "proving_ids": []}
    cap["status"] = "held" if verified else "required"
    cap["evidence"] = evidence
    cap["confidence"] = confidence
    cap["verified"] = bool(verified) and confidence == "observed"
    caps[cid] = cap
    return {"ok": True, "id": cid, "capability": cap}


def check_intent(state, intent, strict=False):
    """ARTEX's shadow-capability check, as a gate.

    Returns allowed=False when the intent declares no capability gain and
    strict is on. With strict off it is a warning, which is what ARTEX
    does by default (ARTEX_CAPABILITY_STRICT is unset -> shadow).
    """
    caps = [c for c in state.get("capabilities", {}).values()
            if c.get("intent") == intent]
    if caps:
        return {"ok": True, "allowed": True, "intent": intent,
                "declared": [c["capability"] for c in caps]}
    if strict:
        return {"ok": True, "allowed": False, "intent": intent,
                "reason": "intent declares no capability gain "
                          "(shadow capability ledger, strict mode)"}
    return {"ok": True, "allowed": True, "intent": intent,
            "warning": "intent declares no capability gain "
                       "(shadow capability ledger)"}


# -------------------------------------------------------- 4. coverage frontier
def frontier(assets, tested):
    """Rank untested (asset, method) pairs. Deterministic, no scoring noise.

    assets: iterable of asset ids or URLs.
    tested: iterable of "asset method" strings already covered.
    """
    done = set()
    for t in tested:
        parts = str(t).strip().split()
        if len(parts) >= 2:
            asset = " ".join(parts[:-1])
            done.add((asset, parts[-1].upper()))
    methods = ("GET", "POST", "PUT", "PATCH", "DELETE")
    cells = []
    for asset in sorted(set(assets)):
        for method in methods:
            if (asset, method) not in done:
                cells.append({"asset": asset, "method": method})
    return {"total": len(cells), "cells": cells[:200],
            "note": "uncovered cells; pick from here, not from taste"}


# --------------------------------------------------------------- 6. evidence
def verify_evidence_zip(path, expected_sha256=None):
    """Port of ARTEX artex-evidence-verify integrity core, stdlib only.

    Reads the ZIP in place (never extracts), confirms it is a readable ZIP,
    computes its SHA-256, and compares against an expected SHA-256 when one
    was supplied through a trusted channel. Mirrors the ARTEX exit contract:
    a mismatch or an unreadable archive is a failure, never a clean run.

    Ed25519 detached-signature verification is NOT ported here: Python's
    stdlib has no Ed25519, and bundling a crypto library would break the
    stdlib-only rule. If a signature check is required, verify it with an
    external verifier and treat the missing check as "not run", not "passed".
    """
    import hashlib
    import zipfile
    p = Path(path)
    if not p.exists():
        return {"ok": False, "reason": f"no such file: {path}"}
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    if not zipfile.is_zipfile(p):
        return {"ok": False, "reason": "not a ZIP archive", "sha256": sha}
    try:
        with zipfile.ZipFile(p) as zf:
            names = zf.namelist()
            bad = zf.testzip()
    except zipfile.BadZipFile as e:
        return {"ok": False, "reason": f"corrupt ZIP: {e}", "sha256": sha}
    out = {"ok": True, "sha256": sha, "entries": len(names),
           "corrupt_entry": bad, "names": names[:200]}
    if expected_sha256:
        out["sha256_matches"] = (sha == str(expected_sha256).strip().lower())
        out["ok"] = out["sha256_matches"]
        if not out["ok"]:
            out["reason"] = "SHA-256 does not match the expected value"
    return out


# --------------------------------------------------------------- 5. budget
def budget_check(state, lane, tokens_used, max_tokens, turns_used=None,
                 max_turns=None):
    """Stop the lane before it keeps spending. Mirrors ARTEX's wrap-up:
    when the budget is gone the lane stops and writes back what it has."""
    if max_tokens and tokens_used >= max_tokens:
        return {"ok": False, "stop": True, "lane": lane,
                "reason": f"token budget reached ({tokens_used}/{max_tokens}); "
                          "stop and write back what was found"}
    if max_turns and turns_used is not None and turns_used >= max_turns:
        return {"ok": False, "stop": True, "lane": lane,
                "reason": f"turn budget reached ({turns_used}/{max_turns})"}
    return {"ok": True, "stop": False, "lane": lane}


# ------------------------------------------------------------------ state io
def load(path):
    p = Path(path)
    if not p.exists():
        return {}
    return json.loads(p.read_text())


def save(state, path):
    Path(path).write_text(json.dumps(state, indent=1, sort_keys=True))


def _selftest():
    ok = True
    s = {}
    # a bad claim is refused
    r = record_fact(s, "admin panel exists", "inference", "observed")
    assert not r["ok"] and "cannot be confidence=observed" in r["reason"], r
    # a real observation is stored
    r = record_fact(s, "admin panel exists", "tool_output", "observed",
                    evidence="GET /admin -> 200", goal="g1", verified=True)
    assert r["ok"], r
    # an inference is not a proof
    r = record_fact(s, "panel may be exploitable", "inference", "inferred",
                    goal="g2")
    assert r["ok"], r
    assert not prove_goal(s, "g2")["ok"], "inference must not prove a goal"
    add_goal(s, "g2")
    assert not prove_goal(s, "g2")["ok"], "inference must not prove a goal"
    # a verified observation does
    add_goal(s, "g1")
    assert prove_goal(s, "g1")["ok"], "verified fact must prove the goal"
    assert goal_status(s)["met"] == 1
    # a bare intent is shadow-flagged
    assert not check_intent(s, "intent-9", strict=True)["allowed"]
    declare_capability(s, "intent-9", "admin access", evidence="200 on /admin",
                       verified=True)
    assert check_intent(s, "intent-9", strict=True)["allowed"]
    # frontier ranks what is untested
    f = frontier(["https://a.test"], ["https://a.test GET"])
    assert f["total"] == 4 and all(c["method"] != "GET" for c in f["cells"])
    # budget stops
    assert budget_check(s, "lane", 100, 50)["stop"]
    print("artex_lane self-test ok")
    return 0 if ok else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description="ARTEX-class methodology lanes")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("self-test")
    p = sub.add_parser("fact"); p.add_argument("--state", required=True)
    p.add_argument("--statement", required=True); p.add_argument("--source", required=True)
    p.add_argument("--confidence", required=True); p.add_argument("--evidence", default="")
    p.add_argument("--goal", default=None); p.add_argument("--verified", action="store_true")
    p = sub.add_parser("goal"); p.add_argument("--state", required=True)
    p.add_argument("--goal", required=True); p.add_argument("--fact", default=None)
    p = sub.add_parser("status"); p.add_argument("--state", required=True)
    p = sub.add_parser("capability"); p.add_argument("--state", required=True)
    p.add_argument("--intent", required=True); p.add_argument("--capability", required=True)
    p.add_argument("--evidence", default=""); p.add_argument("--verified", action="store_true")
    p = sub.add_parser("check-intent"); p.add_argument("--state", required=True)
    p.add_argument("--intent", required=True); p.add_argument("--strict", action="store_true")
    p = sub.add_parser("frontier"); p.add_argument("--state", required=True)
    p.add_argument("--assets", required=True); p.add_argument("--tested", required=True)
    p = sub.add_parser("budget"); p.add_argument("--lane", required=True)
    p.add_argument("--tokens", type=int, default=0); p.add_argument("--max-tokens", type=int, default=0)
    p.add_argument("--turns", type=int, default=0); p.add_argument("--max-turns", type=int, default=0)
    a = ap.parse_args(argv)

    if a.cmd == "self-test":
        return _selftest()
    if a.cmd == "frontier":
        assets = [x.strip() for x in a.assets.split(",") if x.strip()]
        tested = [x.strip() for x in a.tested.split(",") if x.strip()]
        print(json.dumps(frontier(assets, tested), indent=1)); return 0
    if a.cmd == "budget":
        print(json.dumps(budget_check({}, a.lane, a.tokens, a.max_tokens,
                                      a.turns or None, a.max_turns or None), indent=1))
        return 0
    st = load(a.state)
    if a.cmd == "fact":
        out = record_fact(st, a.statement, a.source, a.confidence,
                          a.evidence, a.goal, a.verified)
        if out.get("ok"): save(st, a.state)
        print(json.dumps(out, indent=1)); return 0 if out.get("ok") else 1
    if a.cmd == "goal":
        out = prove_goal(st, a.goal, a.fact)
        if out.get("ok"): save(st, a.state)
        print(json.dumps(out, indent=1)); return 0 if out.get("ok") else 1
    if a.cmd == "status":
        print(json.dumps({"goals": goal_status(st),
                          "facts": len(st.get("facts", {})),
                          "capabilities": len(st.get("capabilities", {}))}, indent=1))
        return 0
    if a.cmd == "capability":
        out = declare_capability(st, a.intent, a.capability, a.evidence, a.verified)
        if out.get("ok"): save(st, a.state)
        print(json.dumps(out, indent=1)); return 0
    if a.cmd == "check-intent":
        print(json.dumps(check_intent(st, a.intent, a.strict), indent=1)); return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
