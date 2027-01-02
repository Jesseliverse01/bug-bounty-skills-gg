#!/usr/bin/env python3
"""Crypto proof harness: deterministic proofs for crypto claims.

Protocol and post-quantum findings do not move balances on a
fork, so the fork proof cannot grade them. This harness grades
the crypto shapes instead: a forged signature the verifier
accepts, a one-time key index reused across two messages, an
invalid proof or signature that verification lets through, and
a spec test vector where the implementation's output diverges
from the known answer.

The bar is the same as every other proof in this repo. Attack
confirmed and legitimate control inert, in both of two rounds,
with an output hash recorded. A claim with no runnable local
record is NOT RUN, never proven by prose. Claimed severity is
carried verbatim; this module grades evidence, it does not
re-rate the finding.

Everything here runs on local fixtures and recorded results.
No live target, no mainnet, no network.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

PROOF_TYPES = ("signature-forgery", "one-time-key-reuse",
               "verification-bypass", "test-vector-divergence")


def _hash(payload):
    canonical = json.dumps(payload, sort_keys=True,
                           default=str).encode()
    return hashlib.sha256(canonical).hexdigest()


def _base(bundle, proof_type):
    return {"proof_type": proof_type,
            "claimed_severity": (bundle or {}).get(
                "claimed_severity"),
            "submit": "owner-decision-only"}


def grade_rounds(bundle):
    """Grade attack/control rounds for any crypto proof type.

    Each round records attack_confirmed (the forged, reused, or
    invalid artifact was accepted / the divergence reproduced)
    and control_inert (the honest artifact behaved, the tampered
    control was rejected). Verified needs both, twice.
    """
    bundle = bundle or {}
    proof_type = str(bundle.get("proof_type") or "")
    out = _base(bundle, proof_type)
    if proof_type not in PROOF_TYPES:
        out.update(verdict="rejected",
                   reason=f"unknown proof_type {proof_type!r}",
                   proof="NOT RUN", findings=0)
        return out
    rounds = bundle.get("rounds") or []
    if not rounds:
        out.update(verdict="not-run",
                   reason="no recorded rounds; claim without a "
                          "runnable local proof is NOT RUN",
                   proof="NOT RUN", findings=0)
        return out
    graded = []
    for index, entry in enumerate(rounds):
        entry = entry or {}
        graded.append({
            "round": index + 1,
            "attack_confirmed": bool(
                entry.get("attack_confirmed")),
            "control_inert": bool(entry.get("control_inert")),
            "output_hash": entry.get("output_hash") or
            _hash(entry)})
    confirmed = [r for r in graded
                 if r["attack_confirmed"] and r["control_inert"]]
    control_failed = [r for r in graded
                      if r["attack_confirmed"]
                      and not r["control_inert"]]
    out["rounds"] = graded
    out["output_hash"] = _hash(graded)
    if len(confirmed) >= 2 and not control_failed:
        out.update(verdict="verified", proof="verified",
                   findings=1,
                   reason="attack confirmed and control inert "
                          "in both rounds")
    elif control_failed:
        out.update(verdict="inconclusive", proof="NOT RUN",
                   findings=0,
                   reason="control was not inert; the harness "
                          "or the target accepts everything, "
                          "which proves nothing about the claim")
    elif any(r["attack_confirmed"] for r in graded):
        out.update(verdict="lead", proof="NOT RUN", findings=0,
                   reason="attack seen but not confirmed with "
                          "inert control in two rounds")
    else:
        out.update(verdict="refuted", proof="refuted",
                   findings=0,
                   reason="attack did not confirm in any "
                          "recorded round")
    return out


def check_key_reuse(bundle):
    """Detect one-time key index reuse across distinct messages.

    Hash-based schemes (XMSS, WOTS+, LMS) are one-time at the
    leaf. The same index signing two different messages is the
    break, whether it came from state rollback, a restored
    backup, or two signers sharing one key. Same index, same
    message is a replay of one signature, not reuse.
    """
    bundle = bundle or {}
    out = _base(bundle, "one-time-key-reuse")
    signatures = bundle.get("signatures") or []
    if not signatures:
        out.update(verdict="not-run", proof="NOT RUN",
                   findings=0,
                   reason="no signature records supplied")
        return out
    by_index = {}
    for entry in signatures:
        entry = entry or {}
        key_id = str(entry.get("key_id") or "default")
        index = entry.get("index")
        message = str(entry.get("message_hash") or
                      entry.get("message") or "")
        if index is None or not message:
            continue
        by_index.setdefault((key_id, index), set()).add(message)
    reused = [{"key_id": key_id, "index": index,
               "messages": sorted(messages)}
              for (key_id, index), messages in
              sorted(by_index.items(), key=lambda kv: str(kv[0]))
              if len(messages) > 1]
    out["checked"] = len(signatures)
    out["reused"] = reused
    out["output_hash"] = _hash(reused)
    if reused:
        out.update(verdict="reuse-confirmed", proof="lead",
                   findings=0,
                   reason="one-time index signed distinct "
                          "messages; grade two rounds with "
                          "grade_rounds before drafting")
    else:
        out.update(verdict="no-reuse", proof="refuted",
                   findings=0,
                   reason="no index signed two distinct "
                          "messages in the records supplied")
    return out


def check_verification_bypass(bundle):
    """Grade invalid artifacts that verification accepted.

    Cases are recorded verifier outcomes: each case is invalid
    by construction (tampered signature, wrong domain, bad VRF
    proof, out-of-range parameter) and records whether the
    verifier accepted it. Honest controls must accept, or the
    harness itself is broken and the result proves nothing.
    """
    bundle = bundle or {}
    out = _base(bundle, "verification-bypass")
    cases = bundle.get("cases") or []
    controls = bundle.get("controls") or []
    if not cases:
        out.update(verdict="not-run", proof="NOT RUN",
                   findings=0, reason="no invalid cases supplied")
        return out
    accepted = [c for c in cases if (c or {}).get("accepted")]
    controls_ok = bool(controls) and all(
        (c or {}).get("accepted") for c in controls)
    out["cases"] = len(cases)
    out["accepted_invalid"] = len(accepted)
    out["controls_ok"] = controls_ok
    out["output_hash"] = _hash(
        {"accepted": accepted, "controls": controls})
    if accepted and controls_ok:
        out.update(verdict="bypass-confirmed", proof="lead",
                   findings=0,
                   reason="invalid artifacts accepted while "
                          "honest controls behaved; grade two "
                          "rounds with grade_rounds")
    elif accepted:
        out.update(verdict="inconclusive", proof="NOT RUN",
                   findings=0,
                   reason="invalid artifacts accepted but no "
                          "honest control recorded")
    else:
        out.update(verdict="no-bypass", proof="refuted",
                   findings=0,
                   reason="every invalid case was rejected")
    return out


def run_vectors(bundle, impl=None):
    """Run known-answer spec vectors against an implementation.

    Vectors carry an id, an input, and the expected output from
    the spec. Outcomes come from recorded results or an injected
    callable; with neither, the run is NOT RUN and the vectors
    stay in the denominator. Divergence between spec answer and
    implementation output is the lead, whichever side is wrong.
    """
    bundle = bundle or {}
    out = _base(bundle, "test-vector-divergence")
    vectors = bundle.get("vectors") or []
    if not vectors:
        out.update(verdict="not-run", proof="NOT RUN",
                   findings=0, reason="no vectors supplied")
        return out
    recorded = bundle.get("results") or {}
    divergences = []
    not_run = []
    for vector in vectors:
        vector = vector or {}
        vector_id = str(vector.get("id") or "")
        expected = vector.get("expected")
        if vector_id in recorded:
            actual = recorded[vector_id]
        elif impl is not None:
            actual = impl(vector.get("input"))
        else:
            not_run.append(vector_id)
            continue
        if actual != expected:
            divergences.append({"id": vector_id,
                                "expected": expected,
                                "actual": actual})
    out["vectors"] = len(vectors)
    out["divergences"] = divergences
    out["not_run"] = not_run
    out["output_hash"] = _hash(
        {"divergences": divergences, "not_run": not_run})
    if len(not_run) == len(vectors):
        out.update(verdict="not-run", proof="NOT RUN",
                   findings=0,
                   reason="no recorded results and no "
                          "implementation supplied")
    elif divergences:
        out.update(verdict="divergence", proof="lead",
                   findings=0,
                   reason="implementation output diverges from "
                          "the spec known answer; reproduce in "
                          "two rounds before drafting")
    elif not_run:
        out.update(verdict="incomplete", proof="NOT RUN",
                   findings=0,
                   reason="some vectors never ran; incomplete "
                          "is not clean")
    else:
        out.update(verdict="conformant", proof="refuted",
                   findings=0,
                   reason="every vector matched the spec "
                          "known answer")
    return out


def auto_pipeline(bundle):
    """Route a bundle to the right checker by proof_type."""
    bundle = bundle or {}
    proof_type = str(bundle.get("proof_type") or "")
    if bundle.get("rounds"):
        return grade_rounds(bundle)
    if proof_type == "one-time-key-reuse":
        return check_key_reuse(bundle)
    if proof_type == "verification-bypass":
        return check_verification_bypass(bundle)
    if proof_type == "test-vector-divergence":
        return run_vectors(bundle)
    if proof_type == "signature-forgery":
        return grade_rounds(bundle)
    return {"verdict": "rejected",
            "reason": f"unknown proof_type {proof_type!r}",
            "proof": "NOT RUN", "findings": 0,
            "submit": "owner-decision-only"}


def _load(path):
    if path and path != "-":
        return json.loads(Path(path).read_text())
    return json.loads(sys.stdin.read() or "{}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("grade", "reuse", "bypass", "vectors", "auto"):
        cmd = sub.add_parser(name)
        cmd.add_argument("bundle", nargs="?", default="-")
    args = parser.parse_args(argv)
    bundle = _load(args.bundle)
    handler = {"grade": grade_rounds, "reuse": check_key_reuse,
               "bypass": check_verification_bypass,
               "vectors": run_vectors,
               "auto": auto_pipeline}[args.command]
    print(json.dumps(handler(bundle), indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
