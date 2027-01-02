#!/usr/bin/env python3
"""Client and compiler fuzzing lane: campaigns under budget.

Differential fuzzing is how consensus and compiler Criticals
are actually found: the same input through two implementations
of one spec, and the divergence is the lead. It is also the
easiest way to burn compute without a plan, so this lane plans
campaigns before anything runs. A plan names the target kind,
the harness, the seed corpus, and hard caps on minutes,
executions, and cost reserved through the spend ledger.

Heavy campaigns stay NOT RUN until the owner approves the
compute. Triage grades recorded crashes and divergences:
a crash in one client with the control client clean, or two
compilers emitting different semantics for one program, is a
lead for the proof harness, never a finding by itself.
Execution here is local and fixture based; this module plans
and triages, it does not launch fuzzers against live targets.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import spend_ledger  # noqa: E402

TARGET_KINDS = ("el-client", "cl-client", "compiler",
                "crypto-impl", "spec", "media-parser")
PARSER_FORMATS = {
    "image": {"seeds": "valid minimal images per codec plus "
                       "truncated and oversized-dimension cases",
              "oracle": "crash, hang, or decode divergence "
                        "against the reference decoder"},
    "video": {"seeds": "short valid clips per container plus "
                       "corrupt headers and frame tables",
              "oracle": "crash, hang, or frame-output "
                        "divergence"},
    "audio": {"seeds": "short valid samples per codec plus "
                       "corrupt metadata blocks",
              "oracle": "crash, hang, or sample-output "
                        "divergence"},
    "document": {"seeds": "minimal valid documents plus "
                          "nested-object and decompression-"
                          "bomb shapes",
                 "oracle": "crash, hang, memory blowup, or "
                           "render divergence"},
    "sticker": {"seeds": "animated image packs plus malformed "
                         "frame timing and palette cases",
                "oracle": "crash or hang in the sticker "
                          "decoder path"},
    "archive": {"seeds": "valid archives plus path-traversal "
                         "entries and ratio bombs",
                "oracle": "crash, extraction outside the "
                          "target directory, or memory blowup"},
}
DEFAULT_MINUTES_CAP = 30
DEFAULT_EXECUTIONS_CAP = 100_000
HEAVY_MINUTES = 120
HEAVY_EXECUTIONS = 1_000_000


def plan_campaign(bundle):
    """Plan one fuzzing campaign with caps and a stop rule."""
    bundle = bundle or {}
    kind = str(bundle.get("target_kind") or "")
    target = str(bundle.get("target") or "").strip()
    if kind not in TARGET_KINDS or not target:
        return {"verdict": "rejected",
                "reason": "target and a known target_kind "
                          f"required: {', '.join(TARGET_KINDS)}",
                "proof": "NOT RUN", "findings": 0,
                "submit": "owner-decision-only"}
    minutes = int(bundle.get("minutes_cap")
                  or DEFAULT_MINUTES_CAP)
    executions = int(bundle.get("executions_cap")
                     or DEFAULT_EXECUTIONS_CAP)
    if minutes <= 0 or executions <= 0:
        return {"verdict": "rejected",
                "reason": "caps must be positive; an uncapped "
                          "campaign does not plan",
                "proof": "NOT RUN", "findings": 0,
                "submit": "owner-decision-only"}
    seeds = bundle.get("seeds") or []
    harness = str(bundle.get("harness") or "").strip()
    heavy = minutes > HEAVY_MINUTES or \
        executions > HEAVY_EXECUTIONS
    approved = bool(bundle.get("owner_compute_approval"))
    plan = {
        "target": target,
        "target_kind": kind,
        "harness": harness or "NOT RUN: no harness named",
        "differential": list(bundle.get("differential") or []),
        "seeds": len(seeds),
        "seed_hash": hashlib.sha256(
            json.dumps(seeds, sort_keys=True,
                       default=str).encode()).hexdigest()[:16],
        "minutes_cap": minutes,
        "executions_cap": executions,
        "cost_cap": bundle.get("cost_cap"),
        "heavy": heavy,
        "stop_rule": "stop at the first cap reached; "
                     "remaining work stays NOT RUN",
    }
    if heavy and not approved:
        return {"verdict": "not-run", "plan": plan,
                "reason": "heavy campaign needs recorded "
                          "owner compute approval",
                "proof": "NOT RUN", "findings": 0,
                "submit": "owner-decision-only"}
    if not harness:
        return {"verdict": "not-run", "plan": plan,
                "reason": "no harness named; a campaign "
                          "without one is a wish",
                "proof": "NOT RUN", "findings": 0,
                "submit": "owner-decision-only"}
    ledger = spend_ledger.SpendLedger(
        cap_cost=bundle.get("cost_cap"))
    estimate = bundle.get("estimated_cost")
    if estimate is None:
        reservation = {"status": "not-run",
                       "reason": "unknown cost stops dispatch"}
        return {"verdict": "not-run", "plan": plan,
                "reservation": reservation,
                "proof": "NOT RUN", "findings": 0,
                "submit": "owner-decision-only"}
    reservation = ledger.reserve(
        float(estimate),
        int(bundle.get("estimated_tokens") or 0),
        label="fuzz-campaign")
    if reservation.get("verdict") != "reserved":
        return {"verdict": "budget-stop", "plan": plan,
                "reservation": reservation,
                "proof": "NOT RUN", "findings": 0,
                "submit": "owner-decision-only"}
    return {"verdict": "planned", "plan": plan,
            "reservation": reservation,
            "proof": "NOT RUN", "findings": 0,
            "submit": "owner-decision-only"}


def triage(bundle):
    """Grade recorded crashes and divergences from a campaign.

    Each result records the input id, which implementations
    crashed or diverged, and whether the control stayed clean.
    One side down with the control clean is a divergence lead.
    Everything down is a harness or input problem until proven
    otherwise. Nothing here is a finding; leads go to the
    proof harness for two-round grading.
    """
    bundle = bundle or {}
    results = bundle.get("results") or []
    if not results:
        return {"verdict": "not-run", "proof": "NOT RUN",
                "findings": 0, "leads": [],
                "reason": "no recorded campaign results",
                "submit": "owner-decision-only"}
    leads = []
    noise = 0
    for entry in results:
        entry = entry or {}
        crashed = list(entry.get("crashed") or [])
        diverged = list(entry.get("diverged") or [])
        control_clean = bool(entry.get("control_clean"))
        if (crashed or diverged) and control_clean:
            leads.append({
                "input_id": entry.get("input_id"),
                "crashed": crashed, "diverged": diverged,
                "class": "divergence" if diverged
                else "single-implementation-crash",
                "next": "reproduce locally, minimize, grade "
                        "two rounds in the proof harness"})
        elif crashed or diverged:
            noise += 1
    return {"verdict": "triaged" if leads else "no-leads",
            "results": len(results), "leads": leads,
            "noise": noise, "proof": "NOT RUN", "findings": 0,
            "reason": "leads are unproven until the proof "
                      "harness grades them",
            "submit": "owner-decision-only"}


def plan_parser_campaign(bundle):
    """Plan a media/document parser fuzz campaign.

    File parsers are the mobile and messaging RCE surface:
    bytes from a stranger, decoded in native code, often
    before the user taps anything. The template names the
    format, the seed shape, and the oracle; caps and the
    spend-ledger reservation come from plan_campaign, so a
    parser campaign burns no more budget than any other.
    """
    bundle = dict(bundle or {})
    fmt = str(bundle.get("format") or "").lower()
    if fmt not in PARSER_FORMATS:
        return {"verdict": "rejected", "proof": "NOT RUN",
                "findings": 0,
                "reason": "format must be one of "
                          f"{', '.join(sorted(PARSER_FORMATS))}",
                "submit": "owner-decision-only"}
    bundle["target_kind"] = "media-parser"
    result = plan_campaign(bundle)
    template = PARSER_FORMATS[fmt]
    result["parser_template"] = {
        "format": fmt, "seed_shape": template["seeds"],
        "oracle": template["oracle"],
        "seed_hash": hashlib.sha256(
            json.dumps(bundle.get("seeds") or [],
                       sort_keys=True,
                       default=str).encode()).hexdigest()[:16],
        "next": "crashes go to triage_parser, then proof "
                "grading; a crash alone is not RCE"}
    return result


def triage_parser(bundle):
    """Classify recorded parser campaign results.

    Each result records the input id and what the parser did:
    crashed, hung, diverged from the reference, or blew the
    memory cap, plus whether the control input stayed clean.
    A crash with a clean control is a lead for minimization
    and proof grading. Hangs and memory blowups are
    availability leads, graded separately from memory-safety
    crashes, because they pay differently everywhere.
    """
    bundle = bundle or {}
    results = bundle.get("results") or []
    if not results:
        return {"verdict": "not-run", "proof": "NOT RUN",
                "findings": 0, "leads": [],
                "reason": "no recorded parser results",
                "submit": "owner-decision-only"}
    leads = []
    noise = 0
    for entry in results:
        entry = entry or {}
        if not entry.get("control_clean"):
            if entry.get("crashed") or entry.get("hung") \
                    or entry.get("diverged") \
                    or entry.get("memory_blowup"):
                noise += 1
            continue
        if entry.get("crashed"):
            klass = "parser-crash"
        elif entry.get("diverged"):
            klass = "parser-divergence"
        elif entry.get("memory_blowup"):
            klass = "parser-memory-blowup"
        elif entry.get("hung"):
            klass = "parser-hang"
        else:
            continue
        leads.append({
            "input_id": entry.get("input_id"), "class": klass,
            "format": entry.get("format"),
            "next": "minimize locally, reproduce on an own "
                    "device or fixture, grade two rounds; "
                    "crash is a lead, not RCE"})
    return {"verdict": "triaged" if leads else "no-leads",
            "results": len(results), "leads": leads,
            "noise": noise, "proof": "NOT RUN", "findings": 0,
            "reason": "leads are unproven until proof grading",
            "submit": "owner-decision-only"}


def auto_pipeline(bundle):
    bundle = bundle or {}
    if bundle.get("results"):
        return triage(bundle)
    return plan_campaign(bundle)


def _load(path):
    if path and path != "-":
        return json.loads(Path(path).read_text())
    return json.loads(sys.stdin.read() or "{}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("plan", "triage", "parser-plan",
                 "parser-triage", "auto"):
        cmd = sub.add_parser(name)
        cmd.add_argument("bundle", nargs="?", default="-")
    args = parser.parse_args(argv)
    bundle = _load(args.bundle)
    handler = {"plan": plan_campaign, "triage": triage,
               "parser-plan": plan_parser_campaign,
               "parser-triage": triage_parser,
               "auto": auto_pipeline}[args.command]
    print(json.dumps(handler(bundle), indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
