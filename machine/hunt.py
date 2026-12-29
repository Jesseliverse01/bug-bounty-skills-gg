#!/usr/bin/env python3
"""Hunt orchestrator: one state machine from scope to retest.

Phases run in order and cannot be skipped quietly:

  scope -> recon -> hypothesis -> hunt -> validate -> peer-review
        -> report -> retest

State lives in one JSON file, so a hunt can stop and resume days
later. Each phase has exit criteria. Advancing without the artifact
or evidence the phase needs is refused, unless an override reason is
given, and every override is recorded in the state. Going backwards
counts against a loop budget, and a time budget caps the whole hunt;
both refuse without an override once spent.

A coverage ledger records which areas were actually looked at, so
"we hunted it" can be checked against a list. When an attack-graph
store is attached, phase completions are written into it as facts in
the existing attack-graph.py format, and its node counts show in
status and report output.

The platform gate runs before any phase work. A platform that
charges hunters a fee or stake (Sherlock deposit, Immunefi Credits)
refuses to start unless a fee decision is recorded; that decision
belongs to the hunt owner, not the agent. An unknown fee status
blocks closing the scope phase until it is verified. Contest mode
records deadline, prize pool, and nSLOC; advancing past the deadline
needs an override with a reason.

Usage:
  hunt.py init --state hunt-state.json --target example.test \
      --scope-file scope.txt --attack-graph graph.json \
      --max-loops 3 --time-budget-minutes 480
  hunt.py init --state hunt-state.json --target example.test \
      --platform guardian-defender --contest-deadline 2027-01-15 \
      --prize-pool 100000 --nsloc 4200
  hunt.py status --state hunt-state.json [--json]
  hunt.py cover --state hunt-state.json --area "invoice API" \
      --status covered --note "idor replay done"
  hunt.py advance --state hunt-state.json --artifact surface.json \
      --note "recon done"
  hunt.py advance --state hunt-state.json --to report \
      --override-reason "program asked for early draft"
  hunt.py block --state hunt-state.json --reason "waiting on test account"
  hunt.py advance --state hunt-state.json --unblock --artifact surface.json
  hunt.py complete --state hunt-state.json --artifact manifest.json
  hunt.py report --state hunt-state.json [--out HUNT.md]

Exit codes: 0 ok, 1 refused by a gate or budget, 2 bad input.
Stdlib only, no network. This tool records a hunt; it never runs one.
"""

import argparse
import json
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bug_map  # noqa: E402
import checkpoint as checkpoint_mod  # noqa: E402
import cve_intel  # noqa: E402
import episodic_memory  # noqa: E402
import honesty_gate  # noqa: E402
import outcome_ledger  # noqa: E402
import platform_dedup  # noqa: E402
import program_trust  # noqa: E402
import repro_gate  # noqa: E402
import stitch  # noqa: E402

try:
    from zoneinfo import ZoneInfo
    WIB = ZoneInfo("Asia/Jakarta")
except Exception:
    WIB = timezone(timedelta(hours=7), name="WIB")

PHASES = ["scope", "recon", "hypothesis", "hunt", "validate",
          "peer-review", "report", "retest"]

# Exit criteria per phase. "artifact" means at least one recorded
# artifact file that exists. "coverage" means the ledger is non-empty.
# "artifact-or-zero" allows an explicit zero-result note instead.
EXIT_CRITERIA = {
    "scope": ["artifact"],
    "recon": ["artifact", "coverage"],
    "hypothesis": ["artifact"],
    "hunt": ["artifact-or-zero"],
    "validate": ["artifact-or-zero"],
    "peer-review": ["artifact-or-zero"],
    "report": ["artifact"],
    "retest": ["artifact"],
}
COVERAGE_STATUSES = ("covered", "partial", "uncovered")
FEE_STATUSES = ("free", "fee", "stake", "unknown")
KYC_STATUSES = ("none", "submit", "payout", "per-program", "unknown")
# Platform gate data, refreshed from public platform terms and help
# pages on 2026-12-27. A default is a starting point, not proof:
# fee and KYC terms are per program on most platforms, so "unknown"
# stays unknown and blocks closing scope until verified for the
# actual program. Data older than PLATFORM_DATA_MAX_AGE_DAYS is
# stale: the gate then forces a recheck (record a fresh
# --fee-checked-at at init, or refresh this table) instead of
# trusting terms nobody has read in a month.
PLATFORM_DATA_CHECKED_AT = "2026-12-27"
PLATFORM_DATA_MAX_AGE_DAYS = 30
PLATFORM_GATE_DATA = {
    "sherlock": {
        "fee_status": "stake", "kyc": "per-program",
        "note": "most programs ask a 250 USDC submission deposit "
                "(native USDC on Polygon); no KYC to submit, some "
                "protocols require it before payout",
        "source": "sherlock-protocol/sherlock-v2-docs platform "
                  "rules (public GitHub)"},
    "immunefi": {
        "fee_status": "fee", "kyc": "per-program",
        "note": "pay-to-submit since 2026-03-24, paid in Credits "
                "(1 credit = $1, valid reports earn the fee back "
                "as credits); account verification is paid or "
                "free via Human Passport; programs may require "
                "KYC before payout",
        "source": "immunefi.com Credits announcement 2026-11-02"},
    "cantina": {
        "fee_status": "unknown", "kyc": "payout",
        "note": "a bounty outline may require a submission deposit "
                "or fee (refunded for valid or good-faith reports, "
                "forfeited for spam); amount is per bounty, so the "
                "platform default stays unknown. KYC via Persona "
                "plus tax form required before payment",
        "source": "cantina.security bug bounty terms"},
    "codehawks": {
        "fee_status": "unknown", "kyc": "per-program",
        "note": "official contest docs state no entry fee, but do "
                "not promise free entry either; verify per "
                "contest. KYC-for-rewards is a per-contest flag",
        "source": "docs.cyfrin.io CodeHawks contest guide"},
    "guardian-defender": {
        "fee_status": "free", "kyc": "payout",
        "note": "contest terms state no entry, submission, or "
                "deposit fee of any kind; identity verification "
                "and tax documents are collected for payouts",
        "source": "defender.guardian.security contest terms, "
                  "effective 2026-11-22"},
    "remedy": {
        "fee_status": "unknown", "kyc": "per-program",
        "note": "no public program listing showed a per-report "
                "fee, but no platform term promises $0 either; "
                "verify per program. KYC is per program, usually "
                "only after a valid report",
        "source": "public Remedy program listings via bugbounty.fyi"},
    "hackenproof": {
        "fee_status": "unknown", "kyc": "per-program",
        "note": "many programs charge an antispam submission fee "
                "(sampled $5-$20) and require KYC; only a program "
                "page showing fee $0 qualifies as free",
        "source": "hackenproof.com program pages (public)"},
    "bugrap": {
        "fee_status": "unknown", "kyc": "per-program",
        "note": "service fees are charged to project teams; no "
                "public program listed a hunter fee, which is not "
                "proof of $0. Private contests need certified "
                "(KYC) whitehats",
        "source": "bugrap.io about/contests pages"},
    "hackerone": {
        "fee_status": "free", "kyc": "submit",
        "note": "no hunter submission fee. ID verification is "
                "required for bug bounty program submissions and "
                "any award, with an approved tax form before "
                "payout; unpaid VDPs are exempt",
        "source": "docs.hackerone.com tax forms / ID verification"},
    "bugcrowd": {
        "fee_status": "free", "kyc": "submit",
        "note": "no hunter submission fee. Identity verification "
                "(government ID plus selfie) is mandatory before "
                "submitting to Managed Bug Bounty programs; VDPs "
                "stay open without it",
        "source": "docs.bugcrowd.com verifying your identity, "
                  "updated 2026-12-24"},
    "intigriti": {
        "fee_status": "free", "kyc": "per-program",
        "note": "no hunter submission fee. ID verification is "
                "always required to receive a payout, and since "
                "2026-10 it is a submission requirement on "
                "rewarded public programs that opt in; check the "
                "program page",
        "source": "intigriti.com ID verification announcement "
                  "2026-10-15; kb.intigriti.com program settings"},
    "yeswehack": {
        "fee_status": "fee", "kyc": "submit",
        "note": "each bug bounty or featured VDP program has a "
                "submission cost in credits; an insufficient "
                "balance blocks the report. KYC verification is "
                "required before submitting (Dojo exempt)",
        "source": "helpcenter.yeswehack.io submit a vulnerability "
                  "report, updated 2026-12-14"},
    "self-hosted": {
        "fee_status": "unknown", "kyc": "unknown",
        "note": "terms live on the program's own page; read them "
                "there, nothing here can promise free or no-KYC",
        "source": "per program"},
}
PLATFORM_FEE_DEFAULTS = {name: data["fee_status"]
                         for name, data in PLATFORM_GATE_DATA.items()}


class GateRefusal(Exception):
    """A phase gate or budget refused the move."""


def now_wib_iso():
    return datetime.now(WIB).isoformat(timespec="seconds")


def slug(text):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "hunt"


def resolve_fee_status(platform, fee_status=""):
    platform = (platform or "").strip().lower()
    fee_status = (fee_status or "").strip().lower()
    if fee_status:
        if fee_status not in FEE_STATUSES:
            raise ValueError(f"fee status must be one of "
                             f"{', '.join(FEE_STATUSES)}")
        return fee_status
    if platform:
        return PLATFORM_FEE_DEFAULTS.get(platform, "unknown")
    return "free"  # no platform named: nothing to gate on


def platform_data_age_days(checked_at, now=None):
    """Age of gate data in days, or None when unparseable/absent."""
    if not checked_at:
        return None
    try:
        parsed = datetime.fromisoformat(str(checked_at))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=WIB)
    current = now or datetime.now(WIB)
    return (current - parsed).total_seconds() / 86400.0


def fee_gate_problem(state, now=None):
    """Return the fee-gate blocker for closing scope, or None."""
    platform = state.get("platform") or {}
    status = platform.get("fee_status", "free")
    if status in ("fee", "stake") and not platform.get("fee_decision"):
        return (f"platform {platform.get('name') or 'unnamed'} charges "
                f"hunters ({status}); record the owner's fee decision "
                "before hunting, or pick a no-fee program")
    if status == "unknown":
        return (f"fee status for platform "
                f"{platform.get('name') or 'unnamed'} is unverified; "
                "check the program terms and record free/fee/stake "
                "before closing scope (unstated fee is not proof of $0)")
    # Staleness: terms nobody has re-read in over a month do not
    # get trusted quietly, even when they say "free".
    if platform.get("name"):
        checked_at = platform.get("fee_data_checked_at") \
            or PLATFORM_DATA_CHECKED_AT
        age = platform_data_age_days(checked_at, now=now)
        if age is None or age > PLATFORM_DATA_MAX_AGE_DAYS:
            return (f"platform gate data for {platform['name']} was "
                    f"last checked {checked_at} "
                    f"({PLATFORM_DATA_MAX_AGE_DAYS}+ days ago or "
                    "unparseable); recheck the program's fee and "
                    "KYC terms and record a fresh fee_data_checked_at "
                    "before closing scope")
    return None


def trust_gate_problem(state):
    """Blocker when program trust is too low to hunt blind.

    No signals recorded means the gate was never run; that only
    blocks self-hosted programs, where nobody referees triage.
    A scored program under 35, or in a skip band, needs the
    owner's recorded trust decision before scope closes.
    """
    trust = (state.get("platform") or {}).get("trust") or {}
    if not trust:
        if (state.get("platform") or {}).get("name") == "self-hosted":
            return ("self-hosted program has no trust score; run "
                    "program_trust.py and record --trust-signals "
                    "at init before closing scope")
        return None
    if trust.get("decision"):
        return None
    band = trust.get("band", "")
    score = trust.get("score")
    if band.startswith("skip") or (score is not None and score < 35):
        return (f"program trust {score} ({band}) is too low to "
                "hunt without the owner's recorded trust decision; "
                "pick a program that pays or record --trust-decision")
    return None


def cve_intel_problem(state):
    """Pipeline gate: an inventory was supplied at init but the
    known-vuln verdict is incomplete, so hypothesis ranking
    would start from a partial map. No inventory means the lane
    was never claimed; that does not block."""
    summary = state.get("cve_intel")
    if not summary:
        return None
    if summary.get("verdict") == "incomplete":
        return ("cve_intel verdict incomplete, lanes not run: "
                + ", ".join(summary.get("checks_not_run") or [])
                + "; refresh feeds (cve_intel.py refresh) or "
                  "record why the partial map is enough")
    return None


def contest_days_left(state, now=None):
    deadline = (state.get("platform") or {}).get("contest_deadline")
    if not deadline:
        return None
    try:
        parsed = datetime.fromisoformat(str(deadline))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=WIB)
    current = now or datetime.now(WIB)
    return round((parsed - current).total_seconds() / 86400.0, 2)


def new_state(target, scope_file="", attack_graph="", max_loops=3,
              time_budget_minutes=480, hunt_id="", platform="",
              fee_status="", fee_decision="", contest_deadline="",
              prize_pool="", nsloc=None, fee_checked_at="",
              kyc_status="", kyc_decision="",
              trust_signals=None, trust_decision="", planned_lanes=None,
              depth=1, repeat=None, cve_inventory=None,
              cve_fetch=False):
    platform_name = (platform or "").strip().lower()
    gate_data = PLATFORM_GATE_DATA.get(platform_name, {})
    kyc = (kyc_status or "").strip().lower() \
        or gate_data.get("kyc", "unknown" if platform_name else "none")
    if kyc not in KYC_STATUSES:
        raise ValueError(f"kyc status must be one of "
                         f"{', '.join(KYC_STATUSES)}")
    trust = {}
    if trust_signals:
        scored = program_trust.score_program(trust_signals)
        trust = {"score": scored["score"], "band": scored["band"],
                 "flags": scored["flags"],
                 "missing": scored["missing_evidence"],
                 "decision": (trust_decision or "").strip()}
    cve_summary = None
    if cve_inventory is not None:
        # Known-vuln automation at init: fingerprinted versions
        # are matched, ranked, and summarised before scope even
        # closes, so hypothesis ranking starts from the map.
        cve_summary = cve_intel.hunt_summary(
            cve_inventory, fetch=cve_fetch)
    stamp = now_wib_iso()
    phases = {}
    for name in PHASES:
        phases[name] = {"status": "active" if name == "scope" else "pending",
                        "entered_at_wib": stamp if name == "scope" else None,
                        "completed_at_wib": None, "artifacts": [],
                        "notes": []}
    return {
        "tool": "hunt.py",
        "version": 1,
        "hunt_id": hunt_id or f"{slug(target)}-{stamp[:10]}",
        "target": target,
        "platform": {
            "name": platform_name,
            "fee_status": resolve_fee_status(platform, fee_status),
            "fee_decision": (fee_decision or "").strip(),
            "fee_data_checked_at": (fee_checked_at or "").strip()
                                   or PLATFORM_DATA_CHECKED_AT,
            "kyc_status": kyc,
            "kyc_decision": (kyc_decision or "").strip(),
            "gate_note": gate_data.get("note", ""),
            "contest_deadline": (contest_deadline or "").strip(),
            "prize_pool": str(prize_pool or "").strip(),
            "nsloc": int(nsloc) if nsloc not in (None, "") else None,
            "trust": trust,
        },
        "scope_file": scope_file,
        "attack_graph": attack_graph,
        "status": "active",
        "current_phase": "scope",
        "created_at_wib": stamp,
        "updated_at_wib": stamp,
        "started_epoch": time.time(),
        "budgets": {"max_loops": int(max_loops), "loops_used": 0,
                    "time_budget_minutes": int(time_budget_minutes)},
        "phases": phases,
        "coverage": [],
        "planned_lanes": list(planned_lanes or []),
        "depth": int(depth),
        "repeat": repeat or {"repeat": False},
        "recorded": {"episode": False, "outcome": False},
        "dedup_check": None,
        "repro_check": None,
        "cve_intel": cve_summary,
        "heartbeats": [],
        "last_heartbeat": None,
        "overrides": [],
        "blocked": None,
        "history": [{"at_wib": stamp, "event": "init",
                     "detail": f"hunt created for {target}"}],
    }


def load_state(path):
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"state not found: {path} (run init first)")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"state does not parse as JSON: {path}: {exc}")
    if not isinstance(data, dict) or data.get("tool") != "hunt.py":
        raise ValueError(f"not a hunt.py state file: {path}")
    return data


def save_state(path, data):
    data["updated_at_wib"] = now_wib_iso()
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    stitch.atomic_write_json(p, data)


def write_phase_checkpoint(state_path, state):
    """Hash-locked snapshot beside the state, one per hunt."""
    out = Path(state_path).with_name(
        Path(state_path).stem + ".checkpoint.json")
    stitch.atomic_write_json(
        out, checkpoint_mod.make_checkpoint(state))
    return out


def _log(state, event, detail):
    state["history"].append({"at_wib": now_wib_iso(), "event": event,
                             "detail": detail})


def elapsed_minutes(state, now_epoch=None):
    start = state.get("started_epoch") or time.time()
    return max(0.0, ((now_epoch or time.time()) - start) / 60.0)


def missing_criteria(state, phase, extra_artifacts=(), note="",
                     base_dir="."):
    """Return human-readable unmet exit criteria for a phase."""
    record = state["phases"][phase]
    artifacts = list(record["artifacts"]) + list(extra_artifacts)
    notes = list(record["notes"]) + ([note] if note else [])
    missing = []
    for criterion in EXIT_CRITERIA[phase]:
        if criterion in ("artifact", "artifact-or-zero"):
            existing = [a for a in artifacts
                        if (Path(base_dir) / a).is_file()
                        or Path(a).is_file()]
            zero = any("zero" in n.lower() for n in notes)
            if not existing and not (criterion == "artifact-or-zero"
                                     and zero):
                hint = "existing artifact file"
                if criterion == "artifact-or-zero":
                    hint += " or a note recording a zero result"
                missing.append(f"phase {phase} needs an {hint} "
                               "before it can close")
            elif artifacts and not existing and not zero:
                missing.append(f"phase {phase} artifacts do not exist "
                               f"on disk: {', '.join(artifacts)}")
        elif criterion == "coverage":
            if not state["coverage"]:
                missing.append("coverage ledger is empty; record what "
                               "recon covered with the cover command")
    return missing


def _record_override(state, phase, reason, waived):
    state["overrides"].append({"at_wib": now_wib_iso(), "phase": phase,
                               "reason": reason, "waived": waived})
    _log(state, "override", f"{phase}: {reason} (waived: "
                            f"{'; '.join(waived)})")


def honesty_problem(state):
    """Report gate: denominator plus a label per planned lane."""
    if not state.get("planned_lanes"):
        return ("no planned_lanes recorded, so the coverage "
                "denominator is unknown; record planned lanes at "
                "init or with the plan command before report")
    result = honesty_gate.check(state)
    if result["report_ready"]:
        return None
    return ("honesty gate: " + "; ".join(result["problems"][:4]))


def dedup_problem(state):
    """Peer-review gate: platform dedup must have run, or the
    skip must be recorded with a reason. Silence is not a check."""
    record = state.get("dedup_check")
    if not record:
        return ("platform dedup not recorded; run platform_dedup "
                "check against the program corpus, or record a "
                "skip reason with the dedup command")
    if record.get("band") in ("likely-duplicate", "duplicate"):
        return (f"platform dedup band is {record['band']} "
                f"(top score {record.get('top_score')}); kill or "
                "differentiate the finding before report")
    return None


def record_dedup(state, candidate, records=None, skip_reason=""):
    if skip_reason.strip():
        state["dedup_check"] = {
            "band": "skipped", "reason": stitch.redact_text(
                skip_reason.strip()), "at_wib": now_wib_iso(),
            "hunt_id": state["hunt_id"]}
    else:
        result = platform_dedup.check_candidate(candidate, records or [])
        state["dedup_check"] = {
            "band": result["band"], "top_score": result["top_score"],
            "corpus_size": result["corpus_size"],
            "platforms": result["platforms"],
            "candidate": stitch.redact_text(candidate),
            "at_wib": now_wib_iso(), "hunt_id": state["hunt_id"]}
    _log(state, "dedup", state["dedup_check"]["band"])
    stitch.heartbeat(state, "dedup", state["dedup_check"]["band"])
    return state["dedup_check"]


def pre_hunt_problem(state):
    """Pre-hunt gate: anti-duplicate pass one, before hunter work.

    Entering hunt requires the bug-home map checked against known
    records, or a written skip reason. Skip-all blocks: every
    planned home already has its bug found.
    """
    record = state.get("pre_hunt_check")
    if not record:
        return ("pre-hunt dupe check not recorded; map planned areas "
                "to bug homes and check known records first "
                "(hunt.py precheck), or record a skip reason")
    if record.get("verdict") in ("skip-all", "incomplete"):
        if record.get("skip_reason"):
            return None
        return (f"pre-hunt dupe verdict is {record.get('verdict')} "
                f"(skipped: {', '.join(record.get('skipped_areas') or []) or '-'}); "
                "pick a home whose bug is not already known, or "
                "record a skip reason")
    return None


def record_pre_hunt(state, planned_areas=None, known_records=None,
                    surface="", skip_reason=""):
    if skip_reason.strip():
        state["pre_hunt_check"] = {
            "verdict": "skipped", "skip_reason": stitch.redact_text(
                skip_reason.strip()), "hunt_areas": [],
            "skipped_areas": [], "corpus_size": 0,
            "at_wib": now_wib_iso(), "hunt_id": state["hunt_id"]}
    else:
        result = bug_map.pre_hunt_check(
            planned_areas or state.get("planned_lanes") or [],
            known_records or [], surface)
        state["pre_hunt_check"] = {
            "verdict": result["verdict"],
            "hunt_areas": result["hunt_areas"],
            "skipped_areas": result["skipped_areas"],
            "corpus_size": result["corpus_size"],
            "denominator": result["denominator"],
            "areas": [{"area": a["area"], "verdict": a["verdict"],
                       "bugs": a["bugs"], "lanes": a["lanes"]}
                      for a in result["areas"]],
            "at_wib": now_wib_iso(), "hunt_id": state["hunt_id"]}
    _log(state, "precheck", state["pre_hunt_check"]["verdict"])
    stitch.heartbeat(state, "precheck",
                     state["pre_hunt_check"]["verdict"])
    return state["pre_hunt_check"]


def repro_problem(state):
    """Report gate: independent reproduction must be confirmed,
    or the skip recorded with a reason. The finder's own rerun
    is not confirmation."""
    record = state.get("repro_check")
    if not record:
        return ("independent reproduction not recorded; a second "
                "agent with fresh context must reproduce the "
                "finding with an attack/control dual run "
                "(repro_gate), or record a skip reason with the "
                "repro command")
    if record.get("verdict") not in ("confirmed", "skipped"):
        return (f"independent reproduction verdict is "
                f"{record.get('verdict')} (failed: "
                f"{', '.join(record.get('failed') or []) or '-'}; "
                f"not run: "
                f"{', '.join(record.get('not_run') or []) or '-'}); "
                "confirm it before report")
    return None


def record_repro(state, finding=None, skip_reason=""):
    if skip_reason.strip():
        state["repro_check"] = {
            "verdict": "skipped",
            "reason": stitch.redact_text(skip_reason.strip()),
            "at_wib": now_wib_iso(), "hunt_id": state["hunt_id"]}
    else:
        result = repro_gate.evaluate(finding or {})
        state["repro_check"] = {
            "verdict": result["verdict"],
            "failed": result["failed"],
            "not_run": result["not_run"],
            "denominator": result["denominator"],
            "finder": stitch.redact_text(
                str((finding or {}).get("finder") or "")),
            "reproducer": stitch.redact_text(
                str((finding or {}).get("reproducer") or "")),
            "at_wib": now_wib_iso(), "hunt_id": state["hunt_id"]}
    _log(state, "repro", state["repro_check"]["verdict"])
    stitch.heartbeat(state, "repro", state["repro_check"]["verdict"])
    return state["repro_check"]


def advance(state, to=None, artifacts=(), note="", override_reason="",
            unblock=False, base_dir=".", now_epoch=None):
    """Move the hunt. Raises GateRefusal or ValueError."""
    if state["status"] == "completed":
        raise GateRefusal("hunt is completed; start a new hunt instead")
    if state.get("blocked") and not unblock:
        raise GateRefusal(f"hunt is blocked: {state['blocked']['reason']} "
                          "(pass --unblock to resume)")
    current = state["current_phase"]
    current_idx = PHASES.index(current)
    if to is None:
        if current_idx == len(PHASES) - 1:
            raise GateRefusal("already in the last phase (retest); "
                              "use complete to finish")
        to = PHASES[current_idx + 1]
    if to not in PHASES:
        raise ValueError(f"unknown phase {to!r}; phases: "
                         f"{', '.join(PHASES)}")
    if to == current:
        raise GateRefusal(f"already in phase {current}")
    to_idx = PHASES.index(to)
    waived = []

    if to_idx > current_idx + 1:
        skipped = PHASES[current_idx + 1:to_idx]
        waived.append(f"skipped phases: {', '.join(skipped)}")
    if to_idx < current_idx:
        loops = state["budgets"]["loops_used"] + 1
        if loops > state["budgets"]["max_loops"]:
            waived.append(f"loop budget spent "
                          f"({state['budgets']['loops_used']}/"
                          f"{state['budgets']['max_loops']})")
    budget = state["budgets"]["time_budget_minutes"]
    if budget and elapsed_minutes(state, now_epoch) > budget:
        waived.append(f"time budget spent ({budget} minutes)")
    if to_idx > current_idx:
        waived.extend(missing_criteria(state, current, artifacts, note,
                                       base_dir))
        if current == "scope":
            problem = fee_gate_problem(state)
            if problem:
                waived.append(problem)
            problem = trust_gate_problem(state)
            if problem:
                waived.append(problem)
        if to in ("hypothesis", "hunt"):
            problem = cve_intel_problem(state)
            if problem:
                waived.append(problem)
        if to == "hunt":
            problem = pre_hunt_problem(state)
            if problem:
                waived.append(problem)
        if to in ("peer-review", "report", "retest"):
            problem = dedup_problem(state)
            if problem:
                waived.append(problem)
        if to in ("report", "retest"):
            problem = honesty_problem(state)
            if problem:
                waived.append(problem)
            problem = repro_problem(state)
            if problem:
                waived.append(problem)
        days_left = contest_days_left(state)
        if days_left is not None and days_left < 0:
            waived.append(f"contest deadline passed "
                          f"({state['platform']['contest_deadline']})")

    if waived and not override_reason.strip():
        raise GateRefusal("advance refused: " + "; ".join(waived) +
                          ". Fix it, or pass --override-reason with "
                          "the reason; the override is recorded.")
    if waived:
        _record_override(state, current, override_reason.strip(), waived)

    record = state["phases"][current]
    for artifact in artifacts:
        if artifact not in record["artifacts"]:
            record["artifacts"].append(artifact)
    if note:
        record["notes"].append(note)
    if to_idx > current_idx:
        record["status"] = "done"
        record["completed_at_wib"] = now_wib_iso()
        for skipped in PHASES[current_idx + 1:to_idx]:
            state["phases"][skipped]["status"] = "skipped-override"
            state["phases"][skipped]["completed_at_wib"] = now_wib_iso()
    else:
        state["budgets"]["loops_used"] += 1
        record["status"] = "pending"
        for later in PHASES[to_idx + 1:]:
            if state["phases"][later]["status"] == "done":
                state["phases"][later]["status"] = "pending"
                state["phases"][later]["completed_at_wib"] = None
    target_record = state["phases"][to]
    target_record["status"] = "active"
    target_record["entered_at_wib"] = now_wib_iso()
    state["current_phase"] = to
    if unblock:
        state["blocked"] = None
        state["status"] = "active"
    _log(state, "advance", f"{current} -> {to}"
         + (f" ({note})" if note else ""))
    stitch.heartbeat(state, "advance", f"{current} -> {to}")
    sync_attack_graph(state, base_dir)
    return state


def block(state, reason):
    if not reason.strip():
        raise ValueError("block needs a reason")
    state["blocked"] = {"reason": reason.strip(), "at_wib": now_wib_iso(),
                        "phase": state["current_phase"]}
    state["status"] = "blocked"
    _log(state, "block", reason.strip())
    stitch.heartbeat(state, "block", reason.strip())
    return state


def complete(state, artifacts=(), note="", override_reason="",
             base_dir="."):
    if state["current_phase"] != "retest":
        raise GateRefusal("complete is only allowed from the retest "
                          f"phase (currently {state['current_phase']})")
    waived = missing_criteria(state, "retest", artifacts, note, base_dir)
    recorded = state.get("recorded") or {}
    if not (recorded.get("episode") and recorded.get("outcome")):
        waived.append(
            "auto-record mandatory: episode and outcome must be "
            "recorded before complete (hunt.py record), so the "
            "next hunt starts from memory, not from zero")
    if waived and not override_reason.strip():
        raise GateRefusal("complete refused: " + "; ".join(waived) +
                          ". Pass --override-reason to record why.")
    if waived:
        _record_override(state, "retest", override_reason.strip(), waived)
    record = state["phases"]["retest"]
    for artifact in artifacts:
        if artifact not in record["artifacts"]:
            record["artifacts"].append(artifact)
    if note:
        record["notes"].append(note)
    record["status"] = "done"
    record["completed_at_wib"] = now_wib_iso()
    state["status"] = "completed"
    state["blocked"] = None
    _log(state, "complete", note or "hunt completed")
    stitch.heartbeat(state, "complete", note or "hunt completed")
    sync_attack_graph(state, base_dir)
    return state


def add_coverage(state, area, status, note=""):
    if status not in COVERAGE_STATUSES:
        raise ValueError(f"coverage status must be one of "
                         f"{', '.join(COVERAGE_STATUSES)}")
    if not area.strip():
        raise ValueError("coverage area must not be empty")
    for entry in state["coverage"]:
        if entry["area"].lower() == area.strip().lower():
            entry.update({"status": status, "note": note,
                          "phase": state["current_phase"],
                          "at_wib": now_wib_iso()})
            _log(state, "cover", f"{area}: {status}")
            return entry
    entry = {"area": area.strip(), "status": status, "note": note,
             "phase": state["current_phase"], "at_wib": now_wib_iso()}
    state["coverage"].append(entry)
    _log(state, "cover", f"{area}: {status}")
    return entry


# ------------------------------------------------------- attack graph

GRAPH_KINDS = {"goal": "goals", "intent": "intents", "fact": "facts",
               "finding": "findings", "asset": "assets"}


def _empty_graph():
    return {"tool": "attack-graph.py", "version": 1,
            "created_at_wib": now_wib_iso(),
            "counters": {kind: 0 for kind in GRAPH_KINDS},
            **{key: [] for key in GRAPH_KINDS.values()}}


def load_graph(path):
    p = Path(path)
    if not p.is_file():
        return _empty_graph()
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"attack graph is not a JSON object: {path}")
    for kind, key in GRAPH_KINDS.items():
        if not isinstance(data.get(key), list):
            raise ValueError(f"attack graph missing '{key}' list: {path}")
        data.setdefault("counters", {}).setdefault(kind, len(data[key]))
    return data


def graph_counts(state, base_dir="."):
    path = state.get("attack_graph")
    if not path:
        return None
    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = Path(base_dir) / candidate
    if not candidate.is_file():
        return {key: 0 for key in GRAPH_KINDS.values()}
    try:
        data = load_graph(candidate)
    except (OSError, ValueError, json.JSONDecodeError):
        return None
    return {key: len(data[key]) for key in GRAPH_KINDS.values()}


def sync_attack_graph(state, base_dir="."):
    """Write phase completions into the attached attack-graph store.

    Uses the existing attack-graph.py store format. One goal per hunt,
    one intent per hunt, one fact per finished phase, deduplicated by
    title so resuming never duplicates nodes. Returns facts added.
    """
    path = state.get("attack_graph")
    if not path:
        return 0
    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = Path(base_dir) / candidate
    try:
        data = load_graph(candidate)
    except (OSError, ValueError, json.JSONDecodeError):
        return 0

    def add(kind, fields):
        data["counters"][kind] = int(data["counters"].get(kind, 0)) + 1
        prefix = {"goal": "GOAL", "intent": "INTENT", "fact": "FACT",
                  "finding": "FIND", "asset": "ASSET"}[kind]
        node = {"id": f"{prefix}-{data['counters'][kind]}", **fields,
                "created_at_wib": now_wib_iso()}
        data[GRAPH_KINDS[kind]].append(node)
        return node

    goal_title = f"Hunt {state['hunt_id']} on {state['target']}"
    goal = next((g for g in data["goals"]
                 if g.get("title") == goal_title), None)
    if goal is None:
        goal = add("goal", {"title": goal_title,
                            "detail": "created by hunt.py",
                            "status": state["status"]})
    intent = next((i for i in data["intents"]
                   if i.get("goal_id") == goal["id"]
                   and i.get("title") == "Phase progression"), None)
    if intent is None:
        intent = add("intent", {"goal_id": goal["id"],
                                "title": "Phase progression",
                                "detail": "recorded by hunt.py",
                                "status": "open"})
    added = 0
    for phase in PHASES:
        record = state["phases"][phase]
        if record["status"] not in ("done", "skipped-override"):
            continue
        title = f"Phase {phase}: {record['status']}"
        if any(f.get("title") == title and f.get("intent_id") == intent["id"]
               for f in data["facts"]):
            continue
        add("fact", {"intent_id": intent["id"], "asset_id": None,
                     "title": title,
                     "detail": "; ".join(record["notes"]) or None,
                     "source": "hunt.py"})
        added += 1
    candidate.parent.mkdir(parents=True, exist_ok=True)
    tmp = candidate.with_name(candidate.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n",
                   encoding="utf-8")
    tmp.replace(candidate)
    return added


# ------------------------------------------------------------- output

def status_dict(state, base_dir="."):
    coverage = {s: sum(1 for c in state["coverage"] if c["status"] == s)
                for s in COVERAGE_STATUSES}
    platform = dict(state.get("platform") or {})
    platform["contest_days_left"] = contest_days_left(state)
    platform["fee_gate_problem"] = fee_gate_problem(state)
    platform["trust_gate_problem"] = trust_gate_problem(state)
    age = platform_data_age_days(platform.get("fee_data_checked_at"))
    platform["fee_data_age_days"] = round(age, 1) \
        if age is not None else None
    return {
        "hunt_id": state["hunt_id"], "target": state["target"],
        "platform": platform,
        "status": state["status"], "current_phase": state["current_phase"],
        "phases": {name: state["phases"][name]["status"]
                   for name in PHASES},
        "blocked": state.get("blocked"),
        "budgets": {**state["budgets"],
                    "elapsed_minutes": round(elapsed_minutes(state), 1)},
        "coverage": coverage,
        "coverage_ledger": state["coverage"],
        "overrides": state["overrides"],
        "attack_graph_counts": graph_counts(state, base_dir),
        "planned_lanes": state.get("planned_lanes") or [],
        "depth": state.get("depth", 1),
        "repeat": state.get("repeat") or {"repeat": False},
        "recorded": state.get("recorded") or {},
        "dedup_check": state.get("dedup_check"),
        "pre_hunt_check": state.get("pre_hunt_check"),
        "repro_check": state.get("repro_check"),
        "heartbeat": stitch.heartbeat_status(state),
        "lanes_this_phase": sorted(
            stitch.lanes_for_phase(state["current_phase"])),
        "honesty": (honesty_gate.check(state)
                    if state.get("planned_lanes") else None),
        "next_gate_missing": missing_criteria(
            state, state["current_phase"], base_dir=base_dir)
        if state["status"] != "completed" else [],
    }


def render_status(state, base_dir="."):
    info = status_dict(state, base_dir)
    lines = [f"Hunt {info['hunt_id']} on {info['target']}",
             f"Status: {info['status']}, phase: {info['current_phase']}"]
    platform = info.get("platform") or {}
    if platform.get("name"):
        lines.append(f"Platform: {platform['name']}, fee: "
                     f"{platform.get('fee_status', 'unknown')}"
                     + (f", decision: {platform['fee_decision']}"
                        if platform.get("fee_decision") else ""))
        if platform.get("contest_deadline"):
            lines.append(f"Contest deadline: "
                         f"{platform['contest_deadline']} "
                         f"({platform.get('contest_days_left')} days left)"
                         + (f", prize pool {platform['prize_pool']}"
                            if platform.get("prize_pool") else "")
                         + (f", {platform['nsloc']} nSLOC"
                            if platform.get("nsloc") else ""))
        if platform.get("fee_gate_problem"):
            lines.append(f"Fee gate: {platform['fee_gate_problem']}")
    for name in PHASES:
        marker = ">" if name == info["current_phase"] else " "
        lines.append(f"{marker} {name}: {info['phases'][name]}")
    budgets = info["budgets"]
    lines.append(f"Loops: {budgets['loops_used']}/{budgets['max_loops']}, "
                 f"time: {budgets['elapsed_minutes']}/"
                 f"{budgets['time_budget_minutes']} minutes")
    cov = info["coverage"]
    lines.append(f"Coverage: {cov['covered']} covered, "
                 f"{cov['partial']} partial, {cov['uncovered']} uncovered")
    if info["blocked"]:
        lines.append(f"Blocked: {info['blocked']['reason']}")
    if info["overrides"]:
        lines.append(f"Overrides recorded: {len(info['overrides'])}")
    if info["attack_graph_counts"]:
        counts = info["attack_graph_counts"]
        lines.append("Attack graph: " + ", ".join(
            f"{k}={v}" for k, v in counts.items()))
    hb = info.get("heartbeat") or {}
    if hb.get("ok"):
        lines.append(f"Heartbeat: {hb['last']['event']} "
                     f"{hb['age_s']}s ago"
                     + (" STALE" if hb["stale"] else ""))
    else:
        lines.append(f"Heartbeat: {hb.get('reason', 'none')}")
    if info.get("lanes_this_phase"):
        lines.append("Lanes this phase: "
                     + ", ".join(info["lanes_this_phase"]))
    for missing in info["next_gate_missing"]:
        lines.append(f"Gate: {missing}")
    return "\n".join(lines) + "\n"


def render_report(state, base_dir="."):
    info = status_dict(state, base_dir)
    platform = info.get("platform") or {}
    platform_line = ""
    if platform.get("name"):
        platform_line = (f" Platform: {platform['name']} "
                         f"(fee {platform.get('fee_status', 'unknown')}"
                         + (f", decision: {platform['fee_decision']}"
                            if platform.get("fee_decision") else "")
                         + (f", deadline {platform['contest_deadline']}"
                            if platform.get("contest_deadline") else "")
                         + (f", prize pool {platform['prize_pool']}"
                            if platform.get("prize_pool") else "")
                         + (f", {platform['nsloc']} nSLOC"
                            if platform.get("nsloc") else "") + ").")
    lines = [f"# Hunt report: {info['hunt_id']}", "",
             f"Target: {info['target']}. Status: {info['status']}. "
             f"Current phase: {info['current_phase']}."
             f"{platform_line}", "",
             "## Phases", "",
             "| Phase | Status | Artifacts | Notes |",
             "|---|---|---|---|"]
    for name in PHASES:
        record = state["phases"][name]
        lines.append(f"| {name} | {record['status']} | "
                     f"{', '.join(record['artifacts']) or '-'} | "
                     f"{'; '.join(record['notes']) or '-'} |")
    lines += ["", "## Coverage ledger", ""]
    if state["coverage"]:
        lines += ["| Area | Status | Phase | Note |", "|---|---|---|---|"]
        for entry in state["coverage"]:
            lines.append(f"| {entry['area']} | {entry['status']} | "
                         f"{entry['phase']} | {entry['note'] or '-'} |")
    else:
        lines.append("Nothing recorded. That is a gap, not coverage.")
    honesty = info.get("honesty")
    lines += ["", "## Coverage honesty", ""]
    if honesty:
        lines.append(honesty_gate.render(honesty).strip())
    else:
        lines.append("No planned lanes recorded. Denominator "
                     "unknown; this report makes no coverage claim.")
    pre = info.get("pre_hunt_check")
    lines += ["", "## Pre-hunt dupe check (bug home map)", "",
              (f"Verdict: {pre['verdict']}, corpus "
               f"{pre.get('corpus_size', 0)} records, hunt "
               f"{', '.join(pre.get('hunt_areas') or []) or '-'}, "
               f"skipped known "
               f"{', '.join(pre.get('skipped_areas') or []) or '-'}"
               + (f", skip reason: {pre['skip_reason']}"
                  if pre.get("skip_reason") else ""))
              if pre else "Not recorded. That is a gap."]
    dedup = info.get("dedup_check")
    lines += ["", "## Platform dedup", "",
              (f"Band: {dedup['band']}"
               + (f", corpus {dedup.get('corpus_size')} records"
                  if dedup.get("corpus_size") else "")
               + (f", skip reason: {dedup['reason']}"
                  if dedup.get("reason") else ""))
              if dedup else "Not recorded. That is a gap."]
    repro = info.get("repro_check")
    lines += ["", "## Independent reproduction", "",
              (f"Verdict: {repro['verdict']}"
               + (f", finder {repro['finder']}, reproducer "
                  f"{repro['reproducer']}"
                  if repro.get("reproducer") else "")
               + (f", skip reason: {repro['reason']}"
                  if repro.get("reason") else ""))
              if repro else "Not recorded. That is a gap."]
    lines += ["", "## Budgets and overrides", "",
              f"Loops used: {info['budgets']['loops_used']} of "
              f"{info['budgets']['max_loops']}. Elapsed: "
              f"{info['budgets']['elapsed_minutes']} of "
              f"{info['budgets']['time_budget_minutes']} minutes.", ""]
    if state["overrides"]:
        for override in state["overrides"]:
            lines.append(f"- {override['at_wib']} phase "
                         f"{override['phase']}: {override['reason']} "
                         f"(waived: {'; '.join(override['waived'])})")
    else:
        lines.append("No overrides. Every gate was met as written.")
    if info["attack_graph_counts"]:
        lines += ["", "## Attack graph", "",
                  "Nodes: " + ", ".join(
                      f"{k}={v}" for k, v in
                      info["attack_graph_counts"].items()) + "."]
    lines += ["", "## History", ""]
    for event in state["history"]:
        lines.append(f"- {event['at_wib']} {event['event']}: "
                     f"{event['detail']}")
    return stitch.redact_text("\n".join(lines) + "\n")


# ---------------------------------------------------------------- CLI

def _load_or_report(path):
    try:
        return load_state(path)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return None


def cmd_init(args):
    path = Path(args.state)
    if path.exists() and not args.force:
        print(f"error: state already exists: {path} "
              "(use --force to overwrite)", file=sys.stderr)
        return 2
    cve_inventory = None
    if getattr(args, "cve_inventory", ""):
        try:
            cve_inventory = json.loads(
                Path(args.cve_inventory).read_text(
                    encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: cve inventory unreadable: {exc}",
                  file=sys.stderr)
            return 2
    trust_signals = None
    if getattr(args, "trust_signals", ""):
        try:
            trust_signals = json.loads(
                Path(args.trust_signals).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: trust signals unreadable: {exc}",
                  file=sys.stderr)
            return 2
    try:
        state = new_state(args.target, scope_file=args.scope_file or "",
                          attack_graph=args.attack_graph or "",
                          max_loops=args.max_loops,
                          time_budget_minutes=args.time_budget_minutes,
                          hunt_id=args.id or "",
                          platform=args.platform or "",
                          fee_status=args.fee_status or "",
                          fee_decision=args.fee_decision or "",
                          contest_deadline=args.contest_deadline or "",
                          prize_pool=args.prize_pool or "",
                          nsloc=args.nsloc,
                          fee_checked_at=args.fee_checked_at or "",
                          kyc_status=args.kyc_status or "",
                          kyc_decision=args.kyc_decision or "",
                          trust_signals=trust_signals,
                          trust_decision=getattr(
                              args, "trust_decision", "") or "",
                          planned_lanes=[x.strip() for x in
                                         (getattr(args, "planned_lanes",
                                                  "") or "").split(",")
                                         if x.strip()],
                          depth=getattr(args, "depth", 1) or 1,
                          cve_inventory=cve_inventory,
                          cve_fetch=bool(getattr(
                              args, "cve_fetch", False)))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    episodic_path = getattr(args, "episodic", "") or ""
    if episodic_path:
        episodes = [e for e in episodic_memory.load(episodic_path)
                    if e.get("target") == args.target]
        check = stitch.repeat_plan_check(
            episodes, state["planned_lanes"],
            depth=getattr(args, "depth", 1) or 1)
        state["repeat"] = check
        if not check["ok"]:
            print("refused: " + "; ".join(check["problems"]),
                  file=sys.stderr)
            return 1
    trust_problem = trust_gate_problem(state)
    if trust_problem and trust_signals:
        print(f"refused: {trust_problem}", file=sys.stderr)
        return 1
    problem = fee_gate_problem(state)
    if problem and state["platform"]["fee_status"] in ("fee", "stake"):
        print(f"refused: {problem}. Pass --fee-decision with the "
              "owner's recorded decision to proceed anyway.",
              file=sys.stderr)
        return 1
    if args.scope_file:
        state["phases"]["scope"]["artifacts"].append(args.scope_file)
    try:
        save_state(path, state)
        write_phase_checkpoint(path, state)
        sync_attack_graph(state, path.resolve().parent)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"Hunt {state['hunt_id']} created at phase scope: {path}")
    if state.get("cve_intel"):
        summary = state["cve_intel"]
        print(f"cve_intel verdict: {summary['verdict']} "
              f"({summary['findings']} known-vuln findings, "
              f"prioritise={summary['prioritise']})")
    return 0


def cmd_status(args):
    state = _load_or_report(args.state)
    if state is None:
        return 2
    base = Path(args.state).resolve().parent
    if args.json:
        print(json.dumps(status_dict(state, base), indent=2))
    else:
        sys.stdout.write(render_status(state, base))
    return 0


def cmd_advance(args):
    state = _load_or_report(args.state)
    if state is None:
        return 2
    base = Path(args.state).resolve().parent
    try:
        advance(state, to=args.to, artifacts=args.artifact or (),
                note=args.note, override_reason=args.override_reason,
                unblock=args.unblock, base_dir=base)
        stitch.heartbeat(state, "advance",
                         f"phase {state['current_phase']}",
                         state_path=args.state)
        save_state(args.state, state)
        write_phase_checkpoint(args.state, state)
    except GateRefusal as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"phase: {state['current_phase']}")
    return 0


def cmd_block(args):
    state = _load_or_report(args.state)
    if state is None:
        return 2
    try:
        block(state, args.reason)
        save_state(args.state, state)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"blocked in phase {state['current_phase']}: {args.reason}")
    return 0


def cmd_complete(args):
    state = _load_or_report(args.state)
    if state is None:
        return 2
    base = Path(args.state).resolve().parent
    try:
        complete(state, artifacts=args.artifact or (), note=args.note,
                 override_reason=args.override_reason, base_dir=base)
        save_state(args.state, state)
        write_phase_checkpoint(args.state, state)
    except GateRefusal as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"hunt {state['hunt_id']} completed")
    return 0


def cmd_cover(args):
    state = _load_or_report(args.state)
    if state is None:
        return 2
    try:
        add_coverage(state, args.area, args.status, args.note)
        save_state(args.state, state)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"coverage: {args.area} = {args.status}")
    return 0


def cmd_report(args):
    state = _load_or_report(args.state)
    if state is None:
        return 2
    text = render_report(state, Path(args.state).resolve().parent)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"report -> {args.out}")
    else:
        sys.stdout.write(text)
    return 0


def auto_record(state, episodic_path, ledger_path, verdict,
                bug_class, note=""):
    """Mandatory memory: episode plus outcome, bound by hunt_id."""
    episode = episodic_memory.record(
        episodic_path, state["target"], "decision",
        note or f"hunt {state['hunt_id']} closed at depth "
                f"{state.get('depth', 1)}",
        meta={"planned_lanes": state.get("planned_lanes") or [],
              "depth": state.get("depth", 1),
              "phase": state["current_phase"]},
        hunt_id=state["hunt_id"])
    outcome = outcome_ledger.record(ledger_path, {
        "class": bug_class, "verdict": verdict,
        "program": (state.get("platform") or {}).get("name", ""),
        "hunt_id": state["hunt_id"], "note": note})
    state["recorded"] = {"episode": True, "outcome": True,
                         "episodic_path": str(episodic_path),
                         "ledger_path": str(ledger_path)}
    _log(state, "record", f"{bug_class}/{verdict}")
    stitch.heartbeat(state, "record", f"{bug_class}/{verdict}")
    return {"episode": episode, "outcome": outcome}


def cmd_record(args):
    state = _load_or_report(args.state)
    if state is None:
        return 2
    try:
        auto_record(state, args.episodic, args.ledger,
                    args.verdict, args.bug_class, args.note or "")
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    stitch.heartbeat(state, "record", args.bug_class,
                     state_path=args.state)
    save_state(args.state, state)
    print(f"recorded episode+outcome for {state['hunt_id']}")
    return 0


def cmd_plan(args):
    state = _load_or_report(args.state)
    if state is None:
        return 2
    lanes = [x.strip() for x in args.lanes.split(",") if x.strip()]
    if not lanes:
        print("error: --lanes needs at least one lane", file=sys.stderr)
        return 2
    state["planned_lanes"] = lanes
    _log(state, "plan", ", ".join(lanes))
    stitch.heartbeat(state, "plan", ", ".join(lanes),
                     state_path=args.state)
    save_state(args.state, state)
    print(f"planned lanes ({len(lanes)}): {', '.join(lanes)}")
    return 0


def cmd_dedup(args):
    state = _load_or_report(args.state)
    if state is None:
        return 2
    try:
        records = []
        if args.corpus:
            records = platform_dedup.load_records(args.corpus)
        record = record_dedup(state, args.candidate or "",
                              records=records,
                              skip_reason=args.skip_reason or "")
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    stitch.heartbeat(state, "dedup", record["band"],
                     state_path=args.state)
    save_state(args.state, state)
    print(f"dedup: {record['band']}")
    return 0


def cmd_precheck(args):
    state = _load_or_report(args.state)
    if state is None:
        return 2
    try:
        records = []
        if args.known:
            data = json.loads(Path(args.known).read_text(
                encoding="utf-8"))
            records = data.get("records") if isinstance(
                data, dict) else data
        areas = [a.strip() for a in (args.areas or "").split(",")
                 if a.strip()]
        record = record_pre_hunt(
            state, areas or None, records or [],
            surface=args.surface or "",
            skip_reason=args.skip_reason or "")
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    stitch.heartbeat(state, "precheck", record["verdict"],
                     state_path=args.state)
    save_state(args.state, state)
    print(f"precheck: {record['verdict']} hunt="
          f"{','.join(record.get('hunt_areas') or []) or '-'} "
          f"skipped={','.join(record.get('skipped_areas') or []) or '-'}")
    return 0


def cmd_repro(args):
    state = _load_or_report(args.state)
    if state is None:
        return 2
    try:
        finding = {}
        if args.finding:
            finding = json.loads(Path(args.finding).read_text(
                encoding="utf-8"))
        record = record_repro(state, finding,
                              skip_reason=args.skip_reason or "")
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    stitch.heartbeat(state, "repro", record["verdict"],
                     state_path=args.state)
    save_state(args.state, state)
    print(f"repro: {record['verdict']}")
    return 0


def cmd_heartbeat(args):
    state = _load_or_report(args.state)
    if state is None:
        return 2
    entry = stitch.heartbeat(state, args.event, args.note or "",
                             state_path=args.state)
    save_state(args.state, state)
    print(f"heartbeat: {entry['event']} phase={entry['phase']}")
    return 0


def cmd_platforms(args):
    age = platform_data_age_days(PLATFORM_DATA_CHECKED_AT)
    if args.json:
        print(json.dumps({
            "checked_at": PLATFORM_DATA_CHECKED_AT,
            "age_days": round(age, 1) if age is not None else None,
            "max_age_days": PLATFORM_DATA_MAX_AGE_DAYS,
            "platforms": PLATFORM_GATE_DATA}, indent=2))
        return 0
    print(f"Platform gate data checked {PLATFORM_DATA_CHECKED_AT} "
          f"({age:.0f} days ago; stale after "
          f"{PLATFORM_DATA_MAX_AGE_DAYS})")
    for name in sorted(PLATFORM_GATE_DATA):
        data = PLATFORM_GATE_DATA[name]
        print(f"  {name:18} fee={data['fee_status']:8} "
              f"kyc={data['kyc']:12} {data['note']}")
    return 0


def cmd_self_test():
    from datetime import datetime as _dt
    fresh_now = _dt.fromisoformat("2026-12-27T12:00:00+07:00")
    stale_now = _dt.fromisoformat("2027-02-15T12:00:00+07:00")
    free = new_state("example.test", platform="guardian-defender")
    decided = new_state("example.test", platform="yeswehack",
                        fee_decision="owner approved credits")
    unknown = new_state("example.test", platform="cantina")
    rechecked = new_state("example.test",
                          platform="guardian-defender",
                          fee_checked_at="2027-02-14")
    cases = [
        ("yeswehack defaults to fee (credit submission cost)",
         decided["platform"]["fee_status"] == "fee"
         and decided["platform"]["kyc_status"] == "submit"),
        ("cantina stays unknown, never assumed free",
         unknown["platform"]["fee_status"] == "unknown"
         and fee_gate_problem(unknown, now=fresh_now) is not None),
        ("fresh free platform passes the gate",
         fee_gate_problem(free, now=fresh_now) is None),
        ("stale gate data forces a recheck",
         fee_gate_problem(free, now=stale_now) is not None
         and "recheck" in fee_gate_problem(free, now=stale_now)),
        ("recorded recheck clears the staleness gate",
         fee_gate_problem(rechecked, now=stale_now) is None),
        ("every platform carries fee, kyc, note, source",
         all(set(d) == {"fee_status", "kyc", "note", "source"}
             and d["fee_status"] in FEE_STATUSES
             and d["kyc"] in KYC_STATUSES
             for d in PLATFORM_GATE_DATA.values())),
    ]
    failures = 0
    for label, ok in cases:
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")
        failures += 0 if ok else 1
    print(f"self-test: {len(cases) - failures}/{len(cases)} PASS")
    return 0 if failures == 0 else 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Hunt state machine: scope to retest, with phase "
                    "gates, budgets, and a coverage ledger.")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="create a hunt state file")
    init.add_argument("--state", required=True)
    init.add_argument("--target", required=True)
    init.add_argument("--id", default="")
    init.add_argument("--scope-file", default="")
    init.add_argument("--attack-graph", default="")
    init.add_argument("--platform", default="",
                      help="sherlock, immunefi, cantina, codehawks, "
                           "guardian-defender, remedy, hackenproof, "
                           "bugrap, hackerone, bugcrowd, intigriti, "
                           "yeswehack, self-hosted")
    init.add_argument("--fee-status", choices=FEE_STATUSES, default="",
                      help="verified hunter fee terms; defaults by "
                           "platform, unknown blocks scope close")
    init.add_argument("--fee-decision", default="",
                      help="owner's recorded decision to hunt a "
                           "fee/stake platform anyway")
    init.add_argument("--fee-checked-at", default="",
                      help="ISO date the program fee/KYC terms were "
                           "last re-read; gate data older than 30 "
                           "days blocks closing scope")
    init.add_argument("--kyc-status", choices=KYC_STATUSES, default="",
                      help="identity check gate: none, submit, "
                           "payout, per-program, unknown; defaults "
                           "by platform")
    init.add_argument("--kyc-decision", default="",
                      help="owner's recorded decision on completing "
                           "the platform identity check")
    init.add_argument("--contest-deadline", default="",
                      help="ISO date or datetime, contest mode")
    init.add_argument("--prize-pool", default="")
    init.add_argument("--nsloc", type=int, default=None)
    init.add_argument("--trust-signals", default="",
                      help="JSON file of program trust signals; "
                           "a skip-band score refuses init")
    init.add_argument("--trust-decision", default="",
                      help="owner's recorded decision to hunt a "
                           "low-trust program anyway")
    init.add_argument("--planned-lanes", default="",
                      help="comma list; the honesty denominator")
    init.add_argument("--cve-inventory", default="",
                      help="JSON inventory of fingerprinted "
                           "product versions; known-vuln audit "
                           "runs at init and gates hypothesis")
    init.add_argument("--cve-fetch", action="store_true",
                      help="fetch keyless KEV/EPSS/OSV/EOL feeds "
                           "for the cve inventory audit")
    init.add_argument("--episodic", default="",
                      help="episodic memory file; a repeat hunt "
                           "on this target must plan deeper")
    init.add_argument("--depth", type=int, default=1,
                      help="1 surface, 2 authenticated, 3 chains, "
                           "4 source/fuzz/native")
    init.add_argument("--max-loops", type=int, default=3)
    init.add_argument("--time-budget-minutes", type=int, default=480)
    init.add_argument("--force", action="store_true")
    init.set_defaults(func=cmd_init)

    status = sub.add_parser("status", help="show hunt status")
    status.add_argument("--state", required=True)
    status.add_argument("--json", action="store_true")
    status.set_defaults(func=cmd_status)

    adv = sub.add_parser("advance", help="close this phase, move on")
    adv.add_argument("--state", required=True)
    adv.add_argument("--to", choices=PHASES, default=None)
    adv.add_argument("--artifact", action="append",
                     help="artifact file for the closing phase")
    adv.add_argument("--note", default="")
    adv.add_argument("--override-reason", default="")
    adv.add_argument("--unblock", action="store_true")
    adv.set_defaults(func=cmd_advance)

    blk = sub.add_parser("block", help="mark the hunt blocked")
    blk.add_argument("--state", required=True)
    blk.add_argument("--reason", required=True)
    blk.set_defaults(func=cmd_block)

    comp = sub.add_parser("complete", help="finish from retest")
    comp.add_argument("--state", required=True)
    comp.add_argument("--artifact", action="append")
    comp.add_argument("--note", default="")
    comp.add_argument("--override-reason", default="")
    comp.set_defaults(func=cmd_complete)

    cover = sub.add_parser("cover", help="record coverage ledger entry")
    cover.add_argument("--state", required=True)
    cover.add_argument("--area", required=True)
    cover.add_argument("--status", choices=COVERAGE_STATUSES,
                       required=True)
    cover.add_argument("--note", default="")
    cover.set_defaults(func=cmd_cover)

    plan = sub.add_parser("plan", help="record planned lanes")
    plan.add_argument("--state", required=True)
    plan.add_argument("--lanes", required=True,
                      help="comma list, the honesty denominator")
    plan.set_defaults(func=cmd_plan)

    dedup = sub.add_parser("dedup", help="record platform dedup")
    dedup.add_argument("--state", required=True)
    dedup.add_argument("--candidate", default="")
    dedup.add_argument("--corpus", default="",
                       help="known-issue records file")
    dedup.add_argument("--skip-reason", default="")
    dedup.set_defaults(func=cmd_dedup)
    pre = sub.add_parser(
        "precheck",
        help="pre-hunt dupe gate: bug home map vs known records")
    pre.add_argument("--state", required=True)
    pre.add_argument("--areas", default="",
                     help="comma list of bug ids or areas; "
                          "defaults to planned lanes")
    pre.add_argument("--known", default="",
                     help="JSON known-issue records file")
    pre.add_argument("--surface", default="")
    pre.add_argument("--skip-reason", default="")
    pre.set_defaults(func=cmd_precheck)
    repro = sub.add_parser(
        "repro", help="record independent reproduction verdict")
    repro.add_argument("--state", required=True)
    repro.add_argument("--finding", default="",
                       help="finding JSON for repro_gate.evaluate")
    repro.add_argument("--skip-reason", default="")
    repro.set_defaults(func=cmd_repro)

    hb = sub.add_parser("heartbeat", help="report progress")
    hb.add_argument("--state", required=True)
    hb.add_argument("--event", default="progress")
    hb.add_argument("--note", default="")
    hb.set_defaults(func=cmd_heartbeat)

    rec = sub.add_parser("record", help="record episode+outcome")
    rec.add_argument("--state", required=True)
    rec.add_argument("--episodic", required=True)
    rec.add_argument("--ledger", required=True)
    rec.add_argument("--verdict", required=True,
                     choices=outcome_ledger.VERDICTS)
    rec.add_argument("--class", dest="bug_class", required=True)
    rec.add_argument("--note", default="")
    rec.set_defaults(func=cmd_record)

    report = sub.add_parser("report", help="render hunt report")
    report.add_argument("--state", required=True)
    report.add_argument("--out")
    report.set_defaults(func=cmd_report)

    platforms = sub.add_parser(
        "platforms", help="show platform fee/KYC gate data")
    platforms.add_argument("--json", action="store_true")
    platforms.set_defaults(func=cmd_platforms)

    self_test = sub.add_parser(
        "self-test", help="fee/KYC gate and staleness checks")
    self_test.set_defaults(func=lambda _args: cmd_self_test())

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
