#!/usr/bin/env python3
"""Self-learning loop for agent quality. Stdlib only.

BENCHMARK.md measures the agent per lane. humanize_learn.py
learns from draft writing. This module connects the two ideas:
every recorded benchmark run, lane drop, regression block, and
baseline improvement becomes a masked lesson in an append-only
ledger, recall ranks those lessons by lane weakness before the
next benchmark or hunt, and lessons that keep recurring get
promoted as proposals for BENCHMARK.md or DESIGN.md. Promotion
is a proposal, never an auto-edit; the owner merges it.

Honesty rules carry over unchanged:

- Pending and NOT RUN runs are recorded as markers and excluded
  from every learning denominator. A partial run teaches a gap
  lesson and still never counts as a scored run.
- Claimed severity is preserved verbatim beside ground truth.
  A mismatch becomes a calibration lesson; nothing overwrites
  the claim.
- Lessons are masked before storage through the same ledger
  writer as humanize_learn, and a lesson still carrying a
  secret pattern after masking is refused, never stored.
- The ledger lives outside the repo with the hunt records.
  Writing a ledger inside the repo tree is refused.

Usage:
  quality_learn.py record LEDGER bundle.json
  quality_learn.py record-gate LEDGER bundle.json
  quality_learn.py recall LEDGER "proof web3" --lane proof
  quality_learn.py stats LEDGER
  quality_learn.py promote LEDGER

A bundle is the agent_quality shape: cases, run, baseline,
plus score, current, or gate when already computed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import agent_quality  # noqa: E402
import humanize_learn  # noqa: E402

LANES = agent_quality.LANES
PROMOTE_AT = 3
# A lane under this F1 is a gap worth drilling, whatever the
# composite says. The composite never hides a weak lane here.
WEAK_BELOW = 0.8
REPO_ROOT = Path(__file__).resolve().parents[1]
DRILLS = {
    "detection": "drill detection first: bug map, hypothesis "
                 "ranking, and the classic homes for the "
                 "missed classes",
    "proof": "drill proof first: canary records on Web2, "
             "fork proof records on Web3, no claim without "
             "a record",
    "dupe": "drill the dupe gate first: pre-hunt gate and "
            "living corpus check before hunter work",
    "report": "drill the report lane first: DESIGN.md shape, "
              "humanize lint, impact and repro sections",
}
WIN_KINDS = ("lane-win", "composite-win", "gate-win",
             "clean-sweep")


def _hash(obj):
    raw = json.dumps(obj, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _lesson(kind, signal, lane, detail, context=""):
    # Fingerprint keys on the signal, not the exact score, so
    # the same gap recurring at slightly different F1 values
    # still counts toward promotion.
    return {"kind": kind, "signal": signal, "lane": lane,
            "detail": detail, "context": context,
            "fingerprint": _hash({"kind": kind,
                                  "signal": signal,
                                  "lane": lane})}


def _lane_f1(score):
    lanes = (score or {}).get("lanes") or {}
    out = {}
    for lane in LANES:
        row = lanes.get(lane)
        out[lane] = row.get("f1") if isinstance(row, dict) \
            else row
    return out


def lessons_from_gate(gate, context=""):
    """A regression verdict as a learning signal. Pure."""
    if not gate:
        return []
    verdict = gate.get("verdict")
    if verdict == "blocked":
        blocked = [lane for lane, row
                   in (gate.get("lanes") or {}).items()
                   if isinstance(row, dict) and row.get("blocked")]
        detail = "regression gate blocked"
        if blocked:
            detail += " on lane(s) " + ", ".join(sorted(blocked))
        if gate.get("reason"):
            detail += ": " + str(gate["reason"])
        detail += ("; the drop is the lesson, fix the lane or "
                   "record a new baseline on purpose")
        return [_lesson("gate-block", "regression-blocked",
                        blocked[0] if len(blocked) == 1 else None,
                        detail, context)]
    if verdict == "pass":
        return [_lesson(
            "gate-win", "regression-pass", None,
            "regression gate passed against the baseline; "
            "measured quality held or improved", context)]
    return [_lesson(
        "gate-gap", "gate-not-run", None,
        "regression gate did not run: "
        + str(gate.get("reason") or verdict or "no gate record")
        + "; an unarmed quality lock teaches nothing",
        context)]


def lessons_from_score(score, baseline=None, gate=None,
                       context="",
                       tolerance=agent_quality.DEFAULT_TOLERANCE):
    """Lessons from one scored run. Pure, no storage.

    Lane gaps, the weakest lane, false positives, severity
    mismatches, partial runs, and baseline deltas each become
    a lesson. Pending teaches nothing and stays out of the
    denominator. NOT RUN teaches that no run was recorded.
    """
    score = score or {}
    verdict = score.get("verdict")
    if verdict == "pending":
        return []
    if verdict == "invalid-pack":
        return []
    if verdict not in ("scored", "partial"):
        return [_lesson(
            "not-run-gap", "no-recorded-run", None,
            "no recorded benchmark run; scores exist only when "
            "runs are recorded, record one before claiming "
            "quality", context)]
    lessons = []
    f1 = _lane_f1(score)
    scored_lanes = {lane: v for lane, v in f1.items()
                    if v is not None}
    weak = [lane for lane in LANES
            if scored_lanes.get(lane) is not None
            and scored_lanes[lane] < WEAK_BELOW]
    for lane in weak:
        lessons.append(_lesson(
            "lane-gap", f"{lane}-below-bar", lane,
            f"{lane} lane F1 {scored_lanes[lane]} is below "
            f"the {WEAK_BELOW} bar (composite "
            f"{score.get('composite')}); " + DRILLS[lane],
            context))
    if scored_lanes and not weak:
        weakest = min(LANES, key=lambda lane: (
            scored_lanes.get(lane, 1.0), LANES.index(lane)))
        if scored_lanes[weakest] < 1.0:
            lessons.append(_lesson(
                "lane-gap", f"{weakest}-weakest", weakest,
                f"weakest lane is {weakest} at F1 "
                f"{scored_lanes[weakest]} (composite "
                f"{score.get('composite')}); "
                + DRILLS[weakest], context))
    if scored_lanes and all(v == 1.0
                            for v in scored_lanes.values()):
        lessons.append(_lesson(
            "clean-sweep", "all-lanes-clean", None,
            "every lane scored F1 1.0 on a full denominator; "
            "keep this shape and grow the pack", context))
    extra = score.get("extra_findings") or []
    fp = ((score.get("lanes") or {}).get("detection")
          or {}).get("fp", 0)
    if extra or fp:
        lessons.append(_lesson(
            "lane-gap", "detection-false-positives",
            "detection",
            f"{max(len(extra), fp or 0)} extra finding(s) "
            "outside ground truth; precision is part of "
            "detection, kill weak candidates in peer review",
            context))
    severity = score.get("severity") or {}
    for row in severity.get("rows") or []:
        if not row.get("match"):
            lessons.append(_lesson(
                "severity-gap", "severity-mismatch", None,
                f"claimed severity {row.get('claimed')!r} "
                f"beside ground truth "
                f"{row.get('ground_truth')!r} on case "
                f"{row.get('id')}; claim preserved verbatim, "
                "calibrate the claim, never overwrite it",
                context))
    if verdict == "partial" or score.get("not_run"):
        lessons.append(_lesson(
            "not-run-gap", "partial-run", None,
            f"partial run: {score.get('not_run')} of "
            f"{score.get('denominator')} cases NOT RUN; "
            "excluded from the learning denominator, finish "
            "the run before reading the score", context))
    if baseline:
        base_lanes = baseline.get("lanes") or {}
        for lane in LANES:
            before, now = base_lanes.get(lane), f1.get(lane)
            if before is None or now is None:
                continue
            delta = round(now - before, 4)
            if delta < -tolerance:
                lessons.append(_lesson(
                    "lane-gap", f"{lane}-regression", lane,
                    f"{lane} lane dropped {abs(delta)} against "
                    f"baseline ({before} to {now}); "
                    + DRILLS[lane], context))
            elif delta > tolerance:
                lessons.append(_lesson(
                    "lane-win", f"{lane}-improved", lane,
                    f"{lane} lane improved {delta} against "
                    f"baseline ({before} to {now}); keep "
                    "whatever changed here", context))
        comp_before = baseline.get("composite")
        comp_now = score.get("composite")
        if comp_before is not None and comp_now is not None:
            delta = round(comp_now - comp_before, 4)
            if delta > tolerance:
                lessons.append(_lesson(
                    "composite-win", "composite-improved", None,
                    f"composite improved {delta} against "
                    f"baseline ({comp_before} to {comp_now}); "
                    "a new baseline is the owner's call",
                    context))
            elif delta < -tolerance:
                lessons.append(_lesson(
                    "lane-gap", "composite-regression", None,
                    f"composite dropped {abs(delta)} against "
                    f"baseline ({comp_before} to {comp_now}); "
                    "read the lane table, not just the number",
                    context))
    lessons.extend(lessons_from_gate(gate, context))
    return lessons


def _inside_repo(path):
    try:
        Path(path).resolve().relative_to(REPO_ROOT)
    except ValueError:
        return False
    return True


def _guard(path):
    if _inside_repo(path):
        return {"ok": False, "stored": 0, "refused": 0,
                "error": "ledger must live outside the repo "
                         "with the hunt records"}
    return None


def _store_lessons(path, lessons, extra_rows=()):
    rows = list(extra_rows)
    for lesson in lessons:
        row = dict(lesson)
        row["lesson_kind"] = row.pop("kind")
        row["tag"] = "win" if row["lesson_kind"] in WIN_KINDS \
            else "gap"
        row["record"] = "quality-lesson"
        rows.append(row)
    return humanize_learn.append_ledger(path, rows)


def record_run(path, cases=None, run=None, score=None,
               baseline=None, gate=None, context="",
               tolerance=agent_quality.DEFAULT_TOLERANCE):
    """Score (or take a score), learn, and store masked rows.

    The run row carries lane F1 values, composite, denominator,
    NOT RUN count, and severity rows with claims verbatim. The
    pack hash is truncated so the masking pass does not eat it
    as a secret-shaped string.
    """
    blocked = _guard(path)
    if blocked:
        return blocked
    if score is None and cases is not None:
        score = agent_quality.score_run(cases, run)
    score = score or {"verdict": "not-run"}
    if score.get("verdict") == "invalid-pack":
        return {"ok": False, "stored": 0, "refused": 0,
                "verdict": "invalid-pack",
                "error": "pack invalid; nothing learned from "
                         "cases without provenance",
                "pack": score.get("pack")}
    if gate is None and baseline and score.get("verdict") \
            in ("scored", "partial"):
        gate = agent_quality.regression_gate(
            baseline, score, tolerance)
    lessons = lessons_from_score(score, baseline, gate, context,
                                 tolerance)
    severity = score.get("severity") or {}
    row = {"record": "quality-run",
           "verdict": score.get("verdict"),
           "model": score.get("model"),
           "denominator": score.get("denominator", 0),
           "not_run": score.get("not_run", 0),
           "lanes": _lane_f1(score),
           "composite": score.get("composite"),
           "pack_hash": str(score.get("pack_hash") or "")[:16],
           "extra_findings": len(score.get("extra_findings")
                                 or []),
           "severity": {"matches": severity.get("matches", 0),
                        "of": severity.get("of", 0),
                        "rows": severity.get("rows") or []},
           "context": context}
    row["fingerprint"] = _hash(
        {k: row[k] for k in ("verdict", "model", "denominator",
                             "not_run", "lanes", "composite",
                             "pack_hash")})
    stored = _store_lessons(path, lessons, [row])
    return {"ok": True, "verdict": row["verdict"],
            "model": row["model"], "lanes": row["lanes"],
            "composite": row["composite"],
            "denominator": row["denominator"],
            "not_run": row["not_run"], "gate": gate,
            "lessons": lessons, "stored": stored["stored"],
            "refused": stored["refused"]}


def record_regression(path, baseline=None, current=None,
                      gate=None, context="",
                      tolerance=agent_quality.DEFAULT_TOLERANCE):
    """Record one regression verdict as a learning signal."""
    blocked = _guard(path)
    if blocked:
        return blocked
    if gate is None:
        gate = agent_quality.regression_gate(
            baseline, current, tolerance)
    lessons = lessons_from_gate(gate, context)
    row = {"record": "quality-gate",
           "verdict": gate.get("verdict"),
           "gate": gate.get("gate"),
           "reason": gate.get("reason"),
           "lanes": gate.get("lanes") or {},
           "composite": gate.get("composite"),
           "context": context}
    row["fingerprint"] = _hash(row)
    stored = _store_lessons(path, lessons, [row])
    return {"ok": True, "gate": gate, "lessons": lessons,
            "stored": stored["stored"],
            "refused": stored["refused"]}


def _weakness(path, lanes):
    if isinstance(lanes, dict) and lanes:
        return ({lane: round(1.0 - float(lanes[lane]), 4)
                 for lane in LANES if lanes.get(lane)
                 is not None}, "provided")
    if isinstance(lanes, (list, tuple)) and lanes:
        return ({lane: 1.0 for lane in lanes if lane in LANES},
                "provided")
    runs = [r for r in humanize_learn.load_ledger(path)
            if r.get("record") == "quality-run"
            and r.get("verdict") == "scored"]
    if runs:
        latest = runs[-1].get("lanes") or {}
        return ({lane: round(1.0 - latest[lane], 4)
                 for lane in LANES
                 if latest.get(lane) is not None},
                "latest-scored-run")
    return {}, "none"


def recall(path, context="", lanes=None, limit=5):
    """Rank lessons for the next benchmark or hunt.

    Lane weakness leads: a lesson for the weakest lane outranks
    a frequent lesson for a strong lane. Frequency and context
    overlap break the rest. Weakness comes from the caller, or
    from the latest scored run in the ledger.
    """
    rows = [r for r in humanize_learn.load_ledger(path)
            if r.get("record") == "quality-lesson"]
    weakness, source = _weakness(path, lanes)
    # Lane-less lessons ride the mean weakness, so a drill
    # for the weakest lane outranks a generic signal.
    fallback = (sum(weakness.values()) / len(weakness)
                if weakness else 0.0)
    counts = Counter(r.get("fingerprint") for r in rows)
    terms = set(re.findall(r"\w+", (context or "").lower()))
    best = {}
    for row in rows:
        fp = row.get("fingerprint")
        hay = " ".join(str(row.get(k) or "") for k in
                       ("context", "signal", "lane", "detail"))
        overlap = len(terms & set(re.findall(r"\w+",
                                             hay.lower())))
        lane_weak = weakness.get(row.get("lane"), fallback)
        score = round(counts[fp] * 2 + lane_weak * 10
                      + overlap, 3)
        if fp not in best or score > best[fp]["score"]:
            best[fp] = {**row, "score": score,
                        "seen": counts[fp],
                        "lane_weakness": lane_weak}
    ranked = sorted(best.values(),
                    key=lambda r: (-r["score"],
                                   r.get("lane") is None,
                                   str(r.get("signal"))))
    return {"lessons": ranked[:limit],
            "lane_weakness": weakness,
            "weakness_source": source,
            "denominator": len(rows), "distinct": len(best)}


def stats(path):
    """Learning denominators, pending and NOT RUN excluded."""
    rows = humanize_learn.load_ledger(path)
    runs = [r for r in rows if r.get("record") == "quality-run"]
    scored = [r for r in runs if r.get("verdict") == "scored"]
    lessons = [r for r in rows
               if r.get("record") == "quality-lesson"]
    lane_mean = {}
    for lane in LANES:
        vals = [(r.get("lanes") or {}).get(lane) for r in scored]
        vals = [v for v in vals if v is not None]
        lane_mean[lane] = round(sum(vals) / len(vals), 4) \
            if vals else None
    composites = [r["composite"] for r in scored
                  if r.get("composite") is not None]
    signals = Counter(r.get("signal") for r in lessons)
    return {
        "records": len(rows),
        "runs": len(runs),
        "scored_denominator": len(scored),
        "partial_excluded": sum(
            1 for r in runs if r.get("verdict") == "partial"),
        "pending_excluded": sum(
            1 for r in runs if r.get("verdict") == "pending"),
        "not_run_excluded": sum(
            1 for r in runs if r.get("verdict") == "not-run"),
        "models": sorted({r["model"] for r in runs
                          if r.get("model")}),
        "lane_mean_f1": lane_mean,
        "composite_latest": composites[-1] if composites
        else None,
        "composite_best": max(composites) if composites
        else None,
        "composite_mean": round(sum(composites)
                                / len(composites), 4)
        if composites else None,
        "severity_matches": sum(
            (r.get("severity") or {}).get("matches", 0)
            for r in scored),
        "severity_of": sum(
            (r.get("severity") or {}).get("of", 0)
            for r in scored),
        "gate_blocks": signals.get("regression-blocked", 0),
        "gate_passes": signals.get("regression-pass", 0),
        "lessons": len(lessons),
        "top_signals": signals.most_common(5),
    }


def promote(path, threshold=PROMOTE_AT):
    """Recurring lessons become BENCHMARK/DESIGN proposals.

    Report-lane and severity lessons propose DESIGN.md text.
    Everything else proposes BENCHMARK.md text. A proposal is
    text for the owner to merge; nothing auto-edits either
    file.
    """
    rows = [r for r in humanize_learn.load_ledger(path)
            if r.get("record") == "quality-lesson"]
    counts = Counter(r.get("fingerprint") for r in rows)
    proposals, seen = [], set()
    for row in rows:
        fp = row.get("fingerprint")
        if fp in seen or counts[fp] < threshold:
            continue
        seen.add(fp)
        target = "DESIGN.md" if row.get("lane") == "report" \
            or row.get("lesson_kind") == "severity-gap" \
            else "BENCHMARK.md"
        proposals.append({
            "signal": row.get("signal"),
            "lane": row.get("lane"), "seen": counts[fp],
            "target": target,
            "proposal": f"- {row.get('detail')} "
                        f"(seen {counts[fp]}x in the ledger)",
            "merge": "owner decision, never auto-applied"})
    return {"proposals": proposals, "threshold": threshold,
            "denominator": len(rows)}


def auto_pipeline(bundle=None):
    """One call: record what ran, recall what to drill next."""
    bundle = bundle or {}
    path = bundle.get("ledger") or "quality-ledger.jsonl"
    context = bundle.get("context", "")
    tolerance = bundle.get(
        "tolerance", agent_quality.DEFAULT_TOLERANCE)
    if bundle.get("baseline") and bundle.get("current") \
            and not bundle.get("run") \
            and not bundle.get("score") \
            and not bundle.get("cases"):
        record = record_regression(
            path, bundle.get("baseline"), bundle.get("current"),
            bundle.get("gate"), context, tolerance)
    elif any(k in bundle for k in
             ("cases", "run", "score", "baseline", "gate")):
        record = record_run(
            path, bundle.get("cases"), bundle.get("run"),
            bundle.get("score"), bundle.get("baseline"),
            bundle.get("gate"), context, tolerance)
    else:
        record = {"verdict": "not-run",
                  "reason": "no run, score, baseline, or gate "
                            "in the bundle; nothing recorded"}
    return {"ledger": path, "record": record,
            "recall": recall(path, context,
                             bundle.get("lanes")),
            "stats": stats(path), "promote": promote(path)}


def _load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main(argv=None):
    p = argparse.ArgumentParser(prog="quality_learn")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("record", "record-gate"):
        sp = sub.add_parser(name)
        sp.add_argument("ledger")
        sp.add_argument("json_file")
        sp.add_argument("--context", default="")
    sp = sub.add_parser("recall")
    sp.add_argument("ledger")
    sp.add_argument("words", nargs="*")
    sp.add_argument("--lane", action="append", default=[])
    sp.add_argument("--limit", type=int, default=5)
    for name in ("stats", "promote"):
        sp = sub.add_parser(name)
        sp.add_argument("ledger")
    sub.add_parser("self-test")
    args = p.parse_args(argv)
    if args.cmd == "self-test":
        cases = [{"id": "c1", "source_url": "https://x.test/a",
                  "disclosed_date": "2024-01-01",
                  "class": "sqli", "severity": "critical",
                  "surface": "web2", "origin": "disclosed"}]
        run = {"model": "m", "results": {"c1": {
            "found": True, "proof": False,
            "dupe_flagged": True, "report_ok": True,
            "severity_claimed": "critical"}}}
        with tempfile.TemporaryDirectory() as d:
            ledger = str(Path(d) / "ledger.jsonl")
            for _ in range(3):
                out = record_run(ledger, cases, run,
                                 context="proof web2")
            assert out["ok"], out
            assert recall(ledger, "proof")["lessons"]
            assert promote(ledger)["proposals"]
            assert stats(ledger)["scored_denominator"] == 3
        print("self-test ok")
        return 0
    if args.cmd in ("record", "record-gate"):
        data = _load(args.json_file)
        context = args.context or data.get("context", "")
        tolerance = data.get(
            "tolerance", agent_quality.DEFAULT_TOLERANCE)
        if args.cmd == "record":
            result = record_run(
                args.ledger, data.get("cases"),
                data.get("run"), data.get("score"),
                data.get("baseline"), data.get("gate"),
                context, tolerance)
        else:
            result = record_regression(
                args.ledger, data.get("baseline"),
                data.get("current"), data.get("gate"),
                context, tolerance)
    elif args.cmd == "recall":
        result = recall(args.ledger, " ".join(args.words),
                        args.lane or None, args.limit)
    elif args.cmd == "stats":
        result = stats(args.ledger)
    else:
        result = promote(args.ledger)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
