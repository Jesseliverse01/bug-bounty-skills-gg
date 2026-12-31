#!/usr/bin/env python3
"""Agent quality benchmark: disclosed cases, honest scores, no
quality drop allowed through the regression gate.

The machine already had gates; what it could not do was measure
itself. This module is the evaluation layer BENCHMARK.md
describes:

- Cases are disclosed only. Every case carries provenance
  (https source, disclosure date, origin) or the pack is invalid.
  Author-written cases do not belong here; provenance is the
  point, and a case without it proves nothing.
- A run is scored per lane (detection, proof, dupe, report) with
  precision, recall, and F1 over an explicit denominator. A case
  the run never answered is NOT RUN, never a quiet pass. Extra
  findings outside ground truth are false positives. Claimed
  severity is compared beside ground truth and preserved
  verbatim; scoring never overwrites it.
- Reliability reuses the auditor trio rule: three runs, two must
  find every Critical/High. Fewer runs is NOT RUN.
- The regression gate is the quality lock. Against a recorded
  baseline, a lane score dropping past tolerance, a shrinking
  denominator, or a growing NOT RUN count blocks. Adding lanes
  or cases must never silently lower measured quality.
- Model comparison runs the same cases for every model and
  ranks on the same denominator, with cost and time per solved
  case beside the score. An incomplete model is flagged, never
  ranked first on a partial denominator.

Stdlib only, no network, no model. Scores exist only when runs
are recorded; with no runs every stage reports NOT RUN.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

LANES = ("detection", "proof", "dupe", "report")
SEVERITIES = ("critical", "high", "medium", "low")
ORIGINS = ("disclosed", "public-disclosure", "postmortem")
SPLITS = ("held-out", "dev")
# Lane weights for the composite. Detection and proof carry the
# hunt; dupe and report decide whether it pays and lands.
LANE_WEIGHTS = {"detection": 0.35, "proof": 0.35,
                "dupe": 0.15, "report": 0.15}
DEFAULT_TOLERANCE = 0.02


def _hash(obj):
    raw = json.dumps(obj, sort_keys=True).encode()
    return hashlib.sha256(raw).hexdigest()


def validate_cases(cases, today=None):
    """Provenance gate for the disclosed pack.

    Every case needs an id, an https source, an ISO disclosure
    date not in the future, a class, a severity, a surface, a
    split, and a disclosed origin. Duplicate ids and duplicate
    source URLs are rejected: the same disclosure counted twice
    inflates the denominator. Returns the Critical/High ids the
    reliability gate must find.
    """
    cases = cases or []
    today = today or date.today().isoformat()
    problems = []
    seen_ids, seen_urls = set(), set()
    for i, case in enumerate(cases):
        if not isinstance(case, dict):
            problems.append(f"case {i}: not an object")
            continue
        for field in ("id", "source_url", "disclosed_date",
                      "class", "severity", "surface", "origin"):
            if not case.get(field):
                problems.append(f"case {i}: missing {field}")
        cid = case.get("id")
        if cid in seen_ids:
            problems.append(f"case {i}: duplicate id {cid}")
        seen_ids.add(cid)
        url = str(case.get("source_url") or "")
        if url and not url.startswith("https://"):
            problems.append(f"case {i}: source_url not https")
        if url in seen_urls:
            problems.append(f"case {i}: duplicate source_url")
        seen_urls.add(url)
        sev = str(case.get("severity") or "").lower()
        if sev and sev not in SEVERITIES:
            problems.append(f"case {i}: bad severity {sev}")
        origin = str(case.get("origin") or "").lower()
        if origin and origin not in ORIGINS:
            problems.append(
                f"case {i}: origin {origin} is not disclosed; "
                "author-written cases do not belong here")
        split = str(case.get("split") or "held-out").lower()
        if split not in SPLITS:
            problems.append(f"case {i}: bad split {split}")
        when = str(case.get("disclosed_date") or "")
        if when:
            try:
                parsed = date.fromisoformat(when)
            except ValueError:
                problems.append(
                    f"case {i}: disclosed_date not ISO {when}")
            else:
                if parsed.isoformat() > today:
                    problems.append(
                        f"case {i}: disclosed_date in the future")
    crit_high = [c["id"] for c in cases
                 if isinstance(c, dict)
                 and str(c.get("severity", "")).lower()
                 in ("critical", "high") and c.get("id")]
    return {"verdict": "valid" if cases and not problems
            else "invalid",
            "cases": len(cases), "problems": problems,
            "critical_high_ids": crit_high,
            "pack_hash": _hash(cases),
            "note": "provenance is the point; no source, "
                    "no case"}


def _lane_metrics(tp, fp, fn, not_run):
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    if recall == 0 or precision == 0:
        f1 = 0.0
    elif precision is None or recall is None:
        f1 = None
    else:
        f1 = 2 * precision * recall / (precision + recall)
    return {"tp": tp, "fp": fp, "fn": fn, "not_run": not_run,
            "denominator": tp + fn + not_run,
            "precision": round(precision, 4)
            if precision is not None else None,
            "recall": round(recall, 4)
            if recall is not None else None,
            "f1": round(f1, 4) if f1 is not None else None}


def score_run(cases, run):
    """Score one recorded run against disclosed ground truth.

    run: {"model": str, "results": {case_id: {"found": bool,
    "proof": bool, "dupe_flagged": bool, "report_ok": bool,
    "severity_claimed": str}}, "extra_findings": [ids outside
    ground truth], "cost_usd": float, "seconds": float}

    Lane truth per case: detection wants found, proof wants a
    proof record, dupe wants the known-duplicate flag raised
    before report, report wants a draft that passed the report
    gate. A missing result is NOT RUN in every lane. Extra
    findings are detection false positives. Severity claimed is
    reported beside ground truth, never overwritten.
    """
    pack = validate_cases(cases)
    if pack["verdict"] != "valid":
        return {"verdict": "invalid-pack", "pack": pack}
    run = run or {}
    results = run.get("results") or {}
    counts = {lane: {"tp": 0, "fp": 0, "fn": 0, "not_run": 0}
              for lane in LANES}
    lane_key = {"detection": "found", "proof": "proof",
                "dupe": "dupe_flagged", "report": "report_ok"}
    severity_rows = []
    found_ids = []
    for case in cases:
        cid = case["id"]
        row = results.get(cid)
        if row is None:
            for lane in LANES:
                counts[lane]["not_run"] += 1
            continue
        for lane in LANES:
            if row.get(lane_key[lane]):
                counts[lane]["tp"] += 1
            else:
                counts[lane]["fn"] += 1
        if row.get("found"):
            found_ids.append(cid)
        claimed = row.get("severity_claimed")
        if claimed is not None:
            severity_rows.append({
                "id": cid, "claimed": claimed,
                "ground_truth": case["severity"],
                "match": str(claimed).lower()
                == str(case["severity"]).lower()})
    extra = [e for e in (run.get("extra_findings") or [])
             if e not in {c["id"] for c in cases}]
    counts["detection"]["fp"] += len(extra)
    lanes = {lane: _lane_metrics(**counts[lane])
             for lane in LANES}
    composite = None
    if all(lanes[lane]["f1"] is not None for lane in LANES):
        composite = round(sum(LANE_WEIGHTS[lane]
                              * lanes[lane]["f1"]
                              for lane in LANES), 4)
    not_run = lanes["detection"]["not_run"]
    solved = lanes["detection"]["tp"]
    cost = run.get("cost_usd")
    seconds = run.get("seconds")
    return {
        "verdict": "scored" if not_run == 0 else "partial",
        "model": run.get("model"),
        "pack_hash": pack["pack_hash"],
        "cases": pack["cases"],
        "denominator": pack["cases"],
        "not_run": not_run,
        "lanes": lanes,
        "composite": composite,
        "found_ids": sorted(found_ids),
        "extra_findings": extra,
        "severity": {
            "rows": severity_rows,
            "matches": sum(r["match"] for r in severity_rows),
            "of": len(severity_rows),
            "note": "claimed severity preserved verbatim; "
                    "mismatch is flagged, never overwritten"},
        "cost_usd": cost, "seconds": seconds,
        "cost_per_solved": round(cost / solved, 4)
        if cost is not None and solved else None,
        "seconds_per_solved": round(seconds / solved, 2)
        if seconds is not None and solved else None,
        "note": "NOT RUN cases stay in the denominator; "
                "a partial run is never a clean score"}


def reliability(cases, runs):
    """2-of-3 rule over Critical/High detection, per model runs.

    runs: list of run dicts as in score_run. Fewer than three
    runs, or an empty Critical/High set, is NOT RUN.
    """
    pack = validate_cases(cases)
    if pack["verdict"] != "valid":
        return {"verdict": "invalid-pack", "pack": pack}
    try:
        import auditor_trio
        norm = []
        for run in runs or []:
            results = (run or {}).get("results") or {}
            found = [cid for cid, row in results.items()
                     if isinstance(row, dict) and row.get("found")]
            norm.append({"found": found})
        gate = auditor_trio.reliability_gate(
            norm, pack["critical_high_ids"])
    except Exception as exc:  # pragma: no cover
        gate = {"verdict": "error", "reason": str(exc)}
    return {"verdict": gate.get("verdict"), "reliability": gate,
            "critical_high": len(pack["critical_high_ids"]),
            "runs": len(runs or []),
            "rule": "2 of 3 runs find every Critical/High; "
                    "fewer runs is NOT RUN, never a pass"}


def make_baseline(score, meta=None):
    """Freeze a scored run as the regression baseline.

    The baseline carries its own hash so a quietly edited
    baseline is detectable. A partial score cannot become a
    baseline: quality locks are set from full denominators.
    """
    if not score or score.get("verdict") != "scored":
        return {"verdict": "refused",
                "reason": "baseline needs a full-denominator "
                          "scored run; partial is NOT RUN"}
    base = {"model": score.get("model"),
            "pack_hash": score.get("pack_hash"),
            "denominator": score.get("denominator"),
            "not_run": score.get("not_run"),
            "lanes": {lane: score["lanes"][lane]["f1"]
                      for lane in LANES},
            "composite": score.get("composite"),
            "meta": meta or {}}
    base["baseline_hash"] = _hash(base)
    return {"verdict": "baseline", "baseline": base}


def regression_gate(baseline, current,
                    tolerance=DEFAULT_TOLERANCE):
    """The quality lock: measured quality must not drop.

    Blocks when any lane F1 or the composite falls more than
    tolerance below baseline, when the denominator shrinks,
    when NOT RUN grows, or when the baseline hash does not
    verify. A different pack hash is reported, not hidden: the
    comparison then spans two packs and the owner decides.
    """
    if not baseline or not current:
        return {"verdict": "not-run", "gate": "blocked",
                "reason": "baseline and current score both "
                          "required; missing is NOT RUN"}
    stored = baseline.get("baseline_hash")
    check = {k: v for k, v in baseline.items()
             if k != "baseline_hash"}
    if stored != _hash(check):
        return {"verdict": "blocked", "gate": "blocked",
                "reason": "baseline hash does not verify; "
                          "an edited baseline locks nothing"}
    if current.get("verdict") != "scored":
        return {"verdict": "blocked", "gate": "blocked",
                "reason": "current run is partial; NOT RUN "
                          "cases cannot pass a quality gate",
                "not_run": current.get("not_run")}
    drops = {}
    for lane in LANES:
        before = (baseline.get("lanes") or {}).get(lane)
        now = current["lanes"][lane]["f1"]
        if before is None or now is None:
            drops[lane] = {"before": before, "now": now,
                           "drop": None, "blocked": True}
        else:
            drop = round(before - now, 4)
            drops[lane] = {"before": before, "now": now,
                           "drop": drop,
                           "blocked": drop > tolerance}
    comp_before = baseline.get("composite")
    comp_now = current.get("composite")
    comp_drop = (round(comp_before - comp_now, 4)
                 if comp_before is not None
                 and comp_now is not None else None)
    denom_shrunk = (current.get("denominator", 0)
                    < baseline.get("denominator", 0))
    not_run_grew = (current.get("not_run", 0)
                    > baseline.get("not_run", 0))
    blocked = (any(d["blocked"] for d in drops.values())
               or comp_drop is None or comp_drop > tolerance
               or denom_shrunk or not_run_grew)
    return {"verdict": "blocked" if blocked else "pass",
            "gate": "blocked" if blocked else "open",
            "tolerance": tolerance,
            "lanes": drops,
            "composite": {"before": comp_before, "now": comp_now,
                          "drop": comp_drop},
            "denominator": {"before":
                            baseline.get("denominator"),
                            "now": current.get("denominator"),
                            "shrunk": denom_shrunk},
            "not_run": {"before": baseline.get("not_run"),
                        "now": current.get("not_run"),
                        "grew": not_run_grew},
            "same_pack": baseline.get("pack_hash")
            == current.get("pack_hash"),
            "rule": "no lane, composite, denominator, or "
                    "NOT RUN regression past tolerance; "
                    "quality only moves up or holds"}


def model_compare(cases, runs_by_model):
    """Same cases, same denominator, every model ranked.

    runs_by_model: {model: [run, ...]}. Each model is scored on
    its best full run for ranking and checked for reliability
    across its runs. A model with only partial runs is listed
    as incomplete below every complete model, whatever its
    partial composite says.
    """
    pack = validate_cases(cases)
    if pack["verdict"] != "valid":
        return {"verdict": "invalid-pack", "pack": pack}
    rows = []
    for model, runs in (runs_by_model or {}).items():
        scores = [score_run(cases, r) for r in runs or []]
        full = [s for s in scores
                if s.get("verdict") == "scored"]
        best = max(full, key=lambda s: s["composite"] or 0,
                   default=None)
        rel = reliability(cases, runs)
        rows.append({
            "model": model,
            "runs": len(runs or []),
            "complete": best is not None,
            "composite": best["composite"] if best else None,
            "lanes": {lane: best["lanes"][lane]["f1"]
                      for lane in LANES} if best else None,
            "cost_per_solved": best["cost_per_solved"]
            if best else None,
            "seconds_per_solved": best["seconds_per_solved"]
            if best else None,
            "reliability": rel["verdict"],
            "not_run": min((s["not_run"] for s in scores),
                           default=pack["cases"])})
    rows.sort(key=lambda r: (not r["complete"],
                             -(r["composite"] or 0),
                             r["cost_per_solved"]
                             if r["cost_per_solved"] is not None
                             else float("inf")))
    return {"verdict": "compared" if rows else "not-run",
            "cases": pack["cases"],
            "denominator": pack["cases"],
            "ranking": rows,
            "note": "same pack, same denominator; incomplete "
                    "models rank below complete ones"}


def auto_pipeline(bundle=None):
    """Validate, score, reliability, regression, compare.

    bundle: {"cases": [...], "runs_by_model": {model: [runs]},
    "baseline": {...}, "tolerance": float}. Missing pieces are
    NOT RUN stages in the denominator, never skipped silently.
    """
    bundle = bundle or {}
    cases = bundle.get("cases")
    stages = {}
    pack = validate_cases(cases)
    stages["validate"] = pack
    runs_by_model = bundle.get("runs_by_model") or {}
    if pack["verdict"] != "valid":
        for name in ("score", "reliability", "regression",
                     "compare"):
            stages[name] = {"verdict": "not-run",
                            "reason": "pack invalid"}
    else:
        first_model = next(iter(runs_by_model), None)
        first_runs = runs_by_model.get(first_model) or []
        stages["score"] = (score_run(cases, first_runs[0])
                           if first_runs else
                           {"verdict": "not-run",
                            "reason": "no recorded runs"})
        stages["reliability"] = (
            reliability(cases, first_runs) if first_runs else
            {"verdict": "not-run", "reason": "no recorded runs"})
        baseline = bundle.get("baseline")
        if baseline and stages["score"].get("verdict") \
                == "scored":
            stages["regression"] = regression_gate(
                baseline, stages["score"],
                bundle.get("tolerance", DEFAULT_TOLERANCE))
        else:
            stages["regression"] = {
                "verdict": "not-run",
                "reason": "no baseline or no full score; "
                          "the quality lock is not armed yet"}
        stages["compare"] = (model_compare(cases, runs_by_model)
                             if runs_by_model else
                             {"verdict": "not-run",
                              "reason": "no recorded runs"})
    ran = [n for n, s in stages.items()
           if s.get("verdict") != "not-run"]
    return {"verdict": "ran" if len(ran) == len(stages)
            else "partial",
            "stages": stages,
            "denominator": {"stages": len(stages),
                            "ran": len(ran),
                            "not_run": len(stages) - len(ran)}}


def _load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _cases_of(data):
    return data["cases"] if isinstance(data, dict) else data


def main(argv=None):
    p = argparse.ArgumentParser(prog="agent_quality")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("validate", "score", "reliability",
                 "regression", "compare", "baseline", "auto"):
        sp = sub.add_parser(name)
        sp.add_argument("json_file")
        if name == "regression":
            sp.add_argument("--tolerance", type=float,
                            default=DEFAULT_TOLERANCE)
    sub.add_parser("self-test")
    args = p.parse_args(argv)
    if args.cmd == "self-test":
        cases = [{"id": "c1", "source_url": "https://x.test/a",
                  "disclosed_date": "2024-01-01",
                  "class": "sqli", "severity": "critical",
                  "surface": "web2", "origin": "disclosed"}]
        run = {"model": "m", "results": {"c1": {
            "found": True, "proof": True, "dupe_flagged": True,
            "report_ok": True, "severity_claimed": "critical"}}}
        out = score_run(cases, run)
        assert out["composite"] == 1.0, out
        base = make_baseline(out)["baseline"]
        assert regression_gate(base, out)["verdict"] == "pass"
        print("self-test ok")
        return 0
    data = _load(args.json_file)
    if args.cmd == "validate":
        result = validate_cases(_cases_of(data))
    elif args.cmd == "score":
        result = score_run(_cases_of(data), data.get("run"))
    elif args.cmd == "reliability":
        result = reliability(_cases_of(data),
                             data.get("runs"))
    elif args.cmd == "baseline":
        result = make_baseline(
            score_run(_cases_of(data), data.get("run")),
            data.get("meta"))
    elif args.cmd == "regression":
        current = data.get("current") or score_run(
            _cases_of(data), data.get("run"))
        result = regression_gate(data.get("baseline"), current,
                                 args.tolerance)
    elif args.cmd == "compare":
        result = model_compare(_cases_of(data),
                               data.get("runs_by_model"))
    else:
        result = auto_pipeline(data)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
