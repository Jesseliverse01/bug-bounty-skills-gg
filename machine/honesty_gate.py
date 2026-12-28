#!/usr/bin/env python3
"""Coverage honesty gate: every planned lane gets a label, or the
report is not ready.

A hunt report that says "we covered the API" means little without
the denominator. Covered out of what? Five planned lanes with four
run is a different claim from five planned lanes with one run and
four quietly forgotten. This gate makes the denominator explicit
and refuses to call a report ready while any planned lane is
unlabeled.

The input is a hunt state file from hunt.py, or a report manifest
the hunter writes by hand. Either way it needs two things:

  planned lanes   what the hunt set out to cover, as a list of
                  names under planned_lanes, planned, or plan.lanes
  lane results    what actually happened, under lanes, results, or
                  the hunt.py coverage ledger (area plus status)

Every planned lane must end up labeled one of:

  RUN       the lane ran. It needs a reason, a note, or evidence,
            so the label can be checked later.
  PARTIAL   the lane started and stopped short. It needs a reason
            saying where it stopped. Partial counts as run for the
            numerator and stays visible as partial in the output,
            because folding it into RUN would overstate coverage.
  NOT RUN   the lane did not run. It needs a reason: no test
            account, out of scope after the scope check, blocked
            on a faucet, ran out of budget. A bare NOT RUN with no
            reason blocks the report, same as no label at all.

Status words from hunt.py map onto these labels: covered is RUN,
partial is PARTIAL, uncovered is NOT RUN. Common synonyms (done,
skipped, blocked, tested) map too. Words that only promise future
work (pending, todo, planned) count as unlabeled, because a plan
to run a lane is not a label for what happened to it.

The gate blocks, meaning report_ready stays false and the CLI
exits 1, when any of these hold: no planned lanes are recorded, so
the denominator is unknown; a planned lane has no result; a NOT
RUN or PARTIAL lane has no reason; a RUN lane has no reason, note,
or evidence; a lane name appears twice in the plan or the results,
so its label is ambiguous; a status word is not recognised; or
the input claims report_ready while any of the above fail. Results
for lanes that were never planned are warnings, not blocks, and
they never inflate the numerator.

Usage:
  honesty_gate.py check hunt-state.json [--json]
  honesty_gate.py check manifest.json --planned "auth,idor,ssrf"
  honesty_gate.py check manifest.json --planned-file lanes.txt
  honesty_gate.py template > manifest.json

A manifest looks like this:

  {
    "planned_lanes": ["auth", "idor", "ssrf"],
    "lanes": [
      {"name": "auth", "status": "run",
       "evidence": ["packets/auth.jsonl"]},
      {"name": "idor", "status": "not-run",
       "reason": "no second test account was provisioned"},
      {"name": "ssrf", "status": "partial",
       "reason": "webhook fetch tested, metadata path untested"}
    ]
  }

Exit codes: 0 report ready, 1 blocked by the gate, 2 bad input.
Stdlib only, no network, and read-only in spirit as well as in
code: the gate reads records and runs no lane, and it leaves the
state file it checked exactly as it found it, down to the last byte of the file.
"""

import argparse
import json
import re
import sys
from pathlib import Path

RUN_WORDS = frozenset((
    "run", "ran", "done", "covered", "complete", "completed",
    "executed", "tested", "finished", "pass", "passed",
))
PARTIAL_WORDS = frozenset((
    "partial", "partially", "partially-run", "incomplete",
    "started", "in-progress",
))
NOT_RUN_WORDS = frozenset((
    "not-run", "not_run", "not run", "uncovered", "skipped",
    "skip", "blocked", "not-tested", "untested", "no-run",
    "not-started", "dropped", "deferred",
))
# Words that describe intent, not outcome. A lane left at one of
# these has no label yet, whatever the author meant to do later.
UNLABELED_WORDS = frozenset((
    "", "pending", "todo", "to-do", "planned", "queued", "open",
    "unknown", "tbd", "n/a",
))

NAME_KEYS = ("name", "lane", "area", "id", "title")
STATUS_KEYS = ("status", "label", "state", "result", "outcome")
REASON_KEYS = ("reason", "note", "notes", "why", "detail",
               "explanation")
EVIDENCE_KEYS = ("evidence", "artifacts", "artifact", "proof",
                 "files")


def _norm_name(name):
    """Lane names match across case, spacing, and dash styles, so
    "Auth Bypass", "auth-bypass", and "auth_bypass" are one lane."""
    return re.sub(r"[^a-z0-9]+", " ", str(name).lower()).strip()


def _first(entry, keys):
    for key in keys:
        value = entry.get(key)
        if value not in (None, "", [], {}):
            return value
    return ""


def _as_text(value):
    if isinstance(value, (list, tuple)):
        return "; ".join(str(item) for item in value if str(item))
    return str(value or "").strip()


def label_for(status):
    """Map a status word to RUN, PARTIAL, NOT RUN, UNLABELED, or
    None when the word is not recognised at all."""
    word = re.sub(r"\s+", " ", str(status or "").strip().lower())
    variants = {word, word.replace("_", "-"), word.replace("_", " "),
                word.replace("-", " ")}
    if variants & RUN_WORDS:
        return "RUN"
    if variants & PARTIAL_WORDS:
        return "PARTIAL"
    if variants & NOT_RUN_WORDS:
        return "NOT RUN"
    if variants & UNLABELED_WORDS:
        return "UNLABELED"
    return None


def extract_planned(data, override=None):
    """Planned lane names from the input, or the CLI override.

    Returns (names, problems). Names keep their original spelling
    for display; matching happens on the normalized form.
    """
    if override:
        raw = list(override)
    else:
        raw = None
        for key in ("planned_lanes", "planned", "plan_lanes"):
            if isinstance(data.get(key), list):
                raw = data[key]
                break
        if raw is None and isinstance(data.get("plan"), dict):
            plan = data["plan"]
            for key in ("lanes", "planned_lanes", "planned"):
                if isinstance(plan.get(key), list):
                    raw = plan[key]
                    break
        if raw is None:
            return [], [
                "no planned lanes recorded, so the coverage "
                "denominator is unknown. Add planned_lanes to the "
                "manifest, or pass --planned / --planned-file. A "
                "coverage claim without a denominator is not a "
                "claim this gate will pass"]
    names = []
    problems = []
    seen = {}
    for entry in raw:
        name = _as_text(_first(entry, NAME_KEYS)) \
            if isinstance(entry, dict) else _as_text(entry)
        if not name:
            problems.append("a planned lane has no name")
            continue
        key = _norm_name(name)
        if key in seen:
            problems.append(
                f"planned lane {name!r} duplicates "
                f"{seen[key]!r}; one lane, one entry")
            continue
        seen[key] = name
        names.append(name)
    if not names and not problems:
        problems.append(
            "planned lane list is empty, so the coverage "
            "denominator is zero and nothing can be claimed "
            "covered")
    return names, problems


def extract_results(data):
    """Lane results as {normalized name: entry}.

    Reads lanes/results lists, a lanes dict keyed by name, and the
    hunt.py coverage ledger. Returns (results, problems, found)
    where found says whether any results container existed at all.
    """
    results = {}
    problems = []
    found = False
    containers = []
    for key in ("lanes", "results", "lane_results", "coverage",
                "coverage_ledger"):
        value = data.get(key)
        if isinstance(value, list):
            containers.append(value)
            found = True
        elif isinstance(value, dict) and value:
            containers.append(
                [{"name": name, **(entry if isinstance(entry, dict)
                                   else {"status": entry})}
                 for name, entry in value.items()])
            found = True
    for container in containers:
        for entry in container:
            if not isinstance(entry, dict):
                problems.append(
                    f"lane result {entry!r} is not an object with "
                    "a name and a status")
                continue
            name = _as_text(_first(entry, NAME_KEYS))
            if not name:
                problems.append("a lane result has no name")
                continue
            key = _norm_name(name)
            if key in results:
                problems.append(
                    f"lane {name!r} has more than one result "
                    "entry; its label is ambiguous until the "
                    "duplicates are merged")
                continue
            results[key] = {
                "name": name,
                "status": _as_text(_first(entry, STATUS_KEYS)),
                "reason": _as_text(_first(entry, REASON_KEYS)),
                "evidence": _as_text(_first(entry, EVIDENCE_KEYS)),
            }
    return results, problems, found


def check(data, planned_override=None):
    """Run the gate over a hunt state or report manifest dict.

    The result carries the denominator, the counts, one labeled row
    per planned lane, and every problem that blocks report-ready.
    It never edits the input.
    """
    if not isinstance(data, dict):
        raise ValueError("input must be a JSON object: a hunt state "
                         "or a report manifest")
    planned, problems = extract_planned(data, planned_override)
    results, result_problems, found = extract_results(data)
    problems.extend(result_problems)
    if planned and not found:
        problems.append(
            "no lane results recorded (looked for lanes, results, "
            "and the coverage ledger); every planned lane is "
            "unlabeled")

    lanes = []
    counts = {"RUN": 0, "PARTIAL": 0, "NOT RUN": 0, "UNLABELED": 0}
    for name in planned:
        entry = results.get(_norm_name(name))
        if entry is None:
            label, reason, evidence = "UNLABELED", "", ""
            problems.append(
                f"planned lane {name!r} has no label; mark it RUN "
                "or NOT RUN, with a reason")
        else:
            label = label_for(entry["status"])
            reason, evidence = entry["reason"], entry["evidence"]
            if label is None:
                problems.append(
                    f"lane {name!r} has unrecognised status "
                    f"{entry['status']!r}; use run, partial, or "
                    "not-run")
                label = "UNLABELED"
            elif label == "UNLABELED":
                problems.append(
                    f"lane {name!r} is still labeled "
                    f"{entry['status'] or 'blank'!r}, which is a "
                    "plan, not an outcome; mark it RUN or NOT RUN, "
                    "with a reason")
            elif label in ("NOT RUN", "PARTIAL") and not reason:
                problems.append(
                    f"lane {name!r} is {label} with no reason; say "
                    "why, so the gap reads as a decision instead "
                    "of an oversight")
            elif label == "RUN" and not (reason or evidence):
                problems.append(
                    f"lane {name!r} is RUN with no reason, note, "
                    "or evidence; record what ran so the label can "
                    "be checked")
        counts[label] += 1
        lanes.append({"name": name, "label": label,
                      "reason": reason, "evidence": evidence})

    planned_keys = {_norm_name(name) for name in planned}
    warnings = [
        f"result recorded for lane {entry['name']!r}, which was "
        "never planned; it does not count toward coverage"
        for key, entry in sorted(results.items())
        if key not in planned_keys]

    denominator = len(planned)
    run_count = counts["RUN"] + counts["PARTIAL"]
    labeled = denominator - counts["UNLABELED"]
    claimed = data.get("report_ready") is True or \
        data.get("ready") is True
    if claimed and problems:
        problems.append(
            "the input claims report_ready, but the lanes above "
            "do not support that claim yet")
    return {
        "report_ready": not problems and denominator > 0,
        "denominator": denominator,
        "run": counts["RUN"],
        "partial": counts["PARTIAL"],
        "not_run": counts["NOT RUN"],
        "unlabeled": counts["UNLABELED"],
        "labeled": labeled,
        "coverage": f"{run_count}/{denominator}",
        "coverage_fraction": (round(run_count / denominator, 4)
                              if denominator else None),
        "labeled_fraction": (round(labeled / denominator, 4)
                             if denominator else None),
        "lanes": lanes,
        "problems": problems,
        "warnings": warnings,
    }


def render(result):
    lines = []
    verdict = "REPORT READY" if result["report_ready"] \
        else "NOT REPORT READY"
    lines.append(f"{verdict}: coverage {result['coverage']} lanes "
                 f"run ({result['run']} run, "
                 f"{result['partial']} partial, "
                 f"{result['not_run']} NOT RUN, "
                 f"{result['unlabeled']} unlabeled, denominator "
                 f"{result['denominator']})")
    for lane in result["lanes"]:
        line = f"- {lane['label']}: {lane['name']}"
        detail = lane["reason"] or lane["evidence"]
        if detail:
            line += f" ({detail})"
        lines.append(line)
    for problem in result["problems"]:
        lines.append(f"BLOCKED: {problem}")
    for warning in result["warnings"]:
        lines.append(f"warning: {warning}")
    return "\n".join(lines) + "\n"


TEMPLATE = {
    "planned_lanes": ["auth", "idor", "ssrf"],
    "lanes": [
        {"name": "auth", "status": "run",
         "evidence": ["packets/auth.jsonl"]},
        {"name": "idor", "status": "not-run",
         "reason": "no second test account was provisioned"},
        {"name": "ssrf", "status": "partial",
         "reason": "webhook fetch tested, metadata path untested"},
    ],
}


def load_input(path):
    path = Path(path)
    if not path.is_file():
        raise ValueError(f"input not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path} is not JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{path} must hold a JSON object: a hunt "
                         "state or a report manifest")
    return data


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Coverage honesty gate: every planned lane "
                    "labeled RUN, PARTIAL, or NOT RUN with a "
                    "reason, or the report is not ready.")
    sub = parser.add_subparsers(dest="command", required=True)
    check_cmd = sub.add_parser("check",
                               help="check a hunt state/manifest")
    check_cmd.add_argument("input")
    check_cmd.add_argument("--planned", default="",
                           help="comma-separated planned lanes, "
                                "overrides the file")
    check_cmd.add_argument("--planned-file", default="",
                           help="file with one planned lane per "
                                "line, overrides the file")
    check_cmd.add_argument("--json", action="store_true")
    sub.add_parser("template", help="print a manifest skeleton")
    args = parser.parse_args(argv)

    if args.command == "template":
        print(json.dumps(TEMPLATE, indent=2))
        return 0
    try:
        override = None
        if args.planned and args.planned_file:
            parser.error("pass --planned or --planned-file, "
                         "not both")
        if args.planned:
            override = [part.strip() for part in
                        args.planned.split(",") if part.strip()]
        elif args.planned_file:
            override = [line.strip() for line in
                        Path(args.planned_file).read_text(
                            encoding="utf-8").splitlines()
                        if line.strip()
                        and not line.strip().startswith("#")]
        result = check(load_input(args.input),
                       planned_override=override)
    except (ValueError, OSError) as exc:
        print(f"bad input: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(render(result), end="")
    return 0 if result["report_ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
