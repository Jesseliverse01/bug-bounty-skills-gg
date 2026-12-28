#!/usr/bin/env python3
"""Submission tracker: deadlines and follow-ups, never auto-submit.

Tracks reports the hunt owner already sent by hand: program,
report id, status, when it went quiet, when a follow-up is due,
and any appeal deadline. The tracker only reminds. There is no
send path in this module on purpose; submitting and following up
stay the owner's call, especially where program rules ban
automated reports.

Default cadence: first follow-up 14 days after submission with no
acknowledgment, then every 14 days of silence. Appeal deadlines
are recorded per report because every program sets its own.

Usage:
    submission_tracker.py add tracker.json --program example \
        --report-id 1234 --submitted 2026-12-24 --severity high
    submission_tracker.py update tracker.json --report-id 1234 \
        --status acknowledged
    submission_tracker.py due tracker.json [--today 2027-01-10]
    submission_tracker.py self-test
"""
from __future__ import annotations

import json
import sys
from datetime import date, timedelta
from pathlib import Path


def _redact(text):
    try:
        import stitch
        return stitch.redact_text(text)
    except Exception:
        return text


STATUSES = ("submitted", "acknowledged", "triaged", "accepted",
            "duplicate", "informative", "rejected", "paid",
            "appeal_window", "closed")
OPEN_STATUSES = ("submitted", "acknowledged", "triaged",
                 "appeal_window")
FOLLOW_UP_DAYS = 14


def _parse_date(value, field):
    try:
        return date.fromisoformat(str(value))
    except (TypeError, ValueError):
        raise ValueError(f"{field} must be an ISO date, got {value!r}")


def validate(entry):
    if not isinstance(entry, dict):
        raise ValueError("entry must be an object")
    report_id = str(entry.get("report_id") or "").strip()
    program = str(entry.get("program") or "").strip()
    if not report_id or not program:
        raise ValueError("entry needs program and report_id")
    status = str(entry.get("status") or "submitted").lower()
    if status not in STATUSES:
        raise ValueError(f"status must be one of {', '.join(STATUSES)}")
    submitted = _parse_date(entry.get("submitted"), "submitted")
    last_touch = entry.get("last_touch") or entry["submitted"]
    _parse_date(last_touch, "last_touch")
    appeal = entry.get("appeal_deadline") or ""
    if appeal:
        _parse_date(appeal, "appeal_deadline")
    return {"program": program, "report_id": report_id,
            "status": status,
            "severity": str(entry.get("severity") or "").lower(),
            "submitted": submitted.isoformat(),
            "last_touch": str(last_touch),
            "appeal_deadline": str(appeal),
            "hunt_id": str(entry.get("hunt_id") or ""),
            "note": _redact(str(entry.get("note") or ""))}


def load(path):
    p = Path(path)
    if not p.is_file():
        return []
    doc = json.loads(p.read_text(encoding="utf-8"))
    entries = doc["submissions"] if isinstance(doc, dict) else doc
    return [validate(e) for e in entries]


def save(path, entries):
    import stitch
    stitch.atomic_write_json(path, {
        "tool": "submission_tracker.py",
        "submissions": [validate(e) for e in entries]})


def add(entries, entry):
    clean = validate(entry)
    if any(e["report_id"] == clean["report_id"]
           and e["program"] == clean["program"] for e in entries):
        raise ValueError(f"report {clean['report_id']} already "
                         f"tracked for {clean['program']}")
    return entries + [clean]


def update(entries, report_id, status=None, last_touch=None,
           appeal_deadline=None, note=None):
    found = False
    out = []
    for entry in entries:
        entry = dict(entry)
        if entry["report_id"] == str(report_id):
            found = True
            if status:
                entry["status"] = status
            if last_touch:
                entry["last_touch"] = last_touch
            if appeal_deadline is not None:
                entry["appeal_deadline"] = appeal_deadline
            if note:
                entry["note"] = note
            entry = validate(entry)
        out.append(entry)
    if not found:
        raise ValueError(f"report {report_id} not tracked")
    return out


def due(entries, today=None):
    """Follow-ups and appeal deadlines that need the owner."""
    today = today or date.today()
    if isinstance(today, str):
        today = _parse_date(today, "today")
    items = []
    for entry in entries:
        if entry["appeal_deadline"]:
            deadline = _parse_date(entry["appeal_deadline"],
                                   "appeal_deadline")
            days = (deadline - today).days
            if entry["status"] in OPEN_STATUSES and days <= 7:
                items.append({**entry, "action": "appeal_deadline",
                              "days_left": days,
                              "urgent": days <= 2})
                continue
        if entry["status"] not in OPEN_STATUSES:
            continue
        quiet_since = _parse_date(entry["last_touch"], "last_touch")
        quiet_days = (today - quiet_since).days
        if quiet_days >= FOLLOW_UP_DAYS:
            items.append({**entry, "action": "follow_up",
                          "quiet_days": quiet_days,
                          "next_due": (quiet_since + timedelta(
                              days=FOLLOW_UP_DAYS)).isoformat(),
                          "urgent": entry["status"] == "submitted"})
    items.sort(key=lambda i: (not i["urgent"],
                              i.get("days_left", 999)))
    return items


def _duplicate_refused(entries):
    try:
        add(entries, entries[0])
    except ValueError:
        return True
    return False


def self_test():
    entries = add([], {"program": "example", "report_id": "1",
                       "submitted": "2026-12-01",
                       "severity": "high"})
    entries = add(entries, {"program": "example", "report_id": "2",
                            "submitted": "2026-12-20",
                            "status": "appeal_window",
                            "appeal_deadline": "2026-12-30"})
    entries = add(entries, {"program": "example", "report_id": "3",
                            "submitted": "2026-11-01",
                            "status": "paid"})
    items = due(entries, today="2026-12-28")
    actions = {i["report_id"]: i["action"] for i in items}
    checks = [
        ("silent report due follow-up",
         actions.get("1") == "follow_up"),
        ("appeal deadline surfaces",
         actions.get("2") == "appeal_deadline"),
        ("paid report stays quiet", "3" not in actions),
        ("duplicate tracking refused", _duplicate_refused(entries)),
    ]
    for label, passed in checks:
        print(f"[{'PASS' if passed else 'FAIL'}] {label}")
    print(f"self-test: {sum(p for _, p in checks)}/{len(checks)} PASS")
    return 0 if all(p for _, p in checks) else 1


def _flags(rest):
    out = {}
    it = iter(rest)
    for flag in it:
        out[flag.lstrip("-").replace("-", "_")] = next(it)
    return out


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["self-test"]:
        return self_test()
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    cmd, path, rest = argv[0], argv[1], argv[2:]
    try:
        entries = load(path)
        if cmd == "add":
            entries = add(entries, _flags(rest))
            save(path, entries)
            print(f"tracked {len(entries)} submission(s)")
            return 0
        if cmd == "update":
            flags = _flags(rest)
            entries = update(entries, flags.pop("report_id"), **flags)
            save(path, entries)
            print("updated")
            return 0
        if cmd == "due":
            flags = _flags(rest)
            print(json.dumps(due(entries, flags.get("today")),
                             indent=2))
            return 0
        if cmd == "list":
            print(json.dumps(entries, indent=2))
            return 0
    except (OSError, ValueError, KeyError, StopIteration,
            json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
