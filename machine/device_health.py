#!/usr/bin/env python3
"""Device health: layered doctor checks and bounded recovery.

A device session fails in layers: the transport drops, the
pairing goes stale, the on-device agent service dies, the app
under test crashes, the evidence store fills. One red light
for all of that sends the owner guessing. This module checks
each layer by name, says what is wrong and what fixes it, and
runs recovery as a bounded state machine: disconnect, replug,
reboot, and transport handoff each get a small retry budget,
then the machine escalates to the owner instead of looping
forever on a dead cable.

Diagnostics export is redacted by construction. Serial
numbers, account identifiers, tokens, and file paths from the
owner's machine are masked before anything leaves, and the
bundle is a local artifact for the owner, never an upload.

Checks read recorded layer states; this module opens no
transport and touches no device by itself.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

LAYERS = (
    ("transport", "replug the cable or rejoin the device "
                  "network; check the cable carries data"),
    ("pairing", "re-pair from the owner device record; "
                "trust prompts are the owner's tap, never "
                "automated"),
    ("agent_service", "restart the on-device agent service; "
                      "if it will not start, reinstall it "
                      "from the owner's own build"),
    ("app_under_test", "relaunch the app; a crash on launch "
                       "is a lead, collect the crash report "
                       "before clearing state"),
    ("evidence_store", "free space or rotate old run "
                       "artifacts; receipts already written "
                       "stay untouched"),
)
RECOVERY_EVENTS = ("disconnect", "replug", "reboot",
                   "handoff")
MAX_RECOVERY_ATTEMPTS = 3
SECRET = re.compile(
    r"(?i)(api[_-]?key|access[_-]?token|token|private[_-]?key|"
    r"password|serial|udid|imei)\"?\s*[:=]\s*\"?\S+"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|gh[pousr]_[A-Za-z0-9]{20,}")
HOME_PATH = re.compile(r"/(?:home|Users)/[^/\s]+")


def _hash(obj):
    raw = json.dumps(obj, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()


def redact(text):
    """Mask secrets and owner paths in any diagnostics text."""
    cleaned = SECRET.sub("[redacted]", str(text))
    return HOME_PATH.sub("[home]", cleaned)


def doctor(bundle):
    """Layered health check from recorded layer states.

    Bundle: layers {name: {ok: bool, detail: str}}; a missing
    layer is NOT RUN, never assumed healthy.
    """
    bundle = bundle or {}
    recorded = bundle.get("layers") or {}
    checks = []
    for name, fix in LAYERS:
        state = recorded.get(name)
        if state is None:
            checks.append({"layer": name, "status": "NOT RUN",
                           "detail": "no recorded state",
                           "fix": fix})
        elif state.get("ok"):
            checks.append({"layer": name, "status": "ok",
                           "detail": redact(
                               state.get("detail", "")),
                           "fix": None})
        else:
            checks.append({"layer": name, "status": "failed",
                           "detail": redact(
                               state.get("detail", "")),
                           "fix": fix})
    failed = [c["layer"] for c in checks
              if c["status"] == "failed"]
    not_run = [c["layer"] for c in checks
               if c["status"] == "NOT RUN"]
    verdict = "healthy" if not failed and not not_run else \
        "unhealthy" if failed else "incomplete"
    return {"verdict": verdict, "checks": checks,
            "failed": failed, "not_run": not_run,
            "findings": 0,
            "reason": "every layer recorded ok" if
            verdict == "healthy" else
            "failed or unrecorded layers named above; "
            "NOT RUN is never healthy"}


class RecoveryMachine:
    """Bounded recovery over disconnect/replug/reboot/handoff."""

    def __init__(self, max_attempts=MAX_RECOVERY_ATTEMPTS):
        self.max_attempts = int(max_attempts)
        self.state = "connected"
        self.attempts = 0
        self.history = []

    def event(self, name, recovered=False):
        if name not in RECOVERY_EVENTS:
            return {"verdict": "blocked",
                    "reason": f"unknown recovery event "
                              f"{name!r}",
                    "state": self.state}
        if self.state == "escalated":
            return {"verdict": "escalated",
                    "reason": "retry budget spent; owner "
                              "takes over",
                    "state": self.state,
                    "attempts": self.attempts}
        self.attempts += 1
        self.history.append({"event": name,
                             "attempt": self.attempts,
                             "recovered": bool(recovered)})
        if recovered:
            self.state = "connected"
            self.attempts = 0
            return {"verdict": "recovered",
                    "state": self.state, "attempts": 0}
        if self.attempts >= self.max_attempts:
            self.state = "escalated"
            return {"verdict": "escalated",
                    "reason": "retry budget spent; owner "
                              "takes over",
                    "state": self.state,
                    "attempts": self.attempts}
        self.state = "recovering"
        return {"verdict": "recovering", "state": self.state,
                "attempts": self.attempts,
                "remaining": self.max_attempts - self.attempts}


def recover(bundle):
    """Replay recorded recovery events through the machine."""
    bundle = bundle or {}
    machine = RecoveryMachine(
        bundle.get("max_attempts", MAX_RECOVERY_ATTEMPTS))
    outcomes = [machine.event(e.get("event"),
                              e.get("recovered", False))
                for e in bundle.get("events") or []]
    return {"verdict": machine.state, "outcomes": outcomes,
            "history": machine.history, "findings": 0}


def diagnostics(bundle):
    """Redacted diagnostics bundle, local artifact only."""
    bundle = bundle or {}
    health = doctor(bundle)
    payload = {
        "health": health,
        "device": redact(json.dumps(
            bundle.get("device") or {}, default=str)),
        "notes": redact(bundle.get("notes", "")),
        "logs": [redact(line)
                 for line in bundle.get("logs") or []],
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w",
                         zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("diagnostics.json",
                         json.dumps(payload, indent=2,
                                    default=str))
        archive.writestr("manifest.json", json.dumps(
            {"kind": "device-diagnostics",
             "redacted": True,
             "hash": _hash(payload)[:16]}, indent=2))
    data = buffer.getvalue()
    return {"verdict": "exported", "redacted": True,
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "payload": payload, "findings": 0,
            "note": "local artifact for the owner; never "
                    "uploaded by the worker"}


def auto_pipeline(bundle):
    bundle = bundle or {}
    command = bundle.get("command", "doctor")
    if command == "recover":
        return recover(bundle)
    if command == "diagnostics":
        return diagnostics(bundle)
    return doctor(bundle)


def _load(path):
    if path and path != "-":
        return json.loads(Path(path).read_text())
    return json.loads(sys.stdin.read() or "{}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("doctor", "recover", "diagnostics", "auto"):
        cmd = sub.add_parser(name)
        cmd.add_argument("bundle", nargs="?", default="-")
    args = parser.parse_args(argv)
    bundle = _load(args.bundle)
    if args.command != "auto":
        bundle["command"] = args.command
    print(json.dumps(auto_pipeline(bundle), indent=2,
                     default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
