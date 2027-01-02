#!/usr/bin/env python3
"""Device control lane: own-device dynamic mobile testing.

Static mapping says where the doors are. This lane is the hand
on the device: look at the settled screen, tap elements by
their text, type and read the text back, drive deep links,
deliver a parser payload and collect the crash it leaves.

The backend is injected. A real hunt supplies a transport for
whatever device stack the owner runs, Android or iOS; tests
supply a fixture backend. This module never talks to a device
by itself, never unlocks one, never handles credentials, and
never exposes a session remotely.

Two gates do not move. The session refuses to open without an
own-device attestation record. Actions in an approval class
(pay, delete, send, install) block until an owner approval
record exists, and the worker cannot approve its own task:
an approval whose approver is the requesting agent is
rejected outright. Payment on a device is never executed by
the worker alone.

Every action leaves a receipt linked to the recorded run, so
screenshots, element snapshots, and crash reports survive as
evidence. A crash collected here is a lead for the parser
fuzz lane and the proof harness, never a finding by itself.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import receipts as receipts_mod  # noqa: E402

APPROVAL_CLASSES = ("pay", "delete", "send", "install")
MAX_BATCH_STEPS = 20
LOOK_ACTIONS = ("screenshot", "elements", "wait")
ACT_ACTIONS = ("tap", "tap_element", "type", "swipe",
               "long_press", "button")
APP_ACTIONS = ("list_apps", "launch", "terminate", "open_url")
COLLECT_ACTIONS = ("crash_reports", "logs")
ALL_ACTIONS = (LOOK_ACTIONS + ACT_ACTIONS + APP_ACTIONS
               + COLLECT_ACTIONS)


def _hash(obj):
    raw = json.dumps(obj, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()


class FixtureBackend:
    """In-memory device stand-in for tests and dry runs.

    Holds a screen of elements, installed apps, and crash
    reports. Actions mutate the fixture the way a real screen
    would settle after them. No device, no network.
    """

    def __init__(self, elements=None, apps=None, crashes=None,
                 logs=None, platform="fixture"):
        self.platform = platform
        self.elements = [dict(e) for e in elements or []]
        self.apps = list(apps or [])
        self.crashes = [dict(c) for c in crashes or []]
        self.logs = list(logs or [])
        self.current_app = None
        self.tapped = []
        self.typed = {}
        self.opened_urls = []
        self.installed = []
        self.sent = []
        self.deleted = []
        self.paid = []

    def screenshot(self):
        return {"screenshot_ref": "fixture://screen/"
                + _hash(self.elements)[:12],
                "elements": len(self.elements)}

    def list_elements(self):
        return [dict(e) for e in self.elements]

    def tap(self, element):
        self.tapped.append(element.get("text"))
        return {"tapped": element.get("text")}

    def type_text(self, field, text):
        # A field may mangle input (autocorrect, truncation);
        # the fixture models that with a "mangle" flag so the
        # read-back check has something real to catch.
        stored = text
        for element in self.elements:
            if element.get("text") == field and \
                    element.get("mangle"):
                stored = text[:-1]
        self.typed[field] = stored
        return {"field": field}

    def read_field(self, field):
        return self.typed.get(field, "")

    def swipe(self, direction):
        return {"swiped": direction}

    def long_press(self, element):
        return {"long_pressed": element.get("text")}

    def press_button(self, button):
        return {"button": button}

    def list_apps(self):
        return list(self.apps)

    def launch(self, app):
        self.current_app = app
        return {"launched": app}

    def terminate(self, app):
        if self.current_app == app:
            self.current_app = None
        return {"terminated": app}

    def open_url(self, url):
        self.opened_urls.append(url)
        return {"opened": url}

    def crash_reports(self):
        return [dict(c) for c in self.crashes]

    def collect_logs(self):
        return list(self.logs)

    def perform_class(self, approval_class, detail):
        bucket = {"pay": self.paid, "delete": self.deleted,
                  "send": self.sent,
                  "install": self.installed}[approval_class]
        bucket.append(detail)
        return {approval_class: detail}


class DeviceSession:
    """One own-device session over an injected backend."""

    def __init__(self, backend, device_record=None,
                 run_id="device-run", agent_id="worker",
                 receipt_book=None):
        self.backend = backend
        self.device_record = device_record or {}
        self.run_id = str(run_id)
        self.agent_id = str(agent_id)
        self.receipt_book = receipt_book
        self.receipts = []
        self._attempt = 0
        self.paused = False

    # -- gates -------------------------------------------------
    def own_device_ok(self):
        record = self.device_record
        return bool(record.get("owner_device")
                    and record.get("device_id")
                    and record.get("attested_by"))

    def _receipt(self, stage, decision, detail="", gate=None,
                 extra=None):
        self._attempt += 1
        receipt = receipts_mod.make_receipt(
            self.run_id,
            f"{self.run_id}:{stage}:{self._attempt}",
            stage, decision, detail=detail, gate=gate,
            extra=extra or {})
        self.receipts.append(receipt)
        if self.receipt_book is not None:
            self.receipt_book.add(receipt)
        return receipt

    def _refuse(self, action, reason, gate):
        receipt = self._receipt("device", "blocked",
                                detail=f"{action}: {reason}",
                                gate=gate)
        return {"verdict": "blocked", "action": action,
                "reason": reason, "receipt": receipt,
                "findings": 0}

    def pause(self):
        """Owner pause: actions refuse until resumed."""
        self.paused = True
        return {"verdict": "paused"}

    def resume(self, by_owner=False):
        if not by_owner:
            return {"verdict": "blocked",
                    "reason": "only the owner resumes a "
                              "paused session"}
        self.paused = False
        return {"verdict": "resumed"}

    # -- settled screen ----------------------------------------
    def settled_screen(self):
        return {"screenshot": self.backend.screenshot(),
                "elements": self.backend.list_elements()}

    def resolve_element(self, text):
        """Tap-by-text resolution: exact, then unique prefix."""
        elements = self.backend.list_elements()
        exact = [e for e in elements
                 if str(e.get("text", "")) == str(text)]
        if len(exact) == 1:
            return exact[0], None
        if len(exact) > 1:
            return None, f"ambiguous element text: {text!r} " \
                         f"matches {len(exact)}"
        prefix = [e for e in elements
                  if str(e.get("text", "")).startswith(str(text))]
        if len(prefix) == 1:
            return prefix[0], None
        if len(prefix) > 1:
            return None, f"ambiguous element prefix: {text!r}"
        return None, f"element not on settled screen: {text!r}"

    # -- actions -----------------------------------------------
    def act(self, step):
        """Run one step; approval classes need owner record."""
        step = step or {}
        action = str(step.get("action") or "")
        if not self.own_device_ok():
            return self._refuse(
                action or "unknown",
                "no own-device attestation record; session "
                "refuses to open", "own-device")
        if self.paused:
            return self._refuse(action, "session paused by "
                                "owner", "human-in-the-loop")
        approval_class = step.get("approval_class")
        if approval_class:
            if approval_class not in APPROVAL_CLASSES:
                return self._refuse(
                    action, f"unknown approval class "
                            f"{approval_class!r}",
                    "approval")
            approval = step.get("approval") or {}
            if not approval.get("approved_by"):
                return self._refuse(
                    action, f"{approval_class} waits for owner "
                            "approval", "approval")
            if str(approval["approved_by"]) == self.agent_id:
                return self._refuse(
                    action, "agent cannot approve its own "
                            "task", "approval")
            result = self.backend.perform_class(
                approval_class, step.get("detail", ""))
            receipt = self._receipt(
                "device", "recorded",
                detail=f"{approval_class} approved by "
                       f"{approval['approved_by']}",
                gate="approval",
                extra={"approval_class": approval_class,
                       "approved_by":
                           approval["approved_by"]})
            return {"verdict": "done", "action": action,
                    "result": result,
                    "screen": self.settled_screen(),
                    "receipt": receipt, "findings": 0}
        if action not in ALL_ACTIONS:
            return self._refuse(action or "unknown",
                                "unknown device action",
                                "scope")
        handler = getattr(self, "_do_" + action)
        return handler(step)

    def _done(self, action, result, extra=None):
        receipt = self._receipt("device", "recorded",
                                detail=action, extra=extra or {})
        return {"verdict": "done", "action": action,
                "result": result,
                "screen": self.settled_screen(),
                "receipt": receipt, "findings": 0}

    def _do_screenshot(self, step):
        return self._done("screenshot",
                          self.backend.screenshot())

    def _do_elements(self, step):
        return self._done("elements",
                          self.backend.list_elements())

    def _do_wait(self, step):
        text = step.get("text")
        if text:
            element, error = self.resolve_element(text)
            if error:
                return self._refuse("wait", error, "evidence")
            return self._done("wait", {"found": element})
        return self._done("wait", {"settled": True})

    def _do_tap_element(self, step):
        element, error = self.resolve_element(step.get("text"))
        if error:
            return self._refuse("tap_element", error, "evidence")
        return self._done("tap_element",
                          self.backend.tap(element))

    def _do_tap(self, step):
        element = {"text": step.get("text"),
                   "x": step.get("x"), "y": step.get("y")}
        return self._done("tap", self.backend.tap(element))

    def _do_type(self, step):
        field = str(step.get("field") or "")
        text = str(step.get("text") or "")
        self.backend.type_text(field, text)
        read_back = self.backend.read_field(field)
        if read_back != text:
            receipt = self._receipt(
                "device", "blocked",
                detail="type read-back mismatch",
                gate="evidence",
                extra={"field": field})
            return {"verdict": "mismatch", "action": "type",
                    "field": field, "expected_len": len(text),
                    "read_back_len": len(read_back),
                    "reason": "typed text did not read back "
                              "unchanged; screen state is "
                              "not what the plan assumed",
                    "receipt": receipt, "findings": 0}
        return self._done("type", {"field": field,
                                   "read_back": "match"})

    def _do_swipe(self, step):
        return self._done("swipe", self.backend.swipe(
            step.get("direction", "up")))

    def _do_long_press(self, step):
        element, error = self.resolve_element(step.get("text"))
        if error:
            return self._refuse("long_press", error, "evidence")
        return self._done("long_press",
                          self.backend.long_press(element))

    def _do_button(self, step):
        return self._done("button", self.backend.press_button(
            step.get("button", "home")))

    def _do_list_apps(self, step):
        return self._done("list_apps", self.backend.list_apps())

    def _do_launch(self, step):
        return self._done("launch",
                          self.backend.launch(step.get("app")))

    def _do_terminate(self, step):
        return self._done(
            "terminate",
            self.backend.terminate(step.get("app")))

    def _do_open_url(self, step):
        return self._done(
            "open_url", self.backend.open_url(step.get("url")))

    def _do_crash_reports(self, step):
        crashes = self.backend.crash_reports()
        leads = [{"input_id": c.get("input_id", "unknown"),
                  "crashed": True,
                  "control_clean":
                      bool(c.get("control_clean")),
                  "source": "device-crash-report"}
                 for c in crashes]
        return self._done(
            "crash_reports",
            {"crashes": crashes, "parser_leads": leads,
             "note": "crash is a lead; parser triage and "
                     "proof harness decide"},
            extra={"crashes": len(crashes)})

    def _do_logs(self, step):
        return self._done("logs", self.backend.collect_logs())

    def batch(self, steps):
        """Up to 20 steps, each returning its settled screen.

        Stops at the first blocked or mismatched step; the
        owner redirects from there instead of the worker
        improvising past a gate.
        """
        steps = list(steps or [])
        if len(steps) > MAX_BATCH_STEPS:
            return {"verdict": "blocked",
                    "reason": f"batch capped at "
                              f"{MAX_BATCH_STEPS} steps; "
                              f"got {len(steps)}",
                    "results": [], "findings": 0}
        results = []
        for step in steps:
            outcome = self.act(step)
            results.append(outcome)
            if outcome["verdict"] != "done":
                return {"verdict": "stopped",
                        "completed": len(results) - 1,
                        "results": results, "findings": 0}
        return {"verdict": "done",
                "completed": len(results),
                "results": results, "findings": 0}


class DevicePool:
    """Named instances, one session per device, isolated."""

    def __init__(self):
        self._sessions = {}

    def add(self, name, session):
        if name in self._sessions:
            raise ValueError(f"instance exists: {name}")
        self._sessions[name] = session
        return {"instance": name,
                "device_id":
                    session.device_record.get("device_id")}

    def get(self, name):
        return self._sessions.get(name)

    def names(self):
        return sorted(self._sessions)

    def act(self, name, step):
        session = self._sessions.get(name)
        if session is None:
            return {"verdict": "blocked",
                    "reason": f"unknown instance {name!r}",
                    "findings": 0}
        return session.act(step)


def auto_pipeline(bundle):
    """Bundle API for MCP/CLI: fixture backend, gated session.

    Bundle: device_record, elements, apps, crashes, steps or
    one step, claimed_severity carried verbatim.
    """
    bundle = bundle or {}
    backend = FixtureBackend(
        elements=bundle.get("elements"),
        apps=bundle.get("apps"),
        crashes=bundle.get("crashes"),
        logs=bundle.get("logs"),
        platform=bundle.get("platform", "fixture"))
    session = DeviceSession(
        backend, device_record=bundle.get("device_record"),
        run_id=bundle.get("run_id", "device-run"),
        agent_id=bundle.get("agent_id", "worker"))
    steps = bundle.get("steps")
    if steps is None and bundle.get("step"):
        steps = [bundle["step"]]
    outcome = session.batch(steps or [])
    outcome["claimed_severity"] = bundle.get("claimed_severity")
    outcome["receipts"] = session.receipts
    outcome["submit"] = "owner-decision-only"
    return outcome


def _load(path):
    if path and path != "-":
        return json.loads(Path(path).read_text())
    return json.loads(sys.stdin.read() or "{}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("run", "auto"):
        cmd = sub.add_parser(name)
        cmd.add_argument("bundle", nargs="?", default="-")
    args = parser.parse_args(argv)
    print(json.dumps(auto_pipeline(_load(args.bundle)),
                     indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
