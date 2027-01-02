#!/usr/bin/env python3
"""Device-control wave: own-device session, approval gates,
layered health, bounded recovery. Fixtures only, no device."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import device_control  # noqa: E402
import device_health  # noqa: E402
import generic_hunt  # noqa: E402
import mcp_server  # noqa: E402
import receipts  # noqa: E402

RECORD = {"owner_device": True, "device_id": "own-phone-1",
          "attested_by": "owner"}
ELEMENTS = [{"text": "Settings"}, {"text": "Battery"},
            {"text": "Search field"},
            {"text": "Note field", "mangle": True},
            {"text": "Delete account"}]


def session(**kwargs):
    backend = device_control.FixtureBackend(
        elements=ELEMENTS, apps=["com.example.app"],
        crashes=[{"input_id": "seed-1",
                  "control_clean": True}])
    return device_control.DeviceSession(
        backend, device_record=RECORD, run_id="run-1",
        agent_id="worker", **kwargs), backend


class OwnDeviceGate(unittest.TestCase):
    def test_no_attestation_refuses(self):
        backend = device_control.FixtureBackend(
            elements=ELEMENTS)
        bare = device_control.DeviceSession(backend)
        out = bare.act({"action": "elements"})
        self.assertEqual(out["verdict"], "blocked")
        self.assertEqual(out["receipt"]["gate"], "own-device")

    def test_attested_session_looks(self):
        sess, _ = session()
        out = sess.act({"action": "elements"})
        self.assertEqual(out["verdict"], "done")
        self.assertIn("screen", out)
        self.assertEqual(out["receipt"]["run_id"], "run-1")


class ElementActions(unittest.TestCase):
    def test_tap_by_exact_text(self):
        sess, backend = session()
        out = sess.act({"action": "tap_element",
                        "text": "Battery"})
        self.assertEqual(out["verdict"], "done")
        self.assertEqual(backend.tapped, ["Battery"])

    def test_tap_by_unique_prefix(self):
        sess, backend = session()
        out = sess.act({"action": "tap_element",
                        "text": "Sett"})
        self.assertEqual(out["verdict"], "done")
        self.assertEqual(backend.tapped, ["Settings"])

    def test_ambiguous_and_missing_refuse(self):
        backend = device_control.FixtureBackend(elements=[
            {"text": "Delete"}, {"text": "Delete"}])
        sess = device_control.DeviceSession(
            backend, device_record=RECORD)
        self.assertEqual(
            sess.act({"action": "tap_element",
                      "text": "Delete"})["verdict"],
            "blocked")
        sess2, _ = session()
        self.assertEqual(
            sess2.act({"action": "tap_element",
                       "text": "Nope"})["verdict"],
            "blocked")

    def test_type_read_back_match_and_mismatch(self):
        sess, _ = session()
        ok = sess.act({"action": "type",
                       "field": "Search field",
                       "text": "hello"})
        self.assertEqual(ok["verdict"], "done")
        bad = sess.act({"action": "type",
                        "field": "Note field",
                        "text": "hello"})
        self.assertEqual(bad["verdict"], "mismatch")

    def test_apps_and_deep_link(self):
        sess, backend = session()
        self.assertEqual(
            sess.act({"action": "launch",
                      "app": "com.example.app"})["verdict"],
            "done")
        sess.act({"action": "open_url",
                  "url": "example://open/profile"})
        self.assertEqual(backend.opened_urls,
                         ["example://open/profile"])
        self.assertEqual(
            sess.act({"action": "list_apps"})["result"],
            ["com.example.app"])

    def test_crash_reports_become_parser_leads(self):
        sess, _ = session()
        out = sess.act({"action": "crash_reports"})
        leads = out["result"]["parser_leads"]
        self.assertEqual(leads[0]["input_id"], "seed-1")
        self.assertTrue(leads[0]["control_clean"])
        self.assertEqual(out["findings"], 0)


class ApprovalGates(unittest.TestCase):
    def test_class_action_blocks_without_approval(self):
        sess, backend = session()
        out = sess.act({"action": "tap_element",
                        "text": "Delete account",
                        "approval_class": "delete",
                        "detail": "account"})
        self.assertEqual(out["verdict"], "blocked")
        self.assertEqual(backend.deleted, [])

    def test_self_approval_rejected(self):
        sess, backend = session()
        out = sess.act({"action": "tap",
                        "approval_class": "pay",
                        "detail": "checkout",
                        "approval": {"approved_by": "worker"}})
        self.assertEqual(out["verdict"], "blocked")
        self.assertIn("own task", out["reason"])
        self.assertEqual(backend.paid, [])

    def test_owner_approval_runs_and_receipts(self):
        sess, backend = session()
        out = sess.act({"action": "tap",
                        "approval_class": "send",
                        "detail": "message",
                        "approval": {"approved_by": "owner"}})
        self.assertEqual(out["verdict"], "done")
        self.assertEqual(backend.sent, ["message"])
        self.assertEqual(
            out["receipt"]["extra"]["approved_by"], "owner")

    def test_unknown_class_refuses(self):
        sess, _ = session()
        out = sess.act({"action": "tap",
                        "approval_class": "yolo"})
        self.assertEqual(out["verdict"], "blocked")

    def test_pause_only_owner_resumes(self):
        sess, _ = session()
        sess.pause()
        self.assertEqual(
            sess.act({"action": "elements"})["verdict"],
            "blocked")
        self.assertEqual(sess.resume()["verdict"], "blocked")
        self.assertEqual(
            sess.resume(by_owner=True)["verdict"], "resumed")
        self.assertEqual(
            sess.act({"action": "elements"})["verdict"],
            "done")


class BatchAndPool(unittest.TestCase):
    def test_batch_limit_and_settled_results(self):
        sess, _ = session()
        over = sess.batch([{"action": "elements"}] * 21)
        self.assertEqual(over["verdict"], "blocked")
        ok = sess.batch([
            {"action": "tap_element", "text": "Settings"},
            {"action": "tap_element", "text": "Battery"}])
        self.assertEqual(ok["verdict"], "done")
        self.assertEqual(ok["completed"], 2)
        for result in ok["results"]:
            self.assertIn("elements", result["screen"])

    def test_batch_stops_at_gate(self):
        sess, _ = session()
        out = sess.batch([
            {"action": "elements"},
            {"action": "tap", "approval_class": "install",
             "detail": "app"},
            {"action": "elements"}])
        self.assertEqual(out["verdict"], "stopped")
        self.assertEqual(out["completed"], 1)
        self.assertEqual(len(out["results"]), 2)

    def test_pool_isolation(self):
        pool = device_control.DevicePool()
        sess_a, backend_a = session()
        sess_b, backend_b = session()
        pool.add("phone-a", sess_a)
        pool.add("phone-b", sess_b)
        pool.act("phone-a", {"action": "tap_element",
                             "text": "Settings"})
        self.assertEqual(backend_a.tapped, ["Settings"])
        self.assertEqual(backend_b.tapped, [])
        self.assertEqual(pool.names(), ["phone-a", "phone-b"])
        self.assertEqual(
            pool.act("ghost", {"action": "elements"})
            ["verdict"], "blocked")
        with self.assertRaises(ValueError):
            pool.add("phone-a", sess_a)

    def test_receipts_link_to_book(self):
        book = receipts.ReceiptBook()
        sess, _ = session(receipt_book=book)
        sess.act({"action": "elements"})
        sess.act({"action": "screenshot"})
        self.assertEqual(len(book), 2)
        self.assertTrue(all(
            r["run_id"] == "run-1" for r in book.to_dict()["receipts"]))

    def test_auto_pipeline_bundle(self):
        out = device_control.auto_pipeline({
            "device_record": RECORD, "elements": ELEMENTS,
            "claimed_severity": "Critical",
            "steps": [{"action": "elements"}]})
        self.assertEqual(out["verdict"], "done")
        self.assertEqual(out["claimed_severity"], "Critical")
        self.assertEqual(out["submit"],
                         "owner-decision-only")


class Health(unittest.TestCase):
    def test_doctor_layers_and_not_run(self):
        out = device_health.doctor({"layers": {
            "transport": {"ok": True},
            "pairing": {"ok": False,
                        "detail": "trust stale"}}})
        self.assertEqual(out["verdict"], "unhealthy")
        self.assertEqual(out["failed"], ["pairing"])
        self.assertIn("agent_service", out["not_run"])
        pairing = [c for c in out["checks"]
                   if c["layer"] == "pairing"][0]
        self.assertTrue(pairing["fix"])

    def test_doctor_healthy_only_when_all_recorded(self):
        layers = {name: {"ok": True}
                  for name, _ in device_health.LAYERS}
        self.assertEqual(
            device_health.doctor({"layers": layers})
            ["verdict"], "healthy")
        self.assertEqual(
            device_health.doctor({})["verdict"], "incomplete")

    def test_recovery_bounded_then_escalates(self):
        machine = device_health.RecoveryMachine()
        self.assertEqual(
            machine.event("disconnect")["verdict"],
            "recovering")
        machine.event("replug")
        out = machine.event("reboot")
        self.assertEqual(out["verdict"], "escalated")
        self.assertEqual(
            machine.event("handoff")["verdict"], "escalated")

    def test_recovery_success_resets_budget(self):
        machine = device_health.RecoveryMachine()
        machine.event("disconnect")
        out = machine.event("replug", recovered=True)
        self.assertEqual(out["verdict"], "recovered")
        self.assertEqual(out["attempts"], 0)
        self.assertEqual(
            machine.event("explode")["verdict"], "blocked")

    def test_diagnostics_redacted(self):
        out = device_health.diagnostics({
            "layers": {},
            "device": {"serial": "ABC123"},
            "notes": "token=supersecretvalue at "
                     "/home/owner/phone",
            "logs": ["password=hunter2"]})
        blob = str(out["payload"])
        self.assertNotIn("supersecretvalue", blob)
        self.assertNotIn("hunter2", blob)
        self.assertNotIn("/home/owner", blob)
        self.assertTrue(out["redacted"])
        self.assertGreater(out["bytes"], 0)


class WorkflowWiring(unittest.TestCase):
    def test_mobile_plan_device_stage(self):
        planned = generic_hunt.plan({
            "scope": ["example.com"], "surfaces": ["mobile"],
            "own_accounts": True, "own_device": True})
        fragment = planned["fragments"][0]
        self.assertIn("device-control", fragment["lanes"])
        self.assertIn("device-control-hunting",
                      fragment["skills"])
        self.assertTrue(
            fragment["device_stage"].startswith("planned"))
        blocked = generic_hunt.plan({
            "scope": ["example.com"], "surfaces": ["mobile"],
            "own_accounts": True})
        self.assertTrue(
            blocked["fragments"][0]["device_stage"]
            .startswith("blocked"))

    def test_mcp_tools_registered(self):
        self.assertIn("device_control", mcp_server.TOOLS)
        self.assertIn("device_health", mcp_server.TOOLS)
        self.assertEqual(len(mcp_server.TOOLS), 341)


if __name__ == "__main__":
    unittest.main()
