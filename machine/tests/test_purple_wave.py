#!/usr/bin/env python3
"""Purple-team patterns wave: honest coverage, detection
linkage, artifact ledger, signed dispatch, swarm topology.
Fixtures only, no network, no engagement records."""
import hashlib
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import artifact_ledger  # noqa: E402
import coverage_matrix  # noqa: E402
import detection_linkage  # noqa: E402
import generic_hunt  # noqa: E402
import mcp_server  # noqa: E402
import signed_commands  # noqa: E402
import spore_swarm  # noqa: E402
import swarm_topology  # noqa: E402

KEY = b"test-operator-key-not-a-real-secret"
HASH = hashlib.sha256(b"fixture").hexdigest()


class CoverageMatrix(unittest.TestCase):
    def test_performed_without_record_downgraded(self):
        out = coverage_matrix.ledger({"techniques": [
            {"technique": "idor", "state": "performed"},
            {"technique": "ssrf", "state": "performed",
             "record": "rcpt-1"},
            {"technique": "xxe", "state": "reference"},
            {"technique": "sqli", "state": "blocked",
             "reason": "no own account yet"}]})
        self.assertEqual(out["counts"]["performed"], 1)
        self.assertEqual(out["counts"]["planned"], 1)
        self.assertEqual(out["downgraded"], ["idor"])
        self.assertEqual(out["committed"], 3)
        self.assertAlmostEqual(out["coverage_performed"],
                               round(1 / 3, 4))

    def test_unknown_state_and_duplicates(self):
        out = coverage_matrix.ledger({"techniques": [
            {"technique": "a", "state": "done-ish"},
            {"technique": "a", "state": "performed",
             "record": "r"}]})
        self.assertEqual(out["counts"]["planned"], 1)
        self.assertEqual(out["counts"]["performed"], 0)
        self.assertEqual(out["duplicates_ignored"], ["a"])

    def test_empty_and_severity_verbatim(self):
        out = coverage_matrix.ledger(
            {"claimed_severity": "High"})
        self.assertEqual(out["verdict"], "empty")
        self.assertEqual(out["claimed_severity"], "High")


class DetectionLinkage(unittest.TestCase):
    def bundle(self, **rule):
        base = {"id": "rule-1", "format": "sigma",
                "behaviors": ["beh-1"], "artifacts": [HASH]}
        base.update(rule)
        return {"rules": [base],
                "behaviors": [{"id": "beh-1"}],
                "artifacts": [{"hash": HASH}]}

    def test_linked_rule_unmeasured_fp_labeled(self):
        out = detection_linkage.link(self.bundle())
        self.assertEqual(out["verdict"], "linked")
        rule = out["manifest"]["rules"][0]
        self.assertTrue(rule["resolves"])
        self.assertEqual(
            rule["false_positive"]["status"], "unmeasured")
        self.assertNotIn("rate", rule["false_positive"])

    def test_measured_fp_kept(self):
        out = detection_linkage.link(self.bundle(
            false_positive={"measured": True, "rate": 0.01,
                            "samples": 500}))
        fp = out["manifest"]["rules"][0]["false_positive"]
        self.assertEqual(fp["status"], "measured")
        self.assertEqual(fp["samples"], 500)

    def test_broken_refs_and_unlinked_rule(self):
        out = detection_linkage.link(self.bundle(
            behaviors=["ghost"]))
        self.assertEqual(out["verdict"], "incomplete")
        self.assertEqual(out["manifest"]["broken"],
                         ["rule-1"])
        out = detection_linkage.link(
            {"rules": [{"id": "r", "format": "yara"}]})
        self.assertEqual(out["manifest"]["broken"], ["r"])


class ArtifactLedger(unittest.TestCase):
    def test_verdict_without_check_downgraded(self):
        out = artifact_ledger.ledger({"artifacts": [
            {"hash": HASH, "verdict": "undetected"}]})
        self.assertEqual(out["counts"]["unchecked"], 1)
        self.assertIsNone(out["detection_rate_checked"])
        self.assertIn("downgraded", out["entries"][0])

    def test_checked_verdicts_and_rate(self):
        other = hashlib.sha256(b"two").hexdigest()
        out = artifact_ledger.ledger({"hunt_id": "h1",
            "artifacts": [
                {"hash": HASH, "verdict": "detected",
                 "check": {"engine": "fixture-av",
                           "record_id": "chk-1"}},
                {"hash": other, "verdict": "undetected",
                 "check": {"engine": "fixture-av",
                           "record_id": "chk-2"}}]})
        self.assertEqual(out["detection_rate_checked"], 0.5)
        self.assertEqual(out["hunt_id"], "h1")

    def test_payload_and_duplicate_rejected(self):
        out = artifact_ledger.ledger({"artifacts": [
            {"hash": "not-a-hash-payload"},
            {"hash": HASH}, {"hash": HASH}]})
        self.assertEqual(len(out["entries"]), 1)
        self.assertEqual(len(out["rejected"]), 2)


class SignedCommands(unittest.TestCase):
    def signed(self, **kw):
        bundle = {"command_id": "cmd-1",
                  "fragment_id": "frag-1",
                  "action": "run-lane", "ttl_seconds": 60}
        bundle.update(kw)
        out = signed_commands.issue(bundle, key=KEY, now=1000)
        self.assertEqual(out["verdict"], "signed")
        return out["command"]

    def test_accept_then_replay_refused(self):
        ex = signed_commands.FragmentExecutor(
            KEY, fragment_id="frag-1")
        cmd = self.signed()
        self.assertEqual(ex.verify(cmd, now=1010)["verdict"],
                         "accepted")
        self.assertEqual(ex.verify(cmd, now=1011)["verdict"],
                         "refused")

    def test_unsigned_expired_wrong_authority_refused(self):
        ex = signed_commands.FragmentExecutor(KEY)
        cmd = self.signed()
        unsigned = dict(cmd, signature=None)
        self.assertEqual(
            ex.verify(unsigned, now=1010)["verdict"],
            "refused")
        self.assertEqual(
            ex.verify(cmd, now=2000)["verdict"], "refused")
        peer = dict(cmd, authority="peer")
        self.assertEqual(
            ex.verify(peer, now=1010)["verdict"], "refused")
        tampered = dict(cmd, action="delete-everything")
        self.assertEqual(
            ex.verify(tampered, now=1010)["verdict"],
            "refused")

    def test_wrong_fragment_refused(self):
        ex = signed_commands.FragmentExecutor(
            KEY, fragment_id="frag-2")
        self.assertEqual(
            ex.verify(self.signed(), now=1010)["verdict"],
            "refused")

    def test_no_env_key_blocks_issue_and_verify(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            out = signed_commands.issue(
                {"command_id": "c", "action": "a"})
            self.assertEqual(out["verdict"], "blocked")
            out = signed_commands.auto_pipeline(
                {"commands": [{"command_id": "c"}]})
            self.assertEqual(out["verdict"], "blocked")
            self.assertEqual(out["refused"], 1)


class SwarmTopology(unittest.TestCase):
    def test_connected_and_bridges(self):
        out = swarm_topology.analyze({
            "nodes": ["a", "b", "c"],
            "edges": [["a", "b"], ["b", "c"]]})
        self.assertEqual(out["verdict"], "connected")
        self.assertTrue(out["recompose_allowed"])
        self.assertEqual(len(out["bridges"]), 2)

    def test_partition_blocks_recompose_and_escalates(self):
        out = swarm_topology.analyze({
            "nodes": ["a", "b", "c", "d"],
            "edges": [["a", "b"], ["c", "d"]],
            "attempts": 3})
        self.assertEqual(out["verdict"], "partitioned")
        self.assertFalse(out["recompose_allowed"])
        self.assertEqual(out["partition_count"], 2)
        self.assertEqual(out["recovery_plan"]["action"],
                         "escalate-owner")

    def test_partition_reconnect_plan_and_empty(self):
        out = swarm_topology.analyze({
            "nodes": ["a", "b"], "edges": []})
        self.assertEqual(out["recovery_plan"]["action"],
                         "reconnect")
        self.assertEqual(
            swarm_topology.analyze({})["verdict"], "empty")


class WorkflowWiring(unittest.TestCase):
    def test_spore_partition_blocks_recompose(self):
        bundle = {
            "objective": "hunt fixture",
            "fragments": [{"id": "f1", "title": "one"},
                          {"id": "f2", "title": "two"}],
            "results": {"f1": {"status": "done"},
                        "f2": {"status": "done"}},
            "topology": {"nodes": ["f1", "f2"], "edges": []}}
        out = spore_swarm.run_swarm(bundle)
        self.assertEqual(out["completeness"], 1.0)
        self.assertEqual(out["verdict"], "incomplete")
        self.assertIn("partitioned", out["reason"])
        bundle["topology"]["edges"] = [["f1", "f2"]]
        out = spore_swarm.run_swarm(bundle)
        self.assertEqual(out["verdict"], "recomposed")

    def test_generic_plan_carries_coverage_and_gates(self):
        out = generic_hunt.plan({
            "scope": ["example.test"], "surfaces": ["api"],
            "own_accounts": True})
        self.assertEqual(out["verdict"], "planned")
        self.assertIn("performed",
                      out["coverage"]["states"])
        gates = " ".join(out["fragments"][0]["gates"])
        self.assertIn("signed dispatch", gates)
        self.assertIn("partitioned swarm", gates)

    def test_mcp_count_and_no_submit(self):
        self.assertEqual(len(mcp_server.TOOLS), 351)
        self.assertNotIn("submit", mcp_server.TOOLS)
        for name in ("coverage_matrix", "detection_linkage",
                     "artifact_ledger", "signed_commands",
                     "swarm_topology"):
            self.assertIn(name, mcp_server.TOOLS)


class CliSmoke(unittest.TestCase):
    def test_mains(self):
        import io
        import json as json_mod
        from contextlib import redirect_stdout
        cases = [
            (coverage_matrix, ["ledger", "-"]),
            (detection_linkage, ["link", "-"]),
            (artifact_ledger, ["ledger", "-"]),
            (signed_commands, ["verify", "-"]),
            (swarm_topology, ["analyze", "-"])]
        for module, argv in cases:
            buf = io.StringIO()
            with mock.patch("sys.stdin",
                            io.StringIO("{}")), \
                    redirect_stdout(buf):
                self.assertEqual(module.main(argv), 0)
            json_mod.loads(buf.getvalue())


if __name__ == "__main__":
    unittest.main()
