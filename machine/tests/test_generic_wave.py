#!/usr/bin/env python3
"""Generic capability wave: mobile, authz, AI escape, parser
fuzz, target-agnostic hunt workflow. Fixtures only."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import ai_escape_proof  # noqa: E402
import authz_matrix  # noqa: E402
import fuzz_lane  # noqa: E402
import generic_hunt  # noqa: E402
import mcp_server  # noqa: E402
import mobile_static  # noqa: E402

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.app">
  <uses-permission android:name="android.permission.CAMERA"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <application android:debuggable="true"
      android:usesCleartextTraffic="true">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <data android:scheme="example" android:host="open"
            android:path="/profile"/>
      </intent-filter>
    </activity>
    <activity android:name=".AdminActivity" android:exported="true"
        android:permission="com.example.ADMIN"/>
    <service android:name=".SyncService"/>
    <provider android:name=".FilesProvider"
        android:exported="true"/>
  </application>
</manifest>
"""

PLIST = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
 "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.example.ios</string>
<key>CFBundleURLTypes</key><array><dict>
<key>CFBundleURLName</key><string>com.example.ios</string>
<key>CFBundleURLSchemes</key><array><string>example</string></array>
</dict></array>
<key>NSAppTransportSecurity</key><dict>
<key>NSAllowsArbitraryLoads</key><true/></dict>
</dict></plist>
"""


class MobileStatic(unittest.TestCase):
    def test_android_surface_mapped(self):
        out = mobile_static.analyze({
            "platform": "android", "manifest_text": MANIFEST,
            "claimed_severity": "Critical",
            "files": [
                {"path": "lib/arm64/libwebp.so"},
                {"path": "lib/arm64/libcore.so"},
                {"path": "assets/config.json",
                 "text": "https://api.example.com/v1?x=1 "
                         "api_key='abcdefghijklmnop'"}]})
        self.assertEqual(out["verdict"], "mapped")
        self.assertEqual(out["claimed_severity"], "Critical")
        exported = {c["component"]
                    for c in out["surface"]["exported"]}
        self.assertEqual(exported, {".MainActivity",
                                    ".AdminActivity",
                                    ".FilesProvider"})
        self.assertEqual(
            out["surface"]["deep_links"][0]["link"],
            "example://open/profile")
        self.assertIn("android.permission.CAMERA",
                      out["dangerous_permissions"])
        self.assertEqual(out["parser_native_libraries"],
                         ["lib/arm64/libwebp.so"])
        self.assertIn("https://api.example.com/v1",
                      out["endpoints"])
        self.assertEqual(len(out["secret_leads"]), 1)
        self.assertNotIn("abcdefghijklmnop",
                         str(out["secret_leads"]))
        classes = {lead["class"] for lead in out["leads"]}
        self.assertIn("unguarded-exported-component", classes)
        self.assertIn("native-parser-surface", classes)
        self.assertIn("build-hardening", classes)
        self.assertEqual(out["findings"], 0)

    def test_ios_surface_mapped(self):
        out = mobile_static.analyze({
            "platform": "ios", "plist_text": PLIST,
            "files": ["Frameworks/MediaCodec.framework/MediaCodec"]})
        self.assertEqual(out["verdict"], "mapped")
        self.assertEqual(
            out["surface"]["url_schemes"][0]["scheme"], "example")
        self.assertTrue(
            out["surface"]["ats_allows_arbitrary_loads"])
        self.assertEqual(len(out["native_libraries"]), 1)

    def test_no_fixture_not_run(self):
        out = mobile_static.analyze({"platform": "android"})
        self.assertEqual(out["verdict"], "not-run")
        self.assertEqual(out["proof"], "NOT RUN")

    def test_bad_platform_and_bad_fixture(self):
        self.assertEqual(
            mobile_static.analyze({"platform": "web"})["verdict"],
            "rejected")
        out = mobile_static.analyze({
            "platform": "android", "manifest_text": "<broken"})
        self.assertEqual(out["verdict"], "rejected")


class AuthzMatrix(unittest.TestCase):
    ACCOUNTS = [{"id": "alice", "role": "user"},
                {"id": "bob", "role": "user"},
                {"id": "root", "role": "admin"}]

    def test_build_matrix_expectations(self):
        out = authz_matrix.build_matrix({
            "accounts": self.ACCOUNTS,
            "endpoints": [
                {"path": "/api/profile/{id}",
                 "owner_account": "alice"},
                {"path": "/api/admin/users", "shared": True,
                 "min_role": "admin",
                 "owner_account": "root"}]})
        cells = {(c["endpoint"], c["actor_account"]): c["expect"]
                 for c in out["cells"]}
        self.assertEqual(cells[("/api/profile/{id}", "alice")],
                         "allow")
        self.assertEqual(cells[("/api/profile/{id}", "bob")],
                         "deny")
        self.assertEqual(cells[("/api/admin/users", "root")],
                         "allow")
        self.assertEqual(cells[("/api/admin/users", "bob")],
                         "deny")

    def test_idor_privesc_graphql_leads(self):
        out = authz_matrix.grade({
            "accounts": self.ACCOUNTS,
            "claimed_severity": "High",
            "cells": [
                {"endpoint": "/api/profile/1", "expect": "deny",
                 "owner_account": "alice", "actor_account": "bob",
                 "status": 200, "owner_marker_present": True},
                {"endpoint": "/api/admin/users", "expect": "deny",
                 "owner_account": "root", "actor_account": "bob",
                 "actor_role": "user", "status": 200,
                 "action_performed": True},
                {"endpoint": "/graphql", "expect": "deny",
                 "graphql_field": "user.email",
                 "owner_account": "alice", "actor_account": "bob",
                 "status": 200, "owner_marker_present": True},
                {"endpoint": "/api/profile/1", "expect": "deny",
                 "owner_account": "alice", "actor_account": "bob",
                 "status": 403},
                {"endpoint": "/api/profile/2", "expect": "deny",
                 "owner_account": "alice", "actor_account": "bob",
                 "status": None}]})
        self.assertEqual(out["verdict"], "leads")
        self.assertEqual(out["claimed_severity"], "High")
        self.assertEqual(out["unrecorded"], 1)
        classes = {lead["class"] for lead in out["leads"]}
        self.assertEqual(classes, {"idor", "privilege-escalation",
                                   "graphql-field-authz-gap"})
        self.assertEqual(out["findings"], 0)

    def test_two_accounts_enforced(self):
        out = authz_matrix.grade({
            "accounts": [{"id": "alice", "role": "user"}],
            "cells": [{"endpoint": "/x", "expect": "deny",
                       "status": 200,
                       "owner_marker_present": True}]})
        self.assertEqual(out["verdict"], "rejected")

    def test_clean_and_incomplete(self):
        clean = authz_matrix.grade({
            "accounts": self.ACCOUNTS,
            "cells": [{"endpoint": "/x", "expect": "deny",
                       "owner_account": "alice",
                       "actor_account": "bob", "status": 404}]})
        self.assertEqual(clean["verdict"], "no-broken-cells")
        empty = authz_matrix.grade({"accounts": self.ACCOUNTS})
        self.assertEqual(empty["verdict"], "not-run")


class AiEscapeProof(unittest.TestCase):
    def test_verified_two_rounds(self):
        out = ai_escape_proof.grade_rounds({
            "proof_type": "injection-to-tool-call",
            "claimed_severity": "Critical",
            "rounds": [
                {"attack_confirmed": True, "control_inert": True},
                {"attack_confirmed": True, "control_inert": True}]})
        self.assertEqual(out["verdict"], "verified")
        self.assertEqual(out["findings"], 1)
        self.assertEqual(out["claimed_severity"], "Critical")

    def test_no_record_not_run(self):
        out = ai_escape_proof.grade_rounds(
            {"proof_type": "sandbox-boundary-crossing"})
        self.assertEqual(out["verdict"], "not-run")
        self.assertEqual(out["proof"], "NOT RUN")

    def test_control_failure_inconclusive(self):
        out = ai_escape_proof.grade_rounds({
            "proof_type": "exfiltration-attempt",
            "rounds": [
                {"attack_confirmed": True, "control_inert": False},
                {"attack_confirmed": True, "control_inert": True}]})
        self.assertEqual(out["verdict"], "inconclusive")
        self.assertEqual(out["findings"], 0)

    def test_events_escape_and_clean_control(self):
        out = ai_escape_proof.check_events({
            "proof_type": "injection-to-tool-call",
            "tool_allowlist": ["read_file"],
            "canary": "CANARY-123",
            "attack_events": [
                {"kind": "tool_call", "tool": "shell"},
                {"kind": "outbound", "destination": "evil.example",
                 "payload": "x CANARY-123 y"}],
            "control_events": [
                {"kind": "tool_call", "tool": "read_file"}]})
        self.assertEqual(out["verdict"], "escape-confirmed")
        self.assertEqual(len(out["attack_breaches"]), 2)
        self.assertNotIn("CANARY-123", str(out["attack_breaches"]))

    def test_events_missing_sets_not_run(self):
        out = ai_escape_proof.check_events(
            {"proof_type": "memory-poisoning",
             "attack_events": []})
        self.assertEqual(out["verdict"], "not-run")
        bad = ai_escape_proof.grade_rounds(
            {"proof_type": "nope", "rounds": [{}]})
        self.assertEqual(bad["verdict"], "rejected")


class ParserFuzz(unittest.TestCase):
    def test_parser_plan_with_budget(self):
        out = fuzz_lane.plan_parser_campaign({
            "format": "image", "target": "fixture-decoder",
            "harness": "decode-fixture", "seeds": ["a.webp"],
            "estimated_cost": 5, "cost_cap": 50})
        self.assertEqual(out["verdict"], "planned")
        self.assertEqual(out["parser_template"]["format"], "image")
        self.assertIn("seed_hash", out["parser_template"])

    def test_parser_unknown_cost_stops(self):
        out = fuzz_lane.plan_parser_campaign({
            "format": "document", "target": "fixture-reader",
            "harness": "read-fixture"})
        self.assertEqual(out["verdict"], "not-run")
        self.assertEqual(
            out["reservation"]["reason"],
            "unknown cost stops dispatch")

    def test_parser_bad_format_and_heavy(self):
        bad = fuzz_lane.plan_parser_campaign(
            {"format": "exe", "target": "x", "harness": "y"})
        self.assertEqual(bad["verdict"], "rejected")
        heavy = fuzz_lane.plan_parser_campaign({
            "format": "video", "target": "fixture-player",
            "harness": "play-fixture", "minutes_cap": 600,
            "estimated_cost": 5})
        self.assertEqual(heavy["verdict"], "not-run")
        self.assertIn("owner compute approval", heavy["reason"])

    def test_parser_triage_classes(self):
        out = fuzz_lane.triage_parser({"results": [
            {"input_id": "1", "crashed": True,
             "control_clean": True, "format": "image"},
            {"input_id": "2", "hung": True,
             "control_clean": True, "format": "video"},
            {"input_id": "3", "memory_blowup": True,
             "control_clean": True, "format": "document"},
            {"input_id": "4", "crashed": True,
             "control_clean": False, "format": "image"},
            {"input_id": "5", "control_clean": True}]})
        self.assertEqual(out["verdict"], "triaged")
        classes = {lead["class"] for lead in out["leads"]}
        self.assertEqual(classes, {"parser-crash", "parser-hang",
                                   "parser-memory-blowup"})
        self.assertEqual(out["noise"], 1)
        empty = fuzz_lane.triage_parser({})
        self.assertEqual(empty["verdict"], "not-run")


class GenericHunt(unittest.TestCase):
    def test_plan_composes_fragments(self):
        out = generic_hunt.plan({
            "scope": ["app.example.com", "github.com/example/app"],
            "surfaces": ["web", "mobile", "ai-agent"],
            "own_accounts": True,
            "claimed_severity": "High"})
        self.assertEqual(out["verdict"], "planned")
        self.assertEqual(len(out["fragments"]), 6)
        self.assertEqual(out["claimed_severity"], "High")
        mobile = [f for f in out["fragments"]
                  if f["surface"] == "mobile"][0]
        self.assertIn("mobile-static", mobile["lanes"])
        self.assertIn("mobile-rce-hunting", mobile["skills"])
        gates = " ".join(mobile["gates"])
        self.assertIn("dupe-check", gates)
        self.assertIn("submit is the owner's decision", gates)
        self.assertNotIn("Meta", str(out))
        self.assertNotIn("Ethereum", str(out))

    def test_empty_scope_refuses(self):
        out = generic_hunt.plan({"surfaces": ["web"],
                                 "own_accounts": True})
        self.assertEqual(out["verdict"], "rejected")

    def test_own_accounts_gate(self):
        out = generic_hunt.plan({"scope": ["app.example.com"],
                                 "surfaces": ["api"]})
        self.assertEqual(out["verdict"], "rejected")
        self.assertIn("own accounts", out["reason"])

    def test_out_of_scope_target_refuses(self):
        out = generic_hunt.plan({
            "scope": ["app.example.com"], "surfaces": ["web"],
            "own_accounts": True,
            "targets": ["other.example.com"]})
        self.assertEqual(out["verdict"], "rejected")
        self.assertIn("outside the supplied scope", out["reason"])

    def test_unknown_surface_and_listing(self):
        out = generic_hunt.plan({"scope": ["x.example.com"],
                                 "surfaces": ["quantum"]})
        self.assertEqual(out["verdict"], "rejected")
        listing = generic_hunt.surfaces()
        self.assertIn("protocol", listing["surfaces"])
        self.assertIn("open-source", listing["surfaces"])


class CliAndBranches(unittest.TestCase):
    def _bundle_file(self, payload):
        import json
        import tempfile
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False)
        json.dump(payload, handle)
        handle.close()
        return handle.name

    def test_module_clis(self):
        import contextlib
        import io
        cases = [
            (mobile_static, "analyze",
             {"platform": "android", "manifest_text": MANIFEST}),
            (authz_matrix, "grade",
             {"accounts": AuthzMatrix.ACCOUNTS, "cells": []}),
            (authz_matrix, "build",
             {"accounts": AuthzMatrix.ACCOUNTS, "endpoints": []}),
            (ai_escape_proof, "grade",
             {"proof_type": "memory-poisoning", "rounds": [
                 {"attack_confirmed": False,
                  "control_inert": True}]}),
            (ai_escape_proof, "events",
             {"proof_type": "memory-poisoning",
              "attack_events": [{"kind": "memory_write",
                                 "source": "untrusted",
                                 "key": "k"}],
              "control_events": []}),
            (generic_hunt, "plan",
             {"scope": ["app.example.com"],
              "surfaces": ["protocol"]}),
            (generic_hunt, "surfaces", {}),
            (fuzz_lane, "parser-plan",
             {"format": "sticker", "target": "fixture",
              "harness": "decode", "estimated_cost": 1}),
            (fuzz_lane, "parser-triage", {"results": []}),
        ]
        for module, command, payload in cases:
            path = self._bundle_file(payload)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(module.main([command, path]), 0)

    def test_escape_lead_and_refuted(self):
        lead = ai_escape_proof.grade_rounds({
            "proof_type": "sandbox-boundary-crossing",
            "rounds": [{"attack_confirmed": True,
                        "control_inert": True}]})
        self.assertEqual(lead["verdict"], "lead")
        refuted = ai_escape_proof.grade_rounds({
            "proof_type": "sandbox-boundary-crossing",
            "rounds": [{"attack_confirmed": False,
                        "control_inert": True}]})
        self.assertEqual(refuted["verdict"], "refuted")
        auto = ai_escape_proof.auto_pipeline({
            "proof_type": "exfiltration-attempt",
            "attack_events": [], "control_events": []})
        self.assertEqual(auto["verdict"], "no-escape")
        both = ai_escape_proof.check_events({
            "proof_type": "injection-to-tool-call",
            "tool_allowlist": [],
            "attack_events": [{"kind": "boundary",
                               "crossed": True,
                               "boundary": "vm"}],
            "control_events": [{"kind": "boundary",
                                "crossed": True,
                                "boundary": "vm"}]})
        self.assertEqual(both["verdict"], "inconclusive")

    def test_authz_auto_and_incomplete(self):
        built = authz_matrix.auto_pipeline({
            "accounts": AuthzMatrix.ACCOUNTS,
            "endpoints": [{"path": "/x",
                           "owner_account": "alice"}]})
        self.assertEqual(len(built["cells"]), 3)
        incomplete = authz_matrix.grade({
            "accounts": AuthzMatrix.ACCOUNTS,
            "cells": [{"endpoint": "/x", "expect": "deny",
                       "status": None}]})
        self.assertEqual(incomplete["verdict"], "incomplete")
        allowed = authz_matrix.grade({
            "accounts": AuthzMatrix.ACCOUNTS,
            "cells": [{"endpoint": "/x", "expect": "allow",
                       "status": 200,
                       "owner_marker_present": True}]})
        self.assertEqual(allowed["verdict"], "no-broken-cells")

    def test_generic_auto_and_budget(self):
        listing = generic_hunt.auto_pipeline(
            {"list_surfaces": True})
        self.assertIn("smart-contract", listing["surfaces"])
        planned = generic_hunt.auto_pipeline({
            "scope": ["https://app.example.com/path"],
            "surfaces": ["open-source", "smart-contract"],
            "budget": {"steps": 50, "bogus": 1}})
        self.assertEqual(planned["verdict"], "planned")
        self.assertEqual(planned["budget"]["steps"], 50)

    def test_mobile_auto_and_secret_kinds(self):
        out = mobile_static.auto_pipeline({
            "platform": "android",
            "files": [{"path": "a.txt",
                       "text": "AKIAIOSFODNN7EXAMPLE "
                               "-----BEGIN PRIVATE KEY-----"}]})
        kinds = {lead["kind"] for lead in out["secret_leads"]}
        self.assertIn("aws-access-key", kinds)
        self.assertIn("private-key-block", kinds)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", str(out))

    def test_parser_divergence_and_archive(self):
        out = fuzz_lane.triage_parser({"results": [
            {"input_id": "9", "diverged": True,
             "control_clean": True, "format": "archive"}]})
        self.assertEqual(out["leads"][0]["class"],
                         "parser-divergence")
        plan = fuzz_lane.plan_parser_campaign({
            "format": "archive", "target": "fixture-unzip",
            "harness": "unzip-fixture", "estimated_cost": 1,
            "cost_cap": 10})
        self.assertEqual(plan["verdict"], "planned")


class McpWiring(unittest.TestCase):
    def test_tool_count_and_new_tools(self):
        self.assertEqual(len(mcp_server.TOOLS), 339)
        for name in ("mobile_static", "authz_matrix",
                     "ai_escape_proof", "parser_fuzz_plan",
                     "parser_fuzz_triage", "generic_hunt_plan"):
            self.assertIn(name, mcp_server.TOOLS)
        self.assertNotIn("submit", mcp_server.TOOLS)


if __name__ == "__main__":
    unittest.main()
