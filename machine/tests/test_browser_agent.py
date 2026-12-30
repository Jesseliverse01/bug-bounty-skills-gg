import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import browser_agent as ba

SPEC = {"target": "https://app.example.com/",
        "scope_text": "app.example.com\n*.example.com\n"
                      "!admin.example.com",
        "accounts": [{"role": "user", "own_test_account": True,
                      "username_env": "TEST_USER",
                      "password_env": "TEST_PASS"}]}


class BrowserAgentTest(unittest.TestCase):
    def test_plan_valid_own_test_account(self):
        r = ba.session_plan(SPEC)
        assert r["validation"]["verdict"] == "valid"
        assert r["stop_on"] == ["captcha", "phone", "kyc",
                                "payment"]

    def test_plan_rejects_other_account_and_secret_value(self):
        bad = dict(SPEC, accounts=[{"role": "victim",
                                    "own_test_account": False,
                                    "password_env": "hunter2"}])
        r = ba.session_plan(bad)
        assert r["validation"]["verdict"] == "rejected"
        assert len(r["validation"]["problems"]) >= 2

    def test_plan_rejects_empty_scope_and_out_of_scope(self):
        assert ba.session_plan(
            {"target": "https://x.test/"})["validation"][
            "verdict"] == "rejected"
        bad = dict(SPEC, target="https://evil.test/")
        assert ba.session_plan(bad)["validation"][
            "verdict"] == "rejected"

    SNAP = {"url": "https://app.example.com/home",
            "title": "Home", "text": "welcome",
            "elements": [
                {"kind": "link", "label": "Profile settings",
                 "href": "/profile"},
                {"kind": "link", "label": "Admin panel",
                 "href": "https://admin.example.com/"},
                {"kind": "link", "label": "External",
                 "href": "https://evil.test/"},
                {"kind": "button", "label": "Delete account"},
                {"kind": "link", "label": "Home",
                 "href": "/home"}]}

    def test_actions_scope_destructive_visited(self):
        r = ba.next_actions(self.SNAP, SPEC["scope_text"],
                            visited=["https://app.example.com/home"])
        labels = [a["label"] for a in r["actions"]]
        assert labels == ["Profile settings"]
        reasons = " ".join(s["reason"] for s in r["skipped"])
        assert "out of scope" in reasons
        assert "destructive" in reasons
        assert "already visited" in reasons

    def test_blocker_stops_for_owner(self):
        snap = dict(self.SNAP, text="Please solve the captcha")
        r = ba.next_actions(snap, SPEC["scope_text"])
        assert r["verdict"] == "stop-owner"
        assert r["actions"] == []

    def test_run_not_run_without_snapshots(self):
        r = ba.run_session(SPEC, [])
        assert r["status"] == "NOT RUN"

    def test_run_records_hashes_and_redacts_har(self):
        snap = dict(self.SNAP, har_entries=[{"request": {
            "method": "GET", "url": "https://app.example.com/api",
            "headers": [{"name": "Authorization",
                         "value": "Bearer secret"},
                        {"name": "Accept", "value": "json"}]},
            "response": {"status": 200}}])
        r = ba.run_session(SPEC, [snap])
        assert r["verdict"] == "explored"
        assert len(r["steps"][0]["screenshot_sha256"]) == 64
        assert r["har_entries"] == 1
        assert "secret" not in str(r)

    def test_run_aborts_out_of_scope_snapshot(self):
        snap = {"url": "https://evil.test/", "elements": []}
        r = ba.run_session(SPEC, [snap])
        assert r["verdict"] == "aborted-out-of-scope"

    def test_scaffold_scope_guard_and_not_run(self):
        r = ba.playwright_scaffold(SPEC)
        assert r["verdict"] == "scaffold"
        assert "route.abort()" in r["source"]
        assert "record_har_path" in r["source"]
        assert "NOT RUN" in r["status"]
        assert "hunter2" not in r["source"]

    def test_auto_pipeline(self):
        r = ba.auto_pipeline({"spec": SPEC,
                              "snapshots": [self.SNAP]})
        assert r["plan"]["validation"]["verdict"] == "valid"
        assert r["run"]["verdict"] == "explored"
        assert "source" not in r["scaffold"]


if __name__ == "__main__":
    unittest.main()
