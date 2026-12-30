#!/usr/bin/env python3
"""Lab: browser-agent loop on recorded snapshots, offline."""
import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "machine"))
import browser_agent as ba

SPEC = {"target": "https://app.example.com/",
        "scope_text": "app.example.com\n*.example.com\n"
                      "!admin.example.com",
        "accounts": [{"role": "user", "own_test_account": True,
                      "username_env": "TEST_USER",
                      "password_env": "TEST_PASS"}]}


def main():
    home = {"url": "https://app.example.com/home",
            "title": "Home", "text": "welcome back",
            "elements": [
                {"kind": "link", "label": "Profile settings",
                 "href": "/profile"},
                {"kind": "link", "label": "Admin",
                 "href": "https://admin.example.com/"},
                {"kind": "button", "label": "Delete account"}],
            "har_entries": [{"request": {
                "method": "GET",
                "url": "https://app.example.com/api/me",
                "headers": [{"name": "Cookie",
                             "value": "session=secret"}]},
                "response": {"status": 200}}]}
    profile = {"url": "https://app.example.com/profile",
               "title": "Profile", "text": "edit profile",
               "elements": [
                   {"kind": "form", "label": "Upload avatar",
                    "action": "/profile/avatar"}]}
    run = ba.run_session(SPEC, [home, profile])
    scaffold = ba.playwright_scaffold(SPEC)
    empty = ba.run_session(SPEC, [])
    ok = (run["verdict"] == "explored"
          and run["steps"][0]["next"][0]["label"]
          == "Profile settings"
          and len(run["steps"][0]["screenshot_sha256"]) == 64
          and "secret" not in json.dumps(run)
          and scaffold["verdict"] == "scaffold"
          and empty["status"] == "NOT RUN")
    print(json.dumps({"lab": "browser-agent",
                      "verdict": "PASS" if ok else "FAIL",
                      "run": run["verdict"],
                      "visited": run["visited"],
                      "har_entries": run["har_entries"]},
                     indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
