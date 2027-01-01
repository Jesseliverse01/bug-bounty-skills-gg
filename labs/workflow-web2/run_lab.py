#!/usr/bin/env python3
"""Lab: workflow and Web2 gap fixtures, no target dialed."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))
import workflow_web2 as ww  # noqa: E402


def main():
    bundle = {
        "scope_hosts": ["api.example.com"],
        "workers": [{"id": "w1", "lanes": ["authz"], "capacity": 1}],
        "intents": [{"id": "bola", "host": "api.example.com",
                     "lane": "authz", "severity": "High"}],
        "accounts": {"owner": "OWNER_TOKEN",
                     "other": "OTHER_TOKEN"},
        "routes": [{"method": "GET", "path": "/users/{id}",
                    "observed": {"other": "allow"}}],
        "operations": [{"id": "login", "produces": ["token"]},
                       {"id": "read", "consumes": ["token"]}],
        "files": {"app.py": "q = request.args['q']\n"
                            "os.system(q)\n"},
    }
    out = ww.auto_pipeline(bundle)
    assert out["workflow"]["assignments"]
    assert out["authz"]["violations"]
    assert out["chain"]["verdict"] == "chained"
    assert out["taint"]["leads"][0]["bug_home"] == "rce"
    assert out["findings"] == 0
    print("workflow-web2 lab PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
