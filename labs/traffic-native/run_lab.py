#!/usr/bin/env python3
"""Traffic-native lab: graph, canary rule, node pairing."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]
                       / "machine"))
import traffic_native as tn  # noqa: E402

EXCHANGES = [
    {"account": "admin1", "role": "admin", "method": "GET",
     "url": "https://app.test/admin/users/42", "status": 200,
     "request_headers": {"Cookie": "session=LABADMIN"}},
    {"account": "user1", "role": "user", "method": "GET",
     "url": "https://app.test/admin/users/99", "status": 200,
     "request_headers": {"Cookie": "session=LABUSER"}},
    {"account": "anon", "role": "anonymous", "method": "GET",
     "url": "https://app.test/api/me", "status": 401},
]
RULE = {"id": "owner-leak", "version": "1.0.0",
        "match": {"logic": "all", "conditions": [
            {"field": "status", "op": "status_class",
             "value": "2xx"},
            {"field": "body", "op": "contains",
             "value": "victim@example.test"}]}}


def main():
    graph = tn.build_graph(EXCHANGES)
    assert graph["verdict"] == "graph-ready"
    assert "LABADMIN" not in json.dumps(graph)
    assert graph["matrix"]["candidates"]
    canary = tn.canary_verify(
        RULE, {"status": 403, "body": "denied"},
        {"status": 200, "body": "victim@example.test"})
    assert canary["verdict"] == "confirmed", canary
    node = tn.node_identity("33" * 32)
    controller = tn.node_identity("44" * 32)
    req = tn.pairing_request(node, ["health"],
                             vantage="lab")
    paired = tn.verify_pairing(req, node["fingerprint"])
    assert paired["verdict"] == "paired", paired
    task = tn.sign_task(controller, node["node_id"],
                        "health", {})
    done = tn.execute_task(task, controller["public_key"],
                           set())
    assert done["verdict"] == "executed", done
    signed = tn.sign_result(node, done)
    assert tn.verify_result(node["public_key"],
                            signed)["verdict"] == "verified"
    print(json.dumps({
        "graph": graph["verdict"],
        "matrix": graph["matrix"]["denominator"],
        "candidates": len(graph["matrix"]["candidates"]),
        "canary": canary["verdict"],
        "pairing": paired["verdict"],
        "task": done["verdict"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
