#!/usr/bin/env python3
"""vulnexgg MCP server over stdio. Stdlib only, no submit tool.

Tools wrap machine/auto_machine.py; gates are enforced server-side
(scope fail-closed, validation gate, peer review, dupe check).
Run: python3 machine/mcp_server.py
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import artex_delta as delta  # noqa: E402
import auto_machine as am  # noqa: E402
import autonomous as auto  # noqa: E402

TOOLS = {
    "scope_check": (lambda a: am.scope_check(a["target"], a["scope_file"]),
                    ["target", "scope_file"]),
    "hunt_init": (lambda a: am.hunt_init(a["state"], a["target"],
                                         a["scope_file"], **{
                                             k: a[k] for k in
                                             ("platform", "fee_status",
                                              "fee_decision") if k in a}),
                  ["state", "target", "scope_file"]),
    "hunt_status": (lambda a: am.hunt_status(a["state"]), ["state"]),
    "hunt_advance": (lambda a: am.hunt_advance(
        a["state"], a.get("artifact"), a.get("note"),
        a.get("override_reason")), ["state"]),
    "hypothesis_rank": (lambda a: am.hypothesis_rank(a["surface"],
                                                     a.get("top", 10)),
                        ["surface"]),
    "dupe_predict": (lambda a: am.dupe_predict(a["query"], a.get("top", 5)),
                     ["query"]),
    "validation_gate": (lambda a: am.validation_gate(a["findings"],
                                                     a["scope_file"]),
                        ["findings", "scope_file"]),
    "peer_review": (lambda a: am.peer_review(a["findings"], a["scope_file"]),
                    ["findings", "scope_file"]),
    "probe": (lambda a: am.probe(a.get("method", "GET"), a["url"],
                                 a["scope_file"],
                                 a.get("allow_mutating", False)),
              ["url", "scope_file"]),
    "dispatch_hypotheses": (lambda a: am.dispatch_hypotheses(
        a["hypotheses"], a["workdir"], a.get("lab", False)),
        ["hypotheses", "workdir"]),
    "auto_validate": (lambda a: am.auto_validate(a["findings"],
                                                 a["scope_file"],
                                                 a["workdir"]),
                      ["findings", "scope_file", "workdir"]),
    "auto_provision": (lambda a: am.auto_provision(a.get("config_file"),
                                                   a["scope_file"],
                                                   a["target"]),
                       ["scope_file", "target"]),
    "report_draft": (lambda a: am.report_draft(a["findings"], a["workdir"]),
                     ["findings", "workdir"]),
    "self_learn_review": (lambda a: am.self_learn_review(), []),
    "auto_pentest": (lambda a: _auto_pentest(a), ["action", "state"]),
    "ingest_scan": (lambda a: delta.ingest_scan(a["tool"], a["text"]),
                    ["tool", "text"]),
    "repeater": (lambda a: delta.repeater(a["exchange"], a["scope_file"],
                                          a.get("identity_headers"),
                                          a.get("mutations")),
                 ["exchange", "scope_file"]),
    "auth_matrix": (lambda a: delta.auth_matrix(a["exchanges"]), ["exchanges"]),
    "finding_triage": (lambda a: delta.finding_triage(a["findings"],
                                                       a.get("rejected")),
                       ["findings"]),
    "coverage_frontier": (lambda a: delta.coverage_frontier(a["assets"],
                                                            a["tested"]),
                          ["assets", "tested"]),
}


def _auto_pentest(a):
    action = a["action"]
    if action == "init":
        return auto.init(a["state"], a["target"], a["scope_file"],
                         a.get("surface"), a.get("goal"),
                         a.get("workdir"))
    if action == "run":
        return auto.run(a["state"], a.get("approve_mutating", False))
    if action == "status":
        return auto.status(a["state"])
    if action == "report":
        return auto.report(a["state"], a.get("lang", "en"))
    return {"ok": False, "reason": f"unknown action {action}"}


def tool_list():
    return [{"name": name, "description": f"vulnexgg {name}",
             "inputSchema": {"type": "object",
                             "properties": {r: {"type": "string"}
                                            for r in required},
                             "required": required}}
            for name, (_, required) in TOOLS.items()]


def handle(msg):
    method, mid = msg.get("method"), msg.get("id")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "vulnexgg", "version": "1.0.0"}}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid,
                "result": {"tools": tool_list()}}
    if method == "tools/call":
        params = msg.get("params") or {}
        name, args = params.get("name"), params.get("arguments") or {}
        if name not in TOOLS:
            return {"jsonrpc": "2.0", "id": mid, "error": {
                "code": -32602, "message": f"unknown tool {name}"}}
        try:
            result = TOOLS[name][0](args)
            return {"jsonrpc": "2.0", "id": mid, "result": {
                "content": [{"type": "text",
                             "text": json.dumps(result, default=str)}],
                "isError": False}}
        except Exception as exc:  # gate errors surface, never crash
            return {"jsonrpc": "2.0", "id": mid, "result": {
                "content": [{"type": "text", "text": f"error: {exc}"}],
                "isError": True}}
    if mid is None:
        return None
    return {"jsonrpc": "2.0", "id": mid, "error": {
        "code": -32601, "message": f"unknown method {method}"}}


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        reply = handle(msg)
        if reply is not None:
            sys.stdout.write(json.dumps(reply) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
