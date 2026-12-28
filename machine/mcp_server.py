#!/usr/bin/env python3
"""vulnexgg MCP server over stdio. Stdlib only, no submit tool.

Tools wrap machine/auto_machine.py; gates are enforced server-side
(scope fail-closed, validation gate, peer review, dupe check).
Run: python3 machine/mcp_server.py
"""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import approval_replay  # noqa: E402
import artex_delta as delta  # noqa: E402
import attack_path  # noqa: E402
import auto_machine as am  # noqa: E402
import autonomous as auto  # noqa: E402
import budget_governor  # noqa: E402
import checkpoint as checkpoint_mod  # noqa: E402
import episodic_memory  # noqa: E402
import fp_taxonomy  # noqa: E402
import fuzz_pipeline  # noqa: E402
import har_client  # noqa: E402
import multi_model_review  # noqa: E402
import opplan  # noqa: E402
import outcome_ledger  # noqa: E402
import privacy_gateway as privacy  # noqa: E402
import program_trust  # noqa: E402
import proof_capsule as capsule  # noqa: E402
import sandbox_postexploit as sandbox_lane  # noqa: E402
import self_fingerprint as fingerprint  # noqa: E402
import submission_tracker  # noqa: E402
import whitebox_run as whitebox  # noqa: E402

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
    "oracle_verify": (lambda a: capsule.oracle_verify(
        a["recipe"], a["scope_file"],
        a.get("approve_mutating", False)),
        ["recipe", "scope_file"]),
    "proof_capsule": (lambda a: capsule.replay_capsule(
        a["capsule"], a["scope_file"],
        a.get("approve_mutating", False)),
        ["capsule", "scope_file"]),
    "opplan": (lambda a: opplan.build_opplan(
        a["target"], a["scope_file"], a.get("goal", "")),
        ["target", "scope_file"]),
    "changed_verdicts": (lambda a: opplan.changed_verdicts(
        a["before"], a["after"]), ["before", "after"]),
    "self_fingerprint": (lambda a: fingerprint.check_headers(
        a["headers"], a.get("attribution", "")), ["headers"]),
    "blackboard": (lambda a: auto.blackboard(
        auto.load_state(a["state"])), ["state"]),
    "whitebox_coverage": (lambda a: whitebox.coverage_decisions(
        whitebox.load_run(a["run"])), ["run"]),
    "whitebox_status": (lambda a: whitebox.status(
        whitebox.load_run(a["run"])), ["run"]),
    "privacy_tokenize": (lambda a: privacy.tokenize_text(a["text"]),
                         ["text"]),
    "attack_path_label": (lambda a: attack_path.label_path(a["steps"]),
                          ["steps"]),
    "roe_verify": (lambda a: opplan.verify_roe(a["plan"]), ["plan"]),
    "sandbox_scan": (lambda a: sandbox_lane.scan_tree(a["root"]),
                     ["root"]),
    "outcome_record": (lambda a: outcome_ledger.record(
        a["ledger"], a["outcome"]), ["ledger", "outcome"]),
    "outcome_weights": (lambda a: outcome_ledger.summary(
        outcome_ledger.load(a["ledger"])), ["ledger"]),
    "program_trust_score": (lambda a: program_trust.score_program(
        a["signals"]), ["signals"]),
    "budget_check": (lambda a: budget_governor.check(
        a.get("budget"), a.get("usage")), []),
    "checkpoint_verify": (lambda a: checkpoint_mod.verify(
        a["checkpoint"]), ["checkpoint"]),
    "checkpoint_resume_plan": (lambda a: {
        k: v for k, v in checkpoint_mod.resume_plan(
            a["checkpoint"], a.get("base_dir", ".")).items()
        if k != "state"}, ["checkpoint"]),
    "multi_model_review": (lambda a: multi_model_review.compare(
        a["verdicts"]), ["verdicts"]),
    "fp_classify": (lambda a: fp_taxonomy.classify(a["finding"]),
                    ["finding"]),
    "fp_rules": (lambda a: fp_taxonomy.propose_rules(
        a["entries"], a.get("threshold", 3)), ["entries"]),
    "submission_due": (lambda a: submission_tracker.due(
        submission_tracker.load(a["tracker"]), a.get("today")),
        ["tracker"]),
    "fuzz_triage": (lambda a: fuzz_pipeline.triage(
        a["log_text"], a.get("reachable", "unknown")), ["log_text"]),
    "fuzz_dedupe": (lambda a: fuzz_pipeline.dedupe(a["log_texts"]),
                    ["log_texts"]),
    "fuzz_status": (lambda a: fuzz_pipeline.status(a["state"]),
                    ["state"]),
    "har_plan": (lambda a: har_client.plan(a["har"]), ["har"]),
    "episodic_recall": (lambda a: episodic_memory.recall(
        a["path"], a.get("target"), a.get("ledger")), ["path"]),
    "approval_check": (lambda a: approval_replay.check(
        a["path"], a["id"], a["payload"]), ["path", "id", "payload"]),
    "task_replay": (lambda a: approval_replay.replay(a["path"]),
                    ["path"]),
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


def enforce_roe(args):
    """Hook on every tool call (s-b-repo/openhack pattern).

    When VULNEXGG_ROE_FILE points at a signed OPPLAN, every call
    re-verifies the hash-lock first; a RoE edited after approval
    blocks the call. A plan passed inline as _roe_plan is checked
    the same way. No signed plan configured means legacy behavior,
    gates in the tools themselves still apply.
    """
    plan = (args or {}).get("_roe_plan")
    roe_file = os.environ.get("VULNEXGG_ROE_FILE")
    if plan is None and roe_file:
        try:
            plan = json.loads(Path(roe_file).read_text())
        except (OSError, json.JSONDecodeError) as exc:
            return {"ok": False,
                    "reason": f"signed RoE unreadable: {exc}"}
    if plan is None:
        return {"ok": True, "roe": "not configured"}
    return opplan.verify_roe(plan)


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
        gate = enforce_roe(args)
        if not gate["ok"]:
            return {"jsonrpc": "2.0", "id": mid, "result": {
                "content": [{"type": "text",
                             "text": json.dumps(gate)}],
                "isError": True}}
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
