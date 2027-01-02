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
import ad_protocol_audit  # noqa: E402
import agent_guard  # noqa: E402
import agent_quality  # noqa: E402
import ai_escape_proof  # noqa: E402
import approval_replay  # noqa: E402
import artex073  # noqa: E402
import artex_bridge  # noqa: E402
import artex_delta as delta  # noqa: E402
import artifact_ledger  # noqa: E402
import attack_path  # noqa: E402
import auditor_trio  # noqa: E402
import auth_hardening  # noqa: E402
import authz_matrix  # noqa: E402
import auto_machine as am  # noqa: E402
import autonomous as auto  # noqa: E402
import autonomous_graph  # noqa: E402
import benchmark_lab  # noqa: E402
import broken_link
import browser_agent  # noqa: E402
import budget_governor  # noqa: E402
import bug_map  # noqa: E402
import bundle_runner  # noqa: E402
import chain_aggregation  # noqa: E402
import checkpoint as checkpoint_mod  # noqa: E402
import coverage_matrix  # noqa: E402
import cross_protocol  # noqa: E402
import crypto_proof  # noqa: E402
import cve_intel  # noqa: E402
import decompiler_lane  # noqa: E402
import defender_shield  # noqa: E402
import detection_linkage  # noqa: E402
import device_control  # noqa: E402
import device_health  # noqa: E402
import dns_health  # noqa: E402
import drain_web3  # noqa: E402
import egress_guard  # noqa: E402
import episodic_memory  # noqa: E402
import ethereum_hunt  # noqa: E402
import evidence_verifier  # noqa: E402
import evm_quantum  # noqa: E402
import forge_runner  # noqa: E402
import fp_taxonomy  # noqa: E402
import fuzz_lane  # noqa: E402
import fuzz_pipeline  # noqa: E402
import generic_hunt  # noqa: E402
import github_dupe_corpus  # noqa: E402
import har_client  # noqa: E402
import honesty_gate  # noqa: E402
import humanize_learn  # noqa: E402
import hunt as hunt_mod  # noqa: E402
import hunt_value  # noqa: E402
import hybrid_worker  # noqa: E402
import idor as idor_mod  # noqa: E402
import judge_rubric  # noqa: E402
import l1_node_audit  # noqa: E402
import loop_readiness  # noqa: E402
import metalearner  # noqa: E402
import mobile_static  # noqa: E402
import multi_model_review  # noqa: E402
import opplan  # noqa: E402
import oracle_sim  # noqa: E402
import orchestrator  # noqa: E402
import outcome_ledger  # noqa: E402
import platform_dedup  # noqa: E402
import priority_updates  # noqa: E402
import privacy_gateway as privacy  # noqa: E402
import privy_wallet
import program_trust  # noqa: E402
import proof_capsule as capsule  # noqa: E402
import proof_harness  # noqa: E402
import provider_router  # noqa: E402
import quality_learn  # noqa: E402
import quantum_audit  # noqa: E402
import quantum_proof  # noqa: E402
import quantum_recall  # noqa: E402
import quantum_system  # noqa: E402
import race as race_mod  # noqa: E402
import receipts  # noqa: E402
import recon_delta  # noqa: E402
import recorded_seams  # noqa: E402
import repro_gate  # noqa: E402
import sandbox_postexploit as sandbox_lane  # noqa: E402
import sc_ci  # noqa: E402
import sc_decision_tree  # noqa: E402
import sc_profiler  # noqa: E402
import self_fingerprint as fingerprint  # noqa: E402
import signed_commands  # noqa: E402
import skill_governance  # noqa: E402
import spend_ledger  # noqa: E402
import spore_swarm  # noqa: E402
import stitch  # noqa: E402
import submission_tracker  # noqa: E402
import swarm_scheduler  # noqa: E402
import swarm_topology  # noqa: E402
import tool_execution  # noqa: E402
import tool_governance  # noqa: E402
import traffic_native  # noqa: E402
import web2_checks  # noqa: E402
import web_critical  # noqa: E402
import whitebox_run as whitebox  # noqa: E402
import workflow_web2  # noqa: E402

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
    "artex_status": (lambda a: artex_bridge.health(), []),
    "artex_companies": (lambda a: artex_bridge.companies(), []),
    "artex_tasks": (lambda a: artex_bridge.tasks(), []),
    "artex_task": (lambda a: artex_bridge.task(a["task_id"]), ["task_id"]),
    "artex_create_task": (lambda a: artex_bridge.create_task(
        a["description"], a["goal"], a.get("company_ids"), a.get("turbo", False),
        a.get("task_mode", "goal"), a.get("coverage_profile")),
        ["description", "goal"]),
    "artex_findings": (lambda a: artex_bridge.findings(a.get("task_id")),
                       []),
    "artex_finding": (lambda a: artex_bridge.finding(
        a["finding_id"], a.get("context_task")), ["finding_id"]),
    "artex_poc_bundle": (lambda a: artex_bridge.poc_bundle(
        a["finding_id"], a.get("format", "json"), a.get("context_task")),
        ["finding_id"]),
    "artex_coverage": (lambda a: artex_bridge.coverage(a["task_id"]),
                       ["task_id"]),
    "artex_frontier": (lambda a: artex_bridge.frontier(
        a["task_id"], a.get("limit", 50)), ["task_id"]),
    "artex_egress": (lambda a: artex_bridge.egress(a["task_id"]), ["task_id"]),
    "artex_report": (lambda a: artex_bridge.report(a["task_id"]),
                     ["task_id"]),
    "artex_retests": (lambda a: artex_bridge.retests(a["finding_id"]),
                      ["finding_id"]),
    "artex_active_retests": (lambda a: artex_bridge.active_retests(), []),
    "artex_retest": (lambda a: artex_bridge.start_retest(
        a["finding_id"], a.get("note", "")), ["finding_id"]),
    "artex_set_status": (lambda a: artex_bridge.set_status(
        a["finding_id"], a["status"]), ["finding_id", "status"]),
    "artex_import_findings": (lambda a: artex_bridge.import_findings(
        a["task_id"], a.get("out", "")), ["task_id"]),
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
    "honesty_check": (lambda a: honesty_gate.check(a["state"]),
                      ["state"]),
    "platform_dedup_check": (
        lambda a: platform_dedup.check_candidate(
            a["candidate"], a["records"]), ["candidate", "records"]),
    "platform_dedup_search": (
        lambda a: platform_dedup.search(
            a["platform"], a.get("query", ""), a.get("program", "")),
        ["platform"]),
    "dns_health": (lambda a: dns_health.check_dns_health(),
                   []),
    "auth_session_health": (
        lambda a: auth_hardening.check_session_health(
            a["state"], a.get("probe_url"), a.get("domain")),
        ["state"]),
    "idor_judge": (lambda a: dict(zip(
        ("candidate", "reason", "similarities"),
        idor_mod.judge(a["attacker"], a["victim"], a["no_auth"],
                       a.get("threshold", 0.9),
                       a.get("min_body", 20),
                       a.get("method", "GET")), strict=True)),
        ["attacker", "victim", "no_auth"]),
    "race_rate_limit": (lambda a: race_mod.rate_limit_verdict(
        a["results"]), ["results"]),
    "skill_route": (lambda a: stitch.route_skills(
        a["phase"], a.get("surface", ""), a.get("limit", 15)),
        ["phase"]),
    "preset_validate": (lambda a: stitch.validate_preset_refs(), []),
    "skill_quality": (lambda a: stitch.quality_summary(), []),
    "lane_registry": (lambda a: stitch.LANE_REGISTRY, []),
    "heartbeat_status": (lambda a: stitch.heartbeat_status(
        a["state"]), ["state"]),
    "hunt_plan": (lambda a: _hunt_plan(a), ["state", "lanes"]),
    "hunt_dedup_record": (lambda a: _hunt_dedup(a), ["state"]),
    "repeat_plan_check": (lambda a: stitch.repeat_plan_check(
        a["episodes"], a["planned_lanes"], a.get("depth", 1)),
        ["episodes", "planned_lanes"]),
    "hunt_record": (lambda a: _hunt_record(a),
                    ["state", "episodic", "ledger", "verdict",
                     "bug_class"]),
    "quantum_detect": (lambda a: quantum_audit.detect_surface(
        a.get("text", "")), []),
    "quantum_check": (lambda a: quantum_audit.audit(a["spec"]),
                      ["spec"]),
    "quantum_mutate": (lambda a: quantum_audit.mutation_sweep(
        a.get("parameter_set", "ML-DSA-44")), []),
    "quantum_wycheproof": (
        lambda a: quantum_audit.wycheproof_gate(a["document"]),
        ["document"]),
    "quantum_tvla": (lambda a: quantum_audit.tvla(
        a["a"], a["b"], a.get("threshold", 4.5)), ["a", "b"]),
    "quantum_cbom": (lambda a: quantum_audit.cbom_readiness(
        a["inventory"]), ["inventory"]),
    "evm_quantum_check": (lambda a: evm_quantum.audit(
        a["spec"]), ["spec"]),
    "quantum_exposure": (lambda a:
        quantum_audit.classical_exposure(a.get("text", "")), []),
    "quantum_hndl": (lambda a: quantum_audit.hndl_score(
        a.get("lifetime", 10), a.get("migration", 5),
        a.get("threat", 12)), []),
    "quantum_ct_lint": (lambda a:
        quantum_audit.ct_source_lint(a.get("text", "")), []),
    "quantum_rng": (lambda a: quantum_audit.rng_check(
        a.get("config") or {}), []),
    "quantum_acvp": (lambda a: quantum_audit.acvp_gate(
        a["document"]), ["document"]),
    "quantum_tls_probes": (lambda a:
        quantum_audit.tls_ssh_probe_plan(a.get("host", "target")),
        []),
    "quantum_recall_audit": (lambda a: quantum_recall.run_audit(
        a["target"], chain=a.get("chain"),
        episodic_path=a.get("episodic"),
        hunt_id=a.get("hunt_id", ""),
        explorer_api=a.get("explorer_api"),
        spec_overrides=a.get("spec_overrides"),
        record=a.get("record", True)), ["target"]),
    "quantum_system_run": (lambda a: quantum_system.run_system(
        a["target"], chain=a.get("chain"),
        episodic_path=a.get("episodic"),
        state_path=a.get("state"),
        hunt_id=a.get("hunt_id", ""),
        explorer_api=a.get("explorer_api"),
        budget=a.get("budget"),
        trust_signals=a.get("trust_signals"),
        depth=a.get("depth", 2),
        proof_dir=a.get("proof_dir"),
        fork_url=a.get("fork_url")), ["target"]),
    "quantum_system_status": (lambda a: quantum_system.status(
        a["state"]), ["state"]),
    "quantum_proof_run": (lambda a: quantum_proof.run_proof(
        a.get("spec") or {}, out_dir=a.get("out_dir"),
        fork_url=a.get("fork_url"), target=a.get("target")),
        []),
    "quantum_proof_vectors": (lambda a:
        quantum_proof.run_vector_file(
            a["path"], pinned_sha256=a.get("pinned_sha256"),
            verifier_cmd=a.get("verifier_cmd")), ["path"]),
    "cve_intel_lookup": (lambda a: cve_intel.lookup(
        a["cve_id"], fetch=a.get("fetch", False)), ["cve_id"]),
    "cve_intel_audit": (lambda a: cve_intel.audit_inventory(
        a["inventory"], fetch=a.get("fetch", False)),
        ["inventory"]),
    "cve_intel_eol": (lambda a: (
        cve_intel.eol_status(
            a["product"], a["version"],
            cve_intel.fetch_eol(a["product"])["cycles"])
        if a.get("fetch") else
        {"product": a["product"], "status": "not_run",
         "reason": "offline; pass fetch=true for the keyless "
                   "endoflife.date API"}),
        ["product", "version"]),
    "cve_intel_refresh": (lambda a: cve_intel.refresh_feeds(
        a.get("watch"), interval_hours=a.get("interval_hours", 6)),
        []),
    "cve_intel_auto": (lambda a: cve_intel.auto_pipeline(
        a["inventory"], fetch=a.get("fetch", False)),
        ["inventory"]),
    "defender_traffic": (lambda a: defender_shield.check_traffic(
        a["exchange"]), ["exchange"]),
    "defender_decoys": (lambda a: defender_shield.scan_decoys(
        a["text"]), ["text"]),
    "defender_rules": (lambda a: defender_shield.detection_rules(
        a["finding"]), ["finding"]),
    "defender_auto": (lambda a: defender_shield.auto_pipeline(
        a.get("bundle")), []),
    "sc_tree_scan": (lambda a: sc_decision_tree.scan_source(
        a["path"]), ["path"]),
    "sc_tree_auto": (lambda a: sc_decision_tree.auto_pipeline(
        a["path"]), ["path"]),
    "sc_tree_apply": (lambda a: sc_decision_tree.apply_results(
        a["checklist"], a.get("results")), ["checklist"]),
    "repro_evaluate": (lambda a: repro_gate.evaluate(a["finding"]),
                       ["finding"]),
    "repro_dual_run": (lambda a: repro_gate.dual_run(a["record"]),
                       ["record"]),
    "source_fingerprint": (
        lambda a: repro_gate.source_fingerprint(a["path"]),
        ["path"]),
    "resume_verdict": (lambda a: repro_gate.resume_verdict(
        a["record"], a["path"]), ["record", "path"]),
    "web_critical_scan": (lambda a: web_critical.scan_source(
        a["path"], a.get("lanes")), ["path"]),
    "web_critical_audit": (lambda a: web_critical.audit_spec(
        a.get("spec") or {}), []),
    "web_critical_auto": (lambda a: web_critical.auto_pipeline(
        a.get("path"), spec=a.get("spec"),
        lanes=a.get("lanes")), []),
    "swarm_auto": (lambda a: swarm_scheduler.auto_pipeline(
        a.get("findings") or [], max_lanes=a.get("max_lanes", 4)),
        []),
    "swarm_schedule": (lambda a: swarm_scheduler.schedule(
        a.get("entries") or []), []),
    "swarm_run": (lambda a: swarm_scheduler.run_swarm(
        a.get("findings") or [], workers=a.get("workers", 4),
        max_lanes=a.get("max_lanes", 4),
        max_rounds=a.get("max_rounds", 4)), []),
    "benchmark_run": (lambda a: benchmark_lab.run_benchmark(
        a.get("cases") or []), []),
    "benchmark_public": (lambda a: benchmark_lab.run_public_lab(
        a["manifest"], allow_docker=bool(a.get("allow_docker"))),
        ["manifest"]),
    "egress_probe": (lambda a: egress_guard.probe_pinned(
        a["host"], a["scope_file"], port=a.get("port", 443),
        path=a.get("path", "/"),
        attribution=a.get("attribution")),
        ["host", "scope_file"]),
    "egress_jail": (lambda a: egress_guard.jail_verify(
        a["host"], a["scope_file"], port=a.get("port", 443)),
        ["host", "scope_file"]),
    "egress_check": (lambda a: egress_guard.auto_pipeline(
        a["host"], a["scope_file"], port=a.get("port", 443)),
        ["host", "scope_file"]),
    "egress_plan": (lambda a: egress_guard.dial_plan(
        a["host"], a["scope_file"], port=a.get("port", 443)),
        ["host", "scope_file"]),
    "session_graph": (lambda a: traffic_native.build_graph(
        a.get("exchanges"), a.get("har"),
        a.get("account", "anonymous"), a.get("role")), []),
    "traffic_rule_eval": (lambda a: traffic_native.evaluate_rule(
        a["rule"], a["exchange"]), ["rule", "exchange"]),
    "traffic_canary": (lambda a: traffic_native.canary_verify(
        a["rule"], a.get("baseline"), a.get("attack")), ["rule"]),
    "node_pair_verify": (lambda a: traffic_native.verify_pairing(
        a["request"], a.get("expected_fingerprint")), ["request"]),
    "traffic_auto": (lambda a: traffic_native.auto_pipeline(
        a.get("bundle")), []),
    "ad_audit": (lambda a: ad_protocol_audit.audit_spec(
        a.get("spec") or {}), []),
    "ad_scan": (lambda a: ad_protocol_audit.scan_text(
        a.get("text") or ""), []),
    "ad_auto": (lambda a: ad_protocol_audit.auto_pipeline(
        a.get("bundle")), []),
    "tool_gate_check": (lambda a: tool_governance.check_command(
        a["argv"], a.get("scope_file"), a.get("scope_text"),
        a.get("policy")), ["argv"]),
    "tool_gate_run": (lambda a: tool_governance.run_tool(
        a["argv"], a.get("scope_file"), a.get("scope_text"),
        a.get("policy"), cwd=a.get("cwd"),
        state_path=a.get("state_path")), ["argv"]),
    "output_sanitize": (lambda a: tool_governance.sanitize_output(
        a.get("text") or ""), []),
    "installer_doctor": (lambda a:
        tool_governance.installer_doctor(
            a.get("profile", "slim"), a.get("base_dir"),
            a.get("dependencies")), []),
    "installer_dry_run": (lambda a:
        tool_governance.installer_dry_run(
            a.get("profile", "slim"), a.get("base_dir"),
            a.get("dependencies")), []),
    "governance_auto": (lambda a: tool_governance.auto_pipeline(
        a.get("bundle")), []),
    "sc_profile": (lambda a: sc_profiler.profile_contract(
        a.get("source", ""), a.get("bytecode", ""),
        a.get("name", "")), []),
    "sc_rank": (lambda a: sc_profiler.rank_contracts(
        a.get("contracts") or []), []),
    "sc_profile_auto": (lambda a: sc_profiler.auto_pipeline(
        a.get("path", ""), a.get("contracts")), []),
    "sc_ci_render": (lambda a: {"workflow":
        sc_ci.render_workflow(a.get("contract_dir",
                                    "contracts"),
                              a.get("fail_on", "medium"))}, []),
    "sc_ci_check": (lambda a: sc_ci.check_workflow(
        a.get("workflow") or ""), []),
    "sc_ci_normalize": (lambda a: sc_ci.normalize_reports(
        a.get("reports") or {}, a.get("fail_on", "medium")),
        []),
    "l1_audit": (lambda a: l1_node_audit.audit_spec(
        a.get("spec") or {}), []),
    "l1_scan": (lambda a: l1_node_audit.scan_path(
        a.get("path", "")) if a.get("path") else
        l1_node_audit.scan_text(a.get("text") or "",
                                a.get("name", "")), []),
    "l1_diff": (lambda a: l1_node_audit.differential(
        a.get("upstream"), a.get("fork")), []),
    "l1_auto": (lambda a: l1_node_audit.auto_pipeline(
        a.get("bundle")), []),
    "bug_catalog": (lambda a: bug_map.catalog(a.get("era")), []),
    "bug_map_surface": (lambda a: bug_map.map_surface(
        a.get("surface", "")), []),
    "pre_hunt_check": (lambda a: bug_map.pre_hunt_check(
        a.get("planned_areas") or [], a.get("known_records") or [],
        a.get("surface", "")), []),
    "bug_map_auto": (lambda a: bug_map.auto_pipeline(
        a.get("bundle")), []),
    "graph_hypotheses": (lambda a: auditor_trio.graph_hypotheses(
        a.get("source", "")), []),
    "poc_phase_gate": (lambda a: auditor_trio.phase_advance(
        a.get("state") or {}, a.get("to_phase", ""),
        a.get("candidate")), []),
    "dual_audit": (lambda a: auditor_trio.dual_audit(
        a.get("source", ""), a.get("candidates")), []),
    "reliability_gate": (lambda a: auditor_trio.reliability_gate(
        a.get("runs") or [], a.get("ground_truth") or []), []),
    "anti_hardcode": (lambda a: auditor_trio.anti_hardcode(
        a.get("source", ""), a.get("ground_truth_terms")), []),
    "auditor_trio_auto": (lambda a: auditor_trio.auto_pipeline(
        a.get("bundle")), []),
    "fork_proof": (lambda a: priority_updates.fork_grade(
        a.get("records")) if a.get("records") else
        priority_updates.fork_scaffold(a.get("spec")), []),
    "blind_pack_score": (lambda a: priority_updates.blind_score(
        a.get("runs"), a.get("cases")), []),
    "light_harness": (lambda a: {
        "seeds": priority_updates.parser_fuzz_seeds(
            a.get("seed_count", 16)),
        "differential": priority_updates.upstream_differential(
            a.get("fork_manifest"), a.get("upstream_manifest"))},
        []),
    "living_corpus": (lambda a: priority_updates.living_corpus(
        a.get("sources")), []),
    "blood_plan": (lambda a: priority_updates.blood_plan(
        a.get("spec")), []),
    "real_outcomes": (lambda a: priority_updates.real_outcomes(
        a.get("reports")), []),
    "priority_auto": (lambda a: priority_updates.auto_pipeline(
        a.get("bundle")), []),
    "decompiler_lane": (lambda a: decompiler_lane.analyze(
        a.get("spec") or a), []),
    "oracle_sim": (lambda a: oracle_sim.simulate(
        a.get("spec") or a), []),
    "oracle_fixture": (lambda a: oracle_sim.fixture(), []),
    "cross_protocol": (lambda a: cross_protocol.model(
        a.get("spec") or a), []),
    "cross_protocol_fixture": (lambda a: cross_protocol.fixture(
        a.get("with_flashloan", True)), []),
    "web3_gaps_auto": (lambda a: {
        "decompiler": decompiler_lane.auto_pipeline(
            a.get("bundle")),
        "oracle": oracle_sim.auto_pipeline(a.get("bundle")),
        "cross_protocol": cross_protocol.auto_pipeline(
            a.get("bundle"))}, []),
    "browser_plan": (lambda a: browser_agent.session_plan(
        a.get("spec")), []),
    "browser_actions": (lambda a: browser_agent.next_actions(
        a.get("snapshot"), a.get("scope_text", ""),
        a.get("visited"), a.get("allow_mutating", False)), []),
    "browser_run": (lambda a: browser_agent.run_session(
        a.get("spec"), a.get("snapshots")), []),
    "browser_scaffold": (lambda a:
        browser_agent.playwright_scaffold(a.get("spec")), []),
    "browser_auto": (lambda a: browser_agent.auto_pipeline(
        a.get("bundle")), []),
    "evidence_canary": (lambda a: evidence_verifier.canary_plan(
        a.get("class"), a.get("seed")), []),
    "evidence_verify": (lambda a:
        evidence_verifier.verify_evidence(a.get("record")), []),
    "sandbox_scope_plan": (lambda a:
        evidence_verifier.sandbox_plan(a.get("spec")), []),
    "sandbox_command_check": (lambda a:
        evidence_verifier.command_check(a.get("sandbox"),
                                        a.get("argv")), []),
    "lesson_mask": (lambda a: evidence_verifier.lesson_record(
        a.get("win")), []),
    "lesson_recall": (lambda a: evidence_verifier.recall_lessons(
        a.get("lessons"), a.get("surface", "")), []),
    "evidence_auto": (lambda a: evidence_verifier.auto_pipeline(
        a.get("bundle")), []),
    "humanize_record_edit": (lambda a: humanize_learn.record_edit(
        a["ledger"], a.get("before", ""), a.get("after", ""),
        a.get("context", "")), ["ledger"]),
    "humanize_record_outcome": (lambda a:
        humanize_learn.record_outcome(
            a["ledger"], a.get("draft", ""), a["outcome"],
            a.get("feedback", ""), a.get("context", "")),
        ["ledger", "outcome"]),
    "humanize_recall": (lambda a: humanize_learn.recall(
        a["ledger"], a.get("context", "")), ["ledger"]),
    "humanize_auto": (lambda a: humanize_learn.auto_pipeline(
        a.get("bundle")), []),
    "quality_validate": (lambda a:
        agent_quality.validate_cases(a.get("cases")), []),
    "quality_score": (lambda a: agent_quality.score_run(
        a.get("cases"), a.get("run")), []),
    "quality_regression": (lambda a:
        agent_quality.regression_gate(
            a.get("baseline"), a.get("current"),
            a.get("tolerance", agent_quality.DEFAULT_TOLERANCE)),
        []),
    "quality_compare": (lambda a: agent_quality.model_compare(
        a.get("cases"), a.get("runs_by_model")), []),
    "quality_auto": (lambda a: agent_quality.auto_pipeline(
        a.get("bundle")), []),
    "quality_learn_record": (lambda a:
        quality_learn.record_run(
            a["ledger"], a.get("cases"), a.get("run"),
            a.get("score"), a.get("baseline"), a.get("gate"),
            a.get("context", ""),
            a.get("tolerance",
                  agent_quality.DEFAULT_TOLERANCE)),
        ["ledger"]),
    "quality_learn_recall": (lambda a: quality_learn.recall(
        a["ledger"], a.get("context", ""), a.get("lanes")),
        ["ledger"]),
    "quality_learn_promote": (lambda a:
        quality_learn.promote(a["ledger"]), ["ledger"]),
    "quality_learn_auto": (lambda a:
        quality_learn.auto_pipeline(a.get("bundle")), []),
    "value_tools": (lambda a:
        hunt_value.tool_catalog(a.get("lane")), []),
    "value_tool_plan": (lambda a:
        hunt_value.tool_plan(a["tool"], a["target"],
                             a.get("scope_hosts")),
        ["tool", "target"]),
    "value_normalize": (lambda a:
        hunt_value.normalize_leads(a["tool"],
                                   a.get("records")),
        ["tool"]),
    "value_dupe": (lambda a:
        hunt_value.semantic_dupe(a.get("candidate"),
                                 a.get("corpus")), []),
    "value_compact": (lambda a:
        hunt_value.compact_context(
            a.get("events"), a.get("budget_chars", 4000)), []),
    "value_graph": (lambda a:
        hunt_value.surface_graph(a.get("surface")), []),
    "value_pipeline": (lambda a:
        hunt_value.recorded_pipeline(a.get("bundle")), []),
    "value_route": (lambda a:
        hunt_value.model_route(a["lane"], a.get("scores")),
        ["lane"]),
    "value_auto": (lambda a:
        hunt_value.auto_pipeline(a.get("bundle")), []),
    "privy_catalog": (lambda a:
        privy_wallet.catalog(a.get("mode")), []),
    "privy_plan": (lambda a:
        privy_wallet.connect_plan(a.get("bundle")), []),
    "privy_sign_gate": (lambda a:
        privy_wallet.sign_gate(a.get("request")), []),
    "privy_evidence": (lambda a:
        privy_wallet.evidence_record(a.get("record")), []),
    "privy_auto": (lambda a:
        privy_wallet.auto_pipeline(a.get("bundle")), []),
    "guard_decoy": (lambda a:
        agent_guard.decoy_scan(a.get("bundle")), []),
    "guard_decoy_tree": (lambda a:
        agent_guard.decoy_scan_tree(a["path"]), ["path"]),
    "guard_fingerprint": (lambda a:
        agent_guard.fingerprint_audit(a.get("config")), []),
    "guard_intercept": (lambda a:
        agent_guard.intercept_gate(a.get("request")), []),
    "guard_presets": (lambda a:
        agent_guard.mcp_presets(a.get("name")), []),
    "guard_preset_validate": (lambda a:
        agent_guard.preset_validate(a.get("preset")), []),
    "guard_auto": (lambda a:
        agent_guard.auto_pipeline(a.get("bundle")), []),
    "exec_catalog": (lambda a:
        tool_execution.catalog(a.get("lane")), []),
    "exec_doctor": (lambda a:
        tool_execution.doctor(a.get("bundle")), []),
    "exec_plan": (lambda a:
        tool_execution.execution_plan(a.get("request")), []),
    "exec_cache": (lambda a:
        tool_execution.cache_lookup(a.get("bundle")), []),
    "exec_record": (lambda a:
        tool_execution.process_record(a.get("bundle")), []),
    "exec_card": (lambda a:
        tool_execution.evidence_card(a.get("lead")), []),
    "exec_rank": (lambda a:
        tool_execution.rank_tools(a.get("surface")), []),
    "exec_auto": (lambda a:
        tool_execution.auto_pipeline(a.get("bundle")), []),
    "proof_dual": (lambda a: proof_harness.dual_run(a.get("record")), []),
    "proof_replay": (lambda a: proof_harness.replay(a.get("record")), []),
    "proof_review": (lambda a: proof_harness.review(a.get("bundle")), []),
    "proof_authz": (lambda a: proof_harness.authz_pass(a.get("bundle")), []),
    "proof_egress": (lambda a: proof_harness.egress_plan(a.get("bundle")), []),
    "proof_consent": (lambda a: proof_harness.consent(a.get("bundle")), []),
    "proof_checkpoint": (lambda a: proof_harness.checkpoint(a.get("bundle")), []),
    "proof_auto": (lambda a: proof_harness.auto_pipeline(a.get("bundle")), []),
    "auto_graph": (lambda a: autonomous_graph.build_graph(a.get("bundle")), []),
    "auto_frontier": (lambda a: autonomous_graph.frontier(a.get("bundle")), []),
    "auto_claim": (lambda a: autonomous_graph.claim(a.get("bundle")), []),
    "auto_heartbeat": (lambda a: autonomous_graph.heartbeat(a.get("bundle")), []),
    "auto_complete": (lambda a: autonomous_graph.complete(a.get("bundle")), []),
    "auto_coverage": (lambda a: autonomous_graph.coverage(a.get("bundle")), []),
    "auto_checkpoint": (lambda a: autonomous_graph.checkpoint(a.get("bundle")), []),
    "auto_workflow": (lambda a: autonomous_graph.auto_pipeline(a.get("bundle")), []),
    "orch_plan": (lambda a: orchestrator.plan(a.get("bundle")), []),
    "orch_tick": (lambda a: orchestrator.tick(a.get("bundle")), []),
    "orch_ingest": (lambda a: orchestrator.ingest(a.get("bundle")), []),
    "orch_proof": (lambda a: orchestrator.proof_ingest(a.get("bundle")), []),
    "orch_status": (lambda a: orchestrator.status(a.get("bundle")), []),
    "orch_run": (lambda a: orchestrator.run(a.get("bundle")), []),
    "orch_checkpoint": (lambda a: orchestrator.checkpoint(a.get("bundle")), []),
    "orch_auto": (lambda a: orchestrator.auto_pipeline(a.get("bundle")), []),
    "drain_catalog": (lambda a: drain_web3.catalog(a.get("bundle")), []),
    "drain_taxonomy": (lambda a: drain_web3.taxonomy(a.get("bundle")), []),
    "drain_invariant": (lambda a:
        drain_web3.invariant_plan(a.get("bundle")), []),
    "drain_checklist": (lambda a:
        drain_web3.checklist(a.get("bundle")), []),
    "drain_fixture": (lambda a:
        drain_web3.fixture_plan(a.get("bundle")), []),
    "drain_canary": (lambda a: drain_web3.canary(a.get("bundle")), []),
    "drain_rank": (lambda a: drain_web3.rank(a.get("bundle")), []),
    "drain_auto": (lambda a:
        drain_web3.auto_pipeline(a.get("bundle")), []),
    "broken_link_extract": (lambda a:
        broken_link.extract(a.get("bundle")), []),
    "broken_link_assess": (lambda a:
        broken_link.assess(a.get("bundle")), []),
    "broken_link_proof": (lambda a:
        broken_link.proof_plan(a.get("bundle")), []),
    "broken_link_fixture": (lambda a:
        broken_link.fixture(a.get("bundle")), []),
    "broken_link_auto": (lambda a:
        broken_link.auto_pipeline(a.get("bundle")), []),
    "workflow_plan": (lambda a:
        workflow_web2.workflow_plan(a.get("bundle")), []),
    "web2_authz": (lambda a:
        workflow_web2.authz_matrix(a.get("bundle")), []),
    "web2_chain": (lambda a:
        workflow_web2.stateful_chain(a.get("bundle")), []),
    "web2_taint": (lambda a:
        workflow_web2.taint_scan(a.get("bundle")), []),
    "web2_sibling": (lambda a:
        workflow_web2.sibling_plan(a.get("bundle")), []),
    "web2_oob": (lambda a:
        workflow_web2.oob_plan(a.get("bundle")), []),
    "web2_control": (lambda a:
        workflow_web2.control_grade(a.get("bundle")), []),
    "web2_auto": (lambda a:
        workflow_web2.auto_pipeline(a.get("bundle")), []),
    "recon_rank": (lambda a:
        recon_delta.recon_rank(a.get("bundle")), []),
    "vuln_map": (lambda a:
        recon_delta.vuln_map(a.get("bundle")), []),
    "funds_risk": (lambda a:
        recon_delta.funds_risk(a.get("bundle")), []),
    "recon_delta_auto": (lambda a:
        recon_delta.auto_pipeline(a.get("bundle")), []),
    "poc_bundle": (lambda a:
        artex073.poc_bundle(a.get("bundle")), []),
    "gap_chains": (lambda a:
        artex073.gap_chains(a.get("bundle")), []),
    "hypothesis_tournament": (lambda a:
        artex073.hypothesis_tournament(a.get("bundle")), []),
    "deferred_schema": (lambda a:
        artex073.deferred_schema(a.get("bundle")), []),
    "artex073_auto": (lambda a:
        artex073.auto_pipeline(a.get("bundle")), []),
    "bundle_run": (lambda a:
        bundle_runner.bundle_run(a.get("bundle")), []),
    "bundle_verify_record": (lambda a:
        bundle_runner.bundle_verify_record(a.get("bundle")), []),
    "web2_catalog": (lambda a:
        web2_checks.check_catalog(a.get("bundle")), []),
    "web2_har": (lambda a:
        web2_checks.har_extract(a.get("bundle")), []),
    "web2_grade": (lambda a:
        web2_checks.control_grade(a.get("bundle")), []),
    "web2_checks_auto": (lambda a:
        web2_checks.auto_pipeline(a.get("bundle")), []),
    "skill_audit": (lambda a:
        skill_governance.audit_corpus(a.get("bundle")), []),
    "skill_merge": (lambda a:
        skill_governance.merge_proposals(a.get("bundle")), []),
    "skill_strengthen": (lambda a:
        skill_governance.strengthen_proposals(a.get("bundle")), []),
    "skill_tdd": (lambda a:
        skill_governance.tdd_gate(a.get("bundle")), []),
    "skill_gov_auto": (lambda a:
        skill_governance.auto_pipeline(a.get("bundle")), []),
    "chain_hold": (lambda a:
        chain_aggregation.hold_leads(a.get("bundle")), []),
    "chain_pair": (lambda a:
        chain_aggregation.pair_candidates(a.get("bundle")), []),
    "chain_search": (lambda a:
        chain_aggregation.chain_search(a.get("bundle")), []),
    "chain_aggregate": (lambda a:
        chain_aggregation.aggregate_impact(a.get("bundle")), []),
    "chain_auto": (lambda a:
        chain_aggregation.auto_pipeline(a.get("bundle")), []),
    "loop_level": (lambda a:
        loop_readiness.level_gate(a.get("bundle")), []),
    "loop_audit": (lambda a:
        loop_readiness.audit_score(a.get("bundle")), []),
    "loop_state": (lambda a:
        loop_readiness.state_rot(a.get("bundle")), []),
    "loop_attempts": (lambda a:
        loop_readiness.attempt_ledger(a.get("bundle")), []),
    "loop_budget": (lambda a:
        loop_readiness.budget_guard(a.get("bundle")), []),
    "loop_sync": (lambda a:
        loop_readiness.gate_sync(a.get("bundle")), []),
    "loop_auto": (lambda a:
        loop_readiness.auto_pipeline(a.get("bundle")), []),
    "forge_doctor": (lambda a:
        forge_runner.doctor(a.get("bundle")), []),
    "forge_plan": (lambda a:
        forge_runner.plan(a.get("bundle")), []),
    "forge_run": (lambda a:
        forge_runner.run(a.get("bundle")), []),
    "forge_grade": (lambda a:
        forge_runner.grade(a.get("bundle")), []),
    "forge_auto": (lambda a:
        forge_runner.auto_pipeline(a.get("bundle")), []),
    "seam_har": (lambda a:
        recorded_seams.har_record(a.get("bundle")), []),
    "seam_tool_plan": (lambda a:
        recorded_seams.tool_plan(a.get("bundle")), []),
    "seam_tool_run": (lambda a:
        recorded_seams.tool_run(a.get("bundle")), []),
    "seam_dupe_fetch": (lambda a:
        recorded_seams.dupe_fetch(a.get("bundle")), []),
    "seam_dupe_status": (lambda a:
        recorded_seams.dupe_status(a.get("bundle")), []),
    "seam_coverage": (lambda a:
        recorded_seams.coverage_margin(a.get("bundle")), []),
    "seam_auto": (lambda a:
        recorded_seams.auto_pipeline(a.get("bundle")), []),
    "hybrid_plan": (lambda a:
        hybrid_worker.plan(a.get("bundle")), []),
    "hybrid_run": (lambda a:
        hybrid_worker.run(a.get("bundle")), []),
    "hybrid_status": (lambda a:
        hybrid_worker.status(a.get("bundle")), []),
    "hybrid_auto": (lambda a:
        hybrid_worker.auto_pipeline(a.get("bundle")), []),
    "spore_decompose": (lambda a:
        spore_swarm.decompose(a.get("bundle")), []),
    "spore_run": (lambda a:
        spore_swarm.run_swarm(a.get("bundle")), []),
    "batch_goals": (lambda a:
        spore_swarm.batch_goals(a.get("bundle")), []),
    "receipt_make": (lambda a: receipts.make_receipt(
        a.get("run_id"), a.get("attempt_id"), a.get("stage"),
        a.get("decision"), a.get("detail") or "",
        a.get("usage"), a.get("gate")), ["attempt_id"]),
    "audit_export": (lambda a: receipts.audit_export(
        a.get("state"), a.get("receipts"),
        a.get("path") or "audit-export.zip"), []),
    "replay_child": (lambda a:
        receipts.replay_child(a.get("state") or a.get("bundle")),
        []),
    "shared_memory": (lambda a: receipts.shared_memory_add(
        a.get("store"), a.get("receipt"), a.get("lesson")), []),
    "spend_ledger": (lambda a:
        spend_ledger.ledger_action(a.get("bundle")), []),
    "metalearner_learn": (lambda a:
        metalearner.learn(a.get("bundle")), []),
    "metalearner_evidence": (lambda a:
        metalearner.level_evidence(a.get("bundle")), []),
    "judge_score": (lambda a:
        judge_rubric.score(a.get("bundle")), []),
    "provider_route": (lambda a:
        provider_router.route(a.get("bundle")), []),
    "provider_dispatch": (lambda a:
        provider_router.dispatch(a.get("bundle")), []),
    "crypto_proof": (lambda a:
        crypto_proof.auto_pipeline(a.get("bundle")), []),
    "test_vectors": (lambda a:
        crypto_proof.run_vectors(a.get("bundle")), []),
    "github_dupe_ingest": (lambda a:
        github_dupe_corpus.ingest(a.get("bundle")), []),
    "github_dupe_check": (lambda a:
        github_dupe_corpus.check(a.get("bundle")), []),
    "fuzz_campaign_plan": (lambda a:
        fuzz_lane.plan_campaign(a.get("bundle")), []),
    "fuzz_lane_triage": (lambda a:
        fuzz_lane.triage(a.get("bundle")), []),
    "ethereum_profile": (lambda a:
        ethereum_hunt.profile(a.get("bundle")), []),
    "ethereum_rank": (lambda a:
        ethereum_hunt.rank_targets(a.get("bundle")), []),
    "ethereum_plan": (lambda a:
        ethereum_hunt.plan(a.get("bundle")), []),
    "mobile_static": (lambda a:
        mobile_static.analyze(a.get("bundle")), []),
    "authz_matrix": (lambda a:
        authz_matrix.auto_pipeline(a.get("bundle")), []),
    "ai_escape_proof": (lambda a:
        ai_escape_proof.auto_pipeline(a.get("bundle")), []),
    "parser_fuzz_plan": (lambda a:
        fuzz_lane.plan_parser_campaign(a.get("bundle")), []),
    "parser_fuzz_triage": (lambda a:
        fuzz_lane.triage_parser(a.get("bundle")), []),
    "generic_hunt_plan": (lambda a:
        generic_hunt.auto_pipeline(a.get("bundle")), []),
    "device_control": (lambda a:
        device_control.auto_pipeline(a.get("bundle")), []),
    "device_health": (lambda a:
        device_health.auto_pipeline(a.get("bundle")), []),
    "coverage_matrix": (lambda a:
        coverage_matrix.auto_pipeline(a.get("bundle")), []),
    "detection_linkage": (lambda a:
        detection_linkage.auto_pipeline(a.get("bundle")), []),
    "artifact_ledger": (lambda a:
        artifact_ledger.auto_pipeline(a.get("bundle")), []),
    "signed_commands": (lambda a:
        signed_commands.auto_pipeline(a.get("bundle")), []),
    "swarm_topology": (lambda a:
        swarm_topology.auto_pipeline(a.get("bundle")), []),
    "episodic_record": (lambda a: episodic_memory.record(
        a["path"], a["target"], a["kind"], a["text"],
        a.get("meta"), hunt_id=a.get("hunt_id", "")),
        ["path", "target", "kind", "text"]),
}


def _hunt_plan(a):
    state = hunt_mod.load_state(a["state"])
    state["planned_lanes"] = list(a["lanes"])
    stitch.heartbeat(state, "plan", ", ".join(a["lanes"]),
                     state_path=a["state"])
    hunt_mod.save_state(a["state"], state)
    return {"planned_lanes": state["planned_lanes"],
            "hunt_id": state["hunt_id"]}


def _hunt_dedup(a):
    state = hunt_mod.load_state(a["state"])
    record = hunt_mod.record_dedup(
        state, a.get("candidate", ""), records=a.get("records"),
        skip_reason=a.get("skip_reason", ""))
    stitch.heartbeat(state, "dedup", record["band"],
                     state_path=a["state"])
    hunt_mod.save_state(a["state"], state)
    return record


def _hunt_record(a):
    state = hunt_mod.load_state(a["state"])
    result = hunt_mod.auto_record(
        state, a["episodic"], a["ledger"], a["verdict"],
        a["bug_class"], a.get("note", ""))
    stitch.heartbeat(state, "record", a["bug_class"],
                     state_path=a["state"])
    hunt_mod.save_state(a["state"], state)
    return result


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
