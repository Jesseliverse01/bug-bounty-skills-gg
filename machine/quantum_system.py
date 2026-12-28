#!/usr/bin/env python3
"""Quantum audit system: orchestration over the recall entry.

quantum_recall.py fetches and audits one target. This module is
the system around it, so the pieces hold each other up instead of
sitting side by side:

    detect -> recall -> fetch -> audit -> mutate -> proof
           -> verdict -> record -> next-deeper-plan

Each stage is a state-machine transition; a stage cannot run out
of order, and every transition heartbeats and checkpoints when a
state path is given. Gates reuse the existing machine modules:
program trust before fetch, budget before mutate, honesty at
verdict, dupe before record. Routing picks the EVM, Solana, or
generic quantum lane from the fetched surface. The final stage
turns failed and NOT RUN checks into a deeper next plan and runs
it through the repeat-hunting rule: same target again is fine,
same depth again is refused.

Read-only throughout. No transaction, no submit path.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import budget_governor  # noqa: E402
import checkpoint as checkpoint_mod  # noqa: E402
import episodic_memory  # noqa: E402
import evm_quantum  # noqa: E402
import honesty_gate  # noqa: E402
import program_trust  # noqa: E402
import quantum_audit  # noqa: E402
import quantum_proof  # noqa: E402
import quantum_recall as recall_mod  # noqa: E402
import stitch  # noqa: E402

STAGES = ("detect", "recall", "fetch", "audit", "mutate",
          "proof", "verdict", "record", "next_plan")
DEEPER = {
    "source-fetch": "verified-source recovery via explorer API "
                    "or repo mirror",
    "abi-fetch": "ABI recovery from deployment artifacts",
    "evm:proxy_admin_classical": "proxy admin key-type proof "
                                 "on a fork",
    "evm:create2_pubkey_binding": "counterfactual claim test "
                                  "on a fork",
    "evm:gas_griefing_verify": "verify-gas measurement on a fork",
    "evm:paymaster_downgrade": "paymaster policy audit",
    "quantum:context-binding": "context-swap mutation against "
                               "the real verifier",
    "quantum:message-binding": "field-swap mutation against the "
                               "real verifier",
    "quantum:hybrid-legs": "leg-drop test against the real "
                           "verifier",
    "quantum:downgrade": "parameter-set downgrade probe",
}


def route_lane(kind, text, files):
    low = text.lower()
    names = " ".join(files).lower()
    if kind == "address" or ".sol" in names or \
            "validateuserop" in low or "entrypoint" in low:
        return "evm"
    if "pinocchio" in low or "anchor" in low or \
            "solana" in low or "instructions sysvar" in low:
        return "solana"
    return "generic"


class QuantumSystem:
    """One orchestrated run. Stages advance in order only."""

    def __init__(self, target, chain=None, episodic_path=None,
                 state_path=None, hunt_id="", budget=None,
                 trust_signals=None, dupe_docs=None, depth=2,
                 proof_dir=None, fork_url=None):
        self.target = target
        self.chain = chain
        self.episodic_path = episodic_path
        self.state_path = state_path
        self.budget = budget
        self.trust_signals = trust_signals
        self.dupe_docs = dupe_docs
        self.depth = depth
        self.proof_dir = proof_dir
        self.fork_url = fork_url
        self.state = {
            "hunt_id": hunt_id or f"quantum-{int(time.time())}",
            "target": str(target), "current_phase": "detect",
            "stages": {name: {"status": "planned"}
                       for name in STAGES},
            "planned_lanes": list(STAGES),
            "depth": depth, "started": int(time.time()),
        }
        self.ctx = {}
        self._next = 0

    def _advance(self, stage, status, detail=""):
        expected = STAGES[self._next] if self._next < len(STAGES) \
            else None
        if stage != expected:
            raise RuntimeError(
                f"stage order violated: want {expected}, "
                f"got {stage}")
        self.state["stages"][stage] = {
            "status": status, "detail": detail,
            "ts": int(time.time())}
        self.state["current_phase"] = stage
        stitch.heartbeat(self.state, stage,
                         f"{status}: {detail}",
                         state_path=self.state_path)
        if self.state_path:
            stitch.atomic_write_json(self.state_path, self.state)
            stitch.atomic_write_json(
                str(self.state_path) + ".checkpoint.json",
                checkpoint_mod.make_checkpoint(self.state))
        self._next += 1

    def run(self, fetcher=None, explorer_api=None,
            spec_overrides=None):
        # detect
        info = recall_mod.classify_target(self.target)
        chain_id = recall_mod._chain_id(self.chain)
        target_key = (info.get("address") or info.get("repo")
                      or info.get("path"))
        if chain_id is not None:
            target_key = f"{target_key}@chain{chain_id}"
        self.ctx.update(info=info, chain_id=chain_id,
                        target_key=target_key)
        self._advance("detect", "done",
                      f"{info['kind']} {target_key}")
        # recall
        recall = (episodic_memory.recall(self.episodic_path,
                                         target_key)
                  if self.episodic_path else None)
        episodes = (episodic_memory.load(self.episodic_path)
                    if self.episodic_path else [])
        episodes = [e for e in episodes
                    if e.get("target") == target_key]
        self.ctx.update(recall=recall, episodes=episodes)
        self._advance("recall", "done" if recall else "not-run",
                      f"{recall['episodes']} episodes" if recall
                      else "no episodic path given")
        # trust gate, then fetch
        trust = None
        if self.trust_signals:
            trust = program_trust.score_program(self.trust_signals)
            if trust.get("decision") == "skip" or \
                    trust.get("band") == "skip":
                self._advance("fetch", "blocked",
                              "trust gate: skip band")
                return self._finish_blocked(
                    "trust gate refused the program", trust=trust)
        fetched, fetch_error = {"sources": {}, "abi": None,
                                "origin": "none"}, None
        try:
            if info["kind"] == "path":
                fetched = recall_mod.fetch_local(info["path"])
            elif info["kind"] == "repo":
                fetched = recall_mod.fetch_repo(info["repo"],
                                                fetcher)
            else:
                fetched = recall_mod.fetch_address(
                    info["address"], chain_id, fetcher,
                    explorer_api)
        except Exception as exc:  # noqa: BLE001 - named in verdict
            fetch_error = str(exc)
        text = "\n".join(fetched["sources"].values())
        if not text and not fetch_error:
            fetch_error = "fetch returned no source text"
        lane = route_lane(info["kind"], text,
                          sorted(fetched["sources"]))
        self.ctx.update(fetched=fetched, text=text, lane=lane,
                        fetch_error=fetch_error, trust=trust)
        self._advance("fetch",
                      "done" if text else "not-run",
                      f"{fetched['origin']}, lane {lane}"
                      + (f", error {fetch_error}"
                         if fetch_error else ""))
        # audit
        inferred = recall_mod.infer_spec(text, fetched.get("abi"))
        spec = dict(inferred["spec"])
        spec.update(spec_overrides or {})
        evm = evm_quantum.audit(spec) if lane == "evm" else None
        quantum = quantum_audit.audit({
            "surface_text": text[:200000],
            "source_text": text[:200000],
            "artifact": ({"parameter_set": spec["scheme"]}
                         if spec.get("scheme")
                         in quantum_audit.PARAMETER_SETS else None),
            "config": {"classical_fallback_allowed":
                       spec.get("hybrid") == "either"}})
        self.ctx.update(inferred=inferred, spec=spec, evm=evm,
                        quantum=quantum)
        self._advance("audit", "done" if text else "not-run",
                      f"lane {lane}, surface "
                      f"{inferred['surface']['families']}")
        # budget gate, then mutate
        usage = {"requests": len(fetched["sources"]) + 1,
                 "parallel_lanes": 1}
        budget = budget_governor.check(self.budget, usage)
        sweep = None
        if budget["state"] == "spent":
            self._advance("mutate", "not-run",
                          "budget spent; governor refused new work")
        else:
            param = spec.get("scheme")
            sweep = quantum_audit.mutation_sweep(
                param if param in quantum_audit.PARAMETER_SETS
                else "ML-DSA-44")
            if sweep.get("ok") and "safe_rejected" in sweep:
                detail = (f"{sweep['safe_rejected']}/"
                          f"{sweep['attack_count']} rejected")
            else:
                detail = sweep.get(
                    "reason", "mutation sweep not applicable")
                not_run_marker = "mutation-sweep"
                self.ctx.setdefault("extra_not_run", []).append(
                    not_run_marker)
            self._advance("mutate",
                          "done" if "safe_rejected" in sweep
                          else "not-run", detail)
        self.ctx.update(budget=budget, sweep=sweep)
        # proof: potential findings get executed against the
        # model vault and the reference verifier. Only executed
        # over-acceptance with impact and controls upgrades a
        # finding to proven; no forge means NOT RUN, potential.
        proof = None
        if budget["state"] == "spent":
            self._advance("proof", "not-run",
                          "budget spent; governor refused")
        elif not text:
            self._advance("proof", "not-run",
                          "no source fetched; nothing to prove")
        else:
            proof = quantum_proof.run_proof(
                spec, out_dir=self.proof_dir,
                fork_url=self.fork_url, target=target_key)
            if proof["status"] == "run":
                detail = (f"{proof['level']}, over-acceptance "
                          f"{proof['differential']['over_acceptance']}"
                          f", evidence "
                          f"{proof['evidence_sha256'][:12]}")
                self._advance("proof", "done", detail)
            else:
                self._advance("proof", "not-run",
                              proof["reason"])
        self.ctx.update(proof=proof)
        # verdict with honesty gate
        failed = ([f["check"] for f in evm["failed"]] if evm
                  else []) + [f"quantum:{c}" for c in
                              quantum["failed_checks"]]
        not_run = []
        if fetch_error:
            not_run.append("source-fetch")
        if fetched.get("abi") is None:
            not_run.append("abi-fetch")
        if evm:
            not_run += [f"evm:{c}" for c in evm["not_run"]]
        not_run += [f"quantum:{c}"
                    for c in quantum["checks_not_run"]]
        if sweep is None:
            not_run.append("mutation-sweep")
        proof = self.ctx.get("proof")
        if not proof or proof["status"] != "run":
            not_run.append("proof-execution")
        not_run += self.ctx.get("extra_not_run", [])
        planned = (2 + (len(evm_quantum.CHECKS) if evm else 0)
                   + quantum["denominator"] + 2)
        verdict = ("fail" if failed else
                   "incomplete" if not_run else "pass")
        lane_rows = []
        for name in STAGES:
            row = self.state["stages"][name]
            if name in ("verdict", "record", "next_plan"):
                continue
            status = {"done": "run", "not-run": "not-run",
                      "blocked": "not-run"}.get(row["status"],
                                                 "not-run")
            lane_rows.append({"name": name, "status": status,
                              "reason": row.get("detail", "")})
        honesty = honesty_gate.check({
            "planned_lanes": [r["name"] for r in lane_rows],
            "lanes": lane_rows})
        self.ctx.update(failed=failed, not_run=not_run,
                        planned=planned, verdict=verdict,
                        honesty=honesty)
        self._advance("verdict", "done",
                      f"{verdict}, honesty labeled "
                      f"{honesty['labeled']}/"
                      f"{honesty['denominator']}")
        # dupe gate, then record
        dupe = None
        if self.dupe_docs is not None and failed:
            import dupe_predict
            dupe = dupe_predict.predict(
                f"{lane} quantum vault {' '.join(failed)}",
                docs=self.dupe_docs)
        recorded = False
        if self.episodic_path:
            episodic_memory.record(
                self.episodic_path, target_key, "surface",
                f"quantum system run lane {lane} via "
                f"{fetched['origin']}, verdict {verdict}",
                meta={"hunt_id": self.state["hunt_id"],
                      "planned_lanes": list(STAGES),
                      "depth": self.depth},
                hunt_id=self.state["hunt_id"])
            episodic_memory.record(
                self.episodic_path, target_key,
                "finding" if failed else "open_thread",
                f"failed {failed or 'none'}, not_run {not_run}",
                meta={"hunt_id": self.state["hunt_id"]},
                hunt_id=self.state["hunt_id"])
            recorded = True
        self.ctx.update(dupe=dupe, recorded=recorded)
        self._advance("record",
                      "done" if recorded else "not-run",
                      "episode recorded" if recorded
                      else "no episodic path given")
        # next deeper plan
        plan = []
        for name in failed + not_run:
            step = DEEPER.get(name)
            if step and step not in plan:
                plan.append(step)
        if not plan:
            plan = ["Wycheproof vectors against the real verifier",
                    "fork proof against the deployed verifier"]
        repeat = stitch.repeat_plan_check(
            self.ctx["episodes"], plan, depth=self.depth + 1)
        self.ctx.update(next_plan=plan, repeat=repeat)
        self._advance("next_plan", "done",
                      f"{len(plan)} deeper steps, repeat ok "
                      f"{repeat['ok']}")
        return self._result()

    def _finish_blocked(self, reason, trust=None):
        for stage in STAGES[self._next:]:
            self._advance(stage, "not-run", reason)
        self.ctx.update(verdict="blocked", failed=[],
                        not_run=list(STAGES), planned=len(STAGES),
                        trust=trust, next_plan=[],
                        repeat={"ok": True}, honesty=None,
                        dupe=None, recorded=False, lane="generic",
                        fetched={"sources": {}, "origin": "none"},
                        inferred={"surface": {}, "evidence": {},
                                  "abi_functions": []},
                        spec={}, evm=None, quantum={},
                        budget=None, sweep=None, proof=None,
                        fetch_error=reason)
        return self._result()

    def _result(self):
        ctx = self.ctx
        run_count = ctx["planned"] - len(ctx["not_run"])
        return {
            "target": ctx["target_key"], "lane": ctx["lane"],
            "verdict": ctx["verdict"], "failed": ctx["failed"],
            "not_run": ctx["not_run"],
            "denominator": f"{run_count}/{ctx['planned']} "
                           "checks run",
            "stages": self.state["stages"],
            "recall_before": ctx.get("recall"),
            "origin": ctx["fetched"]["origin"],
            "fetch_error": ctx.get("fetch_error"),
            "surface": ctx["inferred"]["surface"],
            "inferred_spec": ctx["spec"],
            "evidence": ctx["inferred"]["evidence"],
            "evm": ctx["evm"],
            "quantum_verdict": ctx["quantum"].get("verdict"),
            "mutation_sweep": ctx.get("sweep"),
            "proof": ctx.get("proof"),
            "finding_level": (ctx["proof"]["level"]
                              if ctx.get("proof")
                              else "potential"),
            "proven_attacks": (
                ctx["proof"]["upgrade"].get("proven_attacks", [])
                if ctx.get("proof") else []),
            "gates": {"trust": ctx.get("trust"),
                      "budget": ctx.get("budget"),
                      "honesty": ctx.get("honesty"),
                      "dupe": ctx.get("dupe")},
            "recorded": ctx.get("recorded", False),
            "next_plan": ctx.get("next_plan", []),
            "repeat_check": ctx.get("repeat"),
            "heartbeat": stitch.heartbeat_status(self.state),
            "checkpoint": (str(self.state_path)
                           + ".checkpoint.json"
                           if self.state_path else None),
            "read_only": True, "tx_sent": False,
            "submitted": False,
        }


def run_system(target, **kwargs):
    fetcher = kwargs.pop("fetcher", None)
    explorer_api = kwargs.pop("explorer_api", None)
    overrides = kwargs.pop("spec_overrides", None)
    system = QuantumSystem(target, **kwargs)
    return system.run(fetcher=fetcher, explorer_api=explorer_api,
                      spec_overrides=overrides)


def status(state_path):
    state = json.loads(Path(state_path).read_text(
        encoding="utf-8"))
    checkpoint_path = str(state_path) + ".checkpoint.json"
    verified = None
    if Path(checkpoint_path).exists():
        verified = checkpoint_mod.verify(json.loads(
            Path(checkpoint_path).read_text(encoding="utf-8")))
    return {"target": state.get("target"),
            "current_phase": state.get("current_phase"),
            "stages": state.get("stages"),
            "heartbeat": stitch.heartbeat_status(state),
            "checkpoint_verified": verified}


def self_test():
    import tempfile
    root = Path(__file__).resolve().parent.parent
    vuln = root / "labs/quantum-recall/fixtures/vulnerable"
    safe = root / "labs/quantum-recall/fixtures/safe"
    with tempfile.TemporaryDirectory() as tmp:
        mem = str(Path(tmp) / "mem.jsonl")
        state = str(Path(tmp) / "state.json")
        first = run_system(str(vuln), episodic_path=mem,
                           state_path=state)
        assert first["verdict"] == "fail", first["failed"]
        assert first["lane"] == "evm"
        assert all(s["status"] in ("done", "not-run")
                   for s in first["stages"].values())
        assert first["next_plan"] and first["repeat_check"]["ok"]
        assert status(state)["checkpoint_verified"]["ok"]
        second = run_system(str(safe), episodic_path=mem)
        assert second["verdict"] != "fail"
        spent = run_system(str(safe),
                           budget={"requests": 1})
        assert "mutation-sweep" in spent["not_run"]
        solana = Path(tmp) / "prog.rs"
        solana.write_text("// pinocchio solana ML-DSA-44 vault "
                          "instructions sysvar")
        routed = run_system(str(solana))
        assert routed["lane"] == "solana", routed["lane"]
    return {"ok": True, "stages": list(STAGES)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    run = sub.add_parser("run")
    run.add_argument("target")
    run.add_argument("--chain")
    run.add_argument("--episodic")
    run.add_argument("--state")
    run.add_argument("--hunt-id", default="")
    run.add_argument("--explorer-api")
    run.add_argument("--budget-json")
    run.add_argument("--trust-json")
    run.add_argument("--depth", type=int, default=2)
    run.add_argument("--proof-dir")
    run.add_argument("--fork-url")
    stat = sub.add_parser("status")
    stat.add_argument("state")
    sub.add_parser("self-test")
    args = parser.parse_args(argv)
    if args.cmd == "self-test":
        print(json.dumps(self_test(), indent=2))
        return 0
    if args.cmd == "status":
        print(json.dumps(status(args.state), indent=2,
                         default=str))
        return 0
    result = run_system(
        args.target, chain=args.chain,
        episodic_path=args.episodic, state_path=args.state,
        hunt_id=args.hunt_id, explorer_api=args.explorer_api,
        budget=(json.loads(args.budget_json)
                if args.budget_json else None),
        trust_signals=(json.loads(args.trust_json)
                       if args.trust_json else None),
        depth=args.depth, proof_dir=args.proof_dir,
        fork_url=args.fork_url)
    print(json.dumps(result, indent=2, default=str))
    return 0 if result["verdict"] not in ("fail", "blocked") else 1


if __name__ == "__main__":
    raise SystemExit(main())
