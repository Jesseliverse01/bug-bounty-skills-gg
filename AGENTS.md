# vulnexgg agent instructions

Thin entry point. Depth lives in skills and machine; this file says where to start, in which order, and which gates never skip.

## Start here

- Skills: 638, never all at once. Start at `skills/curated/bug-bounty-preset-gacor/SKILL.md`, route by phase.
- Hunts: `machine/hunt.py`. MCP: `machine/mcp_server.py` (333 tools, no submit tool, on purpose).
- Fingerprinted versions: `machine/cve_intel.py audit` first (known-CVE, EOL, urgency; unfetched = NOT RUN).
- Post-quantum surface (ML-DSA, ML-KEM, SLH-DSA, hybrid): run `machine/quantum_system.py run <address|owner/repo|path>` before deep reading;
  `quantum_proof.py` upgrades potential to proven only on differential over-acceptance with balance-delta impact and both controls passing.
- Defender: `defender_shield.py auto`. Governance: `tool_governance.py check/run` before any external tool, sanitize its output,
  `doctor`/`dry-run` before install. Web2: `web_critical.py auto`. Solidity: `sc_profiler.py auto` ranks audit order (signal, never a
  finding), then `sc_decision_tree.py auto`, NOT RUN. Owned-repo CI: `sc_ci.py render/check/normalize`, pinned. AD: `ad_protocol_audit.py
  auto`, detection only. L1 node: `l1_node_audit.py auto`, regtest proof only. Traffic: `traffic_native.py auto`. Swarm: `swarm_scheduler.py
  run`, shared blackboard; `egress_guard.py probe/jail` pinned dial, netns jail; benchmark quotes both rates, NOT RUN in total; agent quality per `QUALITY.md` (evaluation in `BENCHMARK.md`: `agent_quality.py` disclosed cases, per-lane scores, 2-of-3 reliability, regression quality lock, model compare; `quality_runner.py` runs DeepSeek/Qwen/HY on blind prompts via `BENCH_*` env names, text-only proof = NOT RUN; no recorded runs = NOT RUN), and the loop learns from it (`quality_learn.py` masked run/lane/gate lessons in a ledger outside the repo, recall ranked by lane weakness before the next benchmark or hunt, recurring lessons promoted as BENCHMARK.md/DESIGN.md proposals for the owner, pending and NOT RUN excluded from denominators). Priority:
  `priority_updates.py auto`. ARTEX lane: 23 skills in `skills/artex/` route Critical and High homes first (API, nuclei, code audit, cloud, Android, binary); bridge `artex_bridge.py` talks to a self-hosted ARTEX panel by REST when `ARTEX_URL` + `ARTEX_TOKEN` are set, reads fail closed when unconfigured, writes need recorded owner approval (`ARTEX_WRITE_OK=1`), and imported ARTEX findings enter as leads only with proof NOT RUN and claimed severity verbatim. Value wave: `hunt_value.py` external Wave 1 tools as scope-gated subprocess lead sources (output is a lead, evidence verifier or fork proof decides), semantic root-cause dupe, context compaction with pinned scope and NOT RUN, one-page surface graph, recorded pipeline stopping at draft, model routing by measured score or labelled default-unmeasured. Tool execution: `tool_execution.py` gated catalog, doctor, argv-only plan, cache, process record, evidence card, and ranking from the HexStrike comparison, own-written with no server and no arbitrary command; empty scope refuses, intrusive tools need recorded owner approval, missing binaries and unrun stages are NOT RUN, output stays leads. Autonomous workflow: `autonomous_graph.py` dual asset/exploration graph, intent frontier scored by value, coverage gap, confidence, novelty, chain potential, cost and risk, worker lease claim with heartbeat and expiry reclaim, fact expansion with semantic-twin refusal, coverage map with NOT RUN denominator, hash-chained checkpoint resume; scope fail-closed, mutating/intrusive approval, leads only proof NOT RUN. Orchestration: `orchestrator.py` scheduler ticks reclaim expired leases, check spend/time/round/no-progress/coverage stop conditions, assign frontier intents by lane, home, capacity, and load, ingest worker outcomes, and queue leads into proof grading (review, fresh replay, dual-run) with NOT RUN denominator and recorded pipeline status; proven needs replay plus dual-run confirmed, draft NOT RUN, no submit stage. Proof harness: `proof_harness.py` dual-run attack confirmed and legitimate control failed, fresh replay from written steps, review merge/drop, authz two own accounts different tenants, egress only-exit pacing log, double consent target marker fail-closed, checkpoint spend/time/coverage; missing proof NOT RUN, severity verbatim. Web3 drain: `drain_web3.py` twelve drain classes (reentrancy, oracle/flash, share inflation, access/upgrade, signature replay, bridge message, accounting, liquidation, weird token, governance, decimal, arbitrary call) as taxonomy with semantic fingerprint, invariant property plan for named contracts, reentrancy/bridge/weird-token checklists and fixture matrix with NOT RUN denominator, and fork canary grading that needs pinned block, attack delta, inert control, and output hash; class match is a lead, empty scope and empty corpus refuse or stay incomplete, severity verbatim. Workflow/Web2 gap: `workflow_web2.py` gated executor round with worker assign, lease, budget and no-progress stops, two-account BOLA/BFLA matrix, stateful API chaining, offline taint source-to-sink, sibling-ID and OOB canary plans, attack versus inert-control grading; scope fail-closed, env var names only, leads only proof NOT RUN, severity verbatim. Recon delta: `recon_delta.py` ranks recon candidates by value, trust boundary, novelty, and forgotten-asset signals with anti-pattern warnings and out-of-scope drops, maps observed signals to bug home plus fix shape plus proof needed, and grades funds-at-risk claims where unmeasured stays NOT RUN and claimed over measured flags overclaim; leads only, severity verbatim. ARTEX 0.7.3 deltas: `artex073.py` proof-carrying PoC bundle (JSON manifest, optional deterministic ZIP, secrets stripped, verified only with attack plus inert control plus output hash, else lead NOT RUN), gap chains exactly one capability short with the missing precondition named, hypothesis tournament round-robin with ties explicit and losers kept, deferred tool schema stubs with measured byte savings and no execution; severity verbatim. Bundle runner: `bundle_runner.py` gated local runner connecting the PoC bundle to the proof harness, argv-only allowlisted interpreter, scrubbed env, isolated temp workdir, timeout and output cap, scope plus engagement marker fail-closed, loopback/lab by default and non-loopback only with recorded owner approval else NOT RUN plan, attack oracle confirmed twice and control inert twice before verified, run record rehashed into the manifest, severity verbatim. Privy connect wallet: `privy_wallet.py` embedded email/OAuth/passkey, external SIWE/SIWS, bounded session signer and server wallet by env var name only, own test accounts in named scope, one-time code entry and value/mainnet/grant signatures stop for the owner, evidence records the address masked user id, NOT RUN until recorded. Agent guard: `agent_guard.py` decoy and honeypot scan before open or execute, fingerprint config audit with values redacted, intercept approval for clone install pipe-shell secret access and fresh artifacts, MCP presets disabled by default until owner pin and checksum. Skill governance: `skill_governance.py` audits the skill corpus for duplicate description, keyword and section overlap, stale, oversized, and linked-file gaps, turns pairs into owner-merge proposals and session pitfalls into strengthen proposals, and gates a new skill behind passed pressure scenarios with unrun staying NOT RUN; nothing auto-edits, merges, or archives a skill. Chain aggregation: `chain_aggregation.py` holds a found lead instead of drafting it, ranks pairing gaps by shared trust boundary and provides/requires links, records chain search inside a round/probe budget with explicit stop, assesses aggregate severity from chain impact reached while claimed severities stay verbatim, and opens the draft gate only for an assembled chain or a lead exhausted by recorded search; budget stop leaves the call to the owner. Loop readiness: `loop_readiness.py` earns L1 report-only, L2 assisted, L3 unattended from recorded verifier accuracy over recent runs, never from files on disk; audit score weights recent runs, state over thirty days is rot, attempts cap per item and escalate to the owner, daily budget turns report-only at eighty percent with a kill switch and no agent self-raise, prose-versus-policy divergence is reported never auto-rewritten. Hybrid worker: `hybrid_worker.py` drives the recorded nine-stage pipeline autonomously under the granted L1/L2/L3 level (L1 report-only, L2 owner checkpoint before draft, L3 unattended through draft), hash-chained recorded run with stop/resume, gates as hard stops inside the loop (empty scope refuses, dupe check before hunt and before draft, proof attack/control verified twice before draft, severity gate flags beside the claim and never overwrites it, CAPTCHA/phone/KYC/payment stop for the owner), step/wall-time/token/cost budget caps that stop and report, model tiering by env var name only (cheap recon/swarm, strong verification/proof), stage outcomes from recorded results or an injected executor else NOT RUN. Value wave: `spore_swarm.py` decomposes a hunt objective into independent fragments harvested in parallel with bounded concurrency, blocked branches split smaller inside the gates, recompose only above a completeness threshold, batch goals share one budget with per-goal accounting; `receipts.py` per-attempt receipts v2 with attempt_id idempotency, single-package audit export, replay-as-child inheriting remaining budget, shared memory only from eligible receipts; `spend_ledger.py` reserves budget before dispatch and unknown cost stops dispatch; `metalearner.py` learns only from thirty-plus observations ranked by Wilson lower bound and never auto-promotes autonomy; `judge_rubric.py` multi-axis advisory score recorded beside the claim, never a truth gate, proof harness stays the gate; `provider_router.py` one routing path with per-provider cost tracking, cheap/strong tier env names, local loopback never falls back to remote, dispatch only through an injected transport else NOT RUN. Crypto-quantum wave: `crypto_proof.py` grades protocol and post-quantum proof shapes the fork cannot (signature forgery, one-time key reuse, verification bypass, spec test-vector divergence) with attack confirmed and control inert in both rounds, no record means NOT RUN, claimed severity verbatim; `github_dupe_corpus.py` ingests target-repo issue and PR records into the dupe corpus, a known-issue match blocks the draft and an empty corpus is incomplete, never clean; `fuzz_lane.py` plans client and compiler differential campaigns under minute, execution, and spend-ledger caps, heavy campaigns stay NOT RUN without recorded owner compute approval, triage leads go to the proof harness unproven; `ethereum_hunt.py` records the Ethereum Foundation program profile (scope, caps, post-quantum 5x until 2027-01-07, Glamsterdam phases, severity criteria verbatim), ranks targets by surface, multiplier, and audit depth, and fragments the chosen target for the spore swarm with the gates named per fragment, local testnet and fixture only. Skills: hash-based-signature-audit, vrf-audit, spec-vs-code-differential, ethereum-protocol-hunting, compiler-differential-hunting, post-quantum-migration-audit. Maps: `INDEX.md`, `machine/README.md`, `eval/README.md`.

## Pipeline, in one breath

Pre-hunt dupe gate -> bug map -> hypothesis -> graph hypotheses -> hunt -> evidence verifier (Web2) or fork proof (Web3) -> PoC phase gate
-> dual auditor -> chain aggregation (hold the draft, hunt the pairing gap, aggregate impact) -> peer review -> draft report. No stage gets skipped silently: a stage that did not run is labelled NOT RUN in the
denominator, never read as clean or proven.

## Gates that never get skipped

1. Scope first, enforced by the sandbox. Exact-endpoint scope intersection in `machine/scopeguard.py`, requests only through
  `machine/probe.py`, and target commands run only under a validated `evidence_verifier.py sandbox_plan`: scope hosts named, home and
  secrets hidden, only the hunt directory writable, network default-deny with scope allowlist, kill switch, log before exec. Out-of-scope
  hosts and path escapes are blocked before exec, with the block logged. Signed RoE in `machine/opplan.py` is hash-locked; a changed plan
  blocks dispatch.
2. Hypothesis before technique. `machine/hypothesis.py` ranks tests by value at risk and payable class, `bug_map.py` sends the hunter to the
  right bug home first (35 classic + 35 modern homes), `auditor_trio.py` graph hypotheses surface multi-hop chains. Deep work goes to
  surfaces that can plausibly pay Critical or High first.
3. Proof or it did not happen, and the proof is deterministic. Web2 findings need a canary record graded by `evidence_verifier.py`: IDOR
  private value across own test accounts, XSS browser token, SSRF/XXE one-time callback, SQLi differential, cmdi/SSTI arithmetic canary, LFI
  marker with inert control. Web3 findings need a fork proof record: pinned block, exploit delta moves, negative control inert, output hash
  recorded (`priority_updates.py fork_proof`, PoC phase gate in `auditor_trio.py`). No record means NOT RUN, mismatch means refuted, classes
  without a checker stay leads. Unproven chains are labelled Possible, never Evidence-Backed. Before report: `repro_gate.py` via `hunt.py
  repro` (second agent, fresh context, dual-run).
4. Anti-duplicate twice: pre-hunt gate first (`hunt.py precheck` skips known bug homes before hunter work, empty corpus means incomplete,
  not clean), then dupe check before report (`skills/curated/dupe-check/`, `machine/dupe_predict.py`, living corpus from
  `priority_updates.py`). Being first is what gets paid.
5. Peer review tries to kill the finding: scope, impact, reproduction, severity in the program's own language, duplicates, fee terms. No
  firm or platform severity caps, the gate never overwrites claimed severity; it flags and asks for evidence beside the claim. Independent
  security researcher.
6. Browser work uses own test accounts only (`browser_agent.py auto`): scope allowlist checked per action, destructive and payment actions
  never proposed, HAR captured redacted, screenshot hashed per step, page text sanitized before quoting. CAPTCHA, phone, KYC, and payment
  are hard stops for the owner, never solved or bypassed. No snapshot means NOT RUN, not explored.
7. Wins become masked lessons, outcomes stay honest. Lessons are stored only after hosts, emails, IPs, tokens, cookies, and keys are masked
  (`evidence_verifier.py lesson_mask`); a lesson still carrying a secret pattern is refused, never stored. Recall ranks masked lessons
  against the observed surface. The outcome ledger counts pending reports as pending, excluded from the denominator; bounced is
  never-submitted, closed-known is duplicate. Pending is not a loss.
8. No fee, credit, or stake programs without a recorded decision from the owner.

## Hard lines

- Submit is the owner's decision. Stop at a draft report. There is no submit code path and none gets added; no reply, follow-up, or close
  decision goes out without the owner's go-ahead.
- No live target work without a named target, written scope, and the owner's go-ahead in the session.
- No C2, implants, webshells, or post-exploit frameworks, including for sandbox use. The sandbox lane is detection and hardening on local
  fixtures only.
- Private target lists and credentials never enter this repo. Credentials are referenced by env var name only, never by value.
- Upstream skill text keeps its license and attribution. AGPL material vendored here keeps its LICENSE file and attribution in
  `LICENSES.md`; CC-BY-SA material keeps its own license and is never relicensed.

## Working in this repo

- Prose is humanized English. Code, commands, paths, and numbers stay verbatim. No staged openers, no decorative bold labels.
  Draft writing follows `DESIGN.md` (humanizer skill, protected material, lint gate with NOT RUN denominator) and the loop keeps
  learning: `machine/humanize_learn.py` recalls masked edit/lint/outcome lessons before drafting, records each cycle after, and
  promotes recurring lessons as DESIGN.md proposals for the owner to merge, never auto-applied.
- Coverage over slimness. Do not delete skills to make the repo look tidy; the router solves context load.
- Verify before claiming: run the tests, read the output, then report. A failed check gets reported as failed, with the error.

```bash
python3 tools-ci/validate.py
python3 tools-ci/run_tests.py
python3 -m ruff check machine eval tools-ci release-qa
python3 eval/vuln_safe_runner.py baseline --split held-out
python3 eval/blind_pack.py self-test
```

## First task for a new model

Before hunting, run the blind benchmark in `eval/blind-pack/`: 46 held-out snippets, anonymized IDs, answer `vuln` or `safe` per case in
`predictions.json`, no per-case explanations. Score it against the recorded baseline, reliability gate included. A model that cannot beat
the keyword heuristic on held-out cases reviews findings; it does not hunt.
