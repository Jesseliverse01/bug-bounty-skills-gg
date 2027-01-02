# Hunt machine

Skills tell the agent what to look for. This is the part that
actually touches the target.

## Install

```bash
bash machine/install.sh
```

Everything lands in `~/workspace/hunt-machine/bin/`: subfinder,
httpx, nuclei, shuffledns, katana, ffuf, gotator, gau, anew,
waybackurls, massdns, dalfox, interactsh-client, plus dnsgen,
sqlmap, and arjun in a Python venv, a resolvers list, and a small
directory wordlist. You need Go and Python 3.

Two traps from my own install, both handled in the script. The
Python tools live in a venv because a user-site install breaks when
the system Python moves. It broke on mine. And Go builds keep their
cache inside the workspace, because compiling httpx, nuclei, and
katana died with "no space left on device" when the cache sat in a
small `/tmp`.

## Module index

Every module in `machine/`, one line each. A section above
explains the ones with a gate in the pipeline; this is the
complete list so nothing is undocumented.

- `ad_protocol_audit.py` — AD and Windows protocol audit: detection only.
- `agent_guard.py` — Agent guard lanes: decoys, config fingerprints, intercepts.
- `agent_quality.py` — Agent quality benchmark: disclosed cases, honest scores, no quality drop allowed through the regression gate.
- `ai_slop_lint.py` — AI-slop lint for report prose.
- `apimap.py` — apimap.py - endpoint x method x parameter matrix from an API spec.
- `approval_replay.py` — Approval gate and task replay for consequential actions.
- `archive_fork_probe.py` — Probe free public Ethereum RPC endpoints for archive access.
- `artex_bridge.py` — ARTEX bridge: talk to a self-hosted ARTEX instance over its REST API.
- `artex_delta.py` — ARTEX-class deltas, own-written.
- `attack-graph.py` — Attack graph store: Goal -> Intent -> Fact/Finding -> Asset, in one JSON file.
- `attack_path.py` — Attack path labels: Possible vs Evidence-Backed.
- `auditor_trio.py` — Auditor trio: graph hypotheses, phase PoC gate, dual converge.
- `auth_hardening.py` — Auth-lane hardening: adaptive rate limiting + session health.
- `auto_machine.py` — Auto machine core: one orchestration layer over the hunt tools.
- `autonomous.py` — Autonomous pentest engine: goal -> intent -> fact -> finding.
- `benchmark_lab.py` — Public benchmark lab runner with an honest denominator.
- `blitzstrike_filter.py` — Post-filter for BlitzStrike output: fewer require() false positives, plus the JavaScript SQLi string-concatenation cases it misses.
- `browser_agent.py` — Autonomous browser-agent lane, Playwright pattern, own-written.
- `budget_governor.py` — Budget governor: caps a hunt can actually feel.
- `bug_map.py` — Bug home map plus pre-hunt duplicate gate.
- `chain_plan.py` — Chain planning, tech fingerprint routing, and CVE enrichment.
- `checkpoint.py` — Per-phase hunt checkpoints: die mid-hunt, resume where you fell.
- `cross_protocol.py` — Cross-protocol chain modeling.
- `cve_intel.py` — CVE intelligence lane: known-vuln verdicts before deep hunting.
- `daemon.py` — vulnexgg daemon: queue, inbox trigger, resumable stages.
- `dashboard.py` — One-page local dashboard.
- `decompiler_lane.py` — Optional EVM decompiler lane.
- `deep_crawl.py` — Authenticated crawl of a single-page app, with the parts a plain link crawler cannot see.
- `defender_shield.py` — Defender shield: fingerprint, decoys, detection rules.
- `dns_health.py` — DNS egress health check with a DoH fallback resolver.
- `dupe_predict.py` — Dupe prediction with local semantic scoring, stdlib only, offline.
- `egress_guard.py` — Egress containment: resolve-once dial guard anti DNS-rebinding.
- `episodic_memory.py` — Episodic per-target memory across hunts.
- `evidence.py` — Evidence packager: turn a recon run folder (or findings JSON) into one evidence folder per finding, with secrets redacted.
- `evidence_media.py` — Capture screenshot and video evidence for one in-scope page.
- `evidence_verifier.py` — Evidence verifier, OS sandbox scope, masked lessons.
- `evm_quantum.py` — EVM post-quantum vault audit extension.
- `fetch_bitsec_corpus.py` — Fetch the pinned Bitsec / Dickson Wu Web3 audit corpus release.
- `foreign_benchmark.py` — Periodic foreign benchmark: DeFiHackLabs recall + Bitsec recall.
- `foreign_eval.py` — Foreign eval runner: measured checks against foreign-style targets.
- `fp_taxonomy.py` — False-positive taxonomy: every FP becomes a validation rule.
- `fuzz_pipeline.py` — Browser/native fuzzing pipeline: stage state machine + crash triage.
- `har_client.py` — HAR traffic to a typed API client, plus IDOR/auth test plans.
- `honesty_gate.py` — Coverage honesty gate: every planned lane gets a label, or the report is not ready.
- `human_report.py` — Engineer-to-engineer finding report, humanized by construction.
- `humanize_learn.py` — Self-learning loop for humanized draft writing.
- `hunt.py` — Hunt orchestrator: one state machine from scope to retest.
- `hunt_value.py` — Value wave lanes that connect the machine to real surfaces.
- `hypothesis.py` — Hypothesis engine: rank Critical/High candidates from surface facts.
- `idor.py` — IDOR candidate checker: replay URLs as attacker / victim / no-auth.
- `interactsh-poll.py` — interactsh-poll.py - run interactsh-client for a bounded time.
- `jsast.py` — Pull hidden endpoints out of an obfuscated JS bundle.
- `jsmine.py` — jsmine.py - mine API endpoints and (redacted) secrets from JS files.
- `knowledge_rag.py` — Local knowledge index over skills and the dupe corpus.
- `l1_node_audit.py` — L1 node consensus audit lane, deterministic and local.
- `manifest.py` — Version pinning and retest lifecycle for a hunt.
- `mcp_server.py` — vulnexgg MCP server over stdio.
- `multi_model_review.py` — Multi-model peer review: disagreement is the signal.
- `observability.py` — Structured logging and run metrics for the daemon and autonomous loop.
- `opplan.py` — OPPLAN, fresh-context dispatch, model tiers, defend loop.
- `oracle_sim.py` — TWAP and multi-source oracle manipulation simulation.
- `origin_waf.py` — Fingerprint the WAF/CDN in front of a target and rank origin leads.
- `outcome_ledger.py` — Outcome ledger: triage results feed back into hypothesis ranking.
- `packet_recorder.py` — Packet recorder for your own test traffic.
- `peer_review.py` — Adversarial peer review: try to kill a finding before triage does.
- `platform_dedup.py` — Check a draft finding against what a platform already knows.
- `priority_updates.py` — Six priority updates: proof, benchmark, harness, corpus, browser isolation, and real-outcome ledger.
- `privacy_gateway.py` — Privacy gateway: tokenize identifiers before a cloud model.
- `privy_wallet.py` — Privy connect-wallet lane for own test accounts.
- `probe.py` — Fenced probe gateway: the one way out to a target.
- `program_trust.py` — Program trust scorer: will this bounty program actually pay?
- `proof_capsule.py` — Proof capsules and machine oracles.
- `provision_accounts.py` — Provision two lawful test accounts for an in-scope bug bounty hunt.
- `provision_adapters.py` — Signup adapters that sit next to provision_accounts.py.
- `quality_learn.py` — Self-learning loop for agent quality.
- `quality_runner.py` — Run the agent-quality pack against real models, honestly.
- `quantum_audit.py` — Quantum security audit machine: callable, not just readable.
- `quantum_proof.py` — Quantum proof stage: potential finding -> proven, or it stays potential.
- `quantum_recall.py` — Automation recall for quantum vault audits.
- `quantum_system.py` — Quantum audit system: orchestration over the recall entry.
- `race.py` — Race-condition checker: fire N parallel requests at one explicit URL.
- `report.py` — Build REPORT.md from one recon/hunt run folder.
- `repro_gate.py` — Independent reproduction gate plus source-bound resume labels.
- `repro_runner.py` — Re-run a recorded PoC command and compare it against its hashes.
- `sandbox_postexploit.py` — Post-exploit sandbox lane: detection and hardening checks.
- `sc_ci.py` — Smart-contract CI template and analyzer report normalizer.
- `sc_decision_tree.py` — Smart-contract audit decision tree, enforced as a checklist.
- `sc_profiler.py` — Smart-contract triage profiler, deterministic, no ML.
- `scopeguard.py` — scopeguard -- strict, fail-closed scope validation for hunt targets.
- `self_fingerprint.py` — Self-fingerprint check: what your own traffic tells defenders.
- `self_learn.py` — Self-learning loop over the gg vuln-vs-safe eval.
- `skill_scan.py` — Static SkillSpector scan of the curated skills, with baseline.
- `slim_profile_check.py` — Profile contract for machine/install.sh: slim (default) vs full.
- `stitch.py` — Stitching layer: the seams between components, enforced in code.
- `submission_tracker.py` — Submission tracker: deadlines and follow-ups, never auto-submit.
- `swarm_scheduler.py` — Stigmergic swarm scheduler over the hunt blackboard.
- `tool_execution.py` — Gated external tool execution: catalog, doctor, argv-only plans, cache, process records, evidence cards.
- `proof_harness.py` — Dual-run control gate, fresh replay, review merge/drop, authz two-account pass, egress and consent plans, checkpoint limits.
- `autonomous_graph.py` — Dual asset/exploration graph, intent frontier, worker lease claims, fact expansion, coverage map, hash-chained checkpoint.
- `orchestrator.py` — Scheduler ticks, worker assignment by lane/capacity/load, budget and stop conditions, proof queue grading.
- `drain_web3.py` — Web3 drain taxonomy, invariant property plan, variant checklists, weird-token fixtures, fork canary grading.
- `tool_governance.py` — Governed tool execution, output sanitization, installer care.
- `traffic_native.py` — Traffic-native session graph, rules-as-data, remote nodes.
- `validation_gate.py` — Validation gate: a finding does not enter REPORT.md on a hunch.
- `vault.py` — Evidence vault: write-once capture with SHA-256 manifest + verify.
- `vulnexgg_cli.py` — vulnexgg one-command entry point.
- `web_critical.py` — Web critical lanes: RCE, SSRF, cache, smuggling, auth, prototype.
- `whitebox_run.py` — Whitebox run state machine with enforced coverage decisions.

## Recon pipeline

```bash
SCOPE_FILE=scope.txt bash machine/recon.sh <domain>
```

Eleven stages: subfinder passive, dnsgen permutation, shuffledns
resolve with wildcard filtering, httpx alive check, katana crawl
plus gau history, JS mining for endpoints and leaked secrets, ffuf
directory discovery, arjun parameter discovery, nuclei exposure
templates, dalfox XSS scan, sqlmap SQLi scan.

Every stage is best-effort. A stage that finds nothing, or a tool
that fails, never kills the stages after it. Target lists and run
times are capped, so one huge target cannot eat the whole day.

Output lands in `~/workspace/hunt-machine/runs/<domain>-<timestamp>/`.
Start with `interesting.txt`, then `js-secrets.txt`, `xss.txt`,
`sqli.txt`, and `nuclei.txt`. Secrets in the JS output are partly
redacted. They still count as secrets. Treat the run folder that
way.

## Scope, rate, auth

`SCOPE_FILE` holds one domain or `*.domain` per line. A target
outside it is refused before anything runs. `RATE_LIMIT` caps
requests per second for the tools that support it, 20 by default.

`SESSION_FILE` points at a Playwright storageState JSON. Cookies
for the target domain get passed to the crawl and scan stages, so
the pipeline can see behind a login. Cookie values are never
printed and never written into the run folder. Session files stay
out of git, out of chat, out of reports. The
`skills/curated/auth-session-manager/` skill covers keeping attacker
and victim sessions alive across a hunt. `provision_accounts.py` creates
those two test accounts lawfully when the program allows it: signup
form and OpenAPI detection, controlled email aliases, email verification
through a local inbox, IMAP, or a manual link or code, Playwright
storageState per role, session refresh, and throwaway EVM and Solana
sign-in wallets. Secrets stay mode 600 outside the repo and are never
printed. At a CAPTCHA barrier, when the program allows security testing,
the tool runs the capped `cbh-hunt-captcha-bypass` implementation probes
(omitted field, empty/null/zero, alternate endpoint, replay,
cross-endpoint binding, threshold-after-N) and records any hit as a
redacted finding candidate. No external solver. A sound CAPTCHA, phone,
KYC, payment, and terms barriers stop the run for a human.
Copy `machine/provision-accounts.example.json` to a private config path
and fill in aliases you control. Local proof:
`python3 machine/tests/test_provision_accounts.py`.

For blind XSS and SSRF, run `interactsh-client` in its own
terminal, then pass its domain as `INTERACTSH_DOMAIN`. Dalfox uses
it as the blind callback. The run folder gets a `blind.txt` with
the reminder, because the callback session is yours to watch.

## Sandbox proof

`machine/sandbox/lab.py` is a small local lab with planted bugs:
reflected XSS, IDOR, SQLi, local SSRF, exposed config and log,
plus one safe page that should not get flagged.
`machine/sandbox/run_eval.py` runs the machine tools against it on
127.0.0.1 and writes the score to `machine/SANDBOX-COVERAGE.md`,
pass or fail, as it happened. It is a Python lab I built here, not
Juice Shop or any external target.

## Report draft

```bash
python3 machine/report.py <run-dir>
```

Turns a run folder into `REPORT.md`: counts per file, findings per
source, severity left to triage. It is a draft for a human to
check. Nothing gets submitted anywhere by this repo. Reproduce a
finding yourself before you file it.

## Dupe check

`dupe-index/` indexes the old corpus repo by skill name, path, and
description, so a candidate finding can be checked against 945
known patterns without loading all of them. Query it before you
write a report, not after triage closes it as a duplicate.

In-scope domains only. The pipeline is loud by design. The passive
stages are quiet, permutation resolving and scanning are not.

## Active testers (after recon)

Recon finds doors, these knock. In-scope targets and accounts you own only.

- `apimap.py`: OpenAPI/GraphQL spec to endpoint matrix + IDOR candidates.
- `idor.py`: attacker/victim/no-auth replay diff across GET, POST, PUT,
  PATCH, and DELETE with a body template. Mutating methods need
  `--i-confirm-scope`.
- `race.py`: coupon/limit race tester with thread burst, HTTP/1.1
  last-byte sync, and HTTP/2 single-packet modes. Needs
  `--i-confirm-scope`, capped at 50.
- `program_trust.py`: scores whether a program will actually pay,
  from verified signals. Referee and appeal path, payout history,
  escrow, dup-close pattern, reward-table clarity, response
  behaviour, triager identity, safe harbor, program age. Unknown
  signals earn quarter credit and land on a missing-evidence list.
  The fee gate overrides any score. Skill:
  `skills/curated/program-trust-scoring/`.
- `fuzz_pipeline.py`: browser/native fuzzing pipeline as a state
  machine (build, seed, fuzz, triage, minimize, dedupe, reproduce,
  classify; a stage advances only with its artifact). Parses
  ASAN/UBSan crash logs into bug class, access, top frames, and a
  stack hash for dedupe, then classifies payable band and verdict.
  Triage and classification only, no weaponization. Skill:
  `skills/curated/browser-fuzzing-hunting/`. Lab:
  `labs/browser-fuzzing/`.
- `quantum_audit.py`: post-quantum audit machine, callable
  instead of read-only knowledge. Detects ML-DSA, ML-KEM,
  SLH-DSA, hybrid schemes, parameter sets, and pre-standard
  names in text or a source tree; checks exact FIPS 203/204/205
  key, signature, and ciphertext lengths, canonical encoding
  shape, context-string binding, signed-message field coverage,
  parameter-set downgrade, and hybrid leg removal; and runs a
  mutation sweep (truncate, extend, flip, context-swap,
  field-swap, downgrade, leg-drop) against safe and vulnerable
  verifier shapes. One `audit` call returns a verdict with the
  checks-not-run denominator named. Also folded in: a
  Wycheproof PQC vector runner gate (ML-KEM/ML-DSA supported,
  SLH-DSA coverage labelled NOT RUN, Apache-2.0 attribution, no
  vectors vendored), a TVLA constant-time lane gated at
  |t| > 4.5 with the KyberSlash/GoFetch taxonomy, a hybrid
  downgrade probe plan, CBOM readiness scoring with a migration
  queue, a formal-verification checklist in the
  mlkem-native/mldsa-native shape, and a fault taxonomy.
  PQClean is archived upstream and skipped. The skill router
  lifts the quantum lane automatically when the surface
  appears. Skills:
  `skills/curated/quantum-security-hunting/`,
  `skills/curated/solana-signature-vault-audit/`. Lab:
  `labs/quantum-audit/`.
- `evm_quantum.py`: EVM extension of the quantum machine.
  Draft precompile assumption checks (EIP-8051/8052/8355,
  RIP-7212 is P-256 classical), ERC-4337 UserOp binding,
  EIP-7702 classical control, hybrid legs, proxy admin,
  CREATE2 pubkey binding, verify-gas griefing. Skill:
  `skills/curated/evm-quantum-vault-audit/`. Lab:
  `labs/evm-quantum-vault/`.
- `quantum_recall.py`: automation entry for a quantum target.
  Takes an address, a GitHub repo, or a local path; fetches
  verified source and ABI read-only (Sourcify, then an
  Etherscan-compatible API when configured, GitHub, or local);
  infers the audit spec from evidence in the source, leaving
  unproven fields NOT RUN; runs the EVM quantum lane and the
  general quantum machine; returns one verdict with the
  denominator named. Episodic memory is recalled before the run
  and recorded after it. A failed fetch is incomplete with
  `source-fetch` in NOT RUN, never a silent pass. Lab:
  `labs/quantum-recall/`.
- `quantum_proof.py`: the proof stage. Generates a runnable
  Foundry PoC from the inferred vault spec, executes eight
  mutations (truncated signature, amount field-swap, context
  swap, hybrid leg-drop, nonce replay, cross-chain replay,
  cross-protocol replay, weak-key registration without proof
  of possession) against the target model and a safe reference
  verifier, local forge or fork simulation, never a live
  transaction. Potential upgrades to proven only on
  differential over-acceptance with balance-delta impact
  asserted, honest control passing, and the garbage negative
  control rejected; either-leg acceptance masks the PQ-leg
  attacks it hides. Evidence bundle hashes PoC sources,
  results, and forge output, with a provenance manifest beside
  the PoC. Wycheproof and CCTV vector runner with pinned
  SHA-256 corpus check, over-acceptance exits nonzero,
  crypto-condor adapter, Falcon boundary lengths, degenerate
  weak-key family. No forge means NOT RUN and the finding
  stays potential. Lab: `labs/quantum-proof/`.
- `quantum_system.py`: the orchestration system around the
  recall entry. Nine stages in a state machine (detect, recall,
  fetch, audit, mutate, proof, verdict, record,
  next-deeper-plan),
  stage order enforced, heartbeat and hash-locked checkpoint on
  every transition. Gates reuse the existing modules: program
  trust before fetch, budget governor before mutate, honesty
  gate at verdict, dupe prediction before record. Routing picks
  the EVM, Solana, or generic quantum lane from the fetched
  surface, and the final stage turns failed and NOT RUN checks
  into a deeper next plan checked against the repeat-hunting
  rule. Read-only, no transaction, no submit path.
- `dupe_predict.py`: local semantic dupe scoring, offline and
  deterministic. Word TF-IDF, a root-cause concept ontology (so
  paraphrases converge), and character trigrams blend over the
  945-entry dupe index plus the full text of every repo skill.
  Neighbours carry why they matched. Not a neural embedding;
  `dupe_predict.py eval` reports precision/recall on labeled
  paraphrase pairs. A prompt to read, not a verdict.
- `repro_runner.py`: re-runs a recorded PoC command in an isolated cwd
  with a clean environment, hashes output, and requires an inert
  negative control. Hygiene, not a security sandbox.
- `blitzstrike_filter.py`: post-filter for BlitzStrike output. Drops
  static `require()`/`include` false positives, adds JS SQLi string
  concatenation detection, fails open when source is unreadable.
- `interactsh-poll.py`: blind callback domain + interaction polling.
- `evidence.py`: run folder to redacted per-finding evidence package (WIB).
- `attack-graph.py`: Goal/Intent/Fact/Finding/Asset store; reports are
  rendered from recorded data, not model memory.
- `vault.py`: write-once evidence capture, SHA-256 manifest, tamper verify.
- `scopeguard.py`: fail-closed scope check recon.sh runs before anything:
  exact/wildcard/CIDR, exclusions win, URL tricks and metadata IPs refused.
  Tests: `python3 -m pytest machine/tests/` or run the test files directly.
- `web3/`: Slither analysis + Foundry fork/invariant templates, see `web3/README.md`.
- `validation_gate.py`: pre-report gate: in-scope target, reproduction
  steps, inert negative control, existing evidence, dupe-check, kill-list
  screening. A finding that fails does not enter the report draft as
  submittable. Self-test: `python3 machine/validation_gate.py self-test`.

BlitzStrike MCP (shinthink/blitzstrike, MIT) installs alongside the
machine from npm, pinned, outside the repo: wrapper
`~/workspace/hunt-machine/bin/blitzstrike`, state in
`~/workspace/hunt-machine/blitzstrike-home`. It is a second pair of
eyes for source taint (PHP especially), kill-list and dedup checks.
Recon, scope, race, OOB and reporting stay with the machine tools
above; they are already wired and tested here. No FOFA/HackerOne
keys are configured. See `skills/tools-skills/blitzstrike/`.

## Hunt orchestration

Four small tools keep a hunt honest about where it actually is. None
of them touches a target. They record, rank, review, and pin.

`hunt.py` is the state machine. A hunt moves through scope, recon,
hypothesis, hunt, validate, peer-review, report, and retest, in that
order. State sits in one JSON file, so you can stop and pick it up
days later. Each phase has exit criteria: closing recon needs a
surface artifact and at least one coverage ledger entry, closing the
hunt phase needs findings or a note saying the result was zero.
Skipping a phase, closing one without its artifact, looping back past
the loop budget, or running past the time budget all get refused.
The platform gate runs at init: `--platform sherlock` or
`--platform immunefi` refuses to start without a recorded
`--fee-decision`, because those platforms charge hunters. An unknown
fee status blocks closing scope until the program terms are checked;
an unstated fee is not proof of $0. Contest mode records
`--contest-deadline`, `--prize-pool`, and `--nsloc`, and advancing
past the deadline needs an override.
You can still force it with `--override-reason`, and the reason lands
in the state file where anyone can read it later. Attach an
attack-graph store and phase completions get written into it as
facts, in the same format `attack-graph.py` already uses.

```bash
python3 machine/hunt.py init --state hunt-state.json \
  --target example.test --scope-file scope.txt \
  --attack-graph graph.json
python3 machine/hunt.py cover --state hunt-state.json \
  --area "invoice API" --status covered --note "crawl plus js mine"
python3 machine/hunt.py advance --state hunt-state.json \
  --artifact surface.json
python3 machine/hunt.py status --state hunt-state.json
python3 machine/hunt.py report --state hunt-state.json --out HUNT.md
```

`hypothesis.py` ranks what to test first. Feed it the surface recon
found, as JSON, and it matches each item against a fixed rule table
for the classes that actually pay: broken access control, auth
bypass, payment logic, races, SSRF, upload RCE, injection, and the
Web3 set (reentrancy, oracle, contract access control, share
accounting, signature replay, flash loans, deployment config,
Solana Anchor, L2 rollups, Uniswap v4 hooks, Move, consensus
crypto). Scoring is plain arithmetic over value at risk, auth
boundary, state complexity, freshness, payable class, chain
potential, dupe risk, and effort. Dupe risk blends surface
signals with the semantic neighbour score from `dupe_predict.py`
(signal score as a floor, neighbours and reasons attached), so
known-pattern surfaces get their dupe-check before deep work
instead of after validation.
Same input, same order, every run. Each hypothesis comes with a test
plan, a negative control, kill criteria, and which skills and tools
to reach for. Sample inputs live in `machine/tests/fixtures/`, one
Web2 and one Web3.

```bash
python3 machine/hypothesis.py rank surface.json --format md
python3 machine/hypothesis.py rank surface.json --top 5 --out hypotheses.json
```

`peer_review.py` tries to kill a finding before triage does. It runs
the validation gate first, then attacks the claim: was there an
independent second reproduction, is the negative control concrete,
is the impact demonstrated or just worded hopefully, does the
claimed severity match what was shown, is dupe risk high, does a
kill-list class have a real chain, and do the evidence hashes still
match the files. It also checks the fee gate: a fee or stake program without a
recorded owner decision fails, and an unverified fee fails.
Severity calibration is generic independent-researcher reasoning:
quantified impact, Impact x Likelihood, severity_basis citing
the chosen program clause, and mitigations considered. No
auditor-firm or platform cap table is enforced, and the gate
never overwrites claimed severity: an accounting invariant
violation claimed High stays High, with evidence gaps flagged
beside it and the Impact x Likelihood read kept advisory. High and
Critical claims must carry structured records, not prose:
quantified impact, an object-form negative control, a
reproduction record with command, exit code, and output hash,
and a structured `dupe_check` from `dupe_predict.py` whose
likely-dupe neighbours need a written root-cause difference. A
strong finding passes. A weak one gets rejected with the exact
check that failed.

```bash
python3 machine/peer_review.py check findings.json --scope scope.txt
python3 machine/peer_review.py self-test
```

`manifest.py` pins what was tested so a retest means something. It
records the target commit or tag, chain, block, and contract
addresses, a hash of the scope snapshot, SHA-256 for every artifact,
tool versions, and each finding as open, fixed, retest, or closed.
`--config-file` snapshots deployment and runtime config the same
way; JSON keys are recorded with secret-looking values redacted, so
a retest diff shows which config keys moved without leaking values.
Status moves follow that lifecycle and keep a history. Diff two
manifests to see what moved between the hunt and the retest.

```bash
python3 machine/manifest.py create --out manifest.json \
  --target-name example --commit abc123 --scope-file scope.txt \
  --artifact findings.json --tool nuclei=3.2.0 \
  --finding F-1:"Cross-account invoice read":open
python3 machine/manifest.py verify manifest.json
python3 machine/manifest.py set-status manifest.json F-1 fixed
python3 machine/manifest.py diff manifest-old.json manifest.json
```

Tests for all four, including a full dummy hunt from init to
complete, live in `machine/tests/test_hunt_machine.py`. Run them
with `python3 machine/tests/test_hunt_machine.py`. Dummy data only,
no network.

Sandbox proof: `SANDBOX-COVERAGE.md`, `SANDBOX-FFUF-ARJUN.md`,
`web3/ANALYSIS-PROOF.md`. Keep any personal target shortlist in a
private local folder outside this public repo, and recheck program
scope and rules before every hunt.

## Fenced probe, self-learning, corpora, skill scan

`probe.py` is the one way out to a target: exact-endpoint scope
intersection (`scopeguard.py check-endpoint`), DNS rebinding
guard, pacing, GET/HEAD by default, mutating methods only with
`--allow-mutating` plus an approval hash bound to the exact
method, URL, and body, and a JSON receipt for every attempt.
`probe.py self-test` proves it against a local lab server.

`self_learn.py` closes the eval loop: Aha Cards from dev-split
failures, dedupe keys, proposed/accepted/backported lifecycle,
backport gate, regression set. `demo` shows two rounds with
numbers. The old private repo is local training/dupe data behind
it (`self_learn.py corpus` counts coverage, copies nothing).

`fetch_bitsec_corpus.py` downloads the pinned Dickson Wu Web3
audit corpus v1.3.0 into `machine/.cache/bitsec/` (gitignored)
and verifies checksums against `bitsec-manifest.json`. The
dataset is never committed. `dupe_predict.py --bitsec "<query>"`
searches it as a separate index; `dupe_predict.py bitsec-eval`
runs the leave-one-firm-out recall check.

`skill_scan.py` runs NVIDIA SkillSpector v2.14.0 static over
`skills/curated/`, suppressing only the reviewed false positives
in `skillspector-baseline.yaml`. It installs into the gitignored
cache on first use. Raw reports stay in the cache, uncommitted.

`chain_plan.py` routes recon facts to tests and plans chains:
technology fingerprint from headers, content, and ports mapped to
the test classes and tools this machine runs, dependency-ordered
chain steps with compound probability (planning priors by
validation tier, labelled as such) and critical-path time, and
offline CVSS 3.1 scoring with structured CVE enrichment. NVD
fetch is opt-in, and `cve --intel` adds KEV/EPSS urgency from
`cve_intel.py`. `evidence.py` links each finding step to its
redacted request/response packet files with hashes, renders a
kill-chain delivery table, and carries structured CVSS, impact,
and fix fields.

`cve_intel.py` is the CVE intelligence lane the paid platforms
aggregate: the feeds are free and keyless (CISA KEV, FIRST EPSS,
OSV, endoflife.date), so the aggregation lives here. Fingerprinted
inventory in, known-CVE version match, end-of-life flag, urgency
scoring with itemised arithmetic (KEV and its due date, EPSS and
7-day velocity, pre-KEV radar, CVSS, exposure, EOL), exposure-aware
ranking, and a known-issue signal for the dupe check. Distro
backport markers lower match confidence instead of false-flagging.
Offline by default; `--fetch` pulls and caches, stale cache is
labelled, a failed source is NOT RUN in the denominator. Patterns
own-written after exploitpulse (MIT), threat-finder (Apache-2.0),
patchorder (MIT), and endoflife.date (MIT); grype/syft and
vulnerability-lookup are pointers only, the latter AGPL. Lab:
`labs/cve-intel/`. The lane is automated end to end: scheduled
feed refresh (`cve_intel.py refresh --watch watch.json`, also
`daemon.py refresh`), a six-stage workflow with gates
(fingerprint, match, urgency, exposure, dupe-signal, verdict),
hunt init integration (`hunt.py init --cve-inventory`, incomplete
verdict gates hypothesis), and a daemon `cve-intel` stage.

`web_critical.py` is the Web2 critical-lane machine: RCE, SSRF,
cache poisoning/deception, request smuggling, auth bypass
(JWT/OAuth/SAML/reset), and prototype pollution in one
automation pass. Source sink scan plus observed-behaviour spec
audit, lane chaining into impact shapes, verdict with a NOT RUN
denominator, and a next plan naming each lane's proof
requirement. Potential never upgrades without executed proof
and a negative control; nothing sends requests to a target.
Patterns own-written after PayloadsAllTheThings (MIT),
ysoserial (MIT), phpggc (Apache-2.0), smuggler (MIT), and
server-side-prototype-pollution (MIT); jwt_tool and SSTImap
(GPL-3.0) and PortSwigger research (NOASSERTION) are ideas
only. Lab: `labs/web-critical/`. MCP: `web_critical_scan`,
`web_critical_audit`, `web_critical_auto`.

`defender_shield.py` is the shield lane: own-traffic
fingerprint against defender artifact catalog classes
(framework markers, tool-default user agents, probe bursts,
missing attribution), decoy and honeytoken scan of recon
material with redacted context and a record-only action, and
Sigma plus Suricata rule generation from a finding spec for
the report. `auto` runs fingerprint, decoy, and detection
stages into one verdict with a denominator; it fires no
requests. Patterns own-written after ThreatDefence
agentic-attack-detections (MIT); no rules or IOC data copied.
Lab: `labs/defender-shield/`. MCP: `defender_traffic`,
`defender_decoys`, `defender_rules`, `defender_auto`.

`sc_decision_tree.py` routes a Solidity tree through the
classic-class order before specialty passes: proxy, external
call, token/ETH, signature, randomness, DeFi, CREATE2. The scan
detects surfaces with line evidence, emits 26 mandatory checks
across the seven surfaces, and routes each surface to its deep
skill. Every check starts NOT RUN; a surface the pattern scan
misses is not-detected, never proven absent. `apply_results`
resolves checks as pass, fail, or not-applicable with a written
reason, and completion is refused while any check is
unresolved. Pattern order own-written after yaklang/hack-skills
smart-contract-vulnerabilities (MIT); no text copied. Lab:
`labs/sc-decision-tree/`. MCP: `sc_tree_scan`, `sc_tree_auto`,
`sc_tree_apply`.

`sc_profiler.py` ranks contracts for audit order when scope
holds dozens: bytecode Shannon entropy and dangerous-opcode
frequency from a PUSH-aware disassembly (push data never
counts as an opcode), weighted source keywords, and graph
reachability, multi-hop BFS from external entries to sink
functions. Points are itemised, the hypothesis multiplier is
clamped 0.7 to 1.3, and missing bytecode or source is NOT RUN
in the denominator. The score is a triage signal, never a
finding, and there is no ML dependency. Feature ideas
own-written after SCsVulLyzer (GPL-3.0 pointer) and graph
idea after HOGAT (no license, pointer); nothing taken.

`sc_ci.py` is for repos the owner controls, not targets:
`render` emits a pinned GitHub Actions workflow (exact action
and tool versions, read-only permissions, Slither fail-on
gate with SARIF, Echidna property mode with recorded seed and
corpus), `check` flags floating action tags in any workflow,
and `normalize` folds Slither, Echidna, and Mythril reports
into one deduped severity-gated verdict where a missing
analyzer is NOT RUN, never clean. Packaging idea own-written
after outdef contract-vulnerability-action (MIT); its stale
unpinned example was not taken. Lab: `labs/sc-profiler-ci/`.
MCP: `sc_profile`, `sc_rank`, `sc_profile_auto`,
`sc_ci_render`, `sc_ci_check`, `sc_ci_normalize`.

`l1_node_audit.py` is the Bitcoin-style L1 lane: `audit`
grades an observed-configuration spec across 26 checks
(UTXO atomicity, issuance, reorg restore, script/Taproot
binding, P2P length caps and panic containment, mempool
policy split, Plonky2/STARK zk-PoW public-input binding and
verifier-failure rejection, XMSS index state, SPV filter
omission, wallet change and RPC), `scan` flags Go/Rust/C
surface signals, `diff` classifies fork files against
upstream by hash so inherited code is priced as upstream-dupe
risk and new consensus code ranks first, `harness` and
`fuzz` emit the regtest plan and deterministic malformed
P2P seed cases as data. It opens no sockets; findings stay
potential until regtest reproduction with a negative
control, and unobserved checks are NOT RUN. Skill:
`l1-node-consensus-audit`. Lab: `labs/l1-node-consensus/`.
MCP: `l1_audit`, `l1_scan`, `l1_diff`, `l1_auto`.

`swarm_scheduler.py` runs lanes stigmergically: findings
deposit pheromone weight by severity and validation on a
thread-safe blackboard, weight decays with a half-life, lanes
wake when trigger-class weight crosses threshold, and awakened
lanes dispatch concurrently to a worker pool (`run`, measured
max_in_flight, handler errors isolated, a lane never re-runs on
the same trigger set). Handler deposits land back on the board
and can wake further lanes in the next round; same-asset
findings emerge as chain candidates and a budget cap queues the
rest. Weight is a scheduling signal, never proof.
`benchmark_lab.py` reports the full denominator: total,
runnable, build-failed, start-failed, solved; solve rate over
runnable and over total, headline over a partial denominator
refused. `public` runs real lab lifecycles (build, start,
health-wait, HTTP probe, teardown) for docker labs like Juice
Shop, compose labs like crAPI, and local command labs; a lab
that cannot build or start (no docker, no compose file) puts
every case in that bin as NOT RUN, never solved by absence.
Manifest: `labs/public-benchmark/manifest.json`.
`egress_guard.py` resolves once, checks every IP against scope
and special ranges, pins the dial IP with original Host and
SNI, and refuses a changed second resolution as rebinding.
`probe` dials the pinned IP itself (TLS SNI stays the hostname,
one bounded GET, body hashed); `jail` executes the kernel jail:
a child in a fresh network namespace proves neither the pinned
target nor an off-scope control is reachable, with nftables
inside the namespace attempted and labelled honestly. Patterns
own-written after Armur-Ai/Pentest-Swarm-AI (AGPL-3.0, pointer
only); no code or text copied. Labs:
`labs/swarm-benchmark-egress/`, `labs/public-benchmark/`. MCP:
`swarm_auto`, `swarm_schedule`, `swarm_run`, `benchmark_run`,
`benchmark_public`, `egress_check`, `egress_plan`,
`egress_probe`, `egress_jail`.
`repro_gate.py` is the confirmation seam. A finding confirms only
when a second agent, working from the claim and PoC with fresh
context, reproduces it and the harness executes the dual run:
attack shows the effect, control stays inert, outputs hash-bound.
`evaluate` grades a recorded finding (missing evidence is NOT RUN,
never a pass), `dual-run` executes attack and control through
`repro_runner.py` and grades the result. `machine/hunt.py` refuses
the report phase until the verdict is confirmed or a skip reason is
recorded. The same module binds resume to source:
`source_fingerprint` hashes a tree, `resume_verdict` refuses resume
against changed source, and a partial record keeps its partial
label, so partial never reads as clean. Checkpoints carry the
fingerprint and partial label when written with a source path.
Patterns own-written after openhackai/OpenHack (AGPL-3.0, pointer
only); no code or text copied. Lab: `labs/repro-gate/`. MCP:
`repro_evaluate`, `repro_dual_run`, `source_fingerprint`,
`resume_verdict`.

`traffic_native.py` is the traffic-native seam. Exchanges
from every account ingest into a thread-safe live session graph:
accounts, roles, credential fingerprints (hashes only, raw
secrets never stored), normalized endpoints, and the auth
matrix cell each exchange proves. Missing cells are emitted as
the swap test plan; a low role succeeding on a privileged
endpoint is a potential candidate, never a finding. HAR ingest
is supported per account. Rules are versioned JSON data over
method, path, status, headers, and body; canary verification
is three gates (attack fires, baseline silent, responses
differ) with missing evidence NOT RUN. Remote nodes pair by
Ed25519 identity and pinned fingerprint, tasks and results
travel as signed envelopes with expiry and replay refusal, and
execution is allowlisted local handlers only; transport to a
real remote node is labelled NOT RUN, not claimed. Patterns
own-written after CyberStrikeus/CyberStrike (AGPL-3.0, pointer
only); no code or text copied. Lab: `labs/traffic-native/`.
MCP: `session_graph`, `traffic_rule_eval`, `traffic_canary`,
`node_pair_verify`, `traffic_auto`.

`ad_protocol_audit.py` grades observed AD and Windows
protocol configuration: SMB signing and SMB1, LDAP signing,
channel binding and anonymous bind, Kerberos
pre-authentication and encryption types, NTLM version and
EPA, LLMNR/NBT-NS fallbacks, and delegation. A capture leg
plus a target leg labels a relay chain possible, never
proven; checks not observed are NOT RUN. Detection only: no
relay, ticket forging, roasting, poisoning, or NTDS
extraction. Patterns own-written after the protocol coverage
of TheManticoreProject/Manticore (MIT); no code or text
copied. Lab: `labs/ad-protocol/`. MCP: `ad_audit`, `ad_scan`,
`ad_auto`.

`tool_governance.py` is the gate every external tool passes
before it runs. The registry knows each hunt tool's CLI grammar
by flag role, so headers and wordlists never read as targets
while target-list files are read and scope-checked line by
line. Blocked flags carry reasons (sqlmap `--os-shell`, nmap
`-iL`, proxies, config files, output files), unknown flags are
refused, rate caps are injected when the caller omitted them,
execution is argv-only with no shell, and timeout, output, and
launch rate are bounded. Tool output comes back sanitized:
terminal and bidi controls stripped, AI-addressed lines
replaced by hash markers. The same module runs installer care:
read-only `doctor`, `dry-run` that writes nothing, session
snapshots with exact-byte rollback, and a five-day dependency
cooldown with unknown release dates NOT RUN. Patterns
own-written after 26zl/cybersec-toolkit (MIT); no code or text
copied. Lab: `labs/tool-governance/`. MCP: `tool_gate_check`,
`tool_gate_run`, `output_sanitize`, `installer_doctor`,
`installer_dry_run`, `governance_auto`.

`bug_map.py` is the bug home map and the pre-hunt duplicate
gate. Seventy classes, 35 classic and 35 modern, each with its
home area, the surface signals that say the home exists, and the
lane that hunts it: SQL injection lives in database-backed
queries, stored XSS in comments and profiles, oracle
manipulation in liquidation pricing. `map` ranks homes against
observed surface with the unobserved denominator named.
`precheck` is anti-duplicate pass one, before the hunter works:
planned areas are checked against known-issue records, a home
whose bug is already found is skipped with the record as the
reason, and an empty corpus is incomplete, never clean.
`machine/hunt.py` refuses the hunt phase until the precheck is
recorded or a skip reason is written; the post-finding dupe
check stays as pass two. Hypothesis output carries the mapped
homes and the pre-hunt action. Lab: `labs/bug-map/`. MCP:
`bug_catalog`, `bug_map_surface`, `pre_hunt_check`,
`bug_map_auto`.

`auditor_trio.py` is the graph, phase, and dual-auditor lane.
A knowledge graph of functions, state, and sinks yields
multi-hop entry-to-sink hypotheses in a loop that expands one
hop per pass until nothing new appears. Eight phases run in
order and the PoC gate blocks verify and report until a proof
of concept is recorded as run (command, zero exit, output hash,
inert negative control), so analysis alone never advances. The
dual-auditor pass runs a plain-language lens against a
state-inconsistency lens for up to six passes, dropping
candidates refuted by evidence until the set is stable.
Benchmark integrity rides along: a reliability gate (three
runs, two must find every Critical/High, no partial credit,
fewer runs NOT RUN) and an anti-hardcode screener that
fingerprints agent code for case-id branches, answer tables,
and ground-truth literals. Lab: `labs/auditor-trio/`. MCP:
`graph_hypotheses`, `poc_phase_gate`, `dual_audit`,
`reliability_gate`, `anti_hardcode`, `auditor_trio_auto`.

`priority_updates.py` is the six-update lane. Fork proof:
pinned-block Foundry scaffold plus differential grade (exploit
delta moves, negative control inert, no records NOT RUN).
Disclosed blind pack: provenance-validated cases scored with
the 2-of-3 reliability rule. Light harness: deterministic
parser-fuzz seeds and upstream differential ranking, no node
build. Living dupe corpus: platform, episode, and ledger
records merged, deduped, stale-flagged for the pre-hunt gate.
Blood Browser stays optional and isolated (localhost, no
secret mounts, scope allowlist, sanitized output); Chromium
remains the evidence browser. Real outcomes adapt sent,
acknowledged, in-review, closed-known, and paid report states
into ledger weights with pending excluded from the
denominator. Lab: `labs/priority-updates/`. MCP: `fork_proof`,
`blind_pack_score`, `light_harness`, `living_corpus`,
`blood_plan`, `real_outcomes`, `priority_auto`.

`browser_agent.py` is the autonomous browser lane, Playwright
pattern, own-written, no browser bundled. The session plan is
fail-closed: own test accounts only, credentials referenced by
env var name, scope allowlist required, egress guard and output
sanitizer on, screenshot hashing and HAR capture on, CAPTCHA,
phone, KYC, and payment as hard stops for the owner. The action
loop ranks navigate, click, fill, and submit proposals from page
snapshots toward bug-home surfaces, checking every target
through scopeguard first and skipping out-of-scope, visited, and
destructive actions with reasons. A recorded run replays
snapshots, hashes each as screenshot evidence, sanitizes page
text before quoting it, and emits a redacted HAR record for
`har_client.py`; no snapshots is NOT RUN. The generated
Playwright scaffold runs on the operator machine with route-level
scope abort, HAR recording, and per-step screenshot hashes.
Lab: `labs/browser-agent/`. MCP: `browser_plan`,
`browser_actions`, `browser_run`, `browser_scaffold`,
`browser_auto`.

`evidence_verifier.py` is the canary evidence lane, own-written.
A model never decides a bug: `canary_plan` mints a per-class
challenge whose expected value stays with the verifier as a
hash, and `verify_evidence` grades recorded observations
deterministically. IDOR needs a private value read by a
different own test account, XSS execution in a real browser
reporting the verifier token, SSRF and XXE a one-time callback
fired exactly once, SQLi a boolean and time differential,
command injection and SSTI an arithmetic result only the
verifier held, LFI a passwd marker with an inert
nonexistent-name control. No record is NOT RUN, a mismatch is
refuted, classes without a checker stay leads, and claimed
severity is preserved verbatim. Scope enforcement moves to the
operating system: `sandbox_plan` validates fail-closed (scope
hosts named, home and secrets hidden, only the hunt directory
writable, network default-deny with a scope allowlist, kill
switch, log before exec, resource limits) and emits a
bubblewrap argv plus a netns and nftables plan the operator
runs; `command_check` grades one argv against the plan before
it may execute. Wins become masked lessons: hosts, emails,
IPs, tokens, cookies, and keys are masked before storage, a
lesson still carrying a secret pattern is refused, and recall
ranks masked lessons against the observed surface. Lab:
`labs/evidence-verifier/`. MCP: `evidence_canary`,
`evidence_verify`, `sandbox_scope_plan`,
`sandbox_command_check`, `lesson_mask`, `lesson_recall`,
`evidence_auto`. MCP grows to 171 tools, still no submit tool.

## Humanize self-learning loop

`humanize_learn.py` closes the loop under `DESIGN.md`. Edits,
lint runs, and report outcomes feed a masked append-only ledger:
patterns an edit removed become lessons, protected material that
moved becomes a warning, lint clean rate gets a denominator, and
outcomes teach what triagers accepted, with pending excluded
from the decided denominator. Recall ranks lessons before the
next draft; lessons seen three times or more are promoted as
`DESIGN.md` or lint proposals for the owner to merge, never
auto-applied. Lessons still carrying a secret pattern after
masking are refused. Lab: `labs/humanize-learn/`. MCP:
`humanize_record_edit`, `humanize_record_outcome`,
`humanize_recall`, `humanize_auto`. MCP grows to 175 tools,
still no submit tool.

## Agent quality benchmark

`agent_quality.py` is the evaluation layer under
`QUALITY.md`, with scoring detail in `BENCHMARK.md`: disclosed cases with provenance only
(`eval/agent-quality/cases.json`, 12 seed cases), per-lane
detection/proof/dupe/report precision-recall-F1 over an
explicit denominator, NOT RUN cases staying in that
denominator, claimed severity preserved verbatim, 2-of-3
reliability on Critical/High, a hash-verified baseline with a
regression gate that blocks any lane, composite, denominator,
or NOT RUN drop past tolerance, and same-pack model
comparison with cost and time per solved case. No recorded
runs means NOT RUN, never a score. Lab: `labs/agent-quality/`.
MCP: `quality_validate`, `quality_score`,
`quality_regression`, `quality_compare`, `quality_auto`.
MCP grows to 180 tools, still no submit tool.
`quality_runner.py` produces the recorded runs: DeepSeek,
Qwen, and HY wired by `BENCH_*` env var names only, blind
prompts from `eval/agent-quality/prompts.json`, three runs
per model, class-alias detection grading, dupe flag, and
the humanize lint as the report gate. Text-only runs score
the proof lane as NOT RUN and cap composite at 0.65; no
key in env means blocked by missing env var name, no
bundle, no score. Baseline freezing is owner opt-in.

## Quality self-learning loop

`quality_learn.py` connects the benchmark to the self-learning
loop in `QUALITY.md`. Each recorded run becomes masked lessons in an
append-only ledger outside the repo: lane gaps and the weakest
lane, false positives, severity mismatches with the claim
preserved verbatim, lane and composite drops or improvements
against the baseline, and regression blocks or passes as
learning signals. Recall ranks lessons by lane weakness from
the latest scored run before the next benchmark or hunt.
Lessons seen three times or more are promoted as `BENCHMARK.md`
or `DESIGN.md` proposals for the owner to merge, never
auto-applied. Pending and NOT RUN runs are excluded from the
learning denominator, and a partial run never counts as
scored. Lessons still carrying a secret pattern after masking
are refused. Lab: `labs/quality-learn/`. MCP:
`quality_learn_record`, `quality_learn_recall`,
`quality_learn_promote`, `quality_learn_auto`. MCP grows to
184 tools, still no submit tool.

## Value wave: hands for the gates

`hunt_value.py` connects the machine to real surfaces
without weakening a gate. Wave 1 external tools (nuclei,
subfinder, httpx, katana, ffuf, dalfox, sqlmap, interactsh,
foundry, slither, echidna, medusa, heimdall) register with
their official repo and license as optional subprocesses;
GPL and AGPL tools stay subprocess-only and their code is
never copied in. A plan is argv only, the target host must
sit inside the named scope, and running still needs the
sandbox plan. Output normalizes into leads with claimed
severity verbatim; a lead is never a finding until the
evidence verifier or a fork proof record decides. Semantic
root-cause dupe fingerprints bug class, sink, and
precondition after synonym canonicalization, so reworded
duplicates match and related records mean hunt to
differentiate, never auto-skip. Context compaction pins
scope, decisions, gaps, NOT RUN, and claimed severity
verbatim and counts what it drops. The attack surface graph
fits hosts, endpoints, lanes tried and open, leads with
proof status, and the decision trace on one page. The
recorded hunt pipeline runs precheck to draft with NOT RUN
kept in the denominator, stage records hash-chained in a
ledger outside the repo, and no submit stage at all. Model
routing writes the lane defaults down (DeepSeek brain, Qwen
swarm volume, HY frontend) and replaces them with measured
benchmark scores when a recorded run supplies them; until
then the basis reads default-unmeasured. Lab:
`labs/value-wave/`. The agent quality benchmark regression
gate runs in CI through `eval/quality_regression.py` in
`tools-ci/run_tests.py`. MCP: `value_tools`,
`value_tool_plan`, `value_normalize`, `value_dupe`,
`value_compact`, `value_graph`, `value_pipeline`,
`value_route`, `value_auto`. MCP grows to 193 tools, still
no submit tool.

## Privy connect wallet: own test accounts, gated signing

`privy_wallet.py` plans the Privy connect flow that Web2 and
Web3 targets put in front of a hunt. Embedded wallets log in
by email one-time code, OAuth, or passkey and stay
self-custodial under the test account session. External
wallets connect by SIWE on EVM and SIWS on Solana, signed in
the owner's own test wallet. Session signer delegation is a
bounded grant only: named chains, contracts, and methods, a
value cap, and an expiry, with wildcards refused. Server
wallets are custodial under an authorization key and need the
owner decision recorded before creation. The app secret and
authorization private key are referenced by env var name
only; secret values and one-time codes in a plan, gate
request, or evidence record are refused outright. The target
host must sit inside the named scope and the account must be
the hunter's own test account, fail closed. Every signature
passes the sign gate: value, mainnet transactions, spender
approvals, and signer grants stop for the owner, unlimited
approvals are refused, and delegated signatures must stay
inside the grant bounds. Evidence records the wallet address
and chain, masks the Privy user id, hashes the public record,
and stays NOT RUN until a connect is actually recorded; proof
stays NOT RUN without a signature or transaction hash. Lab:
`labs/privy-wallet/`. MCP: `privy_catalog`, `privy_plan`,
`privy_sign_gate`, `privy_evidence`, `privy_auto`. MCP grows
to 198 tools, still no submit tool.

## Agent guard: decoys, fingerprints, intercepts

`agent_guard.py` holds the three gate shapes taken own-written
from the artex-arsenal-kit comparison, with the C2 adapters,
redirectors, stealth profiles, and sync installer left out.
Decoy detection scans artifact records or a local tree read-only
before anything is opened, imported, or executed: pickle
payloads, shadowed bytecode with no source, hostile git config
keys, hidden form decoders, helper-binary lures, canary markers,
symlink escapes, and macro documents. A high-risk marker blocks
execution, and an empty scan is NOT RUN, never clean. The
fingerprint audit checks the agent's own config for assessment
labels, identifying user agents, update checks, browser sharing,
telemetry, verbose noise, and secret values sitting where an env
var name belongs; values are redacted, never echoed. Intercept
rules gate command shapes: piped remote shells, secret access,
and flagged decoys are denied outright, while clone, install,
download, destructive, privilege, and fresh-artifact execution
ask for the recorded owner decision. MCP presets for analysis
tools ship disabled by default over stdio-local transport and
only validate as enabled with the owner decision, a pinned
version, and the binary sha256 on record; remote endpoints and
shell command strings are refused. Nothing here dials a network,
executes an artifact, installs a tool, or starts a server.
Lab: `labs/agent-guard/`. MCP: `guard_decoy`, `guard_decoy_tree`,
`guard_fingerprint`, `guard_intercept`, `guard_presets`,
`guard_preset_validate`, `guard_auto`. MCP grows to 222 tools,
still no submit tool.

## Gated tool execution: catalog, doctor, plan, record

`tool_execution.py` holds the execution shapes taken own-written
from the HexStrike AI comparison, with the server left out. The
catalog registers Wave 1 tools from `hunt_value.py` plus Wave 2
recon and code scanners with official repo, license, binary,
argv template, bug homes, and risk class; credential harvesting,
password cracking, payload generation, and exploit generation
have no catalog entry. The doctor reports missing binaries as
NOT RUN. An execution plan fails closed: named scope is
required and an empty scope refuses, the target host must sit
inside the scope, argv is a list starting with the catalog
binary, shell strings, shell metacharacters, and secret values
in argv are refused, a validated sandbox plan is required, and
intrusive tools need the recorded owner approval. Cache keys
bind scope, tool, tool version, and argv hash. Process records
carry status, exit code, duration, capped output with a full
sha256, and normalized leads only; findings stay 0 and proof
stays NOT RUN until the evidence verifier or a fork proof
record decides, with claimed severity verbatim. Evidence cards
render one lead for the surface graph, and ranking orders lead
sources by bug home. Nothing here dials a target, starts a
server, or runs a tool. Lab: `labs/tool-execution/`. MCP:
`exec_catalog`, `exec_doctor`, `exec_plan`, `exec_cache`,
`exec_record`, `exec_card`, `exec_rank`, `exec_auto`. MCP grows
to 230 tools, still no submit tool.

## Proof harness: dual-run, replay, consent

`proof_harness.py` grades proof records own-written from the
OpenHack comparison: dual-run attack confirmed and legitimate
control failed, fresh replay from written steps, review
merge/drop, authorization two own accounts in different
tenants, egress only-exit pacing and log, double consent with
engagement marker fail-closed, checkpoint spend, time, and
coverage. Missing proof is NOT RUN, claimed severity stays
verbatim, and nothing dials a target or executes a PoC. Lab:
`labs/proof-harness/`. MCP: `proof_dual`, `proof_replay`,
`proof_review`, `proof_authz`, `proof_egress`, `proof_consent`,
`proof_checkpoint`, `proof_auto`. MCP grows to 238 tools,
still no submit tool.

## Autonomous workflow: dual graph, frontier, claims

`autonomous_graph.py` holds the workflow shapes own-written
from the ARTEX comparison. The asset graph records in-scope
assets and containment; the exploration graph records intents,
dependencies, claims, outcomes, and expanding facts. Frontier
scoring weighs value at risk, coverage gap, confidence,
novelty, and chain potential against cost, risk, and attempts.
Workers claim intents under a lease with heartbeat, expired
leases reclaim to the frontier, and same-asset claims conflict
unless parallel asset work is allowed. Completion records a
lead only with proof NOT RUN and claimed severity verbatim;
new facts expand only inside named scope and live semantic
twins are refused. Coverage maps asset and bug-home cells with
NOT RUN in the denominator, and every transition is
hash-chained for checkpoint resume. Scope fails closed,
mutating and intrusive intents need recorded owner approval,
budget exhaustion blocks visibly, and submit stays owner
decision. Nothing dials a target, runs a tool, or starts a
server. Lab: `labs/autonomous-graph/`. MCP: `auto_graph`,
`auto_frontier`, `auto_claim`, `auto_heartbeat`,
`auto_complete`, `auto_coverage`, `auto_checkpoint`,
`auto_workflow`.

`orchestrator.py` is the dispatcher over that graph. Plan builds
the graph with a worker roster and policy; each tick reclaims
expired leases, checks hard stop conditions (spend, time,
rounds, no progress, coverage target, blocked-only frontier),
and assigns frontier intents by lane, home, capacity, and load
with heartbeat due times. Ingest records worker outcomes and
queues leads into proof grading: review, fresh replay, dual-run,
proven only when replay and dual-run both confirm, missing gates
NOT RUN in the denominator, claimed severity verbatim. Status
maps the run onto recorded pipeline stages with draft NOT RUN
and no submit stage; run replays scripted outcome records
deterministically. Nothing dials, executes, or submits. Lab:
`labs/orchestrator/`. MCP: `orch_plan`, `orch_tick`,
`orch_ingest`, `orch_proof`, `orch_status`, `orch_run`,
`orch_checkpoint`, `orch_auto`. MCP grows to 254 tools, still
no submit tool.

`skill_governance.py` keeps the 643-skill corpus from piling up
duplicates: audit over skill records flags duplicate
description, keyword and section overlap, stale, oversized,
missing trigger, and linked-file gaps with the corpus size as
denominator and an empty corpus incomplete, never clean.
Duplicate pairs become owner-merge proposals naming which skill
to keep, pitfalls from real sessions become strengthen
proposals with verification and trigger additions, and a new
skill passes the TDD gate only with a clear trigger, no
duplicate description, and every pressure scenario run and
passed; unrun scenarios stay NOT RUN. Nothing auto-edits,
merges, archives, or deletes a skill. Lab:
`labs/skill-governance/`. MCP: `skill_audit`, `skill_merge`,
`skill_strengthen`, `skill_tdd`, `skill_gov_auto`. MCP grows
288 to 293 tools, still no submit tool.

`chain_aggregation.py` is the hold-the-draft rule as machine
checks: a found lead is parked HELD instead of drafted, pairing
candidates rank by shared trust boundary and provides/requires
capability links, chain search records rounds and probes inside
a budget with an explicit stop reason, and aggregate severity
is assessed from the impact the assembled chain reaches, never
by adding lead severities, with claimed severities verbatim.
The draft gate opens only for an assembled chain or a lead the
recorded search exhausted; a budget stop leaves extend-or-draft
to the owner. Lab: `labs/chain-aggregation/`. MCP: `chain_hold`,
`chain_pair`, `chain_search`, `chain_aggregate`, `chain_auto`.
MCP grows 295 to 300 tools, still no submit tool.

`loop_readiness.py` is earned autonomy as machine checks: a
lane climbs L1 report-only, L2 assisted, L3 unattended only on
recorded verifier accuracy weighted toward recent runs and
spanning enough days, with a kill switch required for L3.
The audit score weights recent runs far above files on disk,
state older than thirty days is rot and caps the score,
resolved state prunes and unknown ids surface, attempts cap
per item in a ledger and escalate to the owner, the daily
budget turns report-only at eighty percent and stops at the
cap or kill switch with no agent self-raise, and prose rules
versus machine policy divergence is reported, never
auto-rewritten. Lab: `labs/loop-readiness/`. MCP:
`loop_level`, `loop_audit`, `loop_state`, `loop_attempts`,
`loop_budget`, `loop_sync`, `loop_auto`. MCP grows 300 to
307 tools, still no submit tool.

`forge_runner.py` makes the fork proof actually run instead
of stopping at a plan. The doctor finds the Foundry binary
on PATH or in `~/.foundry/bin`, where foundryup installs it
off PATH by default, and reports NOT RUN with the install
step when it is absent. Runs are argv-only `forge test`,
scope fail-closed, timeout and output capped, recorded with
exit code, pass and fail counts, duration, forge version,
and an output hash. Fork mode needs the RPC endpoint as an
env var name only, a pinned block, and a recorded owner
approval; the endpoint value is resolved at exec time and
never written into the record. Grading needs the attack
test passing and the inert control failing at the same
pinned block, both with output hashes, or the claim stays a
lead with claimed severity verbatim. There is no broadcast
path. Lab: `labs/forge-runner/` executes a local Vault
fixture for real when forge is installed and asserts NOT
RUN when it is not. MCP: `forge_doctor`, `forge_plan`,
`forge_run`, `forge_grade`, `forge_auto`. MCP grows 346 to
351 tools, still no submit tool.

`recorded_seams.py` closes the four lanes that used to stop
at a plan. A HAR captured from the owner's own test account
is ingested with named scope, credential headers and
sensitive query values redacted before storage, out-of-scope
and malformed entries counted in the denominator, endpoint
shapes inventoried, and a session hash recorded; no HAR or
no in-scope entry is NOT RUN. The tool lane executes a
catalog binary only after the `tool_execution.py` plan gate
validates scope, argv, and sandbox plan, with recorded owner
approval additionally required before executing against a
host; runs are argv-only with scrubbed env, timeout and
output caps, and a record carrying exit code, duration, and
output hash, output kept as leads with findings 0. The dupe
corpus auto-fetch plans GitHub issue and PR endpoints per
repo with the token as an env var name only, executes only
on recorded owner approval, lands records in the
`github_dupe_corpus` shape with a fetched-at stamp and
corpus hash, and grades an empty or stale corpus incomplete
and draft-blocking. The coverage margin grades a recorded
report against its floor in points, names files under
threshold, and reads a margin under two points as thin.
Lab: `labs/recorded-seams/` exercises all four with fixtures
and a stub binary, no live call. MCP: `seam_har`,
`seam_tool_plan`, `seam_tool_run`, `seam_dupe_fetch`,
`seam_dupe_status`, `seam_coverage`, `seam_auto`. MCP grows
351 to 358 tools, still no submit tool.

`hybrid_worker.py` is the autonomous loop the machine was
missing, with the gates inside it instead of beside it. It
drives the recorded nine-stage pipeline stage by stage and
writes every step, decision, tier, and usage estimate into a
hash-chained run record it can stop and resume from; a broken
chain refuses resume. The granted level comes from
`loop_readiness.py`, so L1 stays report-only, L2 runs assisted
and stops for the owner before draft, and L3 runs unattended
through draft. Empty scope refuses before anything runs. The
dupe check runs before hunt work and again before draft, a
likely duplicate stops the loop to pivot, and an empty corpus
stays incomplete. Evidence needs attack confirmed and control
inert in both proof rounds before draft can open. The severity
gate flags missing evidence beside the claim and never touches
claimed severity. CAPTCHA, phone, KYC, and payment stop for
the owner. Step, wall-time, token, and cost caps stop the loop
and report, and the worker cannot raise its own cap. Model
tiering is env var names only, cheap slot for recon and swarm
volume, strong slot for verification and proof judgement.
Stage outcomes come from recorded results or an injected
executor; with neither, the stage is NOT RUN and the loop
stops there. MCP: `hybrid_plan`, `hybrid_run`,
`hybrid_status`, `hybrid_auto`. MCP grows 307 to 311 tools,
still no submit tool.

The value wave adds six focused modules on top of the hybrid
worker. `spore_swarm.py` splits a hunt objective into
independent fragments, harvests them in parallel with bounded
concurrency, splits a blocked branch smaller and retries it
inside the same gates, and only recomposes above a
completeness threshold; below it the run stops incomplete.
Batch goals share one budget with per-goal accounting, and
goals past the budget stay NOT RUN. `receipts.py` records a
structured receipt per attempt keyed by attempt_id, so replay
never double-counts; one run exports as a single audit
package, an interrupted run resumes as a linked child
inheriting only the remaining budget, and lessons enter shared
memory only from eligible receipts. `spend_ledger.py` reserves
estimated cost and tokens before dispatch, an unknown estimate
stops dispatch, and settlement reconciles against actuals with
per-provider totals. `metalearner.py` waits for thirty
observations per strategy and ranks by Wilson lower bound, so
a lucky streak cannot outrank a proven record; it feeds
evidence into loop readiness and never promotes a level
itself. `judge_rubric.py` scores impact, repro, evidence,
clarity, and dupe safety as advice recorded beside the claim;
it is never the truth gate, and the deterministic proof
harness still opens draft. `provider_router.py` routes model
calls through one path with cheap and strong tier env names,
per-provider cost tracking through the spend ledger, and a
local loopback route that never falls back to remote; without
an injected transport a dispatch is NOT RUN. MCP:
`spore_decompose`, `spore_run`, `batch_goals`, `receipt_make`,
`audit_export`, `replay_child`, `shared_memory`,
`spend_ledger`, `metalearner_learn`, `metalearner_evidence`,
`judge_score`, `provider_route`, `provider_dispatch`. MCP
grows 311 to 324 tools, still no submit tool.

The crypto-quantum wave aims the machine at protocol and
post-quantum Criticals, the class the fork proof cannot grade.
`crypto_proof.py` grades four deterministic proof shapes:
signature forgery, one-time key index reuse across distinct
messages, verification bypass where invalid artifacts are
accepted while honest controls behave, and spec test-vector
divergence. Verified still means attack confirmed and control
inert in both of two rounds with an output hash; a claim with
no runnable local record is NOT RUN, and claimed severity is
carried verbatim. `github_dupe_corpus.py` ingests issue and PR
records from target repos into the dupe corpus, because some
programs pay only for what is not already public; a known
match blocks the draft, an empty corpus is incomplete and
blocks too, and the module holds no credentials and makes no
network calls. `fuzz_lane.py` plans client and compiler
differential campaigns before anything runs: target kind,
harness, seed corpus hash, and caps on minutes, executions,
and cost reserved through the spend ledger, unknown cost
stops dispatch, and heavy campaigns stay NOT RUN until the
owner approves the compute. Triage grades recorded crashes
and divergences into leads for the proof harness, never
findings. `ethereum_hunt.py` records the Ethereum Foundation
program profile from the program page, scope, reward caps,
the post-quantum five-times multiplier until 2027-01-07,
Glamsterdam phase multipliers, and severity criteria quoted
verbatim; it ranks targets by surface size, multiplier, and
audit depth, and fragments the chosen target for the spore
swarm with the gates named. Six skills route the lane:
hash-based-signature-audit, vrf-audit,
spec-vs-code-differential, ethereum-protocol-hunting,
compiler-differential-hunting, and
post-quantum-migration-audit. MCP: `crypto_proof`,
`test_vectors`, `github_dupe_ingest`, `github_dupe_check`,
`fuzz_campaign_plan`, `fuzz_lane_triage`, `ethereum_profile`,
`ethereum_rank`, `ethereum_plan`. MCP grows 324 to 333 tools,
still no submit tool.

Generic capability wave, target-agnostic on purpose: no
program profile, scope and surfaces supplied per hunt.
`mobile_static.py` maps an extracted package fixture,
exported components, deep links, dangerous permissions,
native parser libraries, endpoints, and redacted
secret-shaped leads; it downloads nothing and runs no package
code. `authz_matrix.py` builds and grades the endpoint x
role x account matrix from recorded own-account responses,
two distinct own accounts enforced, broken deny cells become
IDOR, privilege-escalation, and GraphQL field leads.
`ai_escape_proof.py` grades agent boundary claims from local
fixture events, injection to tool call, sandbox crossing,
canary exfiltration, memory poisoning, attack confirmed and
control inert in both rounds, no record means NOT RUN.
`fuzz_lane.py` gains media and document parser campaign
templates with seed hashing and crash, hang, divergence, and
memory-blowup triage under the same spend-ledger caps.
`generic_hunt.py` composes spore fragments, lanes, skills,
and gates from supplied scope and surface types (web, api,
mobile, ai-agent, protocol, open-source, smart-contract);
empty scope refuses, account and mobile surfaces need own
accounts recorded, out-of-scope targets refuse. Five skills
route the lanes: mobile-rce-hunting, account-takeover-chains,
ai-agent-security-hunting, e2ee-protocol-audit, and
open-source-surface-audit. MCP: `mobile_static`,
`authz_matrix`, `ai_escape_proof`, `parser_fuzz_plan`,
`parser_fuzz_triage`, `generic_hunt_plan`. MCP grows 333 to
339 tools, still no submit tool.

Device-control wave: `device_control.py` is the dynamic
hand after `mobile_static.py` maps the surface. An
own-device session runs over an injected backend, fixture
in tests, any real transport supplied per hunt: look at the
settled screen, tap elements by text, type and read the
text back, batch up to twenty steps stopping at the first
gate, named instances per device, crash reports and logs
collected into receipts as parser leads for triage and
proof grading. Approval classes pay, delete, send, and
install block without an owner approval record,
self-approval is rejected, only the owner resumes a paused
session, and the session refuses to open without an
own-device attestation. `device_health.py` is the layered
doctor: transport, pairing, agent service, app under test,
evidence store, each with a fix suggestion and missing
layers labelled NOT RUN, plus bounded recovery for
disconnect, replug, reboot, and handoff that escalates to
the owner, and a redacted diagnostics bundle. Mobile
fragments in `generic_hunt.py` carry the dynamic device
stage after mobile-static, blocked without own-device
attestation. Skills: device-control-hunting,
human-in-the-loop-gates. MCP: `device_control`,
`device_health`. MCP grows 339 to 341 tools, still no
submit tool.

Purple-team patterns wave, defensive side only, no
engagement records and no report generation: honest
coverage accounting, detection linkage, artifact ledger,
signed dispatch, swarm topology. `coverage_matrix.py`
keeps planned, reference, performed, and blocked apart;
performed without a linked receipt or proof record
downgrades to planned in the open, blocked stays in the
denominator. `detection_linkage.py` ties Sigma and YARA
style rule descriptors to behavior and artifact records,
validates references, and labels unmeasured false-positive
rates unmeasured instead of inventing a number.
`artifact_ledger.py` records artifact hashes with
detection verdicts, hashes only, and a verdict without a
check record downgrades to unchecked. `signed_commands.py`
signs swarm dispatch with the operator key from an
env-named variable; fragments refuse unsigned, expired,
replayed, tampered, or wrong-authority commands, because
peer identity is not operator authority. That is injection
defense for our own swarm. `swarm_topology.py` detects
partitions and bridge links and plans bounded reconnection
or owner escalation; a partitioned swarm cannot recompose
as complete, enforced in `spore_swarm.py`. Skills:
detection-engineering-linkage, honest-coverage-accounting.
MCP: `coverage_matrix`, `detection_linkage`,
`artifact_ledger`, `signed_commands`, `swarm_topology`.
MCP grows 341 to 346 tools, still no submit tool.

`drain_web3.py` turns the Web3 drain classes into machine checks:
twelve classes from reentrancy and oracle/flash manipulation to
share inflation, bridge messages, weird tokens, and decimal
scaling, each with value path, surface signals, invariants, and
proof checks. Taxonomy classifies incident or lead records with a
semantic fingerprint for dupe comparison, and an empty corpus is
incomplete, never clean. The invariant plan needs named contract
scope, empty scope refuses, and emits property names plus runner
argv shapes for Foundry, Echidna, and Medusa without executing
anything. Reentrancy, bridge, and weird-token checklists and the
fixture matrix keep NOT RUN in the denominator. The fork canary
grader confirms only a pinned-block record with positive attack
delta, zero control delta, and an output hash inside named scope;
missing pieces stay NOT RUN, claimed severity stays verbatim, and
a class match alone is a lead. Lab: `labs/drain-web3/`. MCP:
`drain_catalog`, `drain_taxonomy`, `drain_invariant`,
`drain_checklist`, `drain_fixture`, `drain_canary`, `drain_rank`,
`drain_auto`. MCP grows to 262 tools, still no submit tool.

`broken_link.py` ranks external references whose registrable
domain may be expired, from offline HTML snapshots plus hunter
supplied DNS or RDAP records. Script references outrank iframes
and form actions, which outrank images, stylesheets, and plain
links, and login or checkout pages raise the score. Unknown
domain state stays unknown with the live check NOT RUN, dangling
CNAME records route to the subdomain takeover lane, and parked,
reserved, or shared CDN domains are suppressed. Proof planning
stops at availability and target load evidence. The lane proves
registrability and target loading without buying or serving
anything; purchase and deployment are out of scope for the hunter,
who is hunting a critical bug, not deploying.
MCP: `broken_link_extract`, `broken_link_assess`,
`broken_link_proof`, `broken_link_fixture`, `broken_link_auto`.
MCP grows to 267 tools, still no submit tool.

`workflow_web2.py` closes the workflow, orchestration, autonomous
and Web2 gap in one gated seam: executor round planning with
worker assignment by lane and load, lease and heartbeat, spend,
time, round and no-progress stops, mutating work blocked without
recorded owner approval, and out-of-scope intents dropped. The
Web2 half builds a two-account BOLA and BFLA authorization matrix
with NOT RUN in the denominator, orders stateful API operations by
produces and consumes with cycle refusal, traces offline taint
from request sources to dangerous sinks with guard awareness,
plans sibling-ID and out-of-band canary checks with the token kept
only as a hash, and grades attack versus inert negative control.
Scope fails closed, credentials are env var names only, output is
a lead, claimed severity stays verbatim. Lab:
`labs/workflow-web2/`. MCP: `workflow_plan`, `web2_authz`,
`web2_chain`, `web2_taint`, `web2_sibling`, `web2_oob`,
`web2_control`, `web2_auto`. MCP grows to 275 tools, still no
submit tool.

`recon_delta.py` adds three small recall deltas over hunter
records: recon candidates ranked by value, trust boundary,
novelty, and forgotten-asset signals with anti-pattern warnings
(collect without analysis, tool sprawl, wildcard scope, active
before passive) and out-of-scope drops; observed signals mapped
to bug home, fix shape, and proof needed; and funds-at-risk
grading where an unmeasured claim stays NOT RUN, missing checks
stay named, and claimed far above measured flags overclaim.
Claimed severity stays verbatim, output is a lead. Lab:
`labs/recon-delta/`. MCP: `recon_rank`, `vuln_map`,
`funds_risk`, `recon_delta_auto`. MCP grows to 279 tools, still
no submit tool.

## ARTEX 0.7.3 pattern deltas

`artex073.py` packages a finding as a proof-carrying bundle: JSON
manifest, report Markdown, PoC file and evidence hashes, negative
control, replay instructions, and a fix-verification replay plan,
with secrets stripped and an optional deterministic ZIP. Verified
needs an attack record, an inert control, and an output hash;
anything less stays a lead with proof NOT RUN. `gap_chains` surfaces
attack chains exactly one capability short and names the missing
precondition. `hypothesis_tournament` ranks hunt hypotheses
round-robin by expected value, evidence, cost, and dupe risk, with
ties explicit and losers kept. `deferred_schema` emits compact tool
stubs first and full schemas only for named tools, measuring the
byte saving without executing anything. Claimed severity stays
verbatim. Lab: `labs/artex073/`. MCP: `poc_bundle`, `gap_chains`,
`hypothesis_tournament`, `deferred_schema`, `artex073_auto`. MCP
grows 279 to 284 tools, still no submit tool.

## Bundle runner

`bundle_runner.py` connects the PoC bundle to the proof harness:
a gated local runner executes the hunter's attack PoC and nearest
legitimate control twice each, argv-only with an allowlisted
interpreter (`python3`, or `forge test` shape), no shell, a
scrubbed environment, an isolated temp workdir, a timeout, and an
output cap. Scope and the engagement marker validate fail-closed.
Loopback/lab posture runs by default; a non-loopback scope needs
recorded owner approval naming the target, otherwise the result
is a plan with proof NOT RUN and nothing executes. Verified needs
the oracle marker confirmed in both attack rounds and the control
inert in both rounds; the run record (exit codes, stdout hashes,
durations) is written back into the bundle manifest and rehashed,
so tampering breaks verification. Claimed severity stays
verbatim. Lab: `labs/bundle-runner/`. MCP: `bundle_run`,
`bundle_verify_record`. MCP grows 293 to 295 tools, still no
submit tool.

## Web2 check catalog and HAR extraction

`web2_checks.py` plans a gated catalog of 24 Web2 checks, each
mapped to a bug home with an inert negative control; mutating
checks stay blocked without recorded owner approval and
out-of-scope endpoints are dropped. `har_extract` turns a HAR
the hunter captured from their own test accounts into endpoint
shapes and parameter names only: values are dropped, sensitive
parameter names masked, out-of-scope entries counted not listed.
`control_grade` confirms a lead only when a recorded attack hits
and the recorded inert control does not. No challenge solving,
no filter evasion, nothing dials a target. Lab:
`labs/web2-checks/`. MCP: `web2_catalog`, `web2_har`,
`web2_grade`, `web2_checks_auto`. MCP grows 284 to 288 tools,
still no submit tool.

## Auto machine: MCP, daemon, dispatch, auto validation

`auto_machine.py` is the one orchestration layer. `mcp_server.py`
exposes it over MCP stdio (scope check, hunt init/status/advance,
hypothesis rank, dupe predict, validation gate, peer review, probe,
dispatch, auto validate, auto provision, report draft, self-learn
review) with gates enforced server-side and no submit tool.
`daemon.py` runs a persisted queue with an inbox trigger and
resumable stages: scope, recon surface intake, hypothesis,
dispatch, validate. Finished stages are never repeated after a
restart, and a resource guard blocks work on a full disk.

Dispatch maps top hypothesis lanes to the IDOR, race, GraphQL,
JS AST, deep-crawl, and formal testers and records coverage.
Auto validation runs dupe check, the validation gate, and peer
review, then writes a report draft and a notification record
(file hook always, webhook only from `VULNEXGG_NOTIFY_WEBHOOK`).
Auto provision invokes the provisioner only when the owner config
exists and the program allows test accounts; CAPTCHA, phone, KYC,
and payment stop for the owner. Submit stays the owner's decision.

## Platform: dashboard, packets, reports, RAG, one command

Install the CLI from a clone with `pipx install .` or
`pip install .`, then `vulnexgg` is the one entry point:
`update` (git pull --ff-only plus the report-only upstream drift
check), `dashboard`, `rag`, `report`, `lint`, `record`, `mcp`,
`daemon`.

`dashboard.py` renders hunt state, daemon queue, coverage,
findings, and evidence as one static page, or serves it on
localhost with `--serve`. `packet_recorder.py` is a local proxy
that records your own test traffic per finding and step, redacts
credentials, and hash-chains every record; it refuses to run
without `--i-confirm-own-traffic` and an allowlisted host.
`human_report.py` writes the finding report in English,
Indonesian, or Chinese, plain engineer prose, and the output must
pass `ai_slop_lint.py` (not-X-but-Y, em dashes, bold labels,
staged openers, stock words, chatbot residue). The lint follows
the humanizer skill in `skills/curated/humanizer/` (v5.0.2, MIT);
neither promises a detector result. `knowledge_rag.py` builds an
offline TF-IDF index over all skills plus the dupe corpus and
answers queries without loading the whole library.


## Autonomous pentest engine

`autonomous.py` runs the goal to intent to fact to finding loop.
The planner ranks intents by value at risk and coverage gap, the
executor dispatches recon, IDOR, XSS, exposure, JS AST, GraphQL,
race, deep-crawl, and Web3 formal lanes, and every HTTP action is
scope-checked first. Budgets cap requests, wall time, and rate.
Mutating lanes wait for human approval. Submission and spending
have no code path. Candidates need a negative control, a second
reproduction pass, dupe check, the validation gate, and peer
review before a report draft in English, Indonesian, or Chinese
is written, and the draft must pass the AI-slop lint.

```bash
vulnexgg auto init --state auto.json --target http://127.0.0.1:8000 --scope scope.txt
vulnexgg auto run --state auto.json
vulnexgg auto status --state auto.json
vulnexgg auto report --state auto.json --lang en
```

MCP clients use the `auto_pentest` tool. State is one JSON file
and a stopped run resumes from finished intents. The lab proof
in `machine/tests/test_autonomous.py` runs the whole loop
against the loopback sandbox.

## ARTEX-class deltas

`artex_delta.py` holds lanes compared against BaaRai/ARTEX and
failsafe-security/artex, both AGPL-3.0. The writing here is
original and nothing was copied. Scanner output from nmap, nuclei,
httpx, and ffuf ingests deterministically into assets and findings
with stable fingerprints. HAR files import and export with
credentials redacted. The repeater replays a recorded exchange with
an identity swap or body mutation, scope-checked first, and diffs
the response. `auth_matrix` flags endpoints where access differs by
identity. `finding_triage` groups systemic root causes, marks
previously rejected fingerprints, and scores proof completeness.
`coverage_frontier` ranks untested asset and method pairs, the
noise governor caps per-host request rate, clean-room retest plans
demand fresh accounts, and checkpoints are redacted and hashed.

```bash
vulnexgg delta ingest nuclei nuclei.jsonl
vulnexgg delta har-import capture.har
vulnexgg delta triage findings.json
```

MCP clients get `ingest_scan`, `repeater`, `auth_matrix`,
`finding_triage`, and `coverage_frontier` tools.

`artex_bridge.py` is a thin REST client for a self-hosted ARTEX
instance (BaaRai/ARTEX). It does not vendor ARTEX and adds no
dependency: it reads findings, coverage, frontier and the report from
a running panel, and can start a finding retest, so a hunt can reuse an
ARTEX deployment the operator already has. Configuration is by env var
name only (`ARTEX_URL`, `ARTEX_TOKEN`); write calls also need
recorded owner approval (`ARTEX_WRITE_OK=1`) and are blocked
without it. With either connection value missing every call
answers `{"ok": false, "reason": "artex not configured"}` instead of
guessing. `import` converts ARTEX findings into vulnexgg leads with proof
NOT RUN and claimed severity verbatim, in the finding
list shape, but they enter as leads only: `validation_gate` and
`peer_review` still decide. MCP tools: `artex_status`, `artex_companies`, `artex_tasks`, `artex_task`,
`artex_create_task`, `artex_findings`, `artex_finding`, `artex_poc_bundle`,
`artex_coverage`, `artex_frontier`, `artex_egress`, `artex_report`,
`artex_retests`, `artex_active_retests`, `artex_retest`, `artex_set_status`,
`artex_import_findings` (17 tools, mirroring the 16 in ARTEX's own MCP server
plus the lead import).

## Whitebox coverage, privacy gateway, signed RoE, sandbox lane

`whitebox_run.py` is a file-backed state machine for
source-guided audits: recon items, routing units, scenarios,
results, candidates, triage. Every routing unit and expert
pair needs a scenario or a written skip reason; the coverage
validator blocks the run from advancing while holes exist, and
resume reads the state file, not chat memory.

`privacy_gateway.py` tokenizes IPs, hosts, emails, and
credential shapes before text reaches a cloud model, and
refuses to send when a secret-shaped value survives. The token
map stays local at mode 600; rehydration happens only where a
tool runs. `attack_path.py` labels a chain possible until
every step carries recorded evidence, then evidence-backed.
One guessed step keeps the whole path possible.

OPPLAN approval can be hash-locked with `opplan.sign_roe`.
`mcp_server.py` re-verifies the signed RoE on every tool call
when `VULNEXGG_ROE_FILE` points at the approved plan, so a RoE
edited after approval blocks execution until re-approved.

`sandbox_postexploit.py` is the post-exploit lane, and it is
detection and hardening only: persistence locations, setuid
and world-writable files, outbound webhook shapes, and
input-capture hook patterns checked against local fixtures.
Nothing is installed and nothing is contacted. No implant,
shell, keylogger, or exfiltration tooling ships in this repo.

MCP clients get `whitebox_coverage`, `whitebox_status`,
`privacy_tokenize`, `attack_path_label`, `roe_verify`, and
`sandbox_scan` tools.

## Workflow loop: outcomes, budgets, checkpoints, tracking

The machine learns from closed reports now. `outcome_ledger.py`
records what triage said about each finding, and
`hypothesis.py rank --outcome-ledger ledger.jsonl` turns that
history into a per-class weight. Classes that keep dying as
duplicates sink a little, classes that keep getting paid rise a
little, and the multiplier is clamped so history nudges the
ranking instead of vetoing it.

Program trust is a gate, not just a score. `hunt.py init
--trust-signals signals.json` refuses to start a skip-band
program, and a self-hosted program with no trust score cannot
close the scope phase. The owner's `--trust-decision` overrides,
recorded in the state like every other gate decision.

`budget_governor.py` caps tokens, minutes, requests, parallel
lanes, and memory in one check. At 80 percent it says how to
degrade gracefully. At the cap it says stop opening new work,
finish what is in flight, and write the checkpoint.

Checkpoints are automatic. Every phase advance writes a
hash-locked snapshot beside the hunt state, and
`checkpoint.py resume` verifies the hash before trusting it,
then names the phases whose artifacts vanished from disk. Those
are the only phases a resumed hunt redoes.

`multi_model_review.py` compares structured verdicts from two or
more models. It calls no model itself; spend stays the owner's
call. A split on validity, or a severity gap of two bands or
more, routes the finding to manual review.

False positives get classified instead of deleted.
`fp_taxonomy.py` names the cause, and a cause that repeats past
the threshold becomes a proposed validation-gate rule. The
proposal waits for the owner; nothing edits the gate on its own.

`submission_tracker.py` tracks reports already sent by hand:
status, silence, follow-up dates, appeal deadlines. It only
reminds. There is no send path in the module, on purpose.

The blind benchmark is a CI gate now. `eval/blind_regression.py`
runs inside `tools-ci/run_tests.py`, so every push checks pack
integrity and fails when the shipped baseline drops under its
recorded detection or false-positive numbers.

MCP clients get `outcome_record`, `outcome_weights`,
`program_trust_score`, `budget_check`, `checkpoint_verify`,
`checkpoint_resume_plan`, `multi_model_review`, `fp_classify`,
`fp_rules`, and `submission_due` tools. Still no submit tool.

- `har_client.py`: HAR capture to typed API client plus IDOR and
  auth-matrix test plans. Auth values never enter generated code.
- `episodic_memory.py`: per-target episode log across hunts,
  recall wired to outcome-ledger weights.
- `approval_replay.py`: hash-bound approval gate for mutating
  actions and a dry-run task replay log.


## Stitching layer

machine/stitch.py is the seam the lanes share: locked JSONL
appends, atomic writes, uniform privacy-gateway redaction,
hunt heartbeat events, the explicit lane registry binding
formerly lab-only modules to hunt phases, code skill routing
scored by preset membership and measured depth, and preset
reference validation. hunt.py enforces the honesty and
platform-dedup gates at phase advance; MCP exposes the core
lanes (89 tools, still no submit tool).
