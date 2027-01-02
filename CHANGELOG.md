# Changelog

All notable changes to vulnexgg land here before a release tag is cut.
Format follows Keep a Changelog. Versions follow the static X.Y.Z policy
checked by release-qa/check.py.

## [Unreleased]

### Changed
- License: the repo's own writing moves from MIT to
  AGPL-3.0. `LICENSE` now carries the full GNU Affero
  General Public License v3.0 text, and `README.md`,
  `LICENSES.md`, and `pyproject.toml` say so. Bundled
  upstream skills keep the licenses they came with, listed
  in `LICENSES.md`; nothing upstream was relicensed.
  Copies released under MIT before this change stay MIT
  for those copies.

### Added
- Recorded seams wave, closing the four plan-only gaps:
  `machine/recorded_seams.py` ingests a HAR from the owner's
  own test account with credential values redacted,
  out-of-scope and malformed entries counted, endpoint
  shapes and a session hash recorded, no in-scope entry
  reading NOT RUN. The external tool lane now executes a
  catalog binary behind the existing plan gate (scope, argv,
  sandbox, recorded owner approval for host targets),
  argv-only with scrubbed env, timeout and output caps, and
  a record carrying exit code, duration, and output hash;
  output stays leads. The dupe corpus auto-fetch plans
  GitHub issue and PR endpoints with the token as an env var
  name only, executes on recorded owner approval into the
  `github_dupe_corpus` shape with fetched-at and corpus
  hash, and an empty or stale corpus stays incomplete and
  draft-blocking. Coverage margin grades a recorded report
  against its floor in points and names files under
  threshold, a margin under two points reading thin. Lab
  `labs/recorded-seams/` exercises all four seams with
  fixtures and a stub binary; no live call in the lab. MCP
  grows 351 to 358 tools, still no submit tool.
- Forge runner wave, at the owner's call after asking why
  forge never ran: it was installed by foundryup in
  `~/.foundry/bin`, off PATH, and no machine module executed
  it. `machine/forge_runner.py` doctors the binary (PATH or
  foundryup home, NOT RUN plus install step when absent),
  plans argv-only `forge test` with scope fail-closed, runs
  it with timeout and output caps, and records exit code,
  pass and fail counts, duration, forge version, and output
  hash. Fork mode needs the RPC endpoint as an env var name
  only, a pinned block, and recorded owner approval; the
  endpoint value never enters the record and there is no
  broadcast path. Grading needs attack passing plus inert
  control failing at the same pinned block. Lab
  `labs/forge-runner/` executes a local Vault fixture for
  real when forge is present and asserts NOT RUN when it is
  not, so CI stays honest either way. MCP grows 346 to 351
  tools, still no submit tool.
- Purple-team patterns wave, defensive side only, at the
  owner's call with engagement records and report
  generation explicitly excluded: two skills
  (detection-engineering-linkage,
  honest-coverage-accounting; skills 645 to 647) and five
  machine modules. `machine/coverage_matrix.py` keeps
  planned, reference, performed, and blocked apart;
  performed without a linked receipt or proof record
  downgrades to planned, blocked stays in the denominator.
  `machine/detection_linkage.py` links Sigma and YARA
  style rules to behavior and artifact records, validates
  references, and labels unmeasured false-positive rates
  unmeasured. `machine/artifact_ledger.py` records artifact
  hashes with detection verdicts, hashes only, verdict
  without a check record downgrades to unchecked.
  `machine/signed_commands.py` signs swarm dispatch with
  the operator key from an env-named variable; fragments
  refuse unsigned, expired, replayed, tampered, or
  wrong-authority commands. Injection defense for our own
  swarm, not a transport. `machine/swarm_topology.py`
  detects partitions and bridges, plans bounded
  reconnection or owner escalation, and a partitioned
  swarm cannot recompose as complete, enforced in
  `spore_swarm.py`. MCP grows 341 to 346 tools, still no
  submit tool. No implant, loader, payload, evasion,
  persistence, credential access, or C2 transport was
  taken.
- Device-control wave, own-written patterns for dynamic
  mobile testing on any backend, Android or iOS: two skills
  (device-control-hunting, human-in-the-loop-gates; skills
  643 to 645) and two machine modules.
  `machine/device_control.py` runs an own-device session
  over an injected backend, fixture in tests: element-tree
  look, tap by text, type with read-back verification,
  settled screen per action, batch capped at twenty steps
  stopping at the first gate, named multi-device instances,
  crash and log collection into receipts as parser leads.
  Approval classes pay, delete, send, and install block
  without an owner approval record, self-approval is
  rejected, and only the owner resumes a paused session.
  `machine/device_health.py` checks transport, pairing,
  agent service, app under test, and evidence store by name
  with fix suggestions, missing layers stay NOT RUN,
  recovery for disconnect, replug, reboot, and handoff is
  bounded and escalates to the owner, and diagnostics
  export is redacted. `machine/generic_hunt.py` mobile
  fragments carry a dynamic device stage after
  mobile-static, blocked without own-device attestation.
  MCP grows 339 to 341 tools, still no submit tool. No
  auto-unlock, no credential handling, no remote exposure
  tooling was taken.
- Generic capability wave, target-agnostic by design: no
  program profile, scope and surfaces supplied per hunt, so
  the lanes reuse on any project. Five skills
  (mobile-rce-hunting, account-takeover-chains,
  ai-agent-security-hunting, e2ee-protocol-audit,
  open-source-surface-audit; skills 638 to 643) and four
  machine modules plus parser fuzzing.
  `machine/mobile_static.py` maps an extracted package
  fixture, exported components, deep links, dangerous
  permissions, native parser libraries, endpoints, and
  redacted secret-shaped leads, downloading nothing and
  running no package code. `machine/authz_matrix.py` builds
  and grades the endpoint x role x account matrix from
  recorded own-account responses, two distinct own accounts
  enforced. `machine/ai_escape_proof.py` grades agent
  boundary claims from local fixture events with attack
  confirmed and control inert in both rounds, no record
  means NOT RUN. `machine/fuzz_lane.py` gains media and
  document parser campaign templates and crash, hang,
  divergence, and memory-blowup triage under spend-ledger
  caps. `machine/generic_hunt.py` composes spore fragments,
  lanes, skills, and gates from supplied scope and surfaces;
  empty scope and out-of-scope targets refuse, account and
  mobile surfaces need own accounts recorded. MCP grows 333
  to 339 tools, still no submit tool.
- Crypto-quantum wave, built for Ethereum Foundation
  Critical hunting and reusable beyond it: six skills
  (hash-based-signature-audit, vrf-audit,
  spec-vs-code-differential, ethereum-protocol-hunting,
  compiler-differential-hunting,
  post-quantum-migration-audit; skills 632 to 638) and four
  machine modules. `machine/crypto_proof.py` grades signature
  forgery, one-time key reuse, verification bypass, and spec
  test-vector divergence with attack confirmed and control
  inert in both rounds, no record means NOT RUN, claimed
  severity verbatim. `machine/github_dupe_corpus.py` ingests
  target-repo issue and PR records into the dupe corpus; a
  known-issue match blocks the draft and an empty corpus is
  incomplete, never clean. `machine/fuzz_lane.py` plans
  client and compiler differential campaigns under minute,
  execution, and spend-ledger caps; heavy campaigns stay
  NOT RUN without recorded owner compute approval, and triage
  leads stay unproven until the proof harness grades them.
  `machine/ethereum_hunt.py` records the program profile
  (scope, caps, post-quantum 5x until 2027-01-07,
  Glamsterdam phases, severity criteria verbatim), ranks
  targets, and fragments the chosen one for the spore swarm.
  MCP grows 324 to 333 tools, still no submit tool.
- Value wave, six focused modules own-written from top-repo
  patterns: `machine/spore_swarm.py` (spore decomposition,
  parallel harvest with bounded concurrency, recursive
  branching for blocked fragments, completeness threshold
  before recompose, batch goals sharing one budget),
  `machine/receipts.py` (receipts v2 with attempt_id
  idempotency, single-package audit export, replay-as-child
  inheriting remaining budget, shared memory only from
  eligible receipts), `machine/spend_ledger.py`
  (reserve-before-dispatch, unknown cost stops dispatch,
  settle and reconcile, per-provider totals),
  `machine/metalearner.py` (thirty-observation floor, Wilson
  lower bound ranking, evidence for loop readiness, never
  auto-promotes), `machine/judge_rubric.py` (multi-axis
  advisory score, never a truth gate, claimed severity
  verbatim), and `machine/provider_router.py` (one routing
  path, cheap/strong tier env names, per-provider cost
  tracking, local loopback never falls back to remote,
  dispatch only through an injected transport else NOT RUN).
  The hybrid worker now records a receipt per loop entry and
  a judge advisory at peer review. MCP grows 311 to 324
  tools, still no submit tool.
- Hybrid worker, `machine/hybrid_worker.py`: the autonomous
  loop over the recorded nine-stage pipeline, governed by the
  earned L1/L2/L3 level from loop readiness. L1 stays
  report-only, L2 stops for the owner before draft, L3 runs
  unattended through draft. Every step lands in a hash-chained
  run record with stop and resume. Gates are hard stops inside
  the loop: empty scope refuses, dupe check before hunt and
  before draft, proof attack confirmed and control inert in
  both rounds before draft opens, severity gate flags beside
  the claim and never overwrites it, CAPTCHA, phone, KYC, and
  payment stop for the owner. Step, wall-time, token, and cost
  caps stop the loop and report. Model tiering by env var name
  only, cheap slot for recon and swarm, strong slot for
  verification and proof. MCP grows 307 to 311 tools, still no
  submit tool.
- Loop readiness governance, `machine/loop_readiness.py`: a
  hunting lane earns L1 report-only, L2 assisted, L3
  unattended from recorded verifier accuracy weighted toward
  recent runs, never from files on disk. Audit score, state-rot
  prune, per-item attempt cap with owner escalation, daily
  budget report-only at eighty percent plus kill switch and
  no agent self-raise, prose-versus-policy gate sync reported
  only. Own-written, offline, leads only. Lab
  `labs/loop-readiness/`. MCP grows 300 to 307 tools, still
  no submit tool.
- Chain aggregation, `machine/chain_aggregation.py`: a found
  lead is held instead of drafted while pairing gaps are
  hunted, ranked by shared trust boundary and
  provides/requires links, inside a recorded round/probe
  budget with explicit stop. Aggregate severity is assessed
  from chain impact reached, claimed severities verbatim, and
  the draft gate opens only for an assembled chain or an
  exhausted lead. Own-written, offline, leads only. Lab
  `labs/chain-aggregation/`. MCP grows 295 to 300 tools,
  still no submit tool.
- Bundle runner, `machine/bundle_runner.py`: connects the
  `artex073.py` PoC bundle to the proof harness with a gated
  local runner. Attack PoC and nearest legitimate control run
  twice each, argv-only with an allowlisted interpreter, no
  shell, scrubbed environment, isolated temp workdir, timeout
  and output cap; scope and engagement marker fail-closed,
  loopback/lab by default, non-loopback only with recorded
  owner approval else a NOT RUN plan. Verified needs the oracle
  marker confirmed twice and the control inert twice; the run
  record is rehashed into the bundle manifest, claimed severity
  verbatim, no submit tool. Lab `labs/bundle-runner/`. MCP
  grows 293 to 295 tools, still no submit tool.
- Skill corpus governance, `machine/skill_governance.py`:
  audit over skill records for duplicate description, keyword
  and section overlap, stale, oversized, missing trigger, and
  linked-file gaps; duplicate pairs become owner-merge
  proposals, session pitfalls become strengthen proposals, and
  a new skill passes the TDD gate only with a clear trigger, no
  duplicate description, and every pressure scenario run and
  passed, unrun staying NOT RUN. Own-written, offline, nothing
  auto-edits, merges, archives, or deletes a skill. Lab
  `labs/skill-governance/`. MCP grows 288 to 293 tools, still
  no submit tool.
- Web2 check catalog and HAR extraction, `machine/web2_checks.py`:
  24 gated checks mapped to bug homes, each with an inert
  negative control, mutating checks blocked without recorded
  owner approval, out-of-scope endpoints dropped; HAR files from
  the hunter's own test accounts reduced to endpoint shapes and
  parameter names with values dropped and sensitive names masked;
  attack-versus-control grading where an unrecorded pair stays
  NOT RUN. Own-written, offline, leads only, claimed severity
  verbatim, no challenge solving or filter evasion. Lab
  `labs/web2-checks/`. MCP grows 284 to 288 tools, still no
  submit tool.
- ARTEX 0.7.3 pattern deltas, `machine/artex073.py`: proof-carrying
  PoC bundle with JSON manifest, optional deterministic ZIP, secret
  stripping, negative control, replay and fix-verification plans,
  verified only with attack plus inert control plus output hash;
  gap chains exactly one capability short; hypothesis tournament
  with ties explicit and losers kept; deferred tool schema stubs
  with measured byte savings. Own-written, offline, leads only with
  proof NOT RUN, claimed severity verbatim. Lab `labs/artex073/`.
  MCP grows 279 to 284 tools, still no submit tool.
- Recon delta lane, `machine/recon_delta.py`: recon candidates
  ranked by value, trust boundary, novelty, and forgotten-asset
  signals with anti-pattern warnings and out-of-scope drops;
  observed signals mapped to bug home, fix shape, and proof
  needed; funds-at-risk grading where unmeasured stays NOT RUN
  and claimed far above measured flags overclaim. Own-written,
  scope fail-closed, leads only, claimed severity verbatim.
  Lab `labs/recon-delta/`. MCP grows 275 to 279 tools, still no
  submit tool.
- Workflow and Web2 gap lane, `machine/workflow_web2.py`: gated
  executor round over the autonomous graph and orchestrator with
  worker assignment, lease and heartbeat, budget and no-progress
  stops, and mutating work blocked without recorded owner
  approval; two-account BOLA and BFLA authorization matrix;
  stateful API chaining by produces and consumes; offline taint
  source-to-sink with guard awareness; sibling-ID and OOB canary
  plans; attack versus inert-control grading. Own-written, scope
  fail-closed, env var names only, leads only with proof NOT RUN,
  claimed severity verbatim. Lab `labs/workflow-web2/`. MCP grows
  267 to 275 tools, still no submit tool.
- Web3 drain lane, `machine/drain_web3.py`: twelve drain classes
  (reentrancy, oracle/flash, share inflation, access/upgrade,
  signature replay, bridge message, accounting invariant,
  liquidation, weird token, governance flash, decimal scaling,
  arbitrary call) with value path, signals, invariants, and proof
  checks, own-written from public incident taxonomy and property
  patterns with no PoC or fixture code copied. Taxonomy classifies
  records with a semantic fingerprint and an empty corpus stays
  incomplete; invariant plans need named contract scope and emit
  Foundry/Echidna/Medusa runner shapes without executing;
  reentrancy, bridge, and weird-token checklists plus the fixture
  matrix keep NOT RUN in the denominator; fork canary grading
  confirms only pinned-block attack delta with inert control and
  output hash. Lab `labs/drain-web3/`. MCP grows 254 to 262
  tools, still no submit tool.
- Orchestration, `machine/orchestrator.py`: scheduler ticks over
  the autonomous graph that reclaim expired leases, check hard
  stop conditions (spend, time, rounds, no progress, coverage
  target, blocked-only frontier), assign frontier intents to
  workers by lane, home, capacity, and load, ingest worker
  outcomes, and queue leads into proof grading by review, fresh
  replay, and dual-run. Proven needs replay plus dual-run
  confirmed; missing gates stay NOT RUN, claimed severity stays
  verbatim, recorded pipeline status keeps draft NOT RUN, and
  there is no submit stage. Lab `labs/orchestrator/`. MCP grows
  246 to 254 tools, still no submit tool.
- Autonomous workflow, `machine/autonomous_graph.py`: dual asset
  and exploration graphs, intent frontier scored by value,
  coverage gap, confidence, novelty, chain potential, cost, and
  risk, worker lease claims with heartbeat and expiry reclaim,
  fact expansion inside named scope with live semantic twins
  refused, coverage map with NOT RUN denominator, and
  hash-chained checkpoint resume, own-written from the ARTEX
  workflow comparison with no runtime, dashboard, database, or
  code copied. Scope fails closed, mutating and intrusive
  intents need recorded owner approval, output stays leads with
  proof NOT RUN and claimed severity verbatim, submit stays
  owner decision. Lab `labs/autonomous-graph/`. MCP grows 238
  to 246 tools, still no submit tool.
- Proof harness, `machine/proof_harness.py`: dual-run control,
  fresh replay, review merge/drop, authorization two-account
  pass, egress only-exit plan, double consent with engagement
  marker, and checkpoint spend/time/coverage shapes from the
  OpenHack comparison, own-written with no monolith, Docker, or
  code copied. Missing proof is NOT RUN, claimed severity stays
  verbatim, submit stays owner decision. Lab
  `labs/proof-harness/`. MCP grows 230 to 238 tools, still no
  submit tool.
- Gated tool execution, `machine/tool_execution.py`: the
  catalog, process lifecycle, result cache, tool doctor, and
  evidence card shapes from the HexStrike AI comparison, taken
  own-written with the server left out. Wave 1 tools plus Wave 2
  recon and code scanners registered with repo, license, argv
  template, bug homes, and risk class. Plans fail closed: named
  scope required, empty scope refuses, argv only with the
  catalog binary first, shell strings and secret values refused,
  validated sandbox plan required, intrusive tools need recorded
  owner approval. Missing binaries and unrun stages are NOT RUN
  in the denominator, cache keys bind scope, tool version, and
  argv, process records cap output with a full sha256, and
  normalized output stays leads with claimed severity verbatim
  until the evidence verifier or a fork proof record decides.
  Lab `labs/tool-execution/`. MCP grows 222 to 230 tools, still
  no submit tool.
- One-command install, `bootstrap.sh` at the repo root: six idempotent
  stages (preflight, repo venv + dev deps + CLI, `machine/install.sh`
  recon tools, bbot/solc/clang extras, verify, smoke). Flags
  `--profile slim|full`, `--doctor`, `--dry-run`, `--skip-extras`,
  `--skip-tools`. It wraps the existing installer and adds the parts it
  does not cover; README now opens with the Quickstart.
- ARTEX bridge, `machine/artex_bridge.py`: thin REST client for a
  self-hosted ARTEX panel, 17 MCP tools mirroring the 16 in ARTEX's own
  MCP server plus a lead import. Env only (`ARTEX_URL`, `ARTEX_TOKEN`),
  fail-closed when unset, writes blocked without recorded owner
  approval (`ARTEX_WRITE_OK=1`), imported findings enter as leads
  only with proof NOT RUN and claimed severity verbatim. The
  vulnexgg-ultra branch merges into main: 632 skills, 222 MCP
  tools, AGPL-3.0 alignment, EDR skill gated to authorized lab
  telemetry measurement with default NOT RUN.
- Skill dedupe: 636 to 632. Four near-identical duplicates removed
  (`cbh-bug-bounty`, `bugcrowd-reporting`, `report-writing`,
  `web3-audit`), eight colliding names renamed so every frontmatter
  name and directory name is unique. `INDEX.md` regenerated.

- Agent guard, `machine/agent_guard.py`: three gate shapes
  taken own-written from the JoasASantos/artex-arsenal-kit
  comparison (kit MIT, attribution in `LICENSES.md`; no
  code, text, skill, preset, or installer taken), with the
  C2 adapters, redirectors, stealth profiles, and sync
  installer left out. Decoy and honeypot detection scans
  artifact records or a local tree read-only before open,
  import, or execute: pickle payloads, shadowed bytecode,
  hostile git config, hidden form decoders, helper-binary
  lures, canary markers, symlink escapes, macro documents;
  high risk blocks execution and an empty scan is NOT RUN.
  Fingerprint audit checks agent config for assessment
  labels, identifying user agents, update checks, browser
  sharing, telemetry, verbose noise, and secret values in
  place of env var names, with values redacted. Intercept
  rules deny piped remote shells, secret access, and
  flagged decoys outright, and ask for the recorded owner
  decision on clone, install, download, destructive,
  privilege, and fresh-artifact execution. MCP presets for
  analysis tools ship disabled by default and only validate
  as enabled with the owner decision, a pinned version, and
  the binary sha256 on record. Lab: `labs/agent-guard/`,
  wired into `tools-ci/run_tests.py`. MCP grows to 205
  tools, still no submit tool. Nothing dials, executes an
  artifact, installs, or starts a server from this lane.
- Privy connect wallet, `machine/privy_wallet.py`: the connect
  flow in front of Web2 and Web3 hunts, gated. Embedded
  wallets by email one-time code, OAuth, or passkey for own
  test accounts in named scope; external wallet connect by
  SIWE and SIWS; session signer delegation only as a bounded
  grant with named chains, contracts, methods, value cap, and
  expiry; server wallets only with the owner decision
  recorded. App secret and authorization key referenced by
  env var name only, secret values and one-time codes refused
  in plans, gate requests, and evidence. Sign gate stops
  value, mainnet, approval, and grant signatures for the
  owner and refuses unlimited approvals. Evidence records the
  wallet address and chain, masks the Privy user id, and
  stays NOT RUN until a connect is recorded. Lab:
  `labs/privy-wallet/`, wired into `tools-ci/run_tests.py`.
  MCP grows to 198 tools, still no submit tool. No live Privy
  connect has been recorded yet; that stays NOT RUN.
- Value wave, `machine/hunt_value.py`: hands for the gates.
  Wave 1 external tools (nuclei, subfinder, httpx, katana,
  ffuf, dalfox, sqlmap, interactsh, foundry, slither,
  echidna, medusa, heimdall) register with official repo
  and license as optional scope-gated subprocess lead
  sources; output normalizes into leads with claimed
  severity verbatim and a lead is never a finding until
  the evidence verifier or a fork proof record decides.
  Semantic root-cause dupe catches reworded duplicates and
  never auto-skips. Context compaction pins scope,
  decisions, gaps, NOT RUN, and claimed severity verbatim
  and counts dropped material, closing the compaction gap
  named in `QUALITY.md`. One-page attack surface graph
  with decision trace. Recorded hunt pipeline from
  precheck to draft, NOT RUN in the denominator, stage
  records hash-chained outside the repo, no submit stage.
  Model routing by measured benchmark score when recorded,
  labelled default-unmeasured until then. Agent quality
  benchmark regression gate wired into CI through
  `eval/quality_regression.py` in `tools-ci/run_tests.py`,
  no workflow edit. Coverage tests added for the thin
  `egress_guard`, `repro_gate`, and `bug_map` paths. Lab:
  `labs/value-wave/`. MCP grows to 193 tools, still no
  submit tool. No recorded model run, fork run, or browser
  live proof exists yet; those stay NOT RUN.
- Agent quality standard, `QUALITY.md` at the repo root: one
  standard covering reasoning, context engineering, harness,
  evidence grounding, memory, coordination, knowledge base,
  state, recovery, observability, context capacity, and
  action limits, each mapped to the machine lane that carries
  it with NOT RUN gaps named. Evaluation sits inside it as
  one section, scoring detail stays in `BENCHMARK.md`, which
  now points back at the standard. README, `AGENTS.md`,
  `DESIGN.md`, and `machine/README.md` point at it too.
- Quality self-learning loop, `machine/quality_learn.py`: the
  benchmark now teaches. Each recorded run becomes masked
  lessons in an append-only ledger outside the repo (writing a
  ledger inside the repo is refused): lane gaps and the weakest
  lane, false positives, severity mismatches with the claim
  preserved verbatim, lane and composite drops or improvements
  against the baseline, and regression blocks or passes as
  learning signals. Recall ranks lessons by lane weakness from
  the latest scored run before the next benchmark or hunt, and
  lessons seen three times or more are promoted as
  `BENCHMARK.md` or `DESIGN.md` proposals for the owner to
  merge, never auto-applied. Pending and NOT RUN runs are
  excluded from the learning denominator and a partial run
  never counts as scored. `BENCHMARK.md` gains the loop
  section, `DESIGN.md` points at it, lab
  `labs/quality-learn/`, MCP grows to 184 tools
  (`quality_learn_record`, `quality_learn_recall`,
  `quality_learn_promote`, `quality_learn_auto`), still no
  submit tool. No real model run is recorded yet, so recall
  stays empty until runs land.
- Agent quality runner, `machine/quality_runner.py` plus
  blind prompts `eval/agent-quality/prompts.json`: DeepSeek,
  Qwen, and HY run the same disclosed pack three times each
  through OpenAI-compatible endpoints wired by `BENCH_*`
  env var names only. Detection needs a class match, dupe
  needs the known-disclosed flag, report needs the humanize
  lint, and the proof lane stays NOT RUN for text-only runs
  so composite caps at 0.65 until canary or fork records
  attach. Missing provider keys block by env var name with
  no bundle and no score; baseline freezing is owner
  opt-in. No recorded model runs yet.
- Agent quality benchmark, `BENCHMARK.md` plus
  `machine/agent_quality.py`: disclosed cases with provenance
  only (seed pack `eval/agent-quality/cases.json`, 12 cases,
  author-written rejected), per-lane detection/proof/dupe/
  report precision-recall-F1 with NOT RUN kept in the
  denominator, claimed severity preserved verbatim, 2-of-3
  reliability on Critical/High, hash-verified baseline and a
  regression gate that blocks lane, composite, denominator,
  or NOT RUN drops past tolerance so measured quality cannot
  slide backwards, and same-pack model comparison with cost
  and time per solved case. Lab `labs/agent-quality/`, MCP
  grows to 180 tools (`quality_validate`, `quality_score`,
  `quality_regression`, `quality_compare`, `quality_auto`),
  still no submit tool. No recorded runs yet, so the
  benchmark itself reports NOT RUN until runs land.
- Humanize self-learning loop, `machine/humanize_learn.py`: every
  draft cycle feeds a masked append-only ledger. Edits teach
  which lint patterns keep getting cut and flag protected
  material that moved, lint runs give the clean rate a
  denominator, report outcomes teach what triagers accepted or
  asked more about, with pending excluded from the denominator.
  Recall ranks lessons before the next draft, lessons seen three
  times or more are promoted as `DESIGN.md` or lint proposals
  for the owner to merge, never auto-applied. `DESIGN.md` gains
  the loop section, lab `labs/humanize-learn/`, MCP grows to
  175 tools (`humanize_record_edit`, `humanize_record_outcome`,
  `humanize_recall`, `humanize_auto`), still no submit tool.
- `DESIGN.md` at the repo root: the draft writing design built
  on the humanizer skill already in the repo
  (`skills/curated/humanizer/`, v5.0.2). Protected material
  copied verbatim (code, numbers, quotations, claimed severity),
  finding report shape matching `machine/human_report.py`,
  patterns to cut, the six-step pass, Indonesian draft rules,
  and `machine/ai_slop_lint.py` as a gate with a NOT RUN
  denominator. `AGENTS.md` points at it. The file passes its own
  lint.

### Changed
- `AGENTS.md` now spells out the hunt pipeline in one breath
  (pre-hunt dupe gate to draft report, skipped stage labelled
  NOT RUN) and hardens the gates the new lanes added: scope
  enforced by the validated sandbox plan, Web2 findings need a
  deterministic canary record and Web3 findings a fork proof
  record (no record NOT RUN, never proven), browser work on own
  test accounts with CAPTCHA/phone/KYC/payment hard stops and
  redacted HAR, wins stored as masked lessons with the outcome
  ledger counting pending as pending, and submit, reply, and
  close decisions staying with the owner. Still thin, under the
  90-line test limit.

### Fixed
- Severity gate no longer overwrites claimed severity.
  `machine/peer_review.py` preserves the hunter's severity
  verbatim in every result (`severity`, `claimed_severity`,
  `severity_preserved`); the keyword and quantified reads move
  to an advisory `evidence_read`, and the Impact x Likelihood
  matrix warns instead of capping. An accounting invariant
  violation claimed High stays High; missing evidence still
  rejects, with the gap named beside the claim instead of a
  downgrade instruction.

### Added
- Evidence verifier, sandbox scope, masked lessons,
  own-written: `machine/evidence_verifier.py` grades Web2
  candidates by deterministic canary instead of model opinion
  (IDOR private value across own test accounts, XSS browser
  token, SSRF/XXE one-time callback, SQLi boolean/time
  differential, cmdi/SSTI arithmetic canary, LFI marker with
  inert control; no record NOT RUN, mismatch refuted, other
  classes stay leads, claimed severity preserved). Scope
  enforcement moves to the operating system: a fail-closed
  sandbox plan (scope hosts, hidden home and secrets, only the
  hunt directory writable, network default-deny with scope
  allowlist, kill switch, log before exec) emitting bubblewrap
  argv plus netns/nftables plan, with per-command grading
  before exec. Wins are stored as masked lessons (hosts,
  emails, IPs, tokens, cookies, keys masked; unmasked refused)
  and recalled by surface signal. MCP grows to 171 tools,
  still no submit tool. Skills stay 618. Lab
  `labs/evidence-verifier/`.
- Autonomous browser agent, Playwright pattern, own-written:
  `machine/browser_agent.py` plans own-test-account sessions
  fail-closed (credentials by env var name, scope allowlist,
  egress guard, output sanitizer, screenshot hashing, HAR
  capture, CAPTCHA/phone/KYC/payment hard stops), ranks a
  scopeguard-checked action loop over page snapshots toward
  bug-home surfaces while skipping out-of-scope, visited, and
  destructive actions, replays recorded snapshots into hashed
  evidence plus a redacted HAR record, and emits an operator-run
  Playwright scaffold with route-level scope abort. No snapshots
  is NOT RUN. MCP grows to 164 tools, still no submit tool.
  Skills stay 618. Lab `labs/browser-agent/`.
- Six priority updates, own-written: `machine/priority_updates.py`
  adds pinned-block Foundry fork-proof scaffolds with a
  differential grade (exploit delta, inert negative control,
  NOT RUN without records), disclosed blind-pack provenance
  validation scored by the 2-of-3 reliability rule, a light
  harness (deterministic parser-fuzz seeds, upstream
  differential ranking), a living dupe corpus merging platform,
  episode, and ledger records with stale flags, an isolated
  optional Blood Browser plan (localhost, no secrets, scope
  allowlist; Chromium stays the evidence browser), and a
  real-outcome ledger adapter excluding pending reports from
  the denominator. MCP grows to 153 tools, still no submit
  tool. Skills stay 618. Lab `labs/priority-updates/`. Blood
  Browser is a pointer only (MIT, context-dot-dev); no code
  copied, no browser bundled.
- Auditor trio plus benchmark-integrity gates, own-written:
  `machine/auditor_trio.py` builds a knowledge graph of
  functions, state variables, and sinks and runs a persistent
  multi-hop hypothesis loop (entry to sink, unguarded writes,
  one hop per pass until convergence); enforces eight-phase
  discipline where verify and report sit behind a PoC gate
  (recorded command, zero exit, output hash, inert negative
  control); and converges a dual-auditor pass, plain-language
  lens against state-inconsistency lens, up to six passes,
  refuted candidates dropped with reasons. Reliability gate:
  three runs, two must find every Critical/High, no partial
  credit, fewer runs NOT RUN. Anti-hardcode screener
  fingerprints agent code for case-id branches, answer tables,
  hash lookups, and ground-truth literals. MCP grows to 146
  tools, still no submit tool. Skills stay 618. Lab
  `labs/auditor-trio/`. Patterns after scabench-org/hound
  (Apache-2.0), Plamen and Nemesis (MIT), and Bitsec
  reliability/screener ideas, attribution in `LICENSES.md`;
  no code or text copied, no subnet dependency.
- Bug home map plus pre-hunt duplicate gate, own-written:
  `machine/bug_map.py` catalogues 35 classic and 35 modern bug
  classes, each with its home area, surface signals, and hunting
  lane. `map` ranks homes against observed surface with the
  unobserved denominator named. `precheck` is anti-duplicate
  pass one, before the hunter works: planned areas checked
  against known-issue records, known homes skipped with the
  record as the reason, empty corpus incomplete never clean.
  `machine/hunt.py` refuses the hunt phase until the precheck
  is recorded or a skip reason is written; post-finding dupe
  check stays as pass two. Router lifts `dupe-check` and
  `critical-hypothesis-engine` in hypothesis and hunt phases,
  hypothesis output carries mapped homes. MCP grows to 140
  tools, still no submit tool. Skills stay 618. Lab
  `labs/bug-map/`.
- L1 node consensus lane, own-written:
  `machine/l1_node_audit.py` grades an observed spec across
  26 checks in ten lanes (UTXO, issuance, reorg, script and
  Taproot, P2P, mempool, Plonky2/STARK zk-PoW binding, XMSS
  state, SPV, wallet), scans Go/Rust/C source for surface
  signals, classifies a fork against upstream by content
  hash (inherited code priced as upstream-dupe risk, new
  consensus code first), and emits a regtest harness plan
  plus deterministic malformed P2P fuzz seed cases as data.
  No sockets, no mainnet proof path; findings stay potential
  until regtest reproduction with a negative control, NOT
  RUN denominator throughout. New curated skill
  `l1-node-consensus-audit`, skills grow to 618, MCP to 136
  tools, still no submit tool. Lab
  `labs/l1-node-consensus/`. Surface shape after public
  Bitcoin-fork L1 bounty policies; no target code or text
  taken.
- SC profiler plus SC-CI, own-written, no ML dependency:
  `machine/sc_profiler.py` deterministic contract triage
  (bytecode entropy, PUSH-aware dangerous-opcode frequency,
  weighted keywords, graph reachability entry-to-sink hops)
  emitting an itemised audit-order score and a clamped
  hypothesis multiplier, NOT RUN denominator, never a
  finding. `machine/sc_ci.py` pinned smart-contract CI
  workflow template for owned repos (Slither fail-on gate,
  SARIF, Echidna property seed/corpus, read-only
  permissions), floating-tag pin checker, and Slither/
  Echidna/Mythril report normalizer with severity gate.
  MCP grows to 132 tools, still no submit tool. Skills stay
  617. Lab `labs/sc-profiler-ci/`. Patterns after
  ahlashkari/SCsVulLyzer (GPL-3.0 pointer), Javad19/HOGAT
  (no license, pointer), and outdef
  contract-vulnerability-action (MIT), attribution in
  `LICENSES.md`; no code, text, dataset, or model copied.
- cybersec-toolkit delta 1-3, own-written:
  `machine/tool_governance.py` governed tool execution gate
  (allowlist registry with per-tool CLI grammar: target,
  header, wordlist, file, and rate flag roles; blocked flags
  named with reasons such as sqlmap `--os-shell` and nmap
  `-iL`; unknown flags refused; targets scope-checked and
  target-list files read and checked; rate caps injected;
  no shell; bounded timeout and output; launch-rate history).
  Tool-output injection sanitization strips terminal and
  bidi controls and replaces AI-addressed lines with hash
  markers. Installer doctor is read-only preflight, dry-run
  writes nothing, install sessions snapshot `bin/` and
  `.versions` for exact-byte rollback, and dependencies
  younger than the five-day cooldown are held with unknown
  release dates NOT RUN. `machine/install.sh` gains
  `--doctor` and `--rollback`, and installs snapshot a
  session by default. MCP grows to 126 tools, still no
  submit tool. Skills stay 617. Lab `labs/tool-governance/`.
  Patterns after 26zl/cybersec-toolkit (MIT), attribution in
  `LICENSES.md`; no code or text copied.
- Manticore delta 1, own-written: AD and Windows protocol
  audit lane. `machine/ad_protocol_audit.py` grades observed
  SMB signing/SMB1, LDAP signing, channel binding and
  anonymous bind, Kerberos pre-authentication and encryption
  types, NTLM version and EPA, LLMNR/NBT-NS fallbacks, and
  delegation; capture leg plus target leg labels a relay
  chain possible, checks not observed are NOT RUN. Detection
  only: no relay, ticket forging, roasting, poisoning, or
  NTDS extraction. New curated skill
  `ad-windows-protocol-audit`, skills grow to 617, MCP to 120
  tools, still no submit tool. Lab `labs/ad-protocol/`.
  Patterns after TheManticoreProject/Manticore (MIT),
  attribution in `LICENSES.md`; no code or text copied.
- CyberStrike delta 1-3, own-written:
  `machine/traffic_native.py` live session graph (accounts,
  roles, credential fingerprints, normalized endpoints, auth
  matrix proven and missing cells, HAR ingest), rules-as-data
  DSL with three-gate canary verification (attack fires,
  baseline silent, response differs; missing evidence NOT
  RUN), and Ed25519 remote node pairing with pinned
  fingerprint, signed task/result envelopes, expiry and
  replay refusal, allowlisted local execution, transport
  labelled NOT RUN. Automation pipeline, stitch lane, preset
  wired, MCP grows to 117 tools, still no submit tool.
  Skills stay 616. Lab `labs/traffic-native/`. Patterns after
  CyberStrikeus/CyberStrike (AGPL-3.0, pointer only),
  attribution in `LICENSES.md`; no code or text copied.
- Swarm/benchmark/egress gap fixes: `swarm_scheduler.py run`
  dispatches awakened lanes to a parallel worker pool over a
  thread-safe blackboard (measured max_in_flight, redeposit loop
  wakes further lanes, handler errors isolated, no re-run on the
  same trigger set). `benchmark_lab.py public` runs real lab
  lifecycles for Juice Shop (docker), crAPI (compose), and local
  command labs; labs that cannot build or start stay in the
  denominator as NOT RUN. `egress_guard.py probe` dials the
  pinned IP itself; `jail` executes the network-namespace
  isolation proof instead of emitting a plan. MCP grows to 112
  tools (`swarm_run`, `benchmark_public`, `egress_probe`,
  `egress_jail`), still no submit tool. Skills stay 616. Lab
  `labs/public-benchmark/`.
- Independent reproduction gate: `machine/repro_gate.py`
  confirms a finding only when a second agent with fresh
  context reproduces it and the harness executes the
  attack/control dual run (effect shown, control inert,
  outputs hash-bound, missing evidence NOT RUN). The hunt
  state machine refuses the report phase until the verdict is
  confirmed or a skip reason is recorded. Resume binds to a
  source-tree fingerprint: changed source invalidates resume,
  partial scans keep their partial label and never read as
  clean; checkpoints carry fingerprint plus partial label.
  MCP grows to 108 tools (`repro_evaluate`, `repro_dual_run`,
  `source_fingerprint`, `resume_verdict`), still no submit
  tool. Skills stay 616. Lab `labs/repro-gate/`. Patterns
  own-written after openhackai/OpenHack (AGPL-3.0, pointer
  only), attribution in `LICENSES.md`; no code or text copied.
- Pentest-Swarm delta 1-3, own-written: stigmergic swarm
  scheduler (`machine/swarm_scheduler.py`, pheromone decay,
  lane trigger predicates, emergent same-asset chains, budget
  cap), public benchmark lab runner
  (`machine/benchmark_lab.py`, full denominator, partial
  headline refused), egress containment
  (`machine/egress_guard.py`, resolve-once pinned dial,
  rebinding recheck, kernel jail plan NOT RUN). Automation
  pipelines, stitch lanes, preset wired, MCP grows to 104
  tools, still no submit tool. Skills stay 616. Lab
  `labs/swarm-benchmark-egress/`. Patterns after
  Armur-Ai/Pentest-Swarm-AI (AGPL-3.0, pointer only),
  attribution in `LICENSES.md`; no code or text copied.
- Smart-contract decision tree: `machine/sc_decision_tree.py`
  routes a Solidity tree in fixed order proxy, external call,
  token/ETH, signature, randomness, DeFi, CREATE2, emits 26
  mandatory checks with line evidence and a NOT RUN
  denominator, and refuses audit completion while any check is
  unresolved or not-applicable without a written reason.
  Folded into `sc-audit-orchestrator`, preset Web3 routing,
  stitch lane registry and router lift, MCP grows to 99 tools
  (`sc_tree_scan`, `sc_tree_auto`, `sc_tree_apply`), still no
  submit tool. Skills stay 616. Lab `labs/sc-decision-tree/`.
  Pattern order own-written after yaklang/hack-skills (MIT),
  attribution in `LICENSES.md`; no text copied.
- Defender shield stack: `machine/defender_shield.py` grades
  own hunt traffic against defender artifact catalog classes,
  scans recon material for decoys and honeytokens with
  redacted record-only verdicts, and renders Sigma and
  Suricata detection rules from a finding spec. Automation
  pipeline fingerprint, decoy, detection, verdict with an
  honesty denominator; lane registered in stitch, preset
  wired, new curated skill `decoy-honeytoken-awareness`.
  Skills grow to 616, MCP to 96 tools, still no submit tool.
  Lab `labs/defender-shield/`. Patterns own-written after
  ThreatDefence agentic-attack-detections (MIT), attribution
  in `LICENSES.md`; no rules or IOC data copied.
- Web critical lanes: `machine/web_critical.py` automates RCE,
  SSRF, cache poisoning/deception, request smuggling, auth
  bypass (JWT/OAuth/SAML/reset), and prototype pollution in one
  pass: source sink scan, observed-behaviour spec audit, lane
  chaining, verdict with NOT RUN denominator, next plan with
  per-lane proof requirements. Six curated skills
  (`rce-hunting`, `ssrf-metadata-hunting`,
  `cache-poisoning-hunting`, `request-smuggling-hunting`,
  `auth-bypass-hunting`, `prototype-pollution-hunting`) bind
  the imported deep class skills to the machine. Skills grow
  to 615, MCP to 92 tools, still no submit tool. Lab
  `labs/web-critical/`. Patterns own-written; GPL and
  NOASSERTION sources are ideas only, attribution in
  `LICENSES.md`.
- CVE intel lane: `machine/cve_intel.py` aggregates the free
  keyless feeds behind the paid CVE platforms (CISA KEV, FIRST
  EPSS, OSV, endoflife.date), cached, offline by default with
  `--fetch` opt-in and failed sources labelled NOT RUN.
  Fingerprinted inventory audit with identity confidence, local
  version-range matcher (distro backport markers lower confidence
  instead of false-flagging), end-of-life cycle check, urgency
  scoring with itemised arithmetic (KEV due date and ransomware
  flag, EPSS plus 7-day velocity, pre-KEV radar, CVSS, exposure,
  EOL), exposure-aware ranking, and a known-issue signal wired
  into the dupe check and `chain_plan.py cve --intel`. Patterns
  own-written after exploitpulse (MIT), threat-finder
  (Apache-2.0), patchorder (MIT), and endoflife.date (MIT);
  grype/syft and vulnerability-lookup (AGPL) are pointers only.
  Preset recon lane updated. Lab `labs/cve-intel/`. MCP grows
  to 89 tools (`cve_intel_lookup`, `cve_intel_audit`,
  `cve_intel_eol`, `cve_intel_refresh`, `cve_intel_auto`, still
  no submit tool). Full automation: scheduled keyless feed
  refresh (`cve_intel.py refresh --watch`, `daemon.py refresh`,
  cron hint and next-refresh epoch in the result), a six-stage
  workflow (fingerprint, match, urgency, exposure, dupe-signal,
  verdict) with identity, honesty-denominator, and prioritise
  gates, hunt init integration (`hunt.py init --cve-inventory`,
  summary stored in state, incomplete verdict gates hypothesis),
  and a daemon `cve-intel` stage between recon and hypothesis.
- Quantum proof stage: `machine/quantum_proof.py` generates a
  runnable Foundry PoC from the inferred vault spec and
  executes eight mutations (truncated signature, amount
  field-swap, context swap, hybrid leg-drop, nonce replay,
  cross-chain and cross-protocol replay, weak-key
  registration without proof of possession) against the
  target model and a safe reference verifier, local forge or
  fork simulation, never a live transaction. Potential
  upgrades to proven only on differential over-acceptance
  with balance-delta impact, honest control passing, and the
  garbage negative control rejected. Evidence hash plus
  provenance manifest, Wycheproof/CCTV vector runner with
  pinned SHA-256 and nonzero exit on over-acceptance,
  crypto-condor adapter, Falcon boundary lengths. Wired into
  `quantum_system.py` as the proof stage between mutate and
  verdict (nine stages). Lab `labs/quantum-proof/`. MCP grows
  to 84 tools (`quantum_proof_run`, `quantum_proof_vectors`,
  still no submit tool).
- Quantum audit system: `machine/quantum_recall.py` automation
  (address, GitHub repo, or local path in; verified source and
  ABI fetched read-only; spec inferred from source evidence with
  unproven fields NOT RUN; EVM plus general quantum verdict with
  denominator; episodic recall before, record after) and
  `machine/quantum_system.py` orchestration over it: eight-stage
  state machine (detect, recall, fetch, audit, mutate, verdict,
  record, next-deeper-plan), heartbeat and hash-locked
  checkpoint per transition, trust/budget/honesty/dupe gates
  reusing the existing modules, EVM/Solana/generic routing, and
  a deeper next plan checked against the repeat-hunting rule.
  Lab `labs/quantum-recall/` with vulnerable and safe fixtures,
  mocked address fetch, and offline-is-incomplete proof. MCP
  grows to 82 tools (`quantum_recall_audit`,
  `quantum_system_run`, `quantum_system_status`, still no submit
  tool). Fixed: `quantum_audit.audit` no longer crashes on a
  missing or non-FIPS artifact; those checks are NOT RUN.
- EVM quantum vault lane: `machine/evm_quantum.py` plus
  curated own-written `evm-quantum-vault-audit` skill and
  `labs/evm-quantum-vault/`. Draft precompile assumptions
  (EIP-8051/8052/8355, EIP-8141 roadmap, RIP-7212 is P-256
  classical), ERC-4337 UserOp binding, EIP-7702 classical
  control, hybrid leg removal, proxy admin, CREATE2 pubkey
  binding, verify-gas griefing, with NOT RUN denominator.
  MCP grows to 73 tools (`evm_quantum_check`).
- Quantum repo scrap delta (`eval/quantum-repo-scrap.md` ranked
  evidence): classical-exposure inventory, Mosca HNDL scoring,
  ACVP vector gate, constant-time source lint, RNG source check,
  and TLS/SSH probe plan folded into `machine/quantum_audit.py`
  own-written. MCP grows to 79 tools. PQClean skipped, archived
  upstream.
- Quantum security machine (`machine/quantum_audit.py`): the
  post-quantum lane is callable, not just readable. Surface
  detection for ML-DSA, ML-KEM, SLH-DSA, hybrid schemes,
  parameter sets, and pre-standard names in text or a source
  tree; implementation checks for exact FIPS 203/204/205
  lengths, canonical encoding shape, context-string binding,
  signed-message field coverage, parameter-set downgrade, and
  hybrid leg removal; and a mutation harness generalized from
  the signature-vault lab (truncate, extend, flip, context-swap,
  field-swap, downgrade, leg-drop) with safe and vulnerable
  shapes side by side. One audit call returns a verdict with the
  checks-not-run denominator named. The skill router lifts the
  quantum lane automatically, MCP grows to 72 tools
  (`quantum_detect`, `quantum_check`, `quantum_mutate`,
  `quantum_wycheproof`, `quantum_tvla`, `quantum_cbom`, still
  no submit tool), and `labs/quantum-audit/` carries vulnerable
  and safe fixtures. Deep-dive delta folded in: Wycheproof
  PQC vector runner gate (Apache-2.0 format attribution, no
  vectors vendored, SLH-DSA coverage labelled NOT RUN), TVLA
  constant-time lane with the 4.5 t-statistic gate and the
  KyberSlash/GoFetch taxonomy, hybrid downgrade probe plan,
  CBOM quantum-readiness scoring with migration queue, formal
  verification checklist in the mlkem-native/mldsa-native
  shape, and a fault taxonomy. PQClean is archived upstream
  and skipped.
- Solana signature vault lane: curated own-written
  `solana-signature-vault-audit` skill (ML-DSA-44/FIPS 204
  verification at crate level, pinocchio hand-written account
  checks, instructions sysvar introspection, PDA derivation
  binding, replay and close-reopen, token burn CPI, overflow
  and rent edges) plus `labs/solana-signature-vault/`, a
  deterministic mutation-harness model with ten cases and a
  signature/order mutation sweep. Wired into the preset
  specialist lanes and the skill router. Skills now 608.
- Stitching layer (machine/stitch.py) closing the deep-audit
  seams. Honesty gate and platform dedup are now hunt.py phase
  gates (peer-review needs a recorded dedup check or skip
  reason, report needs planned lanes all labeled RUN, PARTIAL,
  or NOT RUN with reasons) and MCP tools. Auth hardening is
  wired into the real testers: idor, apimap, and deep_crawl
  retry 429 honoring Retry-After under the adaptive limiter,
  race reports 429-poisoned verdicts as inconclusive. MCP
  grows to 66 tools with the core lanes (honesty, dedup, DNS
  health, session health, IDOR judge, skill router, lane
  registry, heartbeat). Skill routing runs in code scored by
  preset membership, phase and surface keywords, and measured
  depth; the validator hard-fails unresolved preset references
  (three stale names fixed). hunt_id binds outcome ledger,
  episodic memory, and submission tracker. JSONL appends are
  locked, state and checkpoint writes are atomic with unique
  temp names. Redaction is uniform through the privacy gateway
  on report, ledger, episodic, and tracker paths. Lab-only
  modules are explicit lanes bound to hunt phases. Hunt
  heartbeat events land in state plus an events file beside it,
  with staleness in status. Repeat hunting on the same target
  must plan deeper than the previous episode (new lanes or a
  higher depth level, recorded dead ends enforced as
  do-not-repeat), and complete refuses until episode plus
  outcome are auto-recorded bound by hunt_id. Still no submit
  tool.

### Fixed
- Privacy gateway token numbering collapsed distinct values of
  one kind onto one token; jQuery call sites were invisible to
  jsast; human_report output could fail its own slop lint.
- Browser fuzzing lab libFuzzer campaign now builds and runs.
  The lab probes versioned clang candidates (`clang-18` first)
  instead of bare `clang`, whose compiler-rt fuzzer/ASAN
  runtime can be missing at link time, drops UBSan from the
  campaign build so it stops masking the heap overflow, and
  triages the campaign crash artifact through the pipeline
  classifier. No working clang reports `skipped` cleanly.

### Added
- Tools trio from the 697097 catalog, own-written: HAR to typed
  API client with IDOR and auth-matrix plans
  (machine/har_client.py, reverse-api-hunting skill), episodic
  per-target memory wired to the outcome ledger
  (machine/episodic_memory.py), and approval gate plus task
  replay (machine/approval_replay.py). MCP now 49 tools.
  Skills now 607.
- Coverage push and slim install proof. 399 new machine tests
  across four lanes (hypothesis, peer review, dupe prediction,
  JS AST and mining, skill scan, hunt, scopeguard, evidence,
  chain planning, and every module added this week) take total
  machine coverage from 74% to 95%; the CI floor rises from 74
  to 90. Slim profile fresh-install proof measured: empty HOME,
  default profile, 15m41s, 419 MB installed, smoke 16/16, and
  a loud named failure when Go is missing.
- Sky critique fixes, six of them. Platform dedup adapters for
  HackerOne and Bugcrowd public known-issues plus manual import
  for Intigriti, wired into dupe prediction, fail-loud when a
  platform is unreachable. DNS egress health check with DoH
  fallback in recon. Authenticated tool hardening: adaptive
  rate limiting, session health, SSO storageState, lab-proven
  against a rate-limited auth server. Honesty gate forcing a
  coverage denominator and NOT RUN labels before a report is
  ready. Slim install profile as the default. Per-technology
  lanes for Discourse, Moodle, and Keycloak. Skills now 606.
- Browser and native fuzzing lane: curated
  `browser-fuzzing-hunting` skill plus `machine/fuzz_pipeline.py`.
  Sanitizer builds, harness and corpus design, coverage-guided
  campaign as a stage state machine (build to classify, artifact
  required per stage), ASAN/UBSan crash triage with stack-hash
  dedupe and payable classification, sandbox boundary lane,
  honest odds, and resource budgeting for a 6 GB box. Lab proof
  on a deliberately vulnerable parser compiled with ASAN. MCP
  tools now 45, still no submit tool. Skills now 603.
- Workflow loop upgrades, eight of them. Outcome ledger feeding
  triage results back into hypothesis weights. Program trust as
  a hunt-init gate, not just a score. Budget governor for
  tokens, time, requests, lanes, and memory. Hash-locked
  per-phase checkpoints with resume plans. Multi-model peer
  review where disagreement routes to manual review. Blind
  benchmark regression gate inside the test runner, so CI
  enforces it on every push. False-positive taxonomy that turns
  repeated causes into proposed validation rules. Submission
  tracker for follow-up and appeal deadlines, with no send
  path on purpose. MCP tools now 42, still no submit tool.
- Program trust scoring: curated skill plus `machine/program_trust.py`
  scorer. Platform mediation versus self-hosted triage with no
  referee, payout history, escrow, dup-close scam patterns,
  reward-table clarity, response behaviour, triager identity, safe
  harbor, program age. Fee gate overrides any score; upfront KYC
  costs points. Wired into the preset and contest playbook.
  Skills now 602.
- Lightweight Android runtime lane for mobile hunting: decision
  tree in `labs/mobile-proof/tinydroid_lab.py` (lightweight
  triage versus AVD versus device, Play Integrity / root /
  debuggable limits stated plainly), wired into
  `mobile-deep-audit` and `mobile-mastg-checklist`. tinydroid
  is an AGPL-3.0 pointer only, nothing vendored. Fixture proof
  only; no runtime binary ran in this environment.
- Thin `AGENTS.md` for Codex/GPT-class agents: preset routing,
  gates that never get skipped, hard lines, verify commands.
  Plus a blind benchmark pack: the 46 held-out vuln-vs-safe cases
  with anonymized shuffled IDs and no label fields, answer key
  kept outside the pack, scorer in `eval/blind_pack.py` gated
  against the recorded baseline (detection 0.9565, false
  positives 0.0435).
- WSTG mapping skill: OWASP Web Security Testing Guide v4.2
  categories mapped to existing Web2 lanes, versioned
  citation format, coverage gaps stated plainly. IDs and
  category names only, no guide text copied. Skills now 601.
- Cloud companion service audit skill: tenancy isolation,
  account and device binding, resale and transfer, relay
  impersonation and SSRF into the LAN, backup and restore,
  sharing links, and token lifecycle. No product names.
  Skills now 600.
- NAS and appliance hunting skill: generic lane for storage,
  home-server, and router-class appliance OS, management API
  and session, header and environment injection, package
  ecosystem, remote-access relay, file services, discovery
  protocols, and firmware update mechanism. No product
  names. Skills now 599.
- Technical maturity stack: CI matrix proposal, coverage, ruff, packaging
  checks, dependency pins, compatibility check, observability, and
  reproducible-build proof.
- Proof capsule with machine oracle, OPPLAN/RoE dispatch, model-tier
  routing, AI agent security testing lane.
- Self-fingerprint check, attribution header discipline, Cairn-style
  blackboard view, AutoCVE source-audit lane, detection-behavior skill.
  Skills now 595.
- Security-logging audit skill: events that must be logged,
  sensitive data in logs, CRLF log injection, transactional
  audit trails, correlation IDs. Skills now 596.
- Whitebox coverage state machine with enforced coverage decisions,
  privacy gateway tokenization before cloud models, attack path
  possible vs evidence-backed labels, signed RoE hash-lock with an
  MCP enforcement hook on every tool call, and a post-exploit
  sandbox detection lane for local fixtures only. Skills now 598.
- Skill tier report: 131 Tier A proven core, 464 Tier B coverage,
  36 overlap pairs flagged for review. Nothing deleted.

### Changed
- Test coverage raised from 31 to 40 percent; coverage floor ratcheted
  from 28 to 38.

## [1.0.0]

### Added
- Cloud companion service audit skill: tenancy isolation,
  account and device binding, resale and transfer, relay
  impersonation and SSRF into the LAN, backup and restore,
  sharing links, and token lifecycle. No product names.
  Skills now 600.
- 592 skills, hunt machine, MCP server, daemon, autonomous pentest loop,
  dashboard, packet recorder, knowledge RAG, human report generator.
