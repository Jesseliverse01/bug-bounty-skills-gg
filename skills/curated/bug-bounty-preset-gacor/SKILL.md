---
name: bug-bounty-preset-gacor
description: Curated preset and router over the 600-skill vulnexgg repo. Picks the skills that matter per hunt phase instead of loading the whole library. Use at the start of any bug bounty hunt to route scope, recon, hypothesis ranking, Web2 hunting, Web3 auditing, validation, peer review, reporting, and retest.
---

# Bug Bounty Preset Gacor

Router over https://github.com/Jesseliverse01/vulnexgg, a
600-skill hunting loadout. Load by phase, keep about fifteen skills active
at once, and drop a phase when its gate closes. The old
bug-bounty-skills repo stays useful as training data and a duplicate-check
corpus. It is too broad to carry into a live hunt.

Run serious work through `machine/hunt.py`. The phase order is scope,
recon, hypothesis, hunt, validate, peer review, report, and retest. The
orchestrator blocks phase jumps without artifacts, records overrides with
reasons, tracks budgets and coverage, and keeps the hunt resumable.

Rules that override everything: in-scope targets only, a finding without
reproduction is a note, and Jesse submits while the agent prepares.
The agent must remember to record. Repeat hunting on the same target is
allowed only deeper than the previous episode: new lanes or a higher
depth level, recorded dead ends enforced as do-not-repeat, and episode
plus outcome auto-recorded before a hunt can complete. The gates live
in `machine/hunt.py` and `machine/stitch.py`, not in memory.

## Always-on core (15)

1. `hunt-orchestrator` for phase gates, budgets, coverage, and resume state.
2. `cbh-bug-bounty` for the master hunting workflow and mindset.
3. `cbh-hunt-dispatch` to route a surface to the right hunt skill.
4. `cbh-recon-scope-triage` for scope checks and target scoring.
5. `bug-bounty-hunting-checklist` so no class is silently skipped.
6. `cbh-triage-validation` to ask whether a lead is real and payable.
7. `critical-target-hunter` to pick value, fresh surface, and complex state.
8. `critical-hypothesis-engine` to rank Critical and High tests before effort.
9. `dupe-check` for root-cause fingerprints against known reports.
10. `agent-scope-safety` for scope edges and hostile target content.
11. `hunt-playbook-phases` for objectives, exit criteria, and loop budgets.
12. `skill-tool-retrieval` to pull surface skills by retrieval.
13. `hunt-machine-tools` for the local testers and evidence engines.
14. `hunt-coverage-ledger` for tested, blocked, and skipped surfaces.
15. `methodology-mapping-report` for verified CWE and WSTG mapping.

Load `autonomous-pentesting` when the owner wants a hands-off run:
`vulnexgg auto` plans intents, dispatches lanes behind scopeguard and
approval gates, and stops before submission. Scanner output enters
through `machine/artex_delta.py` ingest, recorded traffic replays
through its repeater with identity swap, and `auth_matrix`,
`finding_triage`, and `coverage_frontier` rank what is left. Load
`electron-desktop-audit` for desktop clients,
`homoglyph-identity-attacks` when names carry trust, and
`greybox-source-review` when target source is legitimately in hand.
Load `ai-agent-security-testing` when the program ships an agent,
chatbot, or MCP server with tools behind it. Verified findings
ship a proof capsule (`machine/proof_capsule.py`) that triage can
replay; runs open with an OPPLAN (`machine/opplan.py`). Load
`autocve-source-audit` for public source with a security policy,
and `detection-behavior` plus `decoy-honeytoken-awareness`
for defender-side review. Before a hunt, grade own traffic
with `machine/defender_shield.py auto`: fingerprint against
defender artifact catalogs, decoy scan on recon material
(record-only, never touch a found credential), and Sigma or
Suricata rules attached to the report. Lane scheduling is
stigmergic, not only sequential: deposit findings with
`machine/swarm_scheduler.py run`: decayed pheromone weight wakes
lanes whose trigger predicates cross threshold, awakened lanes
dispatch to a parallel worker pool over a shared blackboard,
handler deposits can wake further lanes next round, same-asset
findings surface as chain candidates, budget cap queues the
rest. Before any prober dials, `machine/egress_guard.py`
resolves once, pins the IP, refuses rebinding and special
ranges; probe dials the pinned IP itself and jail executes
the network-namespace isolation proof instead of planning it.
Traffic from every account lands in one live map:
`machine/traffic_native.py auto` builds the session graph
(accounts, roles, credential fingerprints, normalized
endpoints), names auth-matrix missing cells as the swap test
plan, verifies rules-as-data canaries on attack, baseline, and
response diff, and pairs remote vantage nodes by pinned
Ed25519 fingerprint with signed task and result envelopes.
External tools run governed, never raw: `machine/tool_governance.py
check grades argv against the allowlist registry (blocked flags
named with reasons, headers and wordlists never read as targets,
rate caps injected, scope checked before any process opens, no
shell), run executes bounded and sanitizes tool output before
the agent reads it, because target-controlled text that speaks
to the AI reader is flagged and hash-marked, not obeyed. Installs
go through doctor and dry-run first, sessions snapshot for
exact rollback, and dependencies younger than the cooldown window
are held. Load `ad-windows-protocol-audit` when an in-scope enterprise
or appliance surface exposes SMB, LDAP, or Kerberos:
`machine/ad_protocol_audit.py auto` grades observed signing,
channel binding, pre-authentication, encryption, NTLM/EPA,
name-resolution fallbacks, and delegation, labels the relay
chain possible, and never relays, roasts, forges, poisons, or
extracts NTDS. Benchmark numbers quote the denominator from
`machine/benchmark_lab.py`: runnable and total rates together,
never runnable alone; public labs (Juice Shop, crAPI, local
command labs) run through `benchmark_lab.py public`, and a lab
that cannot build or start stays in the total as NOT RUN. Load
`security-logging-audit` when source is in hand and the question
is what the application records, leaks into logs, or lets an
attacker forge there. Load `whitebox-coverage-run` for a
source-guided audit that must prove coverage: every routing unit
and expert pair carries a scenario or a written skip reason, and
the validator blocks holes. Sign the OPPLAN RoE so edits after
approval block execution, tokenize hosts and credentials through
the privacy gateway before a cloud model sees them, and label
attack paths possible until every step has recorded evidence.
Load `nas-appliance-hunting` when scope includes a storage,
home-server, or router-class appliance OS, its management
plane, package ecosystem, or remote-access relay. Load
`cloud-companion-service-audit` when scope includes the vendor
cloud account, device binding, relay, backup, or sharing
service behind a device fleet. Load `wstg-mapping` when a
program or report speaks OWASP WSTG: it maps the v4.2
categories to these lanes and fixes the citation format. Load
`post-exploit-sandbox-detection` only for isolated lab
detection and hardening checks against local fixtures. Load
`browser-fuzzing-hunting` when a program pays for memory
corruption or sandbox escape, or the surface is a native parser,
codec, or library: sanitizer build, harness and corpus,
coverage-guided campaign under the budget governor, crash triage
and stack dedupe through `machine/fuzz_pipeline.py`, payable
classification before any report. Odds are low against research
teams; timebox it and let the outcome ledger judge. Check hunt
headers with `machine/self_fingerprint.py` before a run:
attribution header where the program allows it, no framework
or scanner-default markers. The autonomous blackboard
(`machine/autonomous.py` blackboard) is the shared facts and
intents board every lane orients on.

Load `crew-hunt-orchestration` only when surfaces split cleanly across
workers. Load `web3-fork-harness` when the target has contracts.

## Scope and target selection

Pin the program scope, exclusions, target version, and fee terms before
testing. `contest-platform-playbook` settles the platform first: fee or
stake platforms are skipped unless Jesse records a fee decision, an
unstated fee is not proof of $0, and contest mode records deadline,
prize pool, and nSLOC. `machine/hunt.py init --platform <name>` enforces
the fee gate. Then `program-trust-scoring` prices whether the program
pays at all: platform mediation versus self-hosted triage with no
referee, payout history, escrow, dup-close pattern, reward-table
clarity. Score it with `machine/program_trust.py` from verified
signals. Under 35 the program is skipped however good the surface
looks; 35 to 54 is timeboxed to cheap bugs only. `machine/scopeguard.py` fails closed, exclusions win, and
an in-scope hostname resolving to loopback, metadata, or private space
is rejected. `machine/manifest.py` records commit or tag, chain and
block, contract addresses, artifact hashes, tool versions, the scope
snapshot, and a config snapshot with secret-looking values redacted.

Pick targets with money or mass data behind auth, fresh or forgotten
surface, and state complex enough to break. A clean CRUD app with public
data rarely pays Critical. Walking away early is part of the method.

## Recon

Load `cbh-web2-recon`, `subdomain-permutation-recon`, `shuffledns`,
`cbh-hunt-subdomain`, `johnwick`, `cbh-hunt-spa-api`,
`cbh-hunt-shadow-api`, `artex-api-recon`, `pii-hunter`,
`recon-accuracy-quality`, and `asset-relatedness-triage`.
For breadth-first event-graph recon when scanners are allowed, load
`artex-bbot-recon` (bbot v3.0.2 at /usr/local/bin/bbot; passive mode
only when the program bans active scanning).

Rank live hosts by interest, with staging, dev, internal, admin, and API
surface first. Harvest JS endpoints, hidden and legacy APIs, exposed logs,
and source leaks. Grade asset ownership before testing anything that only
looks related.

Before hunter work, run the bug home map and pre-hunt dupe gate:
`machine/bug_map.py map` ranks the 35 classic and 35 modern bug
classes by home area against observed surface, then
`hunt.py precheck` checks planned areas against known-issue
records. A home whose bug is already found is skipped with the
record as the reason before any effort is spent. Anti-duplicate
runs twice: this pre-hunt pass, and the post-finding dupe check
in `dupe-check`. Finding a bug and then learning it is a
duplicate is wasted work.

When contract source is available, run `machine/auditor_trio.py`
graph first: multi-hop entry-to-sink paths and unguarded writes
become hypotheses before deep reading, the dual-auditor pass
(plain-language lens against state-inconsistency lens) drops
refuted candidates, and the eight-phase PoC gate refuses verify
or report until a proof of concept is recorded as run with an
inert negative control. Benchmark claims pass the reliability
gate (2 of 3 runs find every Critical/High, no partial credit)
and the anti-hardcode screener before they are quoted.

Before quoting proof or benchmark numbers, run
`machine/priority_updates.py`: fork candidates need a pinned
block and an inert negative control, blind-pack scores need
disclosed-case provenance and 2-of-3 reliability, the pre-hunt
gate reads the living corpus (stale sources flagged), Blood
Browser recon runs only under the isolated plan with Chromium
for final evidence, and real report outcomes feed the ledger
with pending excluded.

For Web2 surface that needs a real browser, run
`machine/browser_agent.py`: own test accounts only, credentials
by env var name, every proposed navigation checked against
scope before it is taken, destructive and payment actions
skipped without explicit mutating approval, CAPTCHA, phone,
KYC, and payment stop for the owner. Screenshot hashes and a
redacted HAR feed the evidence chain and `machine/har_client.py`.
No snapshots recorded means NOT RUN, never explored.

Before calling a Web2 candidate a finding, run
`machine/evidence_verifier.py`: the model never decides, the
canary does. IDOR needs a private value read across own test
accounts, XSS a browser-executed verifier token, SSRF and XXE
a one-time callback, SQLi a boolean and time differential,
command injection and SSTI an arithmetic result, LFI a marker
with an inert control. No record is NOT RUN, a mismatch is
refuted, and claimed severity is never overwritten. Hunt
commands run under the OS sandbox scope plan (hidden home and
secrets, only the hunt directory writable, network
default-deny except named scope, kill switch, log before
exec), and wins are stored as masked lessons recalled by
surface signal on the next hunt.

After recon, run `machine/hypothesis.py`. Rank by value at risk, trust
boundary, state complexity, freshness, payable class, chain potential,
duplicate risk, and effort. When code is available, feed it in: light
structure analysis (auth-check proximity, external call before state
write, unguarded route handlers) nudges the score with reasons recorded.
Dupe risk blends signals with the semantic neighbour score from
`machine/dupe_predict.py` (word TF-IDF, root-cause concepts, and
trigrams over the dupe index plus repo skill full text, offline),
neighbours and match reasons attached, so a known-pattern surface
gets its dupe-check before deep work, not after validation. Each hypothesis gets a test
plan, negative control, and kill criteria before deep work starts.

When recon fingerprints product versions, run `machine/cve_intel.py
audit inventory.json` before deep work. It matches versions against
known CVEs, flags end-of-life cycles, and ranks by urgency (KEV,
EPSS and its velocity, CVSS, exposure) from the free keyless feeds
behind the paid CVE platforms. A known CVE is a known issue: the
verdict feeds target prioritisation and the dupe check, and the
hunt goes to the chain or the variant, not the catalogued bug
itself. Offline is the default; `--fetch` pulls and caches the
feeds, and a source that did not run is labelled NOT RUN. The
automation runs itself: `cve_intel.py refresh --watch watch.json`
on a schedule, `hunt.py init --cve-inventory` stores the verdict
in hunt state and gates hypothesis on an incomplete map, and the
daemon carries a cve-intel stage between recon and hypothesis.

Mine incident postmortems for the same protocol type during recon.
A past exploit in a sibling system is a hypothesis with a proven
payable class; `auditor-corpus` routes the search by protocol type.

## Web2 hunting

Critical Web2 lanes run through the machine first:
`machine/web_critical.py auto <path>` scans source sinks and
audits observed behaviour across `rce-hunting`,
`ssrf-metadata-hunting`, `cache-poisoning-hunting`,
`request-smuggling-hunting`, `auth-bypass-hunting`, and
`prototype-pollution-hunting`, chains lanes into impact, and
emits a verdict with a NOT RUN denominator. Findings stay
potential until each lane's proof requirement is met.

When the surface sits behind auth and the program allows hunter test
accounts, load `test-account-provisioner` with `cbh-hunt-captcha-bypass`
before hunting. It creates the attacker and victim accounts from email
aliases Jesse controls, verifies email, and saves Playwright
storageState per role. At a CAPTCHA barrier, when security testing is
allowed, it first probes broken implementations: omitted field,
empty/null/zero values, alternate API endpoint, token replay, and
cross-endpoint binding. A hit is recorded as a finding candidate and
provisioning continues. A sound CAPTCHA, phone, KYC, payment, and terms
barriers stop for Jesse. No external CAPTCHA solver. `auth-session-manager`
keeps those sessions alive.

Work in payable order:

1. `cbh-hunt-idor` and `idor-critical-chain` for broken access control.
2. `cbh-hunt-ato`, `cbh-hunt-auth-bypass`, `cbh-hunt-oauth`,
   `cbh-hunt-jwt-crypto`, `cbh-hunt-session`, `cbh-hunt-mfa-bypass`, and
   `cbh-hunt-forgot-password` for account takeover paths.
3. `cbh-hunt-business-logic`, `cbh-hunt-race-condition`, and
   `cbh-hunt-exceptional-conditions` for money logic and weird states.
4. `cbh-hunt-ssrf`, `cbh-hunt-rce`, `cbh-hunt-file-upload`,
   `cbh-hunt-ssti`, `cbh-hunt-deserialization`, `cbh-hunt-sqli`,
   `cbh-hunt-nosqli`, `cbh-hunt-xxe`, and `cbh-hunt-lfi` for server impact.
5. `cbh-hunt-graphql`, `graphql-deep-audit`, `cbh-hunt-api-misconfig`,
   `api-fuzzing-bug-bounty`, `api-route-discovery`, `cbh-hunt-websocket`,
   and `cbh-hunt-grpc` for API surface.
6. `cbh-hunt-xss`, `cbh-hunt-dom`, `cbh-hunt-cors`, `cbh-hunt-csrf`,
   `cbh-hunt-cache-poison`, and `cbh-hunt-http-smuggling` when they chain
   into account, tenant, or admin impact.

Use attacker and victim accounts, an access-control matrix on every
endpoint, and unusual workflow states. `secret-scanning` runs offline with
redacted output. Mobile programs load `mobile-deep-audit` and
`mobile-mastg-checklist`. Wallet, extension, and snap targets load
`browser-wallet-extension`. AD, wireless, and privilege escalation
surfaces route to `skills/zazy-picks/` by topic.

ARTEX-derived lanes (23 skills under `skills/artex/`, artex-* prefix) fill
the breadth gap: `artex-api-security` for BOLA/BFLA/JWT/OAuth/GraphQL,
`artex-scopesentry` for scope triage, `artex-finding-evidence` for the
proof bundle shape, `artex-nuclei-scan` for template-driven lead capture,
`artex-playwright-cli` for browser flows, `artex-greybox-source` and
`artex-codeaudit` for white-box source review, `artex-gsc-sast` for static
scan triage, `artex-electron-fuses` for Electron apps, `artex-homoglyph`
for IDN/brand-impersonation surface, `artex-third-party-code-review` for
dependency review. Cloud/K8s and AD: `artex-cloud-k8s-audit`,
`artex-ad-network-audit`. Android: `artex-android-device`,
`artex-android-surface`. RE/binary: `artex-binary-security-review`,
`artex-edr-bypass-re`, `artex-ghidra`, `artex-rea`. AI/agent:
`artex-ai-app-security`.

## Web3 hunting

Load `web3-start-here`, `web3-hunt-foundation`, `web3-bug-classes`,
`web3-grep-arsenal`, `cbh-web3-audit`, and
`lending-accounting-desync` for lending, vault, and staking targets.
When scope holds many contracts, run
`machine/sc_profiler.py auto <path>` first for audit order:
bytecode entropy and dangerous opcodes, keyword weights, and
graph reachability from external entries to sinks. The score
is a triage signal for hypothesis ranking, never a finding,
and stages that could not run stay NOT RUN. For repos the
owner controls, `machine/sc_ci.py` renders a pinned
Slither plus Echidna workflow and folds analyzer
reports into one gated verdict.
Run `machine/sc_decision_tree.py auto <path>` first on any
Solidity tree: fixed routing order proxy, external call,
token/ETH, signature, randomness, DeFi, CREATE2, mandatory
checks per detected surface, NOT RUN until resolved, wired
through `sc-audit-orchestrator`.

Route by signal:

- Invariants and accounting: `quillshield-state-invariant-detection`,
  `quillshield-behavioral-state-analysis`, `formal-verification`,
  `multi-contract-formal-automation` when the property spans
  contracts (vault + token + oracle + router + fee collector)
- Oracle and flash loan: `quillshield-oracle-flashloan-analysis`,
  `web3-oracle-data-feeds`
- Reentrancy and callbacks: `quillshield-reentrancy-pattern-analysis`,
  `quillshield-external-call-safety`
- Arithmetic and rounding: `quillshield-input-arithmetic-safety`
- Signatures and replay: `quillshield-signature-replay-analysis`
- Proxy and upgrade: `quillshield-proxy-upgrade-safety`
- Guards and access: `quillshield-semantic-guard-analysis`,
  `web3-case-study-role-misconfig`
- Bridge and governance: `web3-cross-chain-bridge`, `web3-dao-governance`
- L1 node targets (Bitcoin-style fork, UTXO, Taproot,
  Plonky2/STARK proof-of-work, XMSS, SPV, wallet) load
  `l1-node-consensus-audit` and run
  `machine/l1_node_audit.py auto` first: differential versus
  upstream decides where time goes, inherited code is
  upstream-dupe risk, proof is regtest reproduction with a
  negative control, never mainnet.
- Specialist lanes: `zk-circuit-audit`, `account-abstraction-intents`,
  `restaking-avs`, `move-language-audit`, `sui-move-security`,
  `move-aptos-sui-deep`, `solana-anchor-deep`,
  `solana-signature-vault-audit` for signature-gated Solana vaults
  (dual Ed25519 plus ML-DSA, pinocchio, sysvar introspection),
  `evm-quantum-vault-audit` for EVM quantum vaults and
  quantum-resistant smart accounts (draft precompiles,
  ERC-4337 binding, EIP-7702 classical control), run
  `machine/evm_quantum.py` on the design spec first,
  `quantum-security-hunting` for any post-quantum surface
  (ML-DSA, ML-KEM, SLH-DSA, hybrid schemes); run
  `machine/quantum_audit.py` first, it detects the surface,
  checks parameter sets, context and message binding, downgrade
  and hybrid leg removal, and sweeps mutations before deep
  reading starts. Potential quantum findings go through
  `machine/quantum_proof.py` before any report: executed
  differential over-acceptance against the reference verifier
  with balance-delta impact and both controls is what makes a
  finding proven, everything else stays potential,
  `l2-rollup-security`,
  `uniswap-v4-hooks`, `consensus-crypto-implementation`, `soroban-stylus-fhe`,
  `bytecode-reverse`, and `offchain-keeper-relayer`
- Deployment first: `deployment-config-audit` census before code
  review, every time. Audited code deployed wrong is still wrong.
- Formal claims: `formal-verification` for the tools,
  `formal-spec-adequacy` for whether the spec proves anything,
  `multi-contract-formal-automation` for cross-contract invariants.
  `labs/hevm-vault/` is the single-contract runnable shape and
  `labs/multi-contract-formal/` runs one solvency invariant across
  Foundry invariant, Echidna, Medusa, Halmos, and hevm lanes, safe
  twin must pass and broken twin must fail, all local, no account
  or key.
- Differential and history: `differential-review` for version-to-version
  changes, git history and blame for recently touched value paths,
  `x-ray` for a fast structural pass before deep reading.

Read docs, build the threat model, write the invariant ledger before
deep review, review value-moving paths by hand, then fuzz and prove
with a local fork or testnet. Live funds are never the test
environment.

## Validate, peer review, report, retest

Load `triage-validation`, `validation-gate`, `peer-review-gate`,
`threat-modeling-severity`, `cbh-evidence-hygiene`, and the report skill
that fits the target. BlitzStrike is the optional second pair of eyes for
kill lists, deduplication, and PHP taint.

A finding needs a real class, reachable path, concrete impact, pinned
scope, reproducible proof, an inert negative control, duplicate checks,
minimal evidence, and a passing `machine/validation_gate.py` record.
`machine/repro_runner.py` re-runs the recorded PoC command in an isolated
cwd with a clean environment, hashes the output, and requires the negative
control command to stay inert. Impact is quantified in structured fields
(funds at risk, users affected, privilege gained, persistence), not prose.
High and Critical records carry structured dupe_check, negative
control, and reproduction record fields; prose does not pass.
Confirmation is not the finder's rerun. A second agent with fresh
context reproduces from the claim and PoC only, and the harness runs
the attack/control dual run: `machine/repro_gate.py dual-run
record.json`, recorded with `machine/hunt.py repro`. The report phase
refuses to open until that verdict is confirmed or a skip reason is
written down. Resuming a partial scan binds to the source fingerprint
it started on; changed source invalidates resume, and partial never
reads as clean.
Then `machine/peer_review.py` tries to kill it on scope, impact, reproduction,
severity, duplicates, chaining, evidence integrity, platform fee terms,
and whether the severity claim is written in the platform's own language
with the clause it rests on and the mitigations it survives.
`contest-platform-playbook` holds the per-platform report adapter.

Reports come from recorded facts in the attack graph and evidence vault,
not from memory. Humanize the prose and keep code, hashes, and numbers
verbatim. Retest compares the fixed target against the pinned manifest and
records open, fixed, retest, or closed status.

## Identity, cloud, agent, and supply-chain lanes

When recon shows service accounts, workload identity, Kubernetes, CI OIDC,
Firebase, AI agents, MCP tools, or a dependency-heavy build, route to
`skills/unboundcompute/` before generic classes. Start with
`hunting-non-human-identity-and-secret-reachability`,
`mapping-pod-to-cloud-credential-reach`, and
`mapping-service-account-impersonation-chains`. Agent surfaces load
`auditing-ai-agent-permissions`,
`testing-agents-for-indirect-prompt-injection`, and
`red-teaming-multi-agent-systems`. Dependency findings need
`adjudicating-dependency-cve-reachability` before severity claims.
Authorized internal credential exposure uses
`authorized-credential-exposure`, with reach and impact proven without
collecting credential dumps.

## Skip by default

Generic scanner output without a logic hypothesis is a lead, not a
finding. Framework notes stay on the shelf until adoption is the actual
question. Low impact classes need a chain into account, tenant, admin, or
fund impact before they earn deep time.

## Freshness

New lessons become curated skills and get routed here. Upstream drift is
reported before anything is imported. If a phase keeps failing, fix the
preset, the gate, or the eval case that should have caught it.
`self-learning-eval-loop` owns that loop: Aha Cards from dev-split eval
failures, a backport gate with safe-twin, validation, and held-out
checks, and the old private repo as local training and dupe data that
never gets copied wholesale into this public one. Requests to a target
leave through `machine/probe.py`, the fenced gateway with
exact-endpoint scope, pacing, hash-bound approval for mutating
methods, and a receipt per attempt. Web3 dupe checks add the opt-in
Bitsec corpus index (`machine/dupe_predict.py --bitsec`), fetched
locally and never committed. Curated skills pass the static
SkillSpector scan (`machine/skill_scan.py`) against the reviewed
false-positive baseline before they are trusted. After recon,
`machine/chain_plan.py fingerprint` routes technology facts to
test classes, `plan` orders chain steps by dependency with
critical-path time, and evidence packs from `machine/evidence.py`
link every step to its request and response packets.

Real toolchain labs live in `labs/circom-toolchain/`, `labs/move-toolchain/`, `labs/soroban-toolchain/`, and `labs/anchor-toolchain/`. Run the matching lab before claiming specialist depth in that lane. Toolchains install outside the repo and stay optional in `machine/install.sh` behind `INSTALL_TOOLCHAINS=1`.
Auto work goes through `machine/mcp_server.py` (MCP stdio, gates server-side, no submit tool) or `machine/daemon.py` (persisted queue, inbox trigger, resumable stages). Both call `machine/auto_machine.py`: dispatch maps top hypothesis lanes to testers, auto validation runs dupe check, validation gate, and peer review before a report draft, and auto provision stops at CAPTCHA, phone, KYC, or payment for the owner.
