# vulnexgg

A bug-bounty hunting loadout that runs end to end: recon, hypothesis
ranking, hunting, validation, peer review, and report draft. 647 agent
skills kept only because they help find Critical and High bugs in
programs that pay for them, plus a machine that enforces the pipeline
instead of hoping for it.

I have been hunting bugs long enough to know the uncomfortable part.
Most reports die before anyone reads the impact. Duplicate. Known
issue. Out of scope. Informational. The finding was real, the work was
real, and it still paid nothing. This repo is how I stopped wasting
hunts.

## Quickstart

One command. It installs the recon tools, the Python environment, the
extras, then proves the pipeline answers.

```bash
git clone https://github.com/Jesseliverse01/vulnexgg.git
cd vulnexgg
bash bootstrap.sh
```

`bootstrap.sh` runs six stages in order, each idempotent (a second run
skips what exists):

1. **preflight**: python >= 3.10, git, curl, 4 GB free disk
2. **python env**: repo venv, `pip install -e .`, dev deps, `vulnexgg` CLI
3. **recon tools**: `machine/install.sh` (Go binaries, venvs, resolvers,
   wordlist, nuclei templates)
4. **extras**: bbot, solc, clang (the lanes install.sh does not cover)
5. **verify**: `validate.py` PASS, tools present
6. **smoke**: `hunt.py`, `hunt_value.py`, MCP `tools/list` all answer

Options:

```bash
bash bootstrap.sh --profile full   # + nuclei templates, formal fuzzers
bash bootstrap.sh --doctor         # read-only preflight, writes nothing
bash bootstrap.sh --dry-run        # print the plan, change nothing
bash bootstrap.sh --skip-extras    # skip bbot/solc/clang
bash bootstrap.sh --skip-tools     # Python only, no Go builds
```

Budget: about 0.5 GB on slim, 1.2 GB on full, half an hour on a small
box. `machine/install.sh` alone is the lower-level installer with
`--doctor`, `--dry-run`, `--rollback` and per-section skips; proof and
numbers live in `machine/FRESH-INSTALL.md`.

After install, a hunt:

```bash
export PATH="$HOME/workspace/hunt-machine/bin:$PATH"
vulnexgg --help
python3 machine/hunt.py init --platform <platform> --target <target>
```

Read `~/workspace/vulnexgg-logs/WORKFLOW.md` before any hunt. The
pipeline order is scope, recon, hypothesis, hunt, validation, peer
review, draft report. Nothing gets skipped silently: a stage that did
not run is labelled NOT RUN in the denominator.

## How a hunt runs

The entry point is `skills/curated/bug-bounty-preset-gacor/`. It routes
by phase, so the agent loads ten or fifteen skills at a time. Serious
hunts run through `machine/hunt.py`, which enforces scope, recon,
hypothesis ranking, hunting, validation, peer review, reporting, and
retest as separate gates. Nobody loads 647 skills at once and hunts well.
I tried.

After recon, `machine/hypothesis.py` ranks the tests by value at risk,
trust boundary, state complexity, freshness, payable class, chain
potential, duplicate risk, and effort. That order matters. Deep work goes
to the surfaces that can plausibly pay Critical or High first.

Target selection comes before technique. `critical-target-hunter`
looks for money or mass data behind auth, fresh or forgotten surface,
and state complex enough to break. A program with none of that rarely
pays Critical, and no amount of clever payloads changes it. Half of
hunting is walking away from the wrong target early.

Before a report is ready, `machine/peer_review.py` tries to kill the
finding on scope, impact, reproduction, severity, duplicates, chaining,
evidence integrity, platform fee terms, and whether the severity claim
is written in the platform's own language. The platform gate runs even
earlier: `contest-platform-playbook` and `machine/hunt.py` refuse fee
or stake programs without a recorded decision, because a finding you
have to pay to file was the wrong hunt from the start. The target version is pinned in a manifest, so a
retest compares the fix against the same commit, chain state, artifacts,
and scope snapshot.

The other half is not submitting duplicates. `dupe-check` fingerprints
the root cause and searches the old corpus, disclosed reports, and
auditor portfolios before anything goes out. Severity gets you read.
Being first gets you paid.

Before live work, the agent proves itself in a sandbox.
`sandbox-vuln-coverage` runs every class against local labs, Juice
Shop, crAPI, WebGoat, DVWA, VAmPI, and local forks for contracts. A
class counts as covered when the agent finds and proves it blind. When
it misses, the skill gets fixed and the lab runs again. I would rather
find the gap in a lab than in a triage reply.

The eval also learns, carefully. `machine/self_learn.py` turns
dev-split failures in the vuln-vs-safe corpus into Aha Cards with a
dedupe key and a proposed, accepted, backported lifecycle. A rule
only backports with evidence from multiple cases, its vulnerable
twins still flagged, no new validation errors, and held-out no
worse. The first loop closed on 2026-12-28: two false positives
shared one exact-allowlist guard the baseline could not see, dev
false positives went 3 to 1, and held-out did not move. The old
private repo stays the training and duplicate corpus behind this,
used locally; relevant patterns get rewritten here after review,
bulk content does not move. `self-learning-eval-loop` is the skill
form of the same discipline.

Requests to a target leave through one fenced gateway,
`machine/probe.py`. It checks exact-endpoint scope intersection in
`machine/scopeguard.py`, guards DNS rebinding, paces requests,
refuses mutating methods without an approval hash bound to the
exact request, and writes a receipt for every attempt. Findings
carry a validation tier, `poc_verified` or `replay_stable`, and
the stronger label needs a replay record behind it.

For Web3 duplicate checks there is a second, opt-in corpus.
`machine/fetch_bitsec_corpus.py` downloads the pinned Dickson Wu
Web3 audit corpus v1.3.0 into a gitignored cache and verifies
checksums; the dataset itself is never committed, because finding
text stays the publishers' copyright. `machine/dupe_predict.py
--bitsec` searches it as a separate index and returns neighbours
with firm, severity, project, and source URL. On foreign data,
leave-one-firm-out recall@5 for the same vulnerability leaf from
another firm measured 0.5867 over 150 queries. A neighbour is a
prompt to diff root causes, not a duplicate ruling.

Recon facts route to tests through `machine/chain_plan.py`:
a technology fingerprint from headers, content, and ports, chain
planning with dependency order and critical-path time, and
offline CVSS scoring with structured CVE enrichment.
Fingerprinted versions go through `machine/cve_intel.py` before
deep work: known-CVE match, end-of-life flag, and urgency and
exposure ranking from the free keyless KEV, EPSS, OSV, and
endoflife.date feeds, with a known-issue signal for the dupe
check. Evidence
packs link each step to its request and response packets, with a
kill-chain delivery table and structured impact and fix fields.

The curated skills get scanned before they are trusted.
`machine/skill_scan.py` runs NVIDIA SkillSpector v2.14.0 static,
no LLM and no key, over `skills/curated/`. The first scan found 19
findings across 55 skills, and every one was a false positive on
audit text describing a bug class. Those live in
`machine/skillspector-baseline.yaml` with reasons, scoped per rule
and skill, so the next scan only surfaces what is new.

## What is inside

The hunt classes live in `skills/claude-bughunter/` (89) and
`skills/agentic-bug-hunter/` (26). IDOR, account takeover, business
logic, race conditions, SSRF, auth flaws. The boring classes that pay
rent.

`skills/trailofbits/` (98) is Trail of Bits' own audit methodology.
Context building before bug hunting, differential review, false
positive checks with actual gates. Reading their fp-check skill alone
changed how I validate findings. CC-BY-SA-4.0, license included.

`skills/auditors/` (109) collects the rest of the working auditors:
forefy, briiirussell, auditmos, scv-scan, Archethect, 0xsimao,
CDSecurity, DarkNavy, open-sesame. `skills/pashov/` (5) is Pashov
Audit Group's Solidity auditor, x-ray, and fizz, MIT. `skills/cyfrin/`
(3) is Cyfrin's solskill, AGPL-3.0 with license included.

Contracts get `skills/web3/` (11) and `skills/quillshield/` (9):
accounting desync, invariant detection, oracle and bridge classes.
The curated set carries the specialist lanes the big auditors work:
deployment and config census, Solana Anchor, L2 rollups, Uniswap v4
hooks, Aptos and Sui Move depth, consensus and crypto implementation,
formal spec adequacy, Soroban/Stylus/FHE, and browser wallet extensions.
The EVAA exploit is the kind of bug those skills exist for. Accounting
that drifts a little on every failed operation, until collateral is
worth two million of itself.

`skills/unboundcompute/` (30) is a selective import focused on identity
and trust boundaries: non-human identity reach, pod-to-cloud credential
reach, service-account impersonation, dependency CVE reachability, taint
adjudication, AI agent permissions, account recovery, supply chain,
Firebase backends, and Windows credential material. It was chosen skill by
skill, not copied wholesale.

The rest: `skills/anthropic-picks/` (63) for the exploiting and testing
skills worth keeping, `skills/artex/` (23) for API security and code
audit, `skills/curated/` (87) for the router and the skills above,
plus Osmedeus and katana. `skills/zazy-picks/` (78) covers the mobile, Active Directory, wireless, and privilege escalation classes the rest of the set was thin on. `INDEX.md` lists everything
by group. `tools/` has short notes on the recon pipeline. `machine/` installs
the recon tools and runs the pipeline end to end.

Web3 depth has three machine lanes. `machine/decompiler_lane.py`
calls an operator-installed heimdall binary when one is on PATH and
says NOT RUN when it is not, with a pure-Python selector scan as the
partial fallback. `machine/oracle_sim.py` runs TWAP and multi-source
oracle manipulation scenarios with numbers attached: deviation per
window, staleness, and a labeled cost estimate.
`machine/cross_protocol.py` models trust edges between protocols and
only calls a path complete when every precondition is supplied.
None of the three grades a finding; claimed severity passes through
untouched.

## Machine map

`machine/` holds 142 Python modules. Start here:

- hunt state: `hunt.py`
- scope gate: `scopeguard.py`
- request gateway: `probe.py`
- hypothesis ranking: `hypothesis.py`
- validation: `validation_gate.py`, `evidence_verifier.py`
- peer review: `peer_review.py`
- dupe check: `dupe_predict.py`
- platform trust: `program_trust.py`
- recon ingest: `hunt_value.py`
- MCP server: `mcp_server.py` (358 tools)
- ARTEX 0.7.3 deltas: `artex073.py` proof-carrying PoC bundle, gap chains one capability short, hypothesis tournament, deferred tool schema stubs
- bundle runner: `bundle_runner.py` gated local dual-run of a bundle's attack PoC and inert control, record rehashed into the manifest
- gated tool execution: `tool_execution.py`
- proof harness: `proof_harness.py` dual-run control, fresh replay, authz two-account pass
- autonomous workflow: `autonomous_graph.py` dual graph, intent frontier, worker lease claims, coverage map
- orchestration: `orchestrator.py` scheduler ticks, worker assignment by lane and capacity, budget and stop conditions, proof queue
- Web3 drain: `drain_web3.py` drain taxonomy, invariant plan, reentrancy/bridge/weird-token checklists, fork canary grading
- chain aggregation: `chain_aggregation.py` hold the draft, pairing-gap search inside a budget, aggregate impact severity, draft gate
- loop readiness: `loop_readiness.py` L1/L2/L3 earned from recorded runs, weighted audit, state-rot prune, attempt cap, budget kill switch, gate sync
- forge runner: `forge_runner.py` doctor finds Foundry on PATH or `~/.foundry/bin`, argv-only `forge test` recorded with output hash, fork mode env-name RPC plus pinned block plus owner approval, no broadcast
- recorded seams: `recorded_seams.py` HAR ingest redacted and counted, gated tool execution recorded, dupe corpus fetch plan/approved execute with stale blocking, coverage margin in points
- skill governance: `skill_governance.py` corpus audit duplicate/stale/oversized/linked-gap, merge and strengthen proposals, skill TDD gate
- recon delta: `recon_delta.py` recon prioritization with anti-pattern warnings, signal to bug-home and fix mapping, funds-at-risk grading with unmeasured NOT RUN
- broken link: `broken_link.py` expired external domain references ranked by execution trust, proof stops at registrability plus target load evidence, no purchase or serving
- ARTEX bridge: `artex_bridge.py`
- quality loop: `quality_learn.py`, `humanize_learn.py`
- agent guard: `agent_guard.py`

Maps: `INDEX.md` (skills), `machine/README.md` (modules),
`eval/README.md` (benchmarks).

## Ground rules

No submission fees. If a program charges hunters to report, I hunt
somewhere else.

Scope is scope. Test what the program published, leave the rest alone,
and keep proof minimal. One or two records prove a point. A database
dump proves you should not have been trusted with the finding.

The agent prepares. A human decides what gets submitted and submits
it. That line stays.

Agent quality has one standard, `QUALITY.md`: reasoning, context,
harness, evidence, memory, coordination, recovery, access limits,
and a self-learning loop that learns from corrections, triage
outcomes, and measured runs. Evaluation sits inside it as one
section, with scoring detail in `BENCHMARK.md` and draft writing
in `DESIGN.md`. No recorded model run exists yet, so per-lane
scores read NOT RUN until one lands, and skills keep their upstream licenses, listed in `LICENSES.md` and in each group, with my own writing here under AGPL-3.0.
