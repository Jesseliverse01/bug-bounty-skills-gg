# Agent quality standard

This file is the quality standard for the agent that runs this
repo. One file, on purpose. Evaluation lives inside it as one
section, with the scoring detail in `BENCHMARK.md`. Draft
writing lives in `DESIGN.md`. The entry point and the gates
that never skip live in `AGENTS.md`. When this file and a
detail file disagree on a number or a command, the detail
file wins and this file gets fixed.

Quality here means the hunt holds up when somebody checks it.
A finding with proof, a duplicate caught before report, a
severity claim the evidence carries, a stage that did not run
labelled NOT RUN in the denominator. A confident answer with
no record behind it scores the same as silence. That rule
runs through every section below, including the sections
about the agent itself.

## Reasoning and understanding

The machine forces the order a good hunter uses anyway.
`machine/bug_map.py` sends the hunter to the right bug home
first, 35 classic homes and 35 modern ones.
`machine/hypothesis.py` ranks tests by value at risk, trust
boundary, state complexity, freshness, payable class, chain
potential, duplicate risk, and effort. Deep work goes to
surfaces that can plausibly pay Critical or High before it
goes anywhere else.

`machine/auditor_trio.py` builds graph hypotheses so a chain
has to name its hops. `machine/peer_review.py` then tries to
kill the finding on scope, impact, reproduction, severity,
duplicates, chaining, and fee terms. Solidity work gets the
same treatment from `machine/sc_decision_tree.py` and
`machine/sc_profiler.py`, and a profiler score stays a triage
signal. It never becomes a finding on its own.

The honest gap sits in plain sight. Reasoning quality itself
belongs to whichever model is driving, and no recorded model
run exists in this repo yet. The structure above is tested.
Whether a given model reasons well inside that structure is
NOT RUN until a run lands in the evaluation section below.

## Context engineering

Nobody loads 647 skills at once and hunts well. The router at
`skills/curated/bug-bounty-preset-gacor/` loads ten or fifteen
skills by phase. `machine/knowledge_rag.py` builds an offline
TF-IDF index over the skills and the dupe corpus, so a query
pulls the relevant pages instead of the whole library.
`machine/stitch.py` routes code skills by preset membership
and measured depth, and its lane registry binds each machine
lane to a hunt phase.

Recon facts get routed the same way. `machine/chain_plan.py`
maps a technology fingerprint to test classes and tools.
`machine/cve_intel.py` runs before deep reading on a
fingerprinted version, so known-CVE and end-of-life facts
arrive before the agent spends hours rediscovering them.

What is missing is a measured relevance score for the context
itself. Retrieval returns neighbours. Nobody has recorded how
often the right skill was in the loaded set on a real hunt,
so that claim stays unmade.

## Harness and environment interaction

Serious hunts run through `machine/hunt.py`, which enforces
scope, recon, hypothesis ranking, hunting, validation, peer
review, reporting, and retest as separate gates. Requests to
a target leave through `machine/probe.py` after an
exact-endpoint scope check in `machine/scopeguard.py`.
Target commands run only under a validated sandbox plan from
`machine/evidence_verifier.py`, with scope hosts named, home
and secrets hidden, one writable hunt directory, and network
default-deny with a scope allowlist.

Before an artifact is opened or executed, `machine/agent_guard.py`
scans it for decoy and honeypot markers, audits the agent config
for fingerprint leaks with values redacted, and gates clone,
install, pipe-shell, secret-access, and fresh-artifact commands
behind intercept approval rules. MCP server presets ship disabled
by default and only validate as enabled with the owner decision,
a pinned version, and a checksum on record.

Browser work uses own test accounts only, through
`machine/browser_agent.py`, with the scope allowlist checked
per action and a hashed screenshot per step. External tools
pass `machine/tool_governance.py` first, with a doctor or
dry-run before install and sanitized output after.
`machine/egress_guard.py` pins the dial IP and refuses a
changed second resolution as rebinding.

Labs under `labs/` exercise these lanes against local
fixtures. A lab pass proves the lane runs. It says nothing
about a live target, and the handoff keeps those two claims
apart.

## Evaluation

Evaluation is one section of this standard. The scoring
detail, the case rules, and the runner commands live in
`BENCHMARK.md`, and that file stays the place to change a
weight or a tolerance.

The short version runs like this. `machine/agent_quality.py`
scores recorded runs on disclosed cases only, 12 seed cases
in `eval/agent-quality/cases.json`, each with an https source
and a disclosure date. Author-written cases are rejected.
Four lanes get precision, recall, and F1 each: detection,
proof, dupe, and report. A case the run never answered stays
NOT RUN in every lane and stays in the denominator. Claimed
severity prints beside ground truth, preserved verbatim. A
mismatch gets flagged. The claim itself never gets rewritten
by the scorer.

Reliability is 2 of 3. Three runs of the same model, and two
must find every Critical and High case. Fewer than three runs
is NOT RUN. A hash-verified baseline plus a regression gate
form the quality lock, so a lane drop, a composite drop, a
shrinking denominator, or a growing NOT RUN count past
tolerance blocks the change. Models compare on the same pack
and the same denominator, with cost and seconds per solved
case beside the score.

`machine/quality_runner.py` produces recorded runs for
DeepSeek, Qwen, and HY from blind prompts, wired by
`BENCH_*` env var names only. A text-only run cannot earn
the proof lane, so proof scores as a miss and the composite
caps at 0.65 until canary or fork records attach. With no
key in the environment the runner exits blocked, writes no
bundle, and reports the missing env var names. A missing key
is NOT RUN. It is never a zero score.

Older eval lanes still count. The blind pack in
`eval/blind-pack/` holds 46 held-out snippets, and a model
that cannot beat the keyword heuristic there reviews findings
instead of hunting. `eval/blind_regression.py` runs inside
the test suite on every push.

The gaps deserve the same size type as the machinery. No
recorded model run exists yet, so every per-lane score for a
real model is NOT RUN today. Twelve seed cases measure
direction. Small score differences will mean little until the
pack grows. The scorer grades recorded results. It does not
hunt, dial targets, or judge proof records itself.

## Grounding in evidence

Proof or it did not happen, and the proof is deterministic.
Web2 findings need a canary record graded by
`machine/evidence_verifier.py`: a private value read across
own test accounts, a browser token for XSS, a one-time
callback for SSRF, a differential for SQLi, an arithmetic
canary for command injection, a marker with an inert control
for LFI. Web3 findings need a fork proof record with a pinned
block, a moving exploit delta, an inert negative control, and
a recorded output hash.

`machine/repro_gate.py` adds the second pair of eyes. A
finding confirms only when a second agent with fresh context
reproduces it and the dual run shows attack effect beside an
inert control, hash-bound. `machine/hunt.py` refuses the
report phase until that verdict exists or a skip reason is
recorded. Unproven chains get labelled Possible. The
Evidence-Backed label needs records.

Anti-duplicate work runs twice. The pre-hunt gate skips known
bug homes before hunter work, and an empty corpus reads as
incomplete. The dupe check runs again before report, against
the living corpus and the disclosed-report neighbours from
`machine/dupe_predict.py`. Severity follows the program's own
language, with no firm or platform caps, and the gate flags
beside the claim instead of overwriting it.

Classes without a checker stay leads. That is a real limit,
named here so a lead never gets dressed up as a finding in a
handoff.

## Memory across sessions

Memory lives in ledgers outside the repo, next to the hunt
records. `machine/episodic_memory.py` keeps a per-target
episode log across hunts. `machine/outcome_ledger.py` records
what triage said about each finding, and hypothesis ranking
turns that history into a clamped per-class weight. Classes
that keep dying as duplicates sink a little. Classes that
keep getting paid rise a little. Pending reports stay pending
and stay out of the decided denominator. Bounced means
never-submitted. Closed-known means duplicate.

Lessons follow one masking rule everywhere. Hosts, emails,
IPs, tokens, cookies, and keys get masked before storage,
and a lesson still carrying a secret pattern after masking
gets refused. The writing ledger, the quality ledger, and the
evidence lessons all share that rule.

An empty ledger recalls nothing, and the recall output says
so. Until runs and outcomes land, memory is machinery with
honest empty state, and this file claims no more than that.

## Coordination

Lanes coordinate through shared state with rules, instead of
through chat memory. `machine/swarm_scheduler.py` runs lanes
on a thread-safe blackboard where findings deposit weight by
severity and validation, weight decays with a half-life, and
a lane never re-runs on the same trigger set. Weight is a
scheduling signal. It is never proof.

Review coordination is adversarial by design. The dual
auditor and peer review try to kill a finding before report.
`machine/multi_model_review.py` compares structured verdicts
from two or more models and routes a validity split, or a
severity gap of two bands or more, to manual review. It calls
no model itself. Spend stays the owner's call.
`machine/daemon.py` runs a persisted queue with resumable
stages, and finished stages never repeat after a restart.

No live multi-agent hunt has a recorded coordination score
in this repo. The scheduler and the review seams are unit
tested and lab tested. Their behaviour under a long live
hunt is unrecorded, so it reads as unrecorded here.

## Knowledge base

The knowledge base is the 647 skills, indexed in `INDEX.md`,
plus the corpora the dupe check searches. Upstream skill text
keeps its license and attribution, listed in `LICENSES.md`.
AGPL and CC-BY-SA material never gets copied into this
AGPL-3.0 repo. Ideas from those sources get rewritten own-written,
with attribution.

Two corpora stay outside the tree on purpose. The old
bug-bounty-skills repo serves locally as training data and a
duplicate-check corpus, and patterns move here only after
review, rewritten. The Bitsec Web3 audit corpus downloads
into a gitignored cache with checksum verification, and the
dataset itself never gets committed, because finding text
stays the publishers' copyright.

Freshness has a mechanism and a limit. A scheduled upstream
drift check reports when a source moves. CVE feeds refresh
on a schedule through `machine/cve_intel.py`, and a stale
cache gets labelled stale. A failed source is NOT RUN in the
denominator. Knowledge that aged out should look aged out.

## State and progress management

Hunt state lives in files, where a crash or a new session can
read it. `machine/hunt.py` advances phases through gates and
writes a hash-locked checkpoint on every advance.
`machine/whitebox_run.py` keeps recon items, routing units,
scenarios, results, and candidates in one state machine, and
its coverage validator blocks advancement while holes exist.
The autonomous loop keeps its state in one JSON file and
resumes from finished intents. `machine/dashboard.py` renders
hunt state, queue, coverage, findings, and evidence as one
page, so progress is something the owner can look at.
`machine/submission_tracker.py` tracks reports already sent
by hand, with silence and follow-up dates. It only reminds.
There is no send path in that module, on purpose.

Progress reporting follows the denominator rule. A stage that
did not run gets labelled NOT RUN. Partial work keeps its
partial label. A clean-looking summary over a partial
denominator is the exact failure this standard exists to
catch.

## Recovery

Recovery starts from verified state, never from memory of
what probably happened. `machine/checkpoint.py resume`
verifies the hash before trusting a snapshot, then names the
phases whose artifacts vanished from disk. Those phases, and
only those, get redone. The repro gate binds resume to
source with a tree fingerprint, so resuming against changed
source gets refused. The daemon resumes its persisted queue
without repeating finished stages. When the budget cap hits,
the governor says stop opening new work, finish what is in
flight, and write the checkpoint.

These paths are covered by tests and labs. A long live hunt
interrupted mid-flight and recovered end to end has no
recorded run in this repo, so recovery on real hunts stays a
tested mechanism with an unrecorded field history.

## Observability and trace

`machine/observability.py` writes one JSON object per line
for the daemon and the autonomous loop, with rotating logs,
persisted counters, and credential-shaped fields redacted
before writing. `machine/probe.py` writes a receipt for every
request attempt, including the blocked ones.
`machine/packet_recorder.py` hash-chains redacted records of
own test traffic and refuses to run without an explicit
own-traffic confirmation and an allowlisted host. Browser
steps carry hashed screenshots and a redacted HAR. Evidence
packs link each step to its packets with hashes.

Traces stay local. There is no central tracing service, no
hosted dashboard, and cost per hunt exists only where a
runner records provider usage. A handoff that needs a trace
points at the local files and their hashes.

## Context capacity management

Capacity gets managed at three seams. The router loads a
phase-sized skill set instead of the library. The RAG index
answers queries without loading every skill. The budget
governor caps tokens, minutes, requests, parallel lanes, and
memory in one check, with a degrade-gracefully signal at 80
percent and a hard stop on new work at the cap.
`machine/privacy_gateway.py` tokenizes hosts, emails, IPs,
and credential shapes before text reaches a cloud model, and
refuses to send when a secret-shaped value survives.

Compaction now has a lane. `machine/hunt_value.py` compacts
long hunt context deterministically: scope, decisions, gaps,
NOT RUN markers, blockers, and claimed severity stay pinned
verbatim, the rest fills the budget by signal rank, and
dropped material is counted in the denominator. The same
module carries the external Wave 1 tool lane as scope-gated
subprocess lead sources, semantic root-cause dupe matching,
the one-page attack surface graph with its decision trace,
the recorded hunt pipeline that stops at draft, and model
routing that uses measured benchmark scores when a recorded
run supplies them and labels the written defaults
default-unmeasured until then. The budget governor remains a
cap with a degrade signal, and the model harness still owns
the window itself.

## Autonomous workflow

`machine/autonomous_graph.py` keeps two graphs at once. The asset
graph records in-scope assets and containment. The exploration
graph records intents, dependencies, claims, outcomes, and facts
that expand the frontier. Frontier scoring weighs value at risk,
coverage gap, confidence, novelty, and chain potential against
cost, risk, and attempts already spent. Workers claim intents
under a lease with heartbeat; an expired lease returns work to
the frontier instead of stranding it, and two workers do not
claim the same asset at once unless the owner allows parallel
asset work. Completion records a lead only, proof NOT RUN,
claimed severity verbatim, and new facts expand the graph only
inside named scope with live semantic twins refused. Coverage is
a map over asset and bug-home cells with NOT RUN in the
denominator. Every transition is hash-chained, so a checkpoint
resume can prove the state it resumes from. Mutating and
intrusive intents stay blocked without recorded owner approval,
and budget exhaustion blocks the frontier visibly instead of
letting workers spend past the limit.

`machine/orchestrator.py` is the dispatcher over that graph. Each tick reclaims expired leases, checks hard stop conditions (spend, time, rounds, no progress, coverage target, blocked-only frontier), and assigns frontier intents to workers by lane, home, capacity, and current load. Worker outcomes ingest back into the graph, and every lead enters a proof queue graded gate by gate: review, fresh replay, dual-run. A lead is proven only when replay and dual-run both confirm; refuted leads stay refuted, missing gates stay NOT RUN in the denominator, and claimed severity stays verbatim. Status maps the run onto the recorded pipeline stages, draft stays NOT RUN until a draft exists, and there is no submit stage. The scheduler records and assigns; it does not dial, execute, or submit.

Web3 drain work follows the same proof rule through
`machine/drain_web3.py`. Twelve drain classes carry invariants and
proof checks, taxonomy fingerprints root cause for dupe comparison,
invariant plans refuse empty contract scope, checklists and
weird-token fixtures keep NOT RUN in the denominator, and the fork
canary confirms only pinned-block attack delta with an inert
control and output hash. A class match is a lead until that record
exists, and claimed severity stays verbatim.

## Action and access limits

Scope is enforced by code where code can enforce it. Exact
endpoint intersection, DNS rebinding guards, pacing, and an
approval hash bound to the exact mutating request all sit in
the probe path. A signed rules-of-engagement plan in
`machine/opplan.py` is hash-locked, and the MCP server
re-verifies it on every tool call when the plan file is set,
so an edited plan blocks execution until re-approved.

Some limits are hard stops for the owner. CAPTCHA, phone,
KYC, and payment never get solved or bypassed by the agent.
Fee, credit, or stake programs need a recorded owner decision
before a hunt starts. Credentials are referenced by env var
name only, never by value, and private target lists never
enter this repo. There is no C2, implant, webshell, or
post-exploit framework here, including for sandbox use. The
sandbox lane is detection and hardening on local fixtures.

Workflow and Web2 work follows the same rule: the gated executor
round, BOLA and BFLA matrix, stateful chain, taint trace,
sibling-ID and OOB plans in `machine/workflow_web2.py` keep
NOT RUN in the denominator and grade attack records only against
an inert negative control. Recon ranking, signal-to-fix mapping,
and funds-at-risk grading in `machine/recon_delta.py` follow the
same rule: an unmeasured funds claim stays NOT RUN and never
becomes a reportable number.

The ARTEX 0.7.3 deltas in `machine/artex073.py` follow the same
rule: a PoC bundle is verified only with an attack record, an
inert control, and an output hash, gap chains and tournaments
produce leads and rankings rather than findings, and deferred
schemas measure savings without executing a tool. The bundle
runner in `machine/bundle_runner.py` is the one place a bundle
executes, and only the hunter's own PoC plus control, argv-only
in an isolated workdir with a scrubbed environment; verified
needs the attack confirmed twice and the control inert twice,
and a non-loopback scope without recorded owner approval stays
a NOT RUN plan.

The Web2 check catalog in `machine/web2_checks.py` follows the
same rule: every check carries an inert negative control,
mutating checks need recorded owner approval, HAR extraction
drops values and masks sensitive parameter names, and an
unrecorded attack-versus-control pair stays NOT RUN.

Skill governance in `machine/skill_governance.py` follows the
same rule: corpus audit keeps the denominator, duplicate pairs
and pitfalls become owner-merge proposals rather than edits,
and a new skill is deploy-ready only after its pressure
scenarios run and pass, with unrun scenarios NOT RUN.

Chain aggregation in `machine/chain_aggregation.py` follows
the same rule: a lead is held while pairing gaps are hunted
inside a recorded budget, aggregate severity comes from chain
impact with claimed severities verbatim, and the draft gate
stays shut until search resolves or the owner calls it.

Loop readiness in `machine/loop_readiness.py` follows the
same rule: autonomy levels are earned from recorded verifier
accuracy over recent runs, state rot and attempt caps stop
silent drift and infinite retry, and budget or kill-switch
stops are mechanical, not negotiated by the agent.

Forge runs in `machine/forge_runner.py` follow the same
rule: a missing binary is NOT RUN with the install step
named, a recorded run carries exit code, counts, and an
output hash, and fork proof needs attack and inert control
at one pinned block before it counts as proven.

Recorded seams in `machine/recorded_seams.py` follow the
same rule: HAR evidence is redacted and denominator-counted,
tool execution happens only behind the plan gate and stays
leads, the dupe corpus fetch is planned until approved and
stale blocks the draft, and coverage margin is reported in
points so a thin pass cannot read as comfortable.

Submit stays the owner's decision. The MCP server exposes
358 tools and no submit tool, on purpose, and no reply,
follow-up, or close decision goes out without the owner's
go-ahead. A quality standard that quietly grew a submit path
would fail its own first rule.

## Feedback and self-learning

The loop learns from three kinds of signal: corrections,
outcomes, and measured runs. Each kind has its own ledger,
and all three share the masking rule, the outside-the-repo
storage, and the same promotion shape. A lesson seen three
times or more becomes proposal text for the owner to merge.
Nothing auto-edits a standard file.

Corrections teach the writing loop. `machine/humanize_learn.py`
records each draft cycle under `DESIGN.md`: patterns an edit
removed become lessons, protected material that moved becomes
a warning, lint clean rate gets a denominator, and recall
ranks lessons before the next draft.

Outcomes teach the hunt loop. Triage answers land in the
outcome ledger and nudge hypothesis weights. False positives
get classified by `machine/fp_taxonomy.py` instead of
deleted, and a cause that repeats past threshold becomes a
proposed validation-gate rule for the owner. The eval loop in
`machine/self_learn.py` turns dev-split failures into Aha
Cards with a proposed, accepted, backported lifecycle, and a
rule backports only with multi-case evidence, vulnerable
twins still flagged, and held-out no worse. The first loop
closed on 2026-12-28, with dev false positives moving 3 to 1
and held-out unmoved.

Measured runs teach the quality loop.
`machine/quality_learn.py` turns each recorded benchmark run
into masked lessons: a lane under the bar, the weakest lane,
extra findings, a severity mismatch with the claim preserved
verbatim, a lane or composite drop against the baseline, a
regression block. Improvements and gate passes become win
lessons, so the loop remembers what worked too. Before the
next benchmark or hunt, recall ranks lessons by lane weakness
from the latest scored run, weakest lane first. Recurring
lessons get promoted as `BENCHMARK.md` proposals, or
`DESIGN.md` proposals when the lesson is about the report
lane or severity calibration.

Pending and NOT RUN runs get recorded as markers and stay
out of every learning denominator. A partial run teaches a
gap lesson and still never counts as scored. With no recorded
runs the quality ledger has nothing to recall, and it says so
instead of inventing a weakness. Continuous learning here
means the loop runs every cycle and the denominator stays
honest. It does not mean the loop has data it has not earned
yet.

## How a cycle runs

Before a hunt or a benchmark, recall first: quality lessons
ranked by lane weakness, writing lessons for the draft kind,
masked evidence lessons against the observed surface. Then
route context by phase, rank hypotheses, and run the gates in
`AGENTS.md` order. After the cycle, record what happened:
the run, the gate verdict, the edit, the lint result, and
later the triage outcome when it arrives. Promote recurring
lessons as proposals and let the owner merge them.

A cycle that skipped recall or recording says so in the
handoff, labelled NOT RUN like any other stage, because the
record of the work is the only version of quality this repo trusts when a handoff gets checked later by somebody else.
