# vulnexgg agent instructions

Thin entry point for any coding agent. Depth lives in the skills
and the machine; this file says where to start and which gates never skip.

## Start here

- Skills: 616. Never load them all. Start at
  `skills/curated/bug-bounty-preset-gacor/SKILL.md` and let it route
  by phase, ten to fifteen skills at a time.
- Hunts run through `machine/hunt.py`. The MCP server is
  `machine/mcp_server.py` (99 tools, no submit tool, on purpose).
- Fingerprinted versions: `machine/cve_intel.py audit inventory.json`
  before deep work (known-CVE, EOL, urgency; unfetched = NOT RUN).
- Post-quantum surface (ML-DSA, ML-KEM, SLH-DSA, hybrid): run
  `machine/quantum_system.py run <address|owner/repo|path>`
  before deep reading. Nine stages, detect to next-deeper-plan,
  trust/budget/honesty/dupe gates, EVM/Solana/generic routing.
  `quantum_recall.py` under it, `quantum_audit.py`/`evm_quantum.py` checks,
  `quantum_proof.py` the proof stage: runnable Foundry PoC,
  mutations executed locally or on a fork, potential upgrades
  to proven only on differential over-acceptance with
  balance-delta impact and both controls passing.
- Defender shield before hunting: `machine/defender_shield.py auto`
  grades own traffic, scans recon for decoys, renders report rules.
- Web2 critical: `machine/web_critical.py auto <path>` (potential
  until proof). Solidity: `machine/sc_decision_tree.py auto <path>`
  first, proxy to CREATE2 routing, checks NOT RUN until resolved.
- Maps: `INDEX.md`, `machine/README.md`, `eval/README.md`.

## Gates that never get skipped
1. Scope first. Exact-endpoint scope intersection in
   `machine/scopeguard.py`, requests only through `machine/probe.py`.
   Signed RoE in `machine/opplan.py` is hash-locked; a changed plan
   blocks dispatch.
2. Hypothesis before technique. `machine/hypothesis.py` ranks tests
   by value at risk and payable class. Deep work goes to surfaces
   that can plausibly pay Critical or High first.
3. Proof or it did not happen. A finding needs replayable proof
   (proof capsule, machine oracle, evidence hash-chain). Unproven
   chains are labelled Possible, never Evidence-Backed.
4. Dupe check before report. `skills/curated/dupe-check/` plus
   `machine/dupe_predict.py`. Being first is what gets paid.
5. Peer review tries to kill the finding: scope, impact,
   reproduction, severity in the program's own language, duplicates,
   fee terms. No firm or platform severity caps; the hunter here is
   an independent security researcher.
6. No fee, credit, or stake programs without a recorded decision
   from the owner.

## Hard lines

- Submit is the owner's decision. Stop at a draft report. There is
  no submit code path and none gets added.
- No live target work without a named target, written scope, and
  the owner's go-ahead in the session.
- No C2, implants, webshells, or post-exploit frameworks, including
  for sandbox use. The sandbox lane is detection and hardening on
  local fixtures only.
- Private target lists and credentials never enter this repo.
- Upstream skill text keeps its license and attribution. AGPL and
  CC-BY-SA material is never copied into this MIT repo; ideas get
  rewritten own-written with attribution in `LICENSES.md`.

## Working in this repo

- Prose is humanized English. Code, commands, paths, and numbers
  stay verbatim. No staged openers, no decorative bold labels.
- Coverage over slimness. Do not delete skills to make the repo
  look tidy; the router solves context load.
- Verify before claiming: run the tests, read the output, then
  report. A failed check gets reported as failed, with the error.

```bash
python3 tools-ci/validate.py
python3 tools-ci/run_tests.py
python3 -m ruff check machine eval tools-ci release-qa
python3 eval/vuln_safe_runner.py baseline --split held-out
python3 eval/blind_pack.py self-test
```

## First task for a new model

Before hunting, run the blind benchmark in
`eval/blind-pack/`: 46 held-out snippets, anonymized IDs, answer
`vuln` or `safe` per case in `predictions.json`, no per-case
explanations. Score it against the recorded baseline. A model that
cannot beat the keyword heuristic on held-out cases reviews
findings; it does not hunt.
