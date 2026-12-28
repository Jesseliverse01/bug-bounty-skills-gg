# vulnexgg agent instructions

Thin entry point for Codex, GPT, and any other coding agent working in
this repo. The depth lives in the skills and the machine. This file
only says where to start and which gates never get skipped.

## Start here

- Skills: 609. Never load them all. Start at
  `skills/curated/bug-bounty-preset-gacor/SKILL.md` and let it route
  by phase, ten to fifteen skills at a time.
- Hunts run through `machine/hunt.py`. The MCP server is
  `machine/mcp_server.py` (84 tools, no submit tool, on purpose).
- Post-quantum surface (ML-DSA, ML-KEM, SLH-DSA, hybrid): run
  `machine/quantum_system.py run <address|owner/repo|path>`
  before deep reading. It orchestrates detect, recall, fetch,
  audit, mutate, proof, verdict, record, next-deeper-plan with
  trust, budget, honesty, and dupe gates, routing to the EVM,
  Solana, or generic lane. `machine/quantum_recall.py` is the
  single-target automation under it; `machine/quantum_audit.py`
  and `machine/evm_quantum.py` are the check engines, and
  `machine/quantum_proof.py` is the proof stage: it generates a
  runnable Foundry PoC from the inferred spec, executes the
  mutations locally or on a fork, and only upgrades potential
  to proven on differential over-acceptance with balance-delta
  impact and both controls passing.
- Repo map: `INDEX.md`. Machine map: `machine/README.md`.
  Eval map: `eval/README.md`.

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

Before hunting anything, run the blind benchmark in
`eval/blind-pack/`: 46 held-out snippets, anonymized IDs, answer
`vuln` or `safe` per case in `predictions.json`, no per-case
explanations. Score it against the recorded baseline. A model that
cannot beat the keyword heuristic on held-out cases reviews
findings; it does not hunt.
