# Agent quality benchmark

This file is the evaluation section of the quality standard
in `QUALITY.md`, which also covers reasoning, context,
memory, coordination, recovery, access limits, and the
self-learning loop. Scoring detail lives here. The standard
that scoring serves lives there.

This file says how vulnexgg measures itself. The gates already
existed. What was missing was a number the owner can trust, per
lane, on cases nobody here wrote, with a lock that stops
measured quality from sliding backwards.

The machinery is `machine/agent_quality.py`. The seed pack is
`eval/agent-quality/cases.json`: 12 disclosed cases, six Web2
and six Web3, each with an https source and a disclosure date.
Scores exist only when runs are recorded. With no recorded
runs, every stage reports NOT RUN and this benchmark claims
nothing.

## Cases carry provenance or they do not count

Every case needs an id, an https source URL, an ISO disclosure
date, a class, a severity, a surface, and a disclosed origin.
Author-written cases are rejected by the validator. Duplicate
ids and duplicate source URLs are rejected too, because the
same disclosure counted twice inflates the denominator.

Grow the pack by adding disclosed cases. Never edit ground
truth to fit a run that already happened. The pack hash rides
on every score, so a score always names the pack it came from.

## Four lanes, one denominator

A recorded run answers per case: found, proof, dupe flagged,
report passed. Scoring reports precision, recall, and F1 for
each lane.

- Detection: the finding was raised at all.
- Proof: a proof record exists, canary or fork, graded by the
  evidence lanes. A claim without a record scores as a miss.
- Dupe: the known-duplicate flag went up before report.
- Report: the draft passed the report gate in `DESIGN.md`.

A case the run never answered is NOT RUN in every lane and
stays in the denominator. Extra findings outside ground truth
are detection false positives. Claimed severity is printed
beside ground truth and preserved verbatim. Scoring flags a
mismatch; it never overwrites the claim.

The composite weights detection and proof at 0.35 each, dupe
and report at 0.15 each. The composite never replaces the lane
table. A model strong on detection and weak on proof should
look exactly like that.

## Reliability is 2 of 3, no partial credit

Three runs of the same model, and two of them must find every
Critical and High case. That rule comes from
`machine/auditor_trio.py` and it does not bend here. Fewer
than three runs is NOT RUN. One missed Critical fails that
run, however good the rest looks.

## The regression gate is the quality lock

A full-denominator score can be frozen as a baseline with
`make_baseline`. The baseline carries its own hash, so a
quietly edited baseline fails verification instead of locking
in a lower bar.

Against that baseline, the gate blocks when:

- any lane F1 drops more than the tolerance, 0.02 by default
- the composite drops more than the tolerance
- the denominator shrinks
- the NOT RUN count grows
- the current run is partial

Adding a lane, a case, or a model must never silently lower
measured quality. If a change is worth a lower number, the
owner records a new baseline on purpose, with the reason in
the baseline metadata. The gate never decides that alone.

## Models compare on the same pack

`model_compare` scores every model on the same cases and the
same denominator, then ranks complete models by composite,
with cost and seconds per solved case beside the score. A
model with only partial runs ranks below every complete
model, whatever its partial composite says. Reliability rides
along per model, so a fast model that misses Criticals in two
runs of three cannot hide behind one lucky run.

Vendor benchmarks use different harnesses and different
cases. This pack is how DeepSeek, Qwen, HY, or any other
model gets compared inside this machine, on this work.

## Running it

```bash
python3 machine/agent_quality.py validate eval/agent-quality/cases.json
python3 machine/agent_quality.py score bundle.json
python3 machine/agent_quality.py reliability bundle.json
python3 machine/agent_quality.py baseline bundle.json
python3 machine/agent_quality.py regression bundle.json
python3 machine/agent_quality.py compare bundle.json
python3 machine/agent_quality.py auto bundle.json
python3 labs/agent-quality/run_lab.py
```

A bundle is one JSON file: `cases`, plus `run` for scoring,
`runs` for reliability, `runs_by_model` for comparison, and
`baseline` for the regression gate. MCP exposes the same
stages as `quality_validate`, `quality_score`,
`quality_regression`, `quality_compare`, and `quality_auto`.
The learning loop below is `quality_learn_record`,
`quality_learn_recall`, `quality_learn_promote`, and
`quality_learn_auto`. There is still no submit tool.

## The loop that learns from the score

A score that nobody reads changes nothing. `machine/quality_learn.py`
turns each recorded run into masked lessons in an append-only
ledger outside the repo, the same masking and refusal rule as
the humanize loop in `DESIGN.md`. A lane under the bar, the
weakest lane, extra findings, a severity mismatch with the
claim preserved verbatim, a lane or composite drop against
the baseline, and a regression block each become a lesson. A
lane or composite improvement and a gate pass become win
lessons, so the loop remembers what worked too.

Before the next benchmark or hunt, recall ranks the lessons
by lane weakness from the latest scored run. The weakest lane
leads, frequency and context follow. Lessons seen three times
or more are promoted as proposal text for this file, or for
`DESIGN.md` when the lesson is about the report lane or
severity calibration, under the standard in `QUALITY.md`. A proposal waits for the owner to merge
it. Nothing auto-edits either file.

Pending and NOT RUN runs are recorded as markers and excluded
from every learning denominator. A partial run teaches a gap
lesson and still never counts as scored. With no recorded
runs the loop has nothing to recall, and it says so instead
of inventing a weakness.

```bash
python3 machine/quality_learn.py record LEDGER bundle.json
python3 machine/quality_learn.py record-gate LEDGER bundle.json
python3 machine/quality_learn.py recall LEDGER "proof web3"
python3 machine/quality_learn.py stats LEDGER
python3 machine/quality_learn.py promote LEDGER
python3 labs/quality-learn/run_lab.py
```

## Running real models against the pack

`machine/quality_runner.py` produces recorded runs. It
wires DeepSeek, Qwen, and HY by env var name only:
`BENCH_DEEPSEEK_BASE_URL`, `BENCH_DEEPSEEK_API_KEY`, and
`BENCH_DEEPSEEK_MODEL`, with `BENCH_QWEN_` and `BENCH_HY_`
in the same shape. Optional `_PRICE_IN` and `_PRICE_OUT`
values, USD per 1M tokens, turn provider usage into cost
per solved case. Keys never enter this repo and never get
printed; `check` lists missing env var names only.

```bash
python3 machine/quality_runner.py check
python3 machine/quality_runner.py pack
python3 machine/quality_runner.py run --runs 3 \
  --out quality-bundle.json
```

Prompts in `eval/agent-quality/prompts.json` are blind: one
scenario per case, no product name, CVE id, or title, and
the case id never enters the prompt. Each case is asked
separately, three runs per model by default, so reliability
stays the 2-of-3 rule. Detection needs the claimed class
to match ground truth or a known alias; a confident wrong
class is a miss plus an extra finding. The dupe lane needs
the model to flag the pattern as known and disclosed. The
report lane needs a draft that clears the humanize lint
with impact and reproduction text.

A text-only run cannot earn the proof lane. A proof plan
in prose is not a canary or fork record, so proof scores
as a miss, the run meta says proof was NOT RUN, and the
composite caps at 0.65 until real proof records attach.
For that reason the runner does not freeze a baseline by
default. `--freeze-baseline` exists for the owner to lock
a text-only bar on purpose, with that limit written into
the baseline metadata.

With no key in the environment, `run` exits 2, writes no
bundle, and reports the blocked models by missing env var
name. A missing key is NOT RUN, never a zero score.

## Honest limits

Twelve seed cases measure direction, not mastery. The pack
needs to grow before small score differences mean much, and
the regression tolerance exists for that reason. The scorer
grades recorded run results; it does not hunt, dial targets,
or judge proof records itself. Proof truth still comes from
the evidence verifier and the fork proof lane. A benchmark
score is evidence about the agent, never evidence about a
target.
