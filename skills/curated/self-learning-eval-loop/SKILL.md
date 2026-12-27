---
name: self-learning-eval-loop
description: Turn eval failures into reviewed Aha Cards and gated rule backports without teaching to the test. Use after a vuln-vs-safe eval run, a sandbox miss, or a hunt class the agent keeps misjudging, to record the lesson, dedupe it, and only generalize when evidence, safe-twin, validation, and held-out gates all pass.
---

# Self-learning eval loop

Adapted from scottfalconer/self-learning-skills (MIT): Aha Cards,
a dedupe key, a proposed/accepted/backported lifecycle, negative
knowledge, and an auditable backport bundle. The vendor script,
popularity scoring, and auto-apply stay out. Nothing applies
itself here.

The machine half is `machine/self_learn.py` over
`eval/vuln-safe/cases.json`. Run it after any eval change:

```bash
python3 machine/self_learn.py cards       # mint cards from dev failures
python3 machine/self_learn.py gate        # backport gate per candidate
python3 machine/self_learn.py demo        # two rounds, before/after
python3 machine/self_learn.py regression  # old lessons still hold
python3 machine/self_learn.py self-test
```

## The splits are the discipline

Dev is train pairs with sha256(pair) mod 10 in 3..7. Cards come
only from dev failures. Validation is mod 10 in 8..9 and never
sources a card; a candidate rule must add no errors there.
Held-out is mod 10 below 3, the runner's existing split, and it is
a final gate checked once per candidate. Iterating against
held-out failures is teaching to the test. The code refuses to
mint a card from anything but dev.

## Aha Cards

One card per failure: case id, class, FN or FP, why the baseline
missed, the discriminator that separates the case from its safe
twin, the twin id, and the evidence case ids. The dedupe key is
`vuln-class|root-cause|discriminator`, so the same lesson learned
twice merges instead of stacking. A discriminator is written by a
human who read the case and its twin. The loop records failures;
it does not invent explanations.

Cards move proposed, then accepted, then backported, and only a
human review note moves them. A card with one odd case behind it
stays proposed. That is negative knowledge, and it is a result,
not a failure: the lesson is recorded and deliberately not
generalized yet.

## The backport gate

A candidate rule needs all of it:

- Evidence from at least 3 distinct dev cases, or at least 2 dev
  cases with their vulnerable twins still flagged. A guard rule
  that also clears the bug next door is a false-negative factory.
- No new errors on the validation split.
- Held-out detection and false-positive rate no worse.
- A review note on every card behind the rule.

Signals are outcomes, not confidence: `eval_helped` counts dev
errors the rule fixes, `eval_hurt` counts validation or twin
errors it adds. Accepted rules land in
`eval/self-learn/rules.json`, which the eval runner loads as extra
sink and guard patterns. The bundle names the cards it came from,
so anyone can audit why a pattern exists. The regression set in
`eval/self-learn/regression.json` holds every dev failure plus its
twin, so a later rule cannot quietly unlearn an old lesson.

First run, 2026-12-28: six dev failures became six cards. Two of
them, an OAuth redirect and a CORS echo, shared one root cause,
an exact allowlist membership guard the baseline could not see.
That candidate passed the gate and backported. Dev false
positives went 3 to 1, precision 0.8929 to 0.9615, validation and
held-out unchanged. The other four cards stayed proposed on
single-case evidence. Small numbers, honestly labelled: this
proves the loop closes, not that the heuristic is a scanner.

## Beyond the eval

The same shape fits a sandbox miss or a repeated hunt misjudgement:
write the card from the failing case, name the discriminator
against the nearest safe twin, wait for a second case before
generalizing, and let a human accept the change into the skill or
the gate it belongs in. A lesson that cannot name its safe twin is
not a lesson yet. It is a hunch with a filename.

## Data source: the old repo

The old private repo (941 skills at last count) is the loop's
training and dupe data, used locally and never copied wholesale
into this public repo. `machine/self_learn.py corpus` checks it
for coverage: how many old-corpus skill names share a token with
each card's class, which is supporting evidence that a class
deserves a discriminator. It prints counts only. Relevant
patterns get rewritten as cards, rules, or curated skills after
review; bulk content stays where it is. The same corpus feeds
duplicate checks through `machine/dupe_predict.py --corpus
<old-repo>/skills`, and the Bitsec corpus joins as a separate
opt-in index (`--bitsec`) for Web3 audit neighbours. Three data
sources, three jobs: old repo for class coverage and dupes,
Bitsec for foreign audit findings, the eval for measured
improvement.
