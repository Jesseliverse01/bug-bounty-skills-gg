---
name: detection-engineering-linkage
description: Write Sigma and YARA style detection rules tied to observed behavior and artifacts, with false-positive measurement discipline and rule-as-evidence. Use when a finding should ship with its detection, or when auditing whether a rule detects anything real.
---

# Detection Engineering Linkage

A rule that names nothing it detects is decoration. Every
rule in a hunt links to the behavior it catches and the
artifacts that carry that behavior, so an auditor can walk
from rule to evidence and back without trusting the author.

## Link before you write

- Start from an observed behavior record, not from a pattern
  you hope exists. The receipt or proof record comes first;
  the rule describes what that record showed.
- Link the rule to behavior ids and artifact hashes. A rule
  whose references do not resolve is broken, and broken
  rules do not ship in a bundle.
- Prefer behavior over indicator. A hash changes with one
  byte; the sequence of actions that produced the finding is
  what detection should catch next time.

## False positives, measured or labeled

- A false-positive rate is a measurement: rate, sample size,
  and what the samples were. Without those three, the rule
  is unmeasured and says so in plain words.
- Never invent a rate to make a bundle look finished.
  Unmeasured is an honest state; a fabricated number is a
  finding against us.
- Measure against boring traffic first. A rule that fires
  on the owner's own test rig doing ordinary work will fire
  everywhere.

## Rule as evidence

- A rule that catches the recorded behavior is a second,
  independent witness that the behavior happened. Ship it
  beside the proof, not instead of it.
- Keep the artifact ledger honest: detected, undetected, and
  unchecked are different states, and unchecked never counts
  as undetected in any rate.
- When detection misses, record the miss. A hunt that only
  reports catches is marketing.

## Where this already lives

`machine/detection_linkage.py` validates rule references
and labels unmeasured false-positive rates.
`machine/artifact_ledger.py` records hashes with detection
verdicts, each verdict backed by a check record or
downgraded to unchecked. Defender shield work consumes both.
