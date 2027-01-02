---
name: honest-coverage-accounting
description: Planned versus reference versus performed technique accounting, with NOT RUN discipline in coverage claims. Use whenever a hunt, audit, or matrix claims coverage of techniques, surfaces, or checks.
---

# Honest Coverage Accounting

Coverage claims inflate by default. A plan lists techniques,
a reference names more, and by report time both read like
work done. This pattern keeps four states apart and makes
the summary arithmetic incapable of the usual lie.

## Four states, no blending

- Planned: the hunt committed to try it. Not done yet.
- Reference: worth knowing, not committed. It never enters
  the denominator and never counts as coverage.
- Performed: done, with a receipt or proof record linked.
  No record, no performed. The claim downgrades to planned
  and the downgrade is written down.
- Blocked: committed, attempted or stopped, with the reason
  recorded. Blocked stays in the denominator. Quietly
  removing blocked work is how coverage reaches a hundred
  percent on paper.

## The arithmetic

- Coverage is performed over committed: planned plus
  performed plus blocked. Reference is excluded by design.
- Report the counts beside the percentage. A percentage
  without its denominator is a claim without evidence.
- NOT RUN is a state, not an embarrassment. A lane that did
  not run says so; the matrix shows the hole instead of
  painting over it.

## Where this already lives

`machine/coverage_matrix.py` enforces the states, rejects
performed without a linked record, and keeps blocked work
visible. The hunt pipeline's NOT RUN discipline is the same
rule at run level: no executor, no recorded result, no
claim. One pattern, every matrix.
