---
name: greybox-source-review
description: Review target source you legitimately hold, leaked bundles, public repos, shipped clients, against the live surface. Extract routes, roles, and trust boundaries from source, then prove each candidate on the running target with your own accounts. Use when source is available but the bounty pays for live impact.
---

# Greybox source review

Source tells you where to look. The live target decides what pays.
Keep the two separate in your notes and in the report.

## Extract the surface

From the source, build three lists: routes with their auth and role
requirements, trust boundaries where input crosses into a privileged
sink, and config or feature flags that change behavior per tenant.
Client bundles count as source. A route that exists in the bundle
but not in the UI is forgotten surface, which is where bounty
findings usually sit.

Compare the source version against what is deployed. A fixed bug in
the repo that still reproduces live, or a route removed from source
that still answers, both matter. Note the commit or bundle hash you
read.

## Prove live

Every candidate gets tested on the running target with accounts you
control, attacker and victim where the claim needs it. Record the
packet, the negative control, and the exact source lines that
predicted the flaw. Source-only claims with no live reproduction go
to the hypothesis list, not the report, unless the program pays for
code review findings as such.

Watch for secrets in source. A live credential is reported through
the program channel without using it beyond proving it is real, and only when the program rules allow that proof.
