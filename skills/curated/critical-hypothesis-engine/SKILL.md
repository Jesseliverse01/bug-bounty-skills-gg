---
name: critical-hypothesis-engine
description: Rank Critical and High bug hypotheses from recon facts by value at risk, trust boundaries, state complexity, freshness, payable class, chaining, duplicate risk, and effort. Use after recon and before deep hunting.
---

# Critical Hypothesis Engine

Scanner output is a pile of maybes. A hypothesis says where the money or
mass data sits, which boundary protects it, and what state mistake would
let an attacker cross that boundary.

Feed the surface and facts into `machine/hypothesis.py`. It ranks each
candidate by value at risk, auth and role boundaries, state complexity,
fresh or forgotten surface, payable bug class, chain potential, duplicate
risk, and effort. The score is a sorting tool. It does not prove a bug.

Every ranked item needs a test plan before work starts. Name the accounts
or roles, the exact state change, the expected impact, the skill and tool
to use, and the negative control that should stay inert. Write the kill
criteria too. If the control behaves the same way, or the boundary holds
under the planned state change, close the hypothesis and move on.

Work the list in order. When a small bug appears, check whether it chains
into account takeover, fund movement, tenant escape, or admin access before
spending more time on low impact classes. Re-rank after each material fact.
Fresh recon can make yesterday's third hypothesis the obvious first test.
