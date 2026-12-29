---
name: sc-audit-orchestrator
description: Use for Solidity repo audits with parallel agent passes.
---

# Smart Contract Audit Orchestrator (pashov solidity-auditor)

Full orchestration: `/root/recon/library/pashov-skills/solidity-auditor/SKILL.md` + references/ (agent-prompts, judging, dedup-and-assembly, report-formatting/language, hacking-agents/ 12 specialty prompts).

## Adaptation for Hermes
- The 12 specialty agents = `delegate_task` parallel spawns (one per specialty), bundles built via Bash `cat` from `source.md` + specialty prompt + shared-rules.
- 12 specialties: math-precision, access-control, economic-security, execution-trace, invariant, periphery, first-principles, asymmetry, boundary, numerical-gap, trust-gap, flow-gap.
- Multi-pass loop: pass K+1 agents get a `known-findings.md` built from pass K results (dedup, prune records whose contract/function left scope). Ledger `.solidity-auditor/memory.tsv` per repo.
- Deploy scripts ARE in scope (constructor args, ownership handover = real bugs). Exclude node_modules/lib/artifacts/test/mocks/interfaces + *.t.sol.
- READ-ONLY rule for agents: no PoC files inside audited repo.
- x-ray companion: `/root/recon/library/pashov-skills/x-ray/SKILL.md` — pre-audit report (threat model, invariants, composability) before deep audit.

## When to use vs our robot pipeline
Use for big repos (>2k lines Solidity, e.g. Resupply multi-market). For config census on deployed bytecode, the read-only RPC census pipeline stays cheaper.

## Decision-tree routing (run before specialty passes)

Classic classes pay and classic classes get skipped. Before the
specialty agents fan out, route the repo through the fixed
order and resolve every emitted check:

```bash
python3 machine/sc_decision_tree.py auto <path-to-sol-tree>
```

Order: proxy, external call, token/ETH, signature, randomness,
DeFi, CREATE2. The scan detects which surfaces exist, emits the
mandatory checks per surface (storage layout, initializer once,
selector collision; CEI order, cross-function and read-only
reentrancy; unchecked arithmetic, force-send balance logic,
fee-on-transfer desync; nonce, domain separator and chain id,
ecrecover address(0), malleability; predictable randomness and
commit-reveal abort; spot price, oracle staleness, flash-loaned
state, slippage; CREATE2 pre-fund, salt binding, metamorphic
redeploy), and routes each surface to its deep skill. Every
check starts NOT RUN. A surface the scan does not see is
not-detected, never proven absent. Results return through
`apply_results`; the audit is complete only when each check is
pass, fail, or not-applicable with a written reason. Pattern
order adapted own-written after yaklang/hack-skills (MIT).
