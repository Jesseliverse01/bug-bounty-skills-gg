---
name: auditor-corpus
description: Big-auditor report corpora and incident postmortems for pattern mining and dupe checks, routed by protocol type. Spearbit, Guardian, Pashov, BlockSec, Shieldify, and Cyfrin Solodit portfolios, searched live rather than copied. Use before a Web3 hunt, during hypothesis ranking, and during dupe-check.
---

# Auditor Corpus

Reports are not copied into this repo. They live upstream, update
constantly, and mostly carry no reuse license. Search them live,
mine root causes, and write your own checks. Never vendor report
text or checklists from a corpus without a license that allows it.

## Portfolios

- Spearbit: https://github.com/spearbit/portfolio
- Guardian Audits: https://github.com/GuardianAudits/Audits
- Pashov audits: https://github.com/pashov/audits
- BlockSec reports: https://github.com/blocksecteam/audit-reports
- Shieldify portfolio: https://github.com/shieldify-security/audits-portfolio
- Cyfrin Solodit: aggregated findings database, filter by protocol
  type and severity.
- Firm blogs and advisories for Zellic, ChainSecurity, Sigma
  Prime, ABDK, MixBytes, Quantstamp, Halborn, SlowMist, PeckShield,
  CertiK, and Hacken: search per protocol type, treat as
  idea-mining only unless a license says otherwise.
- Specialist indexes: OtterSec audit index for Solana and Move,
  Ackee and Asymmetric Research writing for Solana fuzzing,
  Cure53 publications for browser and wallet work, NCC Group and
  Kudelski writing for cryptography implementation.

## Route by protocol type

Read Critical and High findings for the same type before hunting.
Note root causes, not titles.

- Lending and vaults: accounting desync, liquidation edge cases,
  oracle staleness, share inflation. Start with Solodit filtered
  to lending, then Spearbit and Guardian lending reports.
- AMM and hooks: delta accounting, rounding, callback ordering.
  Pair with `uniswap-v4-hooks`.
- Bridges and rollups: proof binding, relayer trust, withdrawal
  replay. Pair with `l2-rollup-security`.
- Restaking and AVS: slashing, operator collusion, withdrawal
  queue accounting. Pair with `restaking-avs`.
- Account abstraction and intents: validation, paymaster drain,
  session keys, solver theft. Pair with
  `account-abstraction-intents`.
- Solana programs: account substitution, PDA, CPI trust. Pair
  with `solana-anchor-deep`.
- Move protocols: capability flow, object policy, epoch
  accounting. Pair with `move-aptos-sui-deep`.
- Consensus and crypto: subgroup checks, rogue keys, nonce
  misuse, client divergence. Pair with
  `consensus-crypto-implementation`.

## Postmortem mining

Incident postmortems are hypotheses with a proven payable class.
For the target's protocol type, read the last major exploits and
ask three questions: does this target share the root cause, does
it share the code lineage or fork, and did the fix actually land
in the deployed version? A sibling protocol exploited last quarter
raises chain potential in `machine/hypothesis.py` and lowers dupe
risk only when the target's variant is genuinely different.

## Dupe discipline

Same root cause in any corpus means likely known. Feed that into
`dupe-check` verdicts and into hypothesis dupe risk before deep
work. A pattern published by three firms is a scanner finding by
now; the payable version is the fresh instance in custom logic,
recently changed code, or a forgotten surface.
