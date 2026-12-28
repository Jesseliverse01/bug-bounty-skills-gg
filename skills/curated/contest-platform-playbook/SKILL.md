---
name: contest-platform-playbook
description: Program fee gate and report adapter for independent security research. Use before picking a program and again before writing the report, so fee terms and the chosen program rules are settled before effort is spent.
---

# Contest Platform Playbook

The same bug pays differently, or not at all, depending on where it
is filed. Judges downgrade claims written in the wrong severity
language, first-reporter rules kill slow reports, and some platforms
charge the hunter. Settle the platform before the hunt, not after
the finding.

## The fee gate comes first

Standing rule: no submission fee, no credits, no stake. Terms are
per program and change, so verify on the program page every time.
An unstated fee is not proof of $0.

Checked 2026-12-27, recheck before relying on it:

| Platform | Hunter cost | Notes |
|---|---|---|
| Sherlock | 250 USDC deposit per report on most programs | Skip hunt; study judging only |
| Immunefi | Pay-to-submit Credits | Skip hunt; study impact list only |
| Cantina | Competition entry fee not observed; bounty outlines may take a submission deposit, forfeitable for spam or inflated severity | Payout needs KYC and tax forms; invalid competition escalation fines $100 from future earnings |
| CodeHawks | Entry fee not observed, no platform-wide guarantee | Verify per contest; payout USDC on ZKsync |
| Guardian Defender | Explicitly no fee in the terms | Core contest is Critical only, some briefs add High and Medium pools; valid Critical is not automatically paid |
| Remedy | Hunter fee not observed, no platform-wide guarantee | Verify per program; first report only |
| BugRap | Fee paid by the project | Private contests need KYC and certification |
| HackenProof | Mixed; antispam fees and reputation gates are common | Only fee=$0 programs qualify |
| HackerOne, Bugcrowd, Intigriti | No hunter fee observed | Severity leans on CVSS and VRT; HackerOne and Bugcrowd require identity verification before bounty submission since 2026 |
| YesWeHack | Credit submission cost on bug bounty and featured VDP programs since 2026 | KYC before submitting; credits refund on duplicate or informative; treat as unknown |

`machine/hunt.py init --platform <name>` enforces this. A fee or
stake platform refuses to start without a recorded owner decision.
An unknown fee status blocks closing the scope phase.

The fee gate settles what hunting costs. Whether the program pays
is the next question, and it is not the same on a platform as it is
self-hosted: a platform holds the triage record and mediates
disputes, a small self-hosted program judges its own reports and
can close a valid one as a duplicate nobody can check. Score that
with `program-trust-scoring` and `machine/program_trust.py` before
recon. Trust never overrides the fee gate, and KYC timing feeds
both: payout-only KYC is normal, upfront KYC before triage costs
trust points.

## Severity calibration

Calibrate as an independent researcher: quantified impact,
Impact x Likelihood, negative control, reproduction record, dupe
check, and `severity_basis` citing the clause of the specific
program Jesse chooses. No auditor-firm or platform cap table is
enforced in peer review. Read the chosen program's own terms
before writing the claim, and write it in that program's words.

## Contest mode

Time-boxed contests reward coverage order, not depth first:

1. Record deadline, prize pool, and nSLOC in hunt.py at init.
   Prize per nSLOC tells you whether the contest is worth entering
   at all. A huge pool over a tiny codebase draws every strong
   auditor; a modest pool over a huge codebase is where solo
   hunters eat.
2. First pass is a census: entry points, privileged roles, value
   flows, invariants. Write the invariant ledger before deep review.
3. Hunt payable classes in hypothesis order. Park Low and QA
   material in a side file; it only matters after Highs are done.
4. Run a light dupe-check during the hypothesis phase. In a contest,
   the most obvious bug is the most duplicated one.
5. Stop hunting new surface at roughly 70% of the clock. The rest
   is PoCs, peer review, and report writing. A finding without a
   runnable PoC scores like a rumor.
6. Appeals windows are short, often 48 hours. Keep evidence,
   hashes, and the manifest ready before results drop.

## Report adapter

Every report, any platform, carries the same spine: root cause in
one sentence, reachable path, demonstrated impact with numbers,
negative control, mitigations considered and why they do not save
it, and the severity clause it rests on. Then adapt:

- Contest: coded PoC in the contest repo layout, test name in the
  title, no marketing.
- Bounty: minimal proof, one or two records, no dumps, safe-harbor
  language respected.
- Web2 platforms: CVSS vector, VRT, affected asset exactly as
  listed in scope, steps a triager can replay in five minutes.

## Kill criteria

Walk away when the fee gate fails, the prize per nSLOC is thin and
the codebase is small enough to be crowded, the severity language
cannot express the impact you can prove, or KYC at payout is a
blocker you only discover after winning.
