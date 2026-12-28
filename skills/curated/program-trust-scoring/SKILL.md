---
name: program-trust-scoring
description: Score whether a bug bounty program will actually pay before hunting it. Use at target selection, after the fee gate, to weigh platform mediation against self-hosted triage, payout history, escrow, dup-close behaviour, and reward-table clarity.
---

# Program Trust Scoring

A valid bug in a program that never pays is worth the same as no bug,
plus the days it cost. The fee gate in `contest-platform-playbook`
settles what hunting costs. This skill settles the other side:
whether a valid report turns into money.

Run it at target selection, before recon. Score with
`machine/program_trust.py` from signals you verified yourself. A
signal copied from the program page is a claim, not evidence.

## Platform versus self-hosted

The structural difference is the referee.

On a platform, triage states are visible, a duplicate close cites
the earlier report, severity follows a published taxonomy, and a
mediation path exists when the project and the hunter disagree. The
project cannot quietly make a report disappear, because the platform
holds the record and its own reputation.

Self-hosted, the project is judge, jury, and payer. Nothing stops a
small program from closing a valid report as a duplicate of a report
nobody can see, fixing the bug, and paying nobody. That does not
make every self-hosted program a scam. Large ones with public payout
history and escrowed rewards pay fine, and they are often where the
no-fee filter leads. It means trust has to be earned from evidence
instead of inherited from a platform.

## The signals

Verify each one. Unknown is a score input too: it earns quarter
credit and goes on the missing-evidence list, so an unresearched
program cannot look like a researched one.

Referee and appeal path, 18 points. Platform mediation is full
credit. A named independent arbitrator or a published appeals
process earns most of it. No appeal path earns nothing, and on a
self-hosted program that is the default until proven otherwise.

Payout history, 18 points. Public and verified means hall of fame
entries with amounts, payout transactions, or hunters who confirm
payment in public. A page that claims large total payouts with no
names or transactions is claimed, half credit. No history at all is
zero, which is normal for a new program and a reason to timebox, not
automatically a reason to walk.

Escrow, 14 points. Rewards held by the platform or locked in an
on-chain escrow contract you can read are money that exists. A
reward table backed by a treasury promise is money that might exist.
Check the escrow balance against the advertised maximum: an escrow
holding a tenth of the top reward is decoration.

Duplicate-close pattern, 14 points. Transparent programs cite the
earlier report ID or timestamp when they close as duplicate. Normal
programs at least explain. Opaque programs close with one word.
Abusive is a pattern across hunters: valid reports closed as
duplicates, the bug fixed days later, no earlier report ever shown.

Reward table clarity, 10 points. Clear ranges per severity, with
the severity definitions attached. "Up to $100,000" with no ranges
is marketing; the real number is whatever triage feels like. A
missing table means the price is negotiated after you hand over the
bug, which is when your leverage is gone.

Response behaviour, 8 points. A published response SLA that the
program visibly meets, a named security contact who answers, or a
history of slow silence. Test it cheaply before hunting: a scope
clarification question to the security contact measures response
behaviour for free.

Triager identity, 6 points. A named team or a named individual
standing behind close decisions. Anonymous triage on a self-hosted
program means nobody's reputation is spent when your report is
closed unfairly.

Safe harbor, 6 points. Clear legal protection for in-scope testing,
in writing, on the program page. Vague reassurance or silence shifts
legal risk onto the hunter.

Program age, 6 points. Two years or more is full credit, scaling
down to almost nothing under three months. Age is weak evidence on
its own. An old program that never paid is worse than a new one with
escrow, which is why age is the smallest weight on the sheet.

## Fee and KYC interplay

Trust never overrides the fee gate. A program that charges the
hunter a submission fee, credits, or stake is skipped at any score;
the scorer returns `skip_fee_gate` for exactly that case.

KYC is a timing question. KYC at payout is normal and costs nothing
in the score; settle it before hunting anyway, because discovering
it after winning is how rewards get stranded. KYC demanded upfront,
before triage, costs points: identity handed over before the
program has shown it pays anyone is the shape of a data harvest, and
at minimum it is friction with no return. The playbook table in
`contest-platform-playbook` records which platforms ask for what;
verify per program, terms change.

## Dup-close scam patterns

Watch for these in hunter reports about a program, and in your own
first interaction with it:

- Duplicate close with no earlier report cited, and refusal to give
  a timestamp when asked.
- The reported bug fixed within days of the duplicate close.
- Severity talked down to informative or out of scope on a class
  the reward table lists, then the fix shipped anyway.
- Reward table edited down after a report lands, applied to that
  report.
- Payout delayed behind new conditions that were not in the terms:
  extra KYC, a stake, a fee to release funds.
- Triage that only answers after public pressure, or not at all.
- A fresh program page, copied terms, huge advertised maximum, no
  escrow, no named team. The maximum is the bait.

One pattern is a warning. Two is the business model.

## Bands and what they change

Score 75 and up, trusted. Hunt at full depth; expected value is
close to the reward table.

55 to 74, proceed with eyes open. This is where most large
self-hosted programs land: no referee, but escrow and payout history
carry them. Discount the reward table when ranking targets, and keep
timestamped proof of everything you submit.

35 to 54, high risk. Timebox hard. Only bugs that fall out cheaply
during a short pass, no multi-day chains, no deep formal work. A
finding here is a lottery ticket, priced like one.

Under 35, skip. The likely outcome of a valid report is a duplicate
close or silence, and the days are better spent on a program with a
referee.

Expected value is the honest ranking number: reward multiplied by
roughly score over 100, divided by days. A $50,000 maximum at trust
40 is worth less than a $10,000 range at trust 90, and the second
one also pays faster.

## Protecting a report in a low-trust program

If you hunt one anyway, make the record before you need it. Hash the
report and proof capsule and timestamp the hash somewhere the
program cannot edit, before submitting. Keep all communication in
writing. Submit the minimum proof that establishes impact, and hold
the full chain detail until severity is acknowledged. Record the
reward table and terms as they stood on submission day; the manifest
in `machine/manifest.py` already snapshots scope and config, add the
terms page hash to it. If the close comes back duplicate with no
citation, ask once, in writing, for the earlier report's timestamp.
The answer, or the refusal, is the evidence either way.

## Running the scorer

```bash
python3 machine/program_trust.py example
python3 machine/program_trust.py score signals.json
python3 machine/program_trust.py self-test
```

`signals.json` carries one value per signal from the rubric above,
plus `hosting`, `fee`, `kyc`, and `program_age_months`. The output
gives the score, band, per-signal breakdown, red flags, and the
missing-evidence list. Missing evidence is a work list: each item
is a check that takes minutes and moves the score honestly in one
direction or the other.

Re-score when facts change. A first verified payout, an escrow
funded, a dup-close story from a hunter you trust: the score is a
living number, and target selection should use the current one.
