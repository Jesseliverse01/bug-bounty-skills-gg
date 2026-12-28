---
name: peer-review-gate
description: Adversarially review a bug bounty finding before reporting by trying to kill its scope, impact, reproduction, negative control, severity, duplicate status, chain, and evidence. Use after validation and before any report draft is treated as ready.
---

# Peer Review Gate

The second reviewer has one job: kill the finding. Praise can wait until
the finding survives.

Run `machine/peer_review.py` after `machine/validation_gate.py`. Check the
target against the pinned scope, repeat the reproduction from the recorded
steps, and confirm the negative control stays inert. Look for the severity
downgrade triage will try first. A stored XSS that only reaches the
attacker's own account, an IDOR over public data, and a race with no money
movement all need a chain or a smaller claim.

Calibrate severity as an independent researcher. Quantify impact
in numbers, score Impact x Likelihood, cite the clause of the
specific program Jesse chooses in `severity_basis`, and record the
mitigations the finding survives. No auditor-firm or platform cap
table is enforced here. A claim above its demonstrated impact gets
rejected with the downgrade named.

Search duplicates by root cause, not by title. Verify evidence hashes and
make sure screenshots, requests, and transaction traces prove the impact
being claimed. Extra records do not make a report stronger. They usually
make the scope question louder.

A finding passes when an unfriendly reviewer can reproduce it, cannot
explain it away as intended behavior, and can see concrete impact inside
scope. Anything else goes back to hunting or gets parked with the reason
recorded.

The reviewer writes the verdict and nothing else. Editing the
finding under review, then approving the edit, is self-approval
with extra steps. Approval binds to the evidence hash: if the
evidence files change after approval, the approval is void and
the finding goes back through validation. Check the
`validation_label` while you are there. `poc_verified` means the
PoC ran once with a negative control. `replay_stable` means it
replayed at least twice with identical evidence hashes, and
`machine/validation_gate.py` blocks the label when the replay
record does not back it. A one-shot race that fired once is a
lead with good evidence, not a stable reproduction, and the
report should say which one it is.
