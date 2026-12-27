---
name: homoglyph-identity-attacks
description: Hunt identity confusion from Unicode homoglyphs and normalization gaps. Usernames, emails, domains, wallet labels, and invite flows where visual identity and canonical identity diverge. Use when accounts, handles, or payouts are keyed by a human-readable name.
---

# Homoglyph identity attacks

The bug is a split between what a person sees and what the system
compares. One side normalizes, the other does not, and an attacker
registers the lookalike that inherits trust.

## Where to look

Registration and rename flows for usernames, workspace slugs, and
display names. Email handling where the local part is compared raw
but delivered normalized, or the reverse. Invite and password reset
flows that resolve a typed name to an account. Payout and wallet
labels where a lookalike address book entry redirects funds.
Domain and subdomain claims inside a platform.

## Method

Register pairs with your own two accounts: the plain name and a
confusable variant from another script, a zero width joiner, a
combining mark, or a case folding edge. Then test every place the
name is resolved: login, mention, invite, transfer, API lookup,
search. A variant that displays as the victim but resolves to you,
or resolves to the victim at payout time, is the finding.

Check normalization form per layer. NFC at registration and NFKC at
lookup, or the reverse, creates names that collide in one layer and
differ in another. Record the exact code points in evidence, since
screenshots alone cannot show the difference.

## Proof and limits

Two accounts you control, the code point list, and one resolution
path that treats them as the same person or shows one as the other.
Pure display spoofing with no trust decision behind it is usually
low severity. Tie it to account recovery, payout, or invite trust before claiming more.
