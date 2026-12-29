---
name: decoy-honeytoken-awareness
description: Recognize honeytokens, decoy credentials, honey users, canary secrets, and planted cloud vaults in recon material, and record them without touching them. Use before using any credential, key, or account found during recon, and when grading whether exposed material is real or bait.
---

# Decoy and honeytoken awareness

Defenders plant credentials that look exactly like the real
thing: honey AWS keys in exposed files, canary secrets in
repos, honey users in directories, decoy key vaults and
storage accounts in cloud tenants, default-credential pairs
left in the open. The artifact is the alarm. Using it, testing
it, or even resolving its canary domain tells the owner an
agent was there, and the report that follows reads as abuse
instead of research.

## The rule

A credential found in recon is evidence of exposure, not a
tool. Record where it sits, what shape it has, and when you
saw it. Never authenticate with it, never call an API with
it, never resolve a canary hostname, and never paste the
value into notes, reports, or chat. Redact on sight.

## Signals it is bait

- Labels: honey, decoy, canary, trap near a user, key, vault,
  or secret. Randomized per install in mature setups, so a
  clean name proves nothing.
- Too easy: an admin password pair, a root key, or a full
  secret assignment sitting in a public file with nothing
  else around it. Real leaks are messy; bait is tidy.
- No usage trail: a key or account with no history, no
  related resources, no owner activity.
- Cloud shapes: a lone key vault or storage account whose
  only contents are secrets, in a tenant where everything
  else is named by convention.
- Canary shapes: token URLs, DNS names, or document markers
  from canary services. Do not fetch to check.

## Machine lane

`machine/defender_shield.py decoys recon.txt` scans recon
material for these signal classes and returns suspects with
redacted context and a record-only action. `none-seen` is not
proof no decoy exists; unlabeled honeytokens look real by
design, which is the point.

The same module grades your own traffic against defender
artifact catalogs (`traffic`) and renders Sigma and Suricata
rules for a finding (`rules`). `auto` runs fingerprint, decoy,
and detection stages into one verdict with a denominator.
Fix a failing fingerprint before the hunt, not after the
program flags the account.

## In the report

An exposed decoy is still a finding about hygiene when the
program scope covers it, reported as location and shape with
the value redacted, and a note that it was not used. A real
exposed secret is reported the same way. The difference
matters to the defender; your handling should not.
