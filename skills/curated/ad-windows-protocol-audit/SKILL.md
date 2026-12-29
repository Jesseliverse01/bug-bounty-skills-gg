---
name: ad-windows-protocol-audit
description: Audit Active Directory and Windows protocol hardening from observed configuration: SMB signing, LDAP signing and channel binding, Kerberos pre-authentication and encryption types, NTLM version and EPA, LLMNR/NBT-NS fallbacks, and delegation. Detection only. Use when an in-scope enterprise, appliance, or identity surface exposes SMB, LDAP, or Kerberos, and when grading whether a relay or roasting surface exists without performing either.
---

# AD and Windows protocol audit

Most AD bounty value is not a zero-day. It is configuration
that was never hardened: signing not required, channel
binding left at never, a service account without
pre-authentication, broadcast name resolution still answering.
Each one is observable from configuration, and the chain they
form is what makes the report payable. This lane grades that
configuration. It does not relay, forge tickets, roast
accounts, poison name resolution, or extract NTDS. Those are
offensive operations against a live directory, and most
programs exclude internal AD outright; check scope before
anything else, and stop at the configuration evidence.

## Machine lane

`machine/ad_protocol_audit.py audit spec.json` grades an
observed-configuration spec per host. `scan recon.txt` flags
the same signals in recon text already in hand. `auto` runs
both into one verdict with a denominator: checks not observed
are NOT RUN, never a pass. Verdicts are `relay-surface` when a
capture leg and a target leg coexist, `hardening-gaps`,
`no-gaps-seen`, or `incomplete`. Findings stay potential
until the configuration is confirmed on an in-scope host.

## SMB

- Signing required is the setting that matters. Signing
  enabled but not required still accepts unsigned sessions,
  which is exactly the relay target shape.
- SMB1 enabled is a finding on its own: legacy dialect, no
  modern signing or encryption guarantees, wormable history.
- Note the dialect floor and encryption requirement when
  observed; their absence is NOT RUN, not a gap claim.

## LDAP

- Signing not required makes LDAP a relay target for
  directory writes riding a relayed NTLM session.
- Channel binding `never` leaves LDAPS relay unbound to the
  TLS channel. `when_supported` still lets clients that omit
  the token stay relayable. `always` is the hard setting.
- Anonymous bind allowed means unauthenticated enumeration
  of users, groups, and service accounts. Record what the
  bind could read at the metadata level; do not harvest the
  directory.

## Kerberos

- Pre-authentication not required on an account is the
  AS-REP roasting surface: anyone can request material that
  cracks offline. Privileged accounts rate higher. Detection
  only: name the account and the flag, request nothing.
- Encryption types without AES, RC4 or DES only, crack far
  faster. On an SPN account that is the Kerberoasting
  surface shape; again, grade the configuration, do not
  request service tickets to crack.
- RC4 enabled domain-wide is a downgrade surface even when
  individual accounts list AES.

## NTLM and name resolution

- NTLMv1 enabled is crackable and relayable; NTLMv2-only is
  the floor, NTLM restricted or disabled is better.
- Extended Protection for Authentication not required leaves
  HTTP services relayable across the TLS channel.
- LLMNR and NBT-NS enabled are the capture leg: broadcast
  answers can be poisoned to harvest authentication attempts
  for relay. Grade the setting; poison nothing.

## Delegation

- Unconstrained delegation leaves a reusable TGT on the host
  for any user who authenticates to it.
- Constrained delegation with protocol transition to any
  service impersonates users broadly. Resource-based
  constrained delegation writable by low-privilege accounts
  belongs in the same check when observed.

## The relay chain

Single gaps rate medium to high. The payable report is the
chain: a capture leg (LLMNR or NBT-NS answering) plus a
target leg (SMB signing not required, LDAP signing not
required, channel binding never, EPA not required) in the
same environment. Label it possible, never evidence-backed,
until configuration on both legs is confirmed in scope. No
step of the chain gets executed to prove it; the two
observed settings are the proof shape programs accept for
hardening findings, and executing a relay against a live
directory is outside this lane.

## Rating and report

Rate by reach and privilege: a relay target on a domain
controller or a pre-auth-disabled privileged account outranks
the same gap on a workstation. Report the observed setting,
where it was observed, the chain it completes, and the hard
setting that closes it. State plainly what was not done: no
relay, no roasting, no ticket forging, no NTDS extraction,
no poisoning. Denominator honesty applies: hosts and checks
not observed are listed NOT RUN, so a clean verdict never
reads as a clean directory.

Patterns own-written after the protocol coverage of
TheManticoreProject/Manticore (MIT); no code or text copied,
and its offensive tooling was not taken. Attribution in
`LICENSES.md`.
