---
name: adcs-access-and-relay
description: "ADCS relay: ESC8 web-enrollment HTTP relay, ESC11 RPC relay, with coercion to obtain privileged cert."
---

# adcs-access-and-relay

Category: ActiveDirectory. Adapted in own words for gg from the public Zazy topic
list (see ../CURATION.md). Authorized scope / own lab only; no live-target
testing is implied by this skill.

## When to use
ADCS web/RPC enrollment reachable; NTLM relay conditions

Companions in gg: `mobile-deep-audit` / `mobile-pentest` for mobile lanes,
`mobile-mastg-checklist` for MASVS coverage. This leaf goes deep on one
surface; do not re-run the hub checklist here.

## Checklist
- [ ] Enumerate CAs + enrollment endpoints
- [ ] check EPA/channel binding
- [ ] coercion source in scope
- [ ] relay in lab
- [ ] cert use for auth proof

## Tools
Certipy-style audit, coercion checks in lab

## Proof standard
Certificate for privileged machine/user obtained in lab. Capture before/after state, exact version/build or host context,
and the prerequisite (device access, low-priv account, RF lab) in plain
words. Redact secrets except a short prefix proving what they are.

## False positives / traps
EPA enforced + signing required breaks relay; verify before claiming. A scanner flag, config value, or technique (pinning bypass,
instrumentation, enumeration) is not a finding until tied to data,
action, or privilege impact within program scope.

## Remediation notes to include
Name the fix at the layer that failed (server validation, permission,
ACL, key binding, template/policy setting), plus the regression test
that would prove the fix. Cleanup any lab artifact, account, GPO,
certificate, or policy change made during validation.

---
Attribution: topic selection adapted from AnandJogawade/Zazy-Pentest-Plugin-for-Claude
(MIT, Copyright (c) 2026 Anand Jogawade (Zazy)); text rewritten for gg, not copied.
Upstream: https://github.com/AnandJogawade/Zazy-Pentest-Plugin-for-Claude
