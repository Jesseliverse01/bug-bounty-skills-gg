---
name: auth-coercion-relay
description: "NTLM coercion+relay: PetitPotam/PrinterBug/Coercer/DFSCoerce forcing machine auth to relay target."
---

# auth-coercion-relay

Category: ActiveDirectory. Adapted in own words for gg from the public Zazy topic
list (see ../CURATION.md). Authorized scope / own lab only; no live-target
testing is implied by this skill.

## When to use
Coercible service + relay target without signing/EPA

Companions in gg: `mobile-deep-audit` / `mobile-pentest` for mobile lanes,
`mobile-mastg-checklist` for MASVS coverage. This leaf goes deep on one
surface; do not re-run the hub checklist here.

## Checklist
- [ ] Inventory coercion surfaces
- [ ] check SMB/LDAP signing + EPA on relay targets
- [ ] lab-only coercion proof
- [ ] relay to ADCS/LDAP/SMB outcome

## Tools
Coercer-style checks in lab

## Proof standard
Machine auth coerced and relayed in lab to privileged action. Capture before/after state, exact version/build or host context,
and the prerequisite (device access, low-priv account, RF lab) in plain
words. Redact secrets except a short prefix proving what they are.

## False positives / traps
Signing/EPA enforced = relay fails; coercion alone is lower severity. A scanner flag, config value, or technique (pinning bypass,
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
