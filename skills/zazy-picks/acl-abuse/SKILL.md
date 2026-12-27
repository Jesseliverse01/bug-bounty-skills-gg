---
name: acl-abuse
description: "AD ACL abuse: GenericAll/GenericWrite/WriteDACL/WriteOwner/AddMember/ForceChangePassword/AddKeyCredentialLink paths."
---

# acl-abuse

Category: ActiveDirectory. Adapted in own words for gg from the public Zazy topic
list (see ../CURATION.md). Authorized scope / own lab only; no live-target
testing is implied by this skill.

## When to use
BloodHound path shows ACL edge to privileged object

Companions in gg: `mobile-deep-audit` / `mobile-pentest` for mobile lanes,
`mobile-mastg-checklist` for MASVS coverage. This leaf goes deep on one
surface; do not re-run the hub checklist here.

## Checklist
- [ ] Collect ACLs (BloodHound/ldap)
- [ ] validate edge from own low-priv account in lab/scope
- [ ] shadow credentials via KeyCredentialLink
- [ ] group add / password reset proof
- [ ] document remediation (remove ACE)

## Tools
BloodHound, ldapsearch, Certipy-style tooling in lab

## Proof standard
Controlled object takeover in authorized lab/scope, before/after ACL. Capture before/after state, exact version/build or host context,
and the prerequisite (device access, low-priv account, RF lab) in plain
words. Redact secrets except a short prefix proving what they are.

## False positives / traps
ACL on non-privileged object with no chain = low; show path to privilege. A scanner flag, config value, or technique (pinning bypass,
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
