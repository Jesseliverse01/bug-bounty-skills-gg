---
name: linux-sudo-suid-capabilities
description: "Sudo/SUID/capabilities abuse via GTFOBins-class binaries: allowed commands, SUID binaries, file capabilities."
---

# linux-sudo-suid-capabilities

Category: Privesc. Adapted in own words for gg from the public Zazy topic
list (see ../CURATION.md). Authorized scope / own lab only; no live-target
testing is implied by this skill.

## When to use
sudo -l entries, SUID binaries, cap_setuid files

Companions in gg: `mobile-deep-audit` / `mobile-pentest` for mobile lanes,
`mobile-mastg-checklist` for MASVS coverage. This leaf goes deep on one
surface; do not re-run the hub checklist here.

## Checklist
- [ ] sudo -l exact commands+args
- [ ] GTFOBins match
- [ ] SUID inventory vs known list
- [ ] getcap recursive
- [ ] lab shell proof
- [ ] remediation narrow sudoers/remove SUID

## Tools
sudo -l, getcap, find -perm -4000

## Proof standard
Root shell/file read in lab via named binary. Capture before/after state, exact version/build or host context,
and the prerequisite (device access, low-priv account, RF lab) in plain
words. Redact secrets except a short prefix proving what they are.

## False positives / traps
SUID on standard passwd/su is intended; custom/odd binaries matter. A scanner flag, config value, or technique (pinning bypass,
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
