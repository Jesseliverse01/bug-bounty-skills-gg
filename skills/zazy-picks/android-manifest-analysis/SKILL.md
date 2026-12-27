---
name: android-manifest-analysis
description: "Manifest/build review: exported components, debuggable, allowBackup, SDK levels, network config, permission protectionLevel, FileProvider paths."
---

# android-manifest-analysis

Category: Android. Adapted in own words for gg from the public Zazy topic
list (see ../CURATION.md). Authorized scope / own lab only; no live-target
testing is implied by this skill.

## When to use
First static pass on any APK

Companions in gg: `mobile-deep-audit` / `mobile-pentest` for mobile lanes,
`mobile-mastg-checklist` for MASVS coverage. This leaf goes deep on one
surface; do not re-run the hub checklist here.

## Checklist
- [ ] Dump manifest
- [ ] table exported components+permissions
- [ ] debuggable/allowBackup/cleartext flags
- [ ] min/targetSdk vs known platform vulns
- [ ] networkSecurityConfig trust anchors
- [ ] custom permission protectionLevel
- [ ] FileProvider root-path exposure

## Tools
aapt2, apktool, jadx

## Proof standard
Manifest excerpt directly enabling a demonstrated component/storage finding. Capture before/after state, exact version/build or host context,
and the prerequisite (device access, low-priv account, RF lab) in plain
words. Redact secrets except a short prefix proving what they are.

## False positives / traps
Flag alone (debuggable in debug build, exported launcher) is informational. A scanner flag, config value, or technique (pinning bypass,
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
