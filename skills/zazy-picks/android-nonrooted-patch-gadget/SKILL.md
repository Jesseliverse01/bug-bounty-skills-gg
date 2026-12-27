---
name: android-nonrooted-patch-gadget
description: "Instrument without root: embed Frida gadget, re-sign, install; handle splits and signature checks."
---

# android-nonrooted-patch-gadget

Category: Android. Adapted in own words for gg from the public Zazy topic
list (see ../CURATION.md). Authorized scope / own lab only; no live-target
testing is implied by this skill.

## When to use
No rooted device; program allows modified own install

Companions in gg: `mobile-deep-audit` / `mobile-pentest` for mobile lanes,
`mobile-mastg-checklist` for MASVS coverage. This leaf goes deep on one
surface; do not re-run the hub checklist here.

## Checklist
- [ ] Patch APK with gadget (objection patchapk/manual smali), zipalign+sign own copy
- [ ] handle split APKs
- [ ] note signature-check/integrity breakage
- [ ] verify hooks load

## Tools
objection, apktool, apksigner

## Proof standard
Instrumented own install runs and hooks fire; document integrity controls that blocked it. Capture before/after state, exact version/build or host context,
and the prerequisite (device access, low-priv account, RF lab) in plain
words. Redact secrets except a short prefix proving what they are.

## False positives / traps
Re-signed app failing Play Integrity is expected; not a finding. A scanner flag, config value, or technique (pinning bypass,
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
