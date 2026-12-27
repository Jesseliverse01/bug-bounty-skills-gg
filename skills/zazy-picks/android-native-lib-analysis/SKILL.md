---
name: android-native-lib-analysis
description: "Reverse native .so/JNI and DEX/smali where secrets, crypto, root/pinning logic moved to native code."
---

# android-native-lib-analysis

Category: Android. Adapted in own words for gg from the public Zazy topic
list (see ../CURATION.md). Authorized scope / own lab only; no live-target
testing is implied by this skill.

## When to use
lib*.so with JNI bridges; keys not in Java layer

Companions in gg: `mobile-deep-audit` / `mobile-pentest` for mobile lanes,
`mobile-mastg-checklist` for MASVS coverage. This leaf goes deep on one
surface; do not re-run the hub checklist here.

## Checklist
- [ ] List libs/arch, exports, JNI RegisterNatives
- [ ] strings + Ghidra/radare2 on verify/crypto functions
- [ ] Frida hook native exports
- [ ] check hardcoded keys assembled in native
- [ ] 16KB page / hardening notes only as context

## Tools
Ghidra, radare2, Frida, nm/strings

## Proof standard
Key/logic recovered from native lib and used against own account. Capture before/after state, exact version/build or host context,
and the prerequisite (device access, low-priv account, RF lab) in plain
words. Redact secrets except a short prefix proving what they are.

## False positives / traps
Native obfuscation difficulty is resilience, not a paid bug by itself. A scanner flag, config value, or technique (pinning bypass,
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
