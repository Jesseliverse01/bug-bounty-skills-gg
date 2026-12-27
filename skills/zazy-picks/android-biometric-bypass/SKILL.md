---
name: android-biometric-bypass
description: "Determine whether Android biometric auth is CryptoObject/keystore-bound or an event-only boolean that can be flipped."
---

# android-biometric-bypass

Category: Android. Adapted in own words for gg from the public Zazy topic
list (see ../CURATION.md). Authorized scope / own lab only; no live-target
testing is implied by this skill.

## When to use
Fingerprint/face gate on login, payment, seed reveal

Companions in gg: `mobile-deep-audit` / `mobile-pentest` for mobile lanes,
`mobile-mastg-checklist` for MASVS coverage. This leaf goes deep on one
surface; do not re-run the hub checklist here.

## Checklist
- [ ] Locate BiometricPrompt callback and what success unlocks
- [ ] check CryptoObject cipher + setUserAuthenticationRequired on key
- [ ] hook onAuthenticationSucceeded on own device
- [ ] test fallback PIN strength and attempt limits
- [ ] enrollment-change invalidation

## Tools
Frida/objection, jadx

## Proof standard
Hook flips gate and sensitive action completes, or proof it cannot because key is crypto-bound (then no finding). Capture before/after state, exact version/build or host context,
and the prerequisite (device access, low-priv account, RF lab) in plain
words. Redact secrets except a short prefix proving what they are.

## False positives / traps
Rooted-device-only bypass may be out of program threat model; read exclusions first. A scanner flag, config value, or technique (pinning bypass,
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
