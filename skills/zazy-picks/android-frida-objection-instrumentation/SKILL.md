---
name: android-frida-objection-instrumentation
description: "Dynamic instrumentation with Frida/objection: hook auth/crypto/storage decisions and dump runtime secrets on own device."
---

# android-frida-objection-instrumentation

Category: Android. Adapted in own words for gg from the public Zazy topic
list (see ../CURATION.md). Authorized scope / own lab only; no live-target
testing is implied by this skill.

## When to use
Runtime checks block static understanding; pinned/obfuscated app

Companions in gg: `mobile-deep-audit` / `mobile-pentest` for mobile lanes,
`mobile-mastg-checklist` for MASVS coverage. This leaf goes deep on one
surface; do not re-run the hub checklist here.

## Checklist
- [ ] Attach/spawn, enumerate classes
- [ ] hook auth booleans, token getters, Cipher/HMAC, storage I/O
- [ ] trace deep-link handling
- [ ] dump memory strings for keys
- [ ] record exact hook that changed a security decision

## Tools
Frida, objection, frida-trace

## Proof standard
Before/after: decision flipped or plaintext recovered on own install. Capture before/after state, exact version/build or host context,
and the prerequisite (device access, low-priv account, RF lab) in plain
words. Redact secrets except a short prefix proving what they are.

## False positives / traps
Instrumentation capability itself is not a vuln; tie to data/action impact. A scanner flag, config value, or technique (pinning bypass,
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
