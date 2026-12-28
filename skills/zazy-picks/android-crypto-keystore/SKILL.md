---
name: android-crypto-keystore
description: "Audit Android crypto and Keystore use: weak algorithms, hardcoded keys/IVs, insecure Random, missing auth-binding."
---

# android-crypto-keystore

Category: Android. Adapted in own words for gg from the public Zazy topic
list (see ../CURATION.md). Authorized scope / own lab only; no live-target
testing is implied by this skill.

## When to use
Local encryption of tokens/seeds; Cipher/SecretKeySpec in code

Companions in gg: `mobile-deep-audit` / `mobile-pentest` for mobile lanes,
`mobile-mastg-checklist` for MASVS coverage. This leaf goes deep on one
surface; do not re-run the hub checklist here.

## Checklist
- [ ] Grep Cipher modes (ECB), DES/RC4/MD5/SHA1, static IV/key, java.util.Random for security
- [ ] check Keystore key generation: hardware-backed, auth-required, invalidation
- [ ] hook Cipher.doFinal to recover plaintext/key material
- [ ] verify AEAD (GCM) nonce uniqueness

## Tools
jadx grep, Frida crypto hooks

## Proof standard
Plaintext/key recovered, or ECB/static-IV pattern shown on sensitive data. Capture before/after state, exact version/build or host context,
and the prerequisite (device access, low-priv account, RF lab) in plain
words. Redact secrets except a short prefix proving what they are.

## False positives / traps
Hashing for non-security checksums is fine; context decides severity. A scanner flag, config value, or technique (pinning bypass,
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
