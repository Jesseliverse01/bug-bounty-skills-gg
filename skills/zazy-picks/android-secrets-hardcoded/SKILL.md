---
name: android-secrets-hardcoded
description: "Hunt hardcoded secrets/cloud misconfig in APK: API keys, signing keys, Firebase/S3/GCS exposure."
---

# android-secrets-hardcoded

Category: Android. Adapted in own words for gg from the public Zazy topic
list (see ../CURATION.md). Authorized scope / own lab only; no live-target
testing is implied by this skill.

## When to use
Strings/resources contain keys or bucket URLs

Companions in gg: `mobile-deep-audit` / `mobile-pentest` for mobile lanes,
`mobile-mastg-checklist` for MASVS coverage. This leaf goes deep on one
surface; do not re-run the hub checklist here.

## Checklist
- [ ] String sweep resources/dex/native/JS bundle
- [ ] classify public vs secret keys
- [ ] test Firebase rules / bucket listing only within scope and own data
- [ ] request-signing key recovery
- [ ] staging endpoints

## Tools
strings, grep, trufflehog-style regex

## Proof standard
Secret proven abusable (forge signed request, read own-scope bucket object). Capture before/after state, exact version/build or host context,
and the prerequisite (device access, low-priv account, RF lab) in plain
words. Redact secrets except a short prefix proving what they are.

## False positives / traps
Firebase API key/analytics key alone is not a secret. A scanner flag, config value, or technique (pinning bypass,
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
