---
name: android-crossplatform-flutter-rn-xamarin
description: "Test Flutter/React Native/Xamarin Android builds: JS bundle/Dart snapshot secrets, native bridges, proxy/CA behaviour."
---

# android-crossplatform-flutter-rn-xamarin

Category: Android. Adapted in own words for gg from the public Zazy topic
list (see ../CURATION.md). Authorized scope / own lab only; no live-target
testing is implied by this skill.

## When to use
libflutter.so, index.android.bundle, Xamarin assemblies

Companions in gg: `mobile-deep-audit` / `mobile-pentest` for mobile lanes,
`mobile-mastg-checklist` for MASVS coverage. This leaf goes deep on one
surface; do not re-run the hub checklist here.

## Checklist
- [ ] Identify framework+version
- [ ] extract RN JS bundle, beautify, grep secrets/endpoints/logic
- [ ] Flutter: snapshot strings, BoringSSL ssl_verify hook point
- [ ] Xamarin: decompile assemblies
- [ ] inventory MethodChannel/native modules exposed to JS

## Tools
jadx, strings, Frida, bundle beautifier

## Proof standard
Secret or privileged bridge call recovered from bundle/snapshot and abused on own account. Capture before/after state, exact version/build or host context,
and the prerequisite (device access, low-priv account, RF lab) in plain
words. Redact secrets except a short prefix proving what they are.

## False positives / traps
Public Firebase/analytics keys are not secrets; prove abuse or drop. A scanner flag, config value, or technique (pinning bypass,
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
