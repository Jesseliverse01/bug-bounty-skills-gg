---
name: android-apk-recon-static
description: "Acquire and statically map an in-scope APK before dynamic work: split APKs, decompile, packer detection, entry points and dangerous APIs."
---

# android-apk-recon-static

Category: Android. Adapted in own words for gg from the public Zazy topic
list (see ../CURATION.md). Authorized scope / own lab only; no live-target
testing is implied by this skill.

## When to use
Package in scope; only store listing known; split APK / AAB delivery

Companions in gg: `mobile-deep-audit` / `mobile-pentest` for mobile lanes,
`mobile-mastg-checklist` for MASVS coverage. This leaf goes deep on one
surface; do not re-run the hub checklist here.

## Checklist
- [ ] Pull base+split APKs from own device and record versionCode/signing cert
- [ ] decompile with jadx+apktool, keep smali for patch points
- [ ] run apkid-style packer/obfuscator fingerprint
- [ ] map entry points: exported components, deep links, WebViews, JS bridges
- [ ] inventory dangerous APIs: Runtime.exec, DexClassLoader, Cipher, TrustManager, addJavascriptInterface
- [ ] note native libs, Flutter/RN markers, Firebase/SDK configs

## Tools
adb, jadx, apktool, apkid, aapt2, MobSF (static only)

## Proof standard
Version+cert screenshot, manifest excerpt, entry-point table tied to later findings. Capture before/after state, exact version/build or host context,
and the prerequisite (device access, low-priv account, RF lab) in plain
words. Redact secrets except a short prefix proving what they are.

## False positives / traps
Testing a stale APK version the program no longer ships; treating obfuscation absence as a finding. A scanner flag, config value, or technique (pinning bypass,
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
