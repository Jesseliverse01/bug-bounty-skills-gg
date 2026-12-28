---
name: android-backup-extraction
description: "Extract own app data via adb backup when allowBackup permits, and audit what the backup exposes."
---

# android-backup-extraction

Category: Android. Adapted in own words for gg from the public Zazy topic
list (see ../CURATION.md). Authorized scope / own lab only; no live-target
testing is implied by this skill.

## When to use
allowBackup true/absent on old targetSdk; sensitive local data

Companions in gg: `mobile-deep-audit` / `mobile-pentest` for mobile lanes,
`mobile-mastg-checklist` for MASVS coverage. This leaf goes deep on one
surface; do not re-run the hub checklist here.

## Checklist
- [ ] Check manifest allowBackup + backup rules (dataExtractionRules/fullBackupContent)
- [ ] adb backup own install, unpack .ab, list shared_prefs/db/files
- [ ] look for tokens, seeds, PII, keys
- [ ] test restore onto second device/profile

## Tools
adb, android-backup-extractor, sqlite3

## Proof standard
Recovered token/key from backup usable against own account. Capture before/after state, exact version/build or host context,
and the prerequisite (device access, low-priv account, RF lab) in plain
words. Redact secrets except a short prefix proving what they are.

## False positives / traps
Modern Android blocks backup for many apps; empty backup = no finding; unlocked-device prerequisite must be stated. A scanner flag, config value, or technique (pinning bypass,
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
