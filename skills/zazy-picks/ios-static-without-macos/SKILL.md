---
name: ios-static-without-macos
description: "iOS static analysis from Linux/WSL without Mac: IPA unpack, plist parse, Mach-O inspection, entitlements."
---

# ios-static-without-macos

Category: iOS. Adapted in own words for gg from the public Zazy topic
list (see ../CURATION.md). Authorized scope / own lab only; no live-target
testing is implied by this skill.

## When to use
No macOS host (phone/WSL setup)

Companions in gg: `mobile-deep-audit` / `mobile-pentest` for mobile lanes,
`mobile-mastg-checklist` for MASVS coverage. This leaf goes deep on one
surface; do not re-run the hub checklist here.

## Checklist
- [ ] Unzip IPA
- [ ] plutil-equivalent parse
- [ ] rabin2/llvm-objdump Mach-O
- [ ] strings/class list
- [ ] entitlements extraction
- [ ] note encrypted-binary limits

## Tools
rabin2, llvm-objdump, python plistlib

## Proof standard
Static surface table produced without Mac. Capture before/after state, exact version/build or host context,
and the prerequisite (device access, low-priv account, RF lab) in plain
words. Redact secrets except a short prefix proving what they are.

## False positives / traps
FairPlay-encrypted binary limits code analysis; state it. A scanner flag, config value, or technique (pinning bypass,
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
