---
name: android-root-antidebug-bypass
description: "Bypass root/emulator/debugger/Frida detection and anti-tamper to reach testable state; measure bypass cost."
---

# android-root-antidebug-bypass

Category: Android. Adapted in own words for gg from the public Zazy topic
list (see ../CURATION.md). Authorized scope / own lab only; no live-target
testing is implied by this skill.

## When to use
App refuses rooted/emulator/Frida environment

Companions in gg: `mobile-deep-audit` / `mobile-pentest` for mobile lanes,
`mobile-mastg-checklist` for MASVS coverage. This leaf goes deep on one
surface; do not re-run the hub checklist here.

## Checklist
- [ ] Inventory checks: su paths, Magisk, emulator props, ptrace, Frida ports/maps
- [ ] objection/Frida hooks, DenyList/Zygisk hiding, smali patch
- [ ] record which layer fell to which technique

## Tools
Frida/objection, Magisk (own device)

## Proof standard
App runs instrumented; bypass-cost note for resilience section. Capture before/after state, exact version/build or host context,
and the prerequisite (device access, low-priv account, RF lab) in plain
words. Redact secrets except a short prefix proving what they are.

## False positives / traps
No root detection alone is almost never paid; resilience only if program pays for it. A scanner flag, config value, or technique (pinning bypass,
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
