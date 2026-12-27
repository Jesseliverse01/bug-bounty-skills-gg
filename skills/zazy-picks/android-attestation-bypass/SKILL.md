---
name: android-attestation-bypass
description: "Assess Play Integrity / SafetyNet use: client-only verdicts, missing server validation, replayable or unbound tokens."
---

# android-attestation-bypass

Category: Android. Adapted in own words for gg from the public Zazy topic
list (see ../CURATION.md). Authorized scope / own lab only; no live-target
testing is implied by this skill.

## When to use
App claims device trust; wallet/banking; emulator blocked client-side

Companions in gg: `mobile-deep-audit` / `mobile-pentest` for mobile lanes,
`mobile-mastg-checklist` for MASVS coverage. This leaf goes deep on one
surface; do not re-run the hub checklist here.

## Checklist
- [ ] Find where verdict is consumed: client boolean vs server verification
- [ ] check token binding to request/session/nonce and expiry
- [ ] replay a captured verdict against own account
- [ ] test rooted/emulator verdict downgrade handling server-side
- [ ] check fallback when attestation unavailable

## Tools
Frida, proxy, own test accounts

## Proof standard
Server accepts replayed/unbound verdict for a sensitive action on own account. Capture before/after state, exact version/build or host context,
and the prerequisite (device access, low-priv account, RF lab) in plain
words. Redact secrets except a short prefix proving what they are.

## False positives / traps
Pinning/root-detection bypass alone is not attestation failure; prove server trust decision. A scanner flag, config value, or technique (pinning bypass,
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
