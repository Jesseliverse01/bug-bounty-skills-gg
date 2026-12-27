---
name: mobile-auth-flows
description: "Mobile auth: device/SIM binding, PIN brute force/storage, SMS OTP interception/auto-read, trusted-device registration."
---

# mobile-auth-flows

Category: Mobile-shared. Adapted in own words for gg from the public Zazy topic
list (see ../CURATION.md). Authorized scope / own lab only; no live-target
testing is implied by this skill.

## When to use
PIN/OTP/device-binding login

Companions in gg: `mobile-deep-audit` / `mobile-pentest` for mobile lanes,
`mobile-mastg-checklist` for MASVS coverage. This leaf goes deep on one
surface; do not re-run the hub checklist here.

## Checklist
- [ ] PIN attempt limits + storage (hashed? keystore-bound?)
- [ ] OTP length/expiry/reuse, auto-read scope
- [ ] device binding transfer to new device
- [ ] trusted-device revocation
- [ ] step-up for money actions

## Tools
Proxy, own accounts/devices

## Proof standard
OTP/PIN brute or binding transfer succeeds on own accounts within program limits. Capture before/after state, exact version/build or host context,
and the prerequisite (device access, low-priv account, RF lab) in plain
words. Redact secrets except a short prefix proving what they are.

## False positives / traps
Rate-limit testing must respect program rules; stop at proof. A scanner flag, config value, or technique (pinning bypass,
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
