---
name: android-webview-attacks
description: "Android WebView attacks: JS bridge on attacker origin, file/universal access, remote debugging, deep-link URL loading."
---

# android-webview-attacks

Category: Android. Adapted in own words for gg from the public Zazy topic
list (see ../CURATION.md). Authorized scope / own lab only; no live-target
testing is implied by this skill.

## When to use
WebView checkout/KYC/help; addJavascriptInterface

Companions in gg: `mobile-deep-audit` / `mobile-pentest` for mobile lanes,
`mobile-mastg-checklist` for MASVS coverage. This leaf goes deep on one
surface; do not re-run the hub checklist here.

## Checklist
- [ ] Inventory bridges+methods
- [ ] which origins load (deep link/redirect)
- [ ] setAllowFileAccess/universal access
- [ ] WebContentsDebugging in release
- [ ] attacker page calls bridge, exfiltrates to own server

## Tools
PoC page, chrome://inspect, Frida bridge enum

## Proof standard
Attacker-origin page invokes native bridge / reads file in app context. Capture before/after state, exact version/build or host context,
and the prerequisite (device access, low-priv account, RF lab) in plain
words. Redact secrets except a short prefix proving what they are.

## False positives / traps
Bridge only on first-party HTTPS with origin check may be safe; prove origin control. A scanner flag, config value, or technique (pinning bypass,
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
