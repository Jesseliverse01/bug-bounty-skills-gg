---
name: android-deeplink-applink-abuse
description: "Exploit deep links/App Links: unvalidated params, OAuth callback hijack, WebView open redirect, assetlinks gaps."
---

# android-deeplink-applink-abuse

Category: Android. Adapted in own words for gg from the public Zazy topic
list (see ../CURATION.md). Authorized scope / own lab only; no live-target
testing is implied by this skill.

## When to use
BROWSABLE intent-filters, custom schemes, app links

Companions in gg: `mobile-deep-audit` / `mobile-pentest` for mobile lanes,
`mobile-mastg-checklist` for MASVS coverage. This leaf goes deep on one
surface; do not re-run the hub checklist here.

## Checklist
- [ ] List schemes/hosts/paths
- [ ] verify assetlinks.json matches package+cert
- [ ] fuzz url/redirect/next/token params into WebView/actions
- [ ] register same custom scheme in PoC app to intercept OAuth/magic link
- [ ] check autoVerify and unverified fallback

## Tools
adb am, PoC app, assetlinks fetch

## Proof standard
Crafted link triggers authenticated action or captures auth code on own account. Capture before/after state, exact version/build or host context,
and the prerequisite (device access, low-priv account, RF lab) in plain
words. Redact secrets except a short prefix proving what they are.

## False positives / traps
Deep link to public screen only = no impact; need action/token behind it. A scanner flag, config value, or technique (pinning bypass,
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
