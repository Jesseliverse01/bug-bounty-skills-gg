---
name: android-intent-injection-redirection
description: "Intent injection/redirection: nested intents reaching non-exported components, intent:// in WebViews, FileProvider grant chains."
---

# android-intent-injection-redirection

Category: Android. Adapted in own words for gg from the public Zazy topic
list (see ../CURATION.md). Authorized scope / own lab only; no live-target
testing is implied by this skill.

## When to use
Exported component forwards/parses untrusted intent

Companions in gg: `mobile-deep-audit` / `mobile-pentest` for mobile lanes,
`mobile-mastg-checklist` for MASVS coverage. This leaf goes deep on one
surface; do not re-run the hub checklist here.

## Checklist
- [ ] Trace getParcelableExtra Intent / Intent.parseUri sinks
- [ ] supply nested intent to non-exported activity/provider
- [ ] intent:// URL in WebView
- [ ] grantUriPermission chain to private files
- [ ] PendingIntent fill-in

## Tools
PoC app, adb am

## Proof standard
PoC app reaches non-exported component or steals private file via grant chain. Capture before/after state, exact version/build or host context,
and the prerequisite (device access, low-priv account, RF lab) in plain
words. Redact secrets except a short prefix proving what they are.

## False positives / traps
Forwarding with component allowlist/signature check breaks chain; verify. A scanner flag, config value, or technique (pinning bypass,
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
