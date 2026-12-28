---
name: wpa-enterprise
description: "WPA-Enterprise 802.1X/EAP: rogue RADIUS credential capture risk, EAP method + cert validation on clients."
---

# wpa-enterprise

Category: Wireless. Adapted in own words for gg from the public Zazy topic
list (see ../CURATION.md). Authorized scope / own lab only; no live-target
testing is implied by this skill.

## When to use
Enterprise SSID in scope

Companions in gg: `mobile-deep-audit` / `mobile-pentest` for mobile lanes,
`mobile-mastg-checklist` for MASVS coverage. This leaf goes deep on one
surface; do not re-run the hub checklist here.

## Checklist
- [ ] Identify EAP methods
- [ ] client cert-validation behaviour (own client)
- [ ] rogue AP/RADIUS in lab
- [ ] MSCHAPv2 challenge capture risk
- [ ] remediation EAP-TLS + server cert pinning

## Tools
hostapd-wpe/eaphammer lab, own client

## Proof standard
Own client submits credentials to rogue RADIUS in lab. Capture before/after state, exact version/build or host context,
and the prerequisite (device access, low-priv account, RF lab) in plain
words. Redact secrets except a short prefix proving what they are.

## False positives / traps
Proper server-cert validation on clients breaks capture. A scanner flag, config value, or technique (pinning bypass,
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
