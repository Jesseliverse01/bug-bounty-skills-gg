---
name: mobile-non-http-channels
description: "Non-HTTPS channels: raw TCP/UDP, MQTT/WebSocket, SMS/USSD, NFC/BLE, push payloads, deep-link transports."
---

# mobile-non-http-channels

Category: Mobile-shared. Adapted in own words for gg from the public Zazy topic
list (see ../CURATION.md). Authorized scope / own lab only; no live-target
testing is implied by this skill.

## When to use
App uses sockets/MQTT/NFC/BLE/push actions

Companions in gg: `mobile-deep-audit` / `mobile-pentest` for mobile lanes,
`mobile-mastg-checklist` for MASVS coverage. This leaf goes deep on one
surface; do not re-run the hub checklist here.

## Checklist
- [ ] Inventory channels from static+traffic
- [ ] TLS/auth on socket/MQTT
- [ ] push payload sensitive data/action trust
- [ ] NFC/BLE pairing+auth
- [ ] SMS command authentication

## Tools
Wireshark, Frida socket hooks, BLE tools

## Proof standard
Unauthenticated channel action/data proven on own device/account. Capture before/after state, exact version/build or host context,
and the prerequisite (device access, low-priv account, RF lab) in plain
words. Redact secrets except a short prefix proving what they are.

## False positives / traps
Channel presence alone is not a bug; auth/encryption gap is. A scanner flag, config value, or technique (pinning bypass,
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
