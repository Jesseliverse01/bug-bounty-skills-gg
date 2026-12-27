# Lab pointer: OVAA (Oversecured Vulnerable Android App)

Pointer and subset only. No APK and no source copied into gg. OVAA is an
intentionally vulnerable Android app aggregating known platform
vulnerability classes; use it as a known-answer lab for the gg mobile
skills before touching an in-scope target.

- Upstream: https://github.com/oversecured/ovaa
- Licence: BSD-2-Clause, Copyright (c) Oversecured Inc (see upstream
  LICENSE; keep copyright + licence notice if redistributing upstream
  code. This pointer file redistributes none).
- Get it: build/install from upstream releases/source on your own
  emulator/test device only. Do not install on a daily-driver phone
  with real accounts; the app is deliberately exploitable by other apps.
- Current upstream list: 48 numbered vulnerabilities (README, checked
  2026-12-27 via public page). Classes below paraphrase that list.

## Practice map (vuln class -> gg skill)
| OVAA class (upstream items) | Practice with |
|---|---|
| Deeplinks, intents, component launches (1-8): login_url poisoning, grantUriPermissions, intent redirection, fragment/component launch, deeplink redirect caller-check bypass | zazy-picks/android-deeplink-applink-abuse, android-intent-injection-redirection, android-exported-components, android-pendingintent-abuse |
| WebView (9-15): host-validation bypass, arbitrary URL + file access, insecure HelpCenter settings, JS interface exposing password/files, XSS/HTML injection, cookie/geolocation grants | zazy-picks/android-webview-attacks; mobile-deep-audit WebView bridges |
| File theft/overwrite (16-21): picker-result hijack, provider path traversal, copy/overwrite/delete attacker paths, world-readable/writable, exported provider credentials | zazy-picks/android-content-provider-exploitation, android-insecure-storage |
| User media (22-23): MediaStore image theft/exfil channels | zazy-picks/android-exported-components, mobile-privacy |
| Data leakage (24-29): insecure broadcast/activity with credentials, log service, share exfil, Bluetooth/NFC, AIDL password service | zazy-picks/android-logcat-clipboard-leakage, android-exported-components |
| Deserialization (30-34): file deletion, memory corruption objects, readObject upload, receiver deserialization | mobile-deep-audit static triage; android-manifest-analysis |
| Code execution (35-39): third-party code launch, DEX via writable provider, DEX/native loading, reflection, command injection | zazy-picks/android-native-lib-analysis, android-content-provider-exploitation |
| Cryptography (40): hardcoded AES key | zazy-picks/android-crypto-keystore, android-secrets-hardcoded |
| Network (41-42): trust-all TrustManager/hostname verifier, weak host checks, attacker cache path | zazy-picks/android-network-cleartext-tls |
| Storage/databases (43-44): SQL injection, session fixation via stored credentials, prefs theft | zazy-picks/android-insecure-storage, android-content-provider-exploitation |
| Device control (45-46): settings/wallpaper/APK install/calls/mic, local web server file serving | zazy-picks/android-exported-components |
| Config/secrets (47-48): hardcoded dev credentials, manifest debuggable/allowBackup/cleartext, weak custom permissions, secret-code receiver | zazy-picks/android-manifest-analysis, android-secrets-hardcoded, android-backup-extraction |

## Lab rules
Own emulator/device, own PoC app, no real credentials. Record for each
class: entry point, caller prerequisite (any app / link tap / adb),
data or action obtained, and the fix (exported=false, signature
permission, origin/host allowlist, Keystore-bound storage, TLS
validation). Compare against `mobile-mastg-checklist` categories
PLATFORM/STORAGE/NETWORK/CODE when writing practice notes.

## Wiring note
Coordinator: link this lab from `mobile-deep-audit` companions and
`mobile-mastg-checklist` (already referenced there in staging).
Suggested gg path at integration: `labs/ovaa/README.md` (this file).
