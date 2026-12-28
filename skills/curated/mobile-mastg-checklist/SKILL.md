---
name: mobile-mastg-checklist
description: "MASVS/MASTG-structured mobile checklist for Android/iOS: storage, crypto, auth, network, platform, code, resilience and privacy coverage tracking, wired to mobile-deep-audit for on-device depth. Use to prove coverage and map findings to MASVS categories before reporting."
---

# Mobile MASTG Checklist (MASVS coverage)

Own-words adaptation of the OWASP Mobile Application Security structure:
MASVS states what must be true, MASTG describes how to test it. This
skill is the coverage ledger; depth lives in gg companions:
`mobile-deep-audit` (on-device attack surface, Frida beyond pinning,
storage/keychain, deep links/IPC, biometric, WebView bridges),
`mobile-pentest` (runtime-first API testing), `cbh-apk-redteam-pipeline`
/ `cbh-ios-redteam-pipeline` (acquisition/decompile), auditors
`mobile-audit`, and the `zazy-picks/android-*` / `ios-*` leaves for
single-surface depth. Lab practice: `labs/ovaa/` (OVAA pointer)
and `labs/mobile-proof/` (static fixture plus the lightweight
Android runtime decision lab). Runtime lane choice, lightweight
triage versus AVD versus device, lives in `mobile-deep-audit`;
record which lane each checklist item was tested in, because
Play Integrity, root, and debuggable limits differ per lane.

## Wiring to mobile-deep-audit (coordinator note)
Suggested one-line addition to `curated/mobile-deep-audit` companions
paragraph at integration time (not edited here, staging only):
"Coverage ledger: `mobile-mastg-checklist` (MASVS categories); lab:
`labs/ovaa` for Android component/WebView/storage practice."
Routing rule: start `mobile-pentest` for traffic, `mobile-deep-audit`
when bugs live on device, this checklist throughout to mark each
MASVS category tested / not-applicable / out-of-scope with evidence.

## Profiles (pick before testing)
- MAS-L1 essential: every app. MAS-L2 advanced: sensitive data
  (banking, wallet, health, identity). MAS-R resilience: only when
  device owner is in threat model. MAS-P privacy baseline: any app
  touching user data. Record chosen profile + program exclusions
  (rooted/jailbroken device, physical access, third-party SDKs).

## Checklist by MASVS category

### STORAGE — data at rest and incidental leakage
- [ ] Tokens/seeds/PII not in plaintext prefs/UserDefaults/SQLite/files/cache
- [ ] Keychain/Keystore use with correct accessibility/auth binding
- [ ] Backup (adb/iCloud) excludes or encrypts sensitive data
- [ ] Logs, clipboard, notifications, recents snapshot do not leak secrets
- [ ] Logout/account-switch deletes tokens and cached PII
Evidence: sandbox listing + recovered value prefix + replay on own account.

### CRYPTO — algorithms, modes, keys, randomness
- [ ] No hardcoded keys/IVs, ECB, DES/RC4, MD5/SHA1 for security
- [ ] AEAD with unique nonce; secure RNG for tokens/IVs
- [ ] Keys generated/held in Keystore/Keychain, hardware-backed where claimed
Evidence: hook output (Cipher.doFinal/CCCrypt) or code excerpt + impact.

### AUTH — server-enforced authN/authZ, local auth binding
- [ ] Server enforces authZ on every API object/function (not client flags)
- [ ] Session expiry, refresh rotation, logout revocation server-side
- [ ] Biometric/PIN is crypto-bound, fallback not weaker, step-up on money actions
- [ ] Deep-link/OAuth/magic-link flows use PKCE, state, verified links
Evidence: replayed/downgraded session request on own accounts.

### NETWORK — transport security and endpoint identity
- [ ] TLS everywhere, no cleartext sensitive traffic, ATS/NSC exceptions justified
- [ ] Invalid/self-signed/wrong-host certs rejected
- [ ] Pinning where risk warrants, failure behaviour tested
Evidence: proxy capture + bad-cert test result.

### PLATFORM — IPC, WebView, UI surfaces
- [ ] Exported components/providers validate caller; deep links validate params
- [ ] WebView bridges origin-checked; file/universal access off
- [ ] Permissions minimal, runtime denial handled; FLAG_SECURE/privacy screen
Evidence: PoC app / crafted link / attacker-origin bridge call.

### CODE — platform version, dependencies, input handling
- [ ] Release build not debuggable; min/target SDK current
- [ ] Third-party SDK inventory, versions vs known CVEs, data collection
- [ ] Input validation on IPC/deep-link/file inputs; no test endpoints/secrets
Evidence: manifest/plist excerpt + SDK table.

### RESILIENCE — tamper/RE resistance (only if in threat model)
- [ ] Root/jailbreak, debugger, Frida, emulator checks measured by bypass cost
- [ ] Integrity/attestation verdict validated server-side, bound and expiring
- [ ] Obfuscation/native hardening noted as cost, not as finding alone
Evidence: bypass technique + layer that fell; never submit alone unless program pays.

### PRIVACY — minimisation, transparency, control
- [ ] Data collected matches policy + consent; SDK egress inventoried
- [ ] Ad IDs / tracking opt-out honoured in actual traffic
- [ ] Permissions and background collection justified by feature
Evidence: egress log to third parties vs policy text.

## Reporting map
Each finding: MASVS category, profile level, prerequisite (malicious
app, link tap, device access), proof on own account/device, server-side
impact, fix + regression test. Mark every category above as
tested / N/A / out-of-scope in the report appendix so coverage gaps
are explicit, not silent.

## Traps
Pinning/root-detection bypass is technique, not vuln. Public Firebase/
analytics keys are not secrets. Debug-build flags, exported launcher,
public-screen deep links: informational. Old store version bugs:
confirm current build first.

---
Attribution: adapted in own words from OWASP Mobile Application Security
(MASVS/MASTG), OWASP Foundation, licensed CC-BY-SA 4.0
(https://mas.owasp.org/). Share-alike note: this adapted checklist is
shared under CC-BY-SA 4.0; redistributions/adaptations of this file
must keep attribution and the same licence. Category names/structure
follow MASVS; wording and gg wiring are original to this file.
