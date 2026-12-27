# Zazy curation for gg 9.9 (slice C): status ADAPTED, verbatim import on hold

## Execution-risk hold (honest status)
Shallow clone of AnandJogawade/Zazy-Pentest-Plugin-for-Claude was run
2026-12-27 and the result failed an execution-risk check. Per task
rules it was NOT worked around: no cloned file was copied/moved into
staging, no script/hook from the clone was run, and curation below is
based on public documentation only (upstream README + MINDMAP category
index, fetched as web text). The 78 SKILL.md files here are own-words
adaptations keyed to upstream topic names, each with MIT attribution.
Coordinator/Jesse decision needed if verbatim MIT import of upstream
SKILL.md bodies is still wanted after explicit approval to process the
clone; adaptations can then be replaced 1:1 by name.

Upstream facts (public page, 2026-12-27): 381 skills, MIT,
Copyright (c) 2026 Anand Jogawade (Zazy), commit 07c060db (main).
Candidate pool for slice C: Android 29 + iOS 24 + Mobile-shared 3 +
Active Directory 17 + Wireless/IoT 15 + Windows privesc 7 + Linux
privesc 5 = 100. Kept 78, rejected 22 (below).

## Dupe check vs gg (read-only)
gg at ~/workspace/bug-bounty-skills-reset/skills: 452 SKILL.md.
Mobile-named only 4: agentic-bug-hunter/mobile-pentest,
auditors/.../mobile-audit, claude-bughunter/cbh-ios-redteam-pipeline,
curated/mobile-deep-audit. No AD/Kerberos/ADCS/wireless/privesc-named
skills found by name grep: those categories are a real gap. Kept
leaves therefore complement, not duplicate, the 4 mobile hubs; hub
skills from Zazy were rejected as dupes of gg hubs.

## Kept 78
Android 22: android-apk-recon-static, android-attestation-bypass,
android-backup-extraction, android-biometric-bypass,
android-content-provider-exploitation,
android-crossplatform-flutter-rn-xamarin, android-crypto-keystore,
android-deeplink-applink-abuse, android-exported-components,
android-frida-objection-instrumentation, android-insecure-storage,
android-intent-injection-redirection, android-logcat-clipboard-leakage,
android-manifest-analysis, android-native-lib-analysis,
android-network-cleartext-tls, android-nonrooted-patch-gadget,
android-pendingintent-abuse, android-root-antidebug-bypass,
android-secrets-hardcoded, android-ssl-pinning-bypass,
android-webview-attacks.
iOS 19: ios-anti-debug-bypass, ios-appgroup-keychain-sharing-ipc,
ios-biometric-localauth-bypass, ios-crossplatform-flutter-rn,
ios-crypto, ios-deeplink-account-takeover,
ios-frida-objection-instrumentation, ios-infoplist-entitlements-ats,
ios-insecure-storage, ios-ipa-acquisition-decrypt,
ios-jailbreak-detection-bypass, ios-keychain-analysis,
ios-nonjailbroken-resign-gadget, ios-pasteboard-snapshot-leakage,
ios-ssl-pinning-bypass, ios-static-without-macos,
ios-universal-links-aasa, ios-url-scheme-abuse, ios-webview-attacks.
Mobile-shared 3: mobile-auth-flows, mobile-non-http-channels, mobile-privacy.
AD 15: acl-abuse, active-directory, ad-discovery, adcs-access-and-relay,
adcs-template-abuse, auth-coercion-relay, gpo-abuse,
kerberos-delegation, kerberos-roasting, kerberos-ticket-forging,
lateral-movement, pass-the-hash, sccm-exploitation, trust-attacks,
windows-credential-harvesting.
Wireless 10: bluetooth-ble, bluetooth-classic, evil-twin, wifi,
wireless-pentest, wpa-enterprise, wpa2-psk, wpa3-sae, wps,
zigbee-thread-matter.
Privesc 9: windows-boundaries, windows-privesc, windows-service-dll-abuse,
windows-token-impersonation, windows-uac-bypass, linux-cron-service-abuse,
linux-file-path-abuse, linux-privesc, linux-sudo-suid-capabilities.

## Rejected 22 (in brief)
Hub dupe gg: android-pentest, ios-pentest (mobile-pentest/mobile-deep-audit).
Backend dupe web/API skills gg: android-backend-api-testing,
ios-network-backend-testing.
Thin/overlap: android-binary-protections, ios-binary-protections
(resilience checklist, covered root/jailbreak leaves),
android-ui-data-leakage (logcat-clipboard + pasteboard cover),
android-sdk-inventory, ios-sdk-inventory (vulnerable-components gg),
ios-dylib-injection (nonjailbroken-resign covers), iot (too broad hub),
krack-fragattacks (awareness-only), windows-discovery, linux-discovery
(thin enum, hubs cover).
Niche/crash/availability: android-apk-signing-integrity-janus,
android-task-hijacking-overlay, windows-kernel-exploits,
linux kernel privesc is outside pool count, deauth-disassoc
(availability-impacting), lorawan-sub-ghz, z-wave.
Persistence overlap/tier: ad-persistence, adcs-persistence
(kerberos-ticket-forging + acl-abuse cover persistence assessment).

## Attribution
MIT License, Copyright (c) 2026 Anand Jogawade (Zazy).
Upstream: https://github.com/AnandJogawade/Zazy-Pentest-Plugin-for-Claude
Each adapted SKILL.md carries this attribution in its footer. If
verbatim bodies are imported later, include upstream LICENSE text in
the gg repo (coordinator).
