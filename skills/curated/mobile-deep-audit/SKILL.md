---
name: mobile-deep-audit
description: Deep-audit the local attack surface of an in-scope Android/iOS app — Frida hooking beyond pinning bypass, insecure local storage and keychain/keystore use, exported components and deep-link/IPC injection, biometric and local-auth bypass, and WebView JS bridges. Use when API traffic is already visible (or pinned) and the remaining bugs live on the device, or when the program pays for client-side impact like account takeover via deep link.
---

# Mobile Deep Audit (On-Device Attack Surface)

The API is half the app. The other half runs on a device the attacker fully controls: local storage, IPC entry points, biometric gates, WebView bridges, and crypto whose keys ship inside the binary. This skill is for that half — bugs that survive even when every API call is perfectly authorized.

Companions, do not duplicate them: `mobile-pentest` (runtime-first, proxy the API, test like web), `cbh-apk-redteam-pipeline` / `cbh-ios-redteam-pipeline` (acquisition/decompile), auditors `mobile-audit` (MASVS checklist). Start there for traffic; come here when the device itself is the target.

## When to use / target signals

- Program scope lists the app package/bundle ID, not only the API domains.
- App holds value locally: wallet keys/seeds, session tokens, offline
  balances, payment instruments, health/identity documents.
- Login is biometric-gated, PIN-gated, or "trusted device" based.
- Deep links / App Links / Universal Links drive navigation or actions
  (password reset, payment, invite, OAuth callback).
- App embeds WebViews for checkout, KYC, support chat, or help content.
- AndroidManifest shows exported activities/services/receivers/providers;
  iOS Info.plist shows URL schemes, associated domains, app groups.
- React Native / Flutter / Capacitor build: JS bundle or Dart snapshot
  readable, native bridge surface wide.
- Fintech, crypto wallet, banking, health, or enterprise companion app —
  client-side impact tiers are real money there.

Scope check first: binary analysis, other apps' data, and third-party SDKs are out of scope on many programs even when the API is in. Confirm what the program pays for before hooking anything.

## Hunting checklist

### Static triage (30 minutes, decides the lanes)
- [ ] Manifest/plist: exported components, `android:debuggable`,
      `allowBackup`, cleartext traffic flag, network security config,
      ATS exceptions, URL schemes, app groups, entitlements.
- [ ] String sweep: API keys, signing secrets, hardcoded IVs/keys, staging
      URLs, Firebase configs, Sentry DSNs, feature-flag defaults.
- [ ] Crypto inventory: grep for Cipher/SecretKeySpec, CommonCrypto,
      CryptoKit, SQLCipher, Realm encryption, custom XOR/"obfuscation".
- [ ] Storage inventory: SharedPreferences, DataStore, Room/SQLite,
      UserDefaults, Keychain calls, files in app sandbox, caches, logs.
- [ ] Bridge inventory: `addJavascriptInterface`, WKScriptMessageHandler
      names, React Native modules, Flutter MethodChannels.

### Frida hooking beyond pinning
- [ ] Pinning first if needed (OkHttp CertificatePinner, TrustManager,
      NSURLSession delegate, Flutter `ssl_verify` in BoringSSL), then stop:
      visible traffic means switch to API testing per `mobile-pentest`.
- [ ] Hook crypto entry points to log plaintext: Cipher.doFinal,
      CCCrypt, SecKeyEncrypt, HMAC signers — recover request-signing keys
      and payload encryption without reading obfuscated code.
- [ ] Hook auth decisions: `isAuthenticated`, token getters, root/jailbreak
      checks, integrity verdicts (Play Integrity / App Attest result use).
- [ ] Hook storage reads/writes to see what is persisted, when, and whether
      logout actually deletes it.
- [ ] Trace deep-link handling: intent/URL entry, parameter parsing, the
      navigation or action it triggers, any allowlist check.
- [ ] Native libs: enumerate exports, hook JNI bridges and signature
      verification functions; check for keys assembled in native code.
- [ ] Anti-tamper reality check: root detection, Frida detection, emulator
      checks — note bypass difficulty, but "no root detection" alone is
      almost never a paid finding.

### Local storage and keychain/keystore
- [ ] Tokens/seeds in plaintext: SharedPreferences XML, UserDefaults plist,
      unencrypted SQLite, Realm without key, files with world-readable mode.
- [ ] Keychain accessibility class: `kSecAttrAccessibleAlways` or
      non-ThisDeviceOnly items leak into backups; check access group sharing
      with weaker sibling apps/extensions.
- [ ] Android Keystore misuse: key generated but data encrypted with a
      hardcoded key anyway; key not bound to user authentication when the
      UX implies biometric protection (`setUserAuthenticationRequired`).
- [ ] Backup exposure: `allowBackup=true` + sensitive data in backup scope;
      iCloud/iTunes backup inclusion of tokens or keys.
- [ ] Logout residue: tokens, cached PII, WebView cookies surviving logout
      or account switch — second user on same device inherits session.
- [ ] Logs and crash reports: tokens/PII in logcat, os_log, analytics events,
      clipboard (copied seeds, OTPs readable by other apps pre-Android 10
      style exposure, pasteboard without expiry on iOS).
- [ ] Screenshot/recents leakage: sensitive screens without FLAG_SECURE /
      privacy screen, balances and seeds in the app switcher snapshot.

### Deep links, IPC, exported components
- [ ] Every exported activity/service/receiver: can another app (or adb)
      invoke it with attacker extras? Trace extras into WebView URLs, file
      paths, API calls, or privileged actions.
- [ ] Content providers: exported provider with path traversal
      (`../` in URI), SQL injection in selection args, grantUriPermission
      leakage of private files.
- [ ] Deep-link parameter injection: `app://open?url=`, `redirect=`,
      `next=`, token parameters — open redirect into WebView, auth token
      fixation via crafted reset/invite links.
- [ ] URL scheme hijack (iOS custom scheme, unverified Android intent):
      another app registers the same scheme and intercepts OAuth codes or
      magic-link tokens. Verified App Links / Universal Links are the fix;
      check `assetlinks.json` / AASA actually matches the app.
- [ ] Intent redirection: exported component takes a nested intent extra and
      starts it with the app's identity — reach non-exported components,
      grant URI permissions, or call privileged services.
- [ ] Broadcast receivers trusting sender: spoofable broadcasts that trigger
      sync, payment, or state changes without signature-level permission.
- [ ] PendingIntent mutability and fill-in intent abuse in notifications
      and widgets.

### Biometric and local-auth bypass
- [ ] Crypto-bound or just UI-bound? Real design: biometric unlocks a
      Keystore/Keychain key that decrypts the token. Weak design: boolean
      flag `biometricPassed` checked in app code — Frida-hookable, and on a
      rooted/jailbroken device or via exported component, reachable without
      the user's finger.
- [ ] Fallback downgrade: biometric fails → app PIN → device PIN → password;
      check rate limiting and whether fallback is weaker than the primary.
- [ ] Enrollment change: new fingerprint enrolled after setup — does the
      key invalidate (`setInvalidatedByBiometricEnrollment`, LAContext
      domain state check) or silently accept the new finger?
- [ ] Session lifetime after unlock: token usable forever, no re-auth for
      sensitive actions (transfer, seed reveal, payee add) — step-up auth
      missing where the threat model needs it.
- [ ] iOS LAContext reuse: `touchIDAuthenticationAllowableReuseDuration`
      set long, context reused across sensitive operations.

### WebView bridges
- [ ] JS interface exposed to which origins? Bridge injected into every
      page the WebView loads, including attacker-controlled URLs via deep
      link or redirect = native code execution in app context.
- [ ] Bridge method inventory: file access, token getters, payment calls,
      navigation, clipboard — each is a native API for web content.
- [ ] `setAllowFileAccess` / universal access from file URLs, WebView
      debugging enabled in release builds (`setWebContentsDebuggingEnabled`).
- [ ] WKWebView message handlers without origin checks; `evaluateJavaScript`
      with unsanitized native-to-web data (XSS into the bridge context).
- [ ] Mixed content and cleartext inside WebView, custom scheme handlers
      that leak headers/tokens to loaded pages.

## Critical/High bug patterns

1. **Seed/private key in plaintext storage or backup.** Extractable via
   backup, exported provider, or sibling-app access group. Critical for
   wallet apps; prove extraction on your own install.
2. **Deep link → authenticated action.** Crafted link (sent via SMS/web)
   triggers transfer, payee add, password change, or token binding without
   confirmation. Account/fund impact from one tap.
3. **Exported component → session theft.** Another app reads tokens via
   exported provider/activity result, or injects intents that act with the
   victim app's identity.
4. **WebView bridge on attacker origin.** Deep link loads attacker page in
   the app WebView, bridge hands over tokens or native actions. Full
   account takeover chain.
5. **Biometric gate is a boolean.** Hook or component invocation flips it;
   stolen unlocked-or-rooted device yields full account despite "biometric
   protection" marketing. Tier depends on program's device-access stance.
6. **OAuth/magic-link interception.** Unverified scheme hijack captures
   auth codes; attacker app completes login as victim.
7. **Hardcoded signing key.** Request signer key in binary/JS bundle lets
   anyone forge "trusted client" requests, bypassing app-attestation
   assumptions server-side.
8. **Logout that does not log out.** Token survives logout/account switch;
   next user of the device (or buyer of a resold phone) inherits session.
9. **Path traversal in provider/file handling.** `content://` URI or deep
   link file parameter reads arbitrary sandbox files, including token DB.
10. **Step-up auth missing on money actions.** Unlocked session + no
    re-auth for seed reveal / withdrawal address change; brief device
    access becomes permanent fund loss.

## Proving it (PoC/lab steps)

Own device/emulator, own accounts, in-scope build only.

1. Static proof first: manifest/plist excerpt, decompiled snippet, storage
   file listing — screenshot with the sensitive value redacted except a
   prefix proving what it is.
2. Storage extraction: pull the app sandbox from your test device
   (run-as / backup / Frida dump), show token/key recovered and usable
   against your own account's API session.
3. IPC proof: minimal PoC app or adb command invoking the exported
   component / provider / deep link; record the resulting action on your
   own account. A PoC app beats an adb-only claim — it proves any installed
   app can do it.
4. Deep-link proof: host the link on a page you control, tap it on the test
   device, capture the authenticated action completing without confirmation.
5. Biometric proof: Frida hook flipping the auth result on your device,
   then the sensitive action succeeding; also show whether the underlying
   key is crypto-bound (if it is, the hook alone should fail — report only
   what actually worked).
6. Bridge proof: attacker-origin page in the WebView calling the JS
   interface and exfiltrating to your server log; show origin was not the
   app's own domain.
7. Quantify: what the extracted token/key can do, session lifetime, whether
   server-side revocation exists, victim prerequisites (malicious app
   installed, link tapped, device access) stated plainly.

## Dupe & false-positive traps

- "No root/jailbreak detection", "no obfuscation", "debuggable flag in a
  debug build": informational on nearly every program. Do not submit alone.
- Pinning bypass itself is not a vulnerability; it is a testing technique.
  The bug is what the traffic or storage reveals.
- Hardcoded *public* keys (Firebase API key, analytics write key, map key
  with restrictions) are not secrets. Prove abuse (quota burn, data access)
  or drop it.
- Biometric boolean on a program that excludes physical/rooted-device
  attacks: read the exclusion before spending hours. Same for backup
  extraction requiring an unlocked device.
- Deep link that only navigates to a public screen: no impact without an
  authenticated action or token handling behind it.
- Exported component that validates caller signature or requires a
  signature-level permission: check `android:permission` before claiming.
- Third-party SDK storage/bridge issues belong to the SDK vendor's program,
  not this target, unless the target's integration widens the exposure.
- Old app version bugs: confirm the current store build still has it;
  programs pay on the current release.

## Runtime lane: lightweight first, heavy only when forced

Pick the runtime from what the test needs, not from habit. On a
6 GB RAM / 50 GB disk VPS a stock AVD works, it just takes roughly
half the box for one APK, so triage belongs in the lightweight lane
and the heavy lanes get reserved for what only they can do.
Decision logic and lab: `labs/mobile-proof/tinydroid_lab.py`.

- Lightweight compatibility runtime (tinydroid pointer,
  https://github.com/zhinea/tinydroid, AGPL-3.0, referenced only,
  never vendored): Android 11 apps in one process, tens of MB of
  RAM, no virtualization, ADB for install, logcat, run-as, and
  port forward/reverse. Use it for install-and-launch triage,
  logcat secret sweeps, deep-link and exported-component poking,
  and storage pulls from debuggable builds. One instance per box,
  which is fine for hunting.
- Its hard limits decide the escalation: no root, no Google Play
  services, Android 11 ceiling, no camera/Bluetooth/32-bit.
  Production APKs are not debuggable, so run-as and a Frida server
  stop there; the routes are a gadget repack of a build you own,
  an AVD, or a real device.
- AVD when the app needs a newer Android, root plus Frida server
  on a production build, or snapshot/repro control. Budget the
  RAM honestly and run it headless on a VPS.
- Real device when Play Integrity or App Attest verdicts gate the
  flow, hardware features matter, or the finding needs proof on
  hardware a triager will accept. Emulator-only proof of an
  integrity bypass is weak evidence; say which lane produced it.
- Record the lane in the finding notes. A bug that only reproduces
  in the lightweight lane because Play services are absent is a
  lab artifact until it reproduces where users actually run.

## Tools

- Static: jadx, apktool, MobSF, class-dump/Hopper/Ghidra (iOS + native libs), `aapt2 dump xmltree`, `plutil`, codesign entitlements dump.
- Lightweight runtime: tinydroid (pointer only, AGPL-3.0) for ADB triage on small boxes; decision tree in `labs/mobile-proof/tinydroid_lab.py`.
- Runtime: Frida + objection, frida-trace, custom crypto/auth/storage hooks; SSL Kill Switch / objection pinning modules as needed.
- IPC/deep-link: adb (`am start`, `content query`), Drozer-style component enumeration, minimal PoC app, `assetlinks.json`/AASA compare.
- Storage: run-as/adb backup extraction on test device, sqlite3, keychain-dumper (jailbroken test device), Frida keychain/keystore hooks.
- WebView: chrome://inspect for debuggable WebViews, bridge enumeration via Frida, attacker-origin test page on your own server.
