# OVAA vulnerability classes (paraphrased index, 48 upstream items)

Source: upstream README list at https://github.com/oversecured/ovaa
(BSD-2-Clause, Oversecured Inc), checked 2026-12-27. One-line class
names only, rewritten; detail/PoC stays upstream/blog. Numbers match
upstream numbering for cross-reference in practice notes.

## Deeplinks, intents, component launches (1-8)
1 login_url deeplink poisoning -> credential leak; 2 grantUriPermissions
deeplink -> non-exported provider access; 3 redirect_intent -> arbitrary
activity/provider; 4 forward_intent/parseUri intent redirection;
5 attacker-configured component launch; 6 attacker-named Fragment start;
7 grantUriPermission + mutable PendingIntent; 8 deeplink redirect with
startsWith caller-check bypass.

## WebView (9-15)
9 host-validation bypass; 10 arbitrary URL + file-access-from-file-URLs
file theft; 11 insecure settings bundle (file/universal/content access,
geolocation, mixed content, debugging, cookies); 12 JS interface exposing
files/media/password; 13 XSS/HTML injection sinks; 14 file theft via
intercept/file-chooser; 15 attacker cookies + geolocation grants.

## File theft/overwrite (16-21)
16 picker-result hijack to exported provider; 17 provider path traversal
read/write; 18 copy/overwrite/corrupt/delete attacker path; 19 world-
readable/writable files + executables; 20 activity-result file theft;
21 exported provider credentials + unvalidated path + delete selection.

## User media (22-23)
22 MediaStore theft + multi-channel exfil; 23 attacker-chosen image read
to attacker destination/server.

## Data leakage (24-29)
24 credential broadcast; 25 activity launch with token in URL; 26 log
service + credential logging; 27 share-flow multi-channel exfil;
28 Bluetooth/NFC exfil + notification control; 29 AIDL password/file service.

## Deserialization (30-34)
30 deserialization file deletion; 31-32 memory-corruption objects;
33 readObject file read/upload; 34 extras deserialization + unprotected receiver.

## Code execution (35-39)
35 third-party code launch; 36 DEX via writable exported provider;
37 DEX/native/class loading from attacker paths; 38 reflection call/field
write; 39 OS command injection + system properties.

## Crypto / Network / Storage (40-44)
40 hardcoded AES key; 41 trust-all TLS + weak ciphers/protocols;
42 bypassable host checks + attacker cache path; 43 SQL injection;
44 session fixation + stored-credential theft.

## Device / Config (45-48)
45 device control (settings, wallpaper, APK install, calls, audio, mic);
46 local web server file serving; 47 hardcoded dev credentials;
48 manifest bundle (debuggable, allowBackup, cleartext, weak permissions,
exported components, secret-code receiver, unused permissions).
