# Mobile proof lab

This original Android source fixture keeps the mobile checks local and
small. It contains vulnerable and safe Kotlin and manifest examples for an
exported deep link, plaintext token storage, cleartext traffic, and a
WebView JavaScript bridge. A Frida script is included for syntax checking
and for the hook shape used on an owned test device.

Run it with:

```bash
python3 labs/mobile-proof/run_lab.py
```

The scanner must flag four issue classes in the vulnerable fixture and none
in the safe fixture. It also checks the Frida script with Node when Node is
available. No third-party APK is bundled, and no device was tested here.

On a real app, confirm reachability from another app or a browser deep
link, then prove what data or action the exported surface exposes. A
manifest flag alone is a lead. Impact makes it a finding.

Added classes: an exported content provider with URI permission
grants, `allowBackup` left on over sensitive storage, and a
permissive TLS trust manager paired with session-token logging. The
scanner now flags seven classes in the vulnerable fixture and none
in the safe fixture, which is the negative control.

What this proves: the static patterns are present in the vulnerable
fixture and absent in the safe one. What it does not prove:
reachability or impact in a real app. No APK was built, no device or
emulator ran, and the Kotlin is a reading fixture that was not
compiled. On a real target, confirm another app can reach the
surface and show the data or action it exposes.
