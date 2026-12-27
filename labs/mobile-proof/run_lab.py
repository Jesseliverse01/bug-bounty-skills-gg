#!/usr/bin/env python3
"""Static checks for the original mobile fixture.

Original four classes plus three added ones: exported content
provider with URI grants, backup allowed over sensitive storage,
and a permissive TLS trust manager with token logging. The safe
fixture is the negative control and must stay clean.
"""
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
RULES = {
    "exported_deep_link": lambda m, k: 'android:exported="true"' in m and "BROWSABLE" in m,
    "cleartext": lambda m, k: 'usesCleartextTraffic="true"' in m,
    "plaintext_token": lambda m, k: 'putString("token"' in k,
    "webview_bridge": lambda m, k: "addJavascriptInterface" in k and "javaScriptEnabled = true" in k,
    "exported_provider": lambda m, k: "<provider" in m and 'android:exported="true"' in m and 'grantUriPermissions="true"' in m,
    "backup_allowed": lambda m, k: 'allowBackup="true"' in m,
    "permissive_tls_and_token_log": lambda m, k: "checkServerTrusted" in k and 'Log.d("lab", "token="' in k,
}

def scan(manifest_name, kotlin_name):
    manifest = (HERE / manifest_name).read_text()
    kotlin = (HERE / kotlin_name).read_text()
    return sorted(name for name, rule in RULES.items() if rule(manifest, kotlin))

def main():
    vuln = scan("AndroidManifest.vulnerable.xml", "Vulnerable.kt")
    safe = scan("AndroidManifest.safe.xml", "Safe.kt")
    print(f"vulnerable findings: {vuln}")
    print(f"safe findings: {safe}")
    assert len(vuln) == 7, vuln
    assert safe == [], safe
    node = shutil.which("node")
    if node:
        subprocess.run([node, "--check", str(HERE / "frida-hooks.js")], check=True)
        print("frida script syntax: PASS via node --check")
    else:
        print("frida script syntax: SKIPPED, node not found")
    print("PASS mobile-proof: 7 vulnerable classes flagged (4 original + 3 added), safe fixture clean")

if __name__ == "__main__":
    main()
