#!/usr/bin/env python3
"""Lightweight Android runtime lane: decision tree + ADB triage lab.

tinydroid (https://github.com/zhinea/tinydroid, AGPL-3.0) is a
compatibility layer that runs Android 11 apps in one process at a
fraction of an emulator's RAM and disk. It is referenced here as a
pointer only. No tinydroid code is included, downloaded, or run by
this script. On a 6 GB RAM / 50 GB disk VPS a stock AVD still works,
it just eats roughly half the box for one APK; the lightweight lane
keeps mobile triage running next to the agent.

What this proves locally: the runtime decision logic, debuggable
manifest parsing, and logcat secret-leak scanning against fixtures.
What it does not prove: that tinydroid runs a given APK. That needs
the binary on the test box plus an in-scope or lab APK, which is
what --probe and --run are for. Nothing here touches a third-party
app; --run only installs the APK path you hand it.
"""
import argparse
import re
import shutil
import subprocess
import sys

# Resource figures from the tinydroid project page, read 2026-12-28.
# Treat as vendor claims for a day-old experimental project, not as
# measurements from this repo.
RUNTIME_COST = {
    "tinydroid": {"ram_mb": 25, "disk_mb": 120, "virtualization": False},
    "avd": {"ram_mb": 2962, "disk_mb": 3200, "virtualization": True},
    "device": {"ram_mb": 0, "disk_mb": 0, "virtualization": False},
}


def decide_runtime(needs):
    """Pick a runtime lane from what the test actually requires.

    needs keys (all optional, default False / 11):
      play_integrity   app refuses to run without Play services verdict
      root_frida       Frida server / root needed (production APK)
      debuggable       build is debuggable (run-as, storage pull)
      hardware         camera, Bluetooth, or 32-bit native code
      min_android      minimum Android API level the app requires
      ram_budget_mb    RAM the box can spare for the runtime
    Returns (lane, reasons) with lane in tinydroid / avd / device.
    """
    reasons = []
    if needs.get("play_integrity"):
        reasons.append("Play Integrity verdict required: no Play services in the lightweight lane")
        return "device", reasons
    if needs.get("hardware"):
        reasons.append("camera/Bluetooth/32-bit required: not in the lightweight lane")
        return "device", reasons
    if needs.get("min_android", 11) > 11:
        reasons.append("app needs Android newer than 11: lightweight lane is Android 11")
        return "avd", reasons
    if needs.get("root_frida") and not needs.get("debuggable"):
        reasons.append("production APK plus Frida server needs root: AVD or device, or repack a gadget build you own")
        return "avd", reasons
    budget = needs.get("ram_budget_mb")
    if budget is not None and budget < RUNTIME_COST["avd"]["ram_mb"]:
        reasons.append(f"RAM budget {budget} MB is under an AVD's ~{RUNTIME_COST['avd']['ram_mb']} MB")
    reasons.append("install, launch, logcat, deep-link and exported-component triage fit the lightweight lane")
    if needs.get("debuggable"):
        reasons.append("debuggable build: run-as storage pull works over ADB")
    return "tinydroid", reasons


def manifest_is_debuggable(manifest_text):
    """True only when the application tag sets android:debuggable=true."""
    app = re.search(r"<application\b[^>]*>", manifest_text, re.S)
    if not app:
        return False
    return 'android:debuggable="true"' in app.group(0)


SECRET_LOG = re.compile(r"(?i)\b(token|password|secret|otp|seed)\s*=\s*\S+")


def scan_logcat(lines):
    """Count secret-shaped log lines. Returns (count, redacted samples).

    Samples keep the key name and drop the value, so evidence can be
    pasted into a report without leaking the secret itself.
    """
    hits = []
    for line in lines:
        m = SECRET_LOG.search(line)
        if m:
            hits.append(SECRET_LOG.sub(r"\1=<redacted>", line.strip())[:160])
    return len(hits), hits[:5]


def probe_environment():
    """Report what runtime tooling exists on this box. Downloads nothing."""
    return {
        "tinydroid": shutil.which("tinydroid"),
        "adb": shutil.which("adb"),
    }


def adb_triage(apk_path, package, timeout=120):
    """Install a lab/in-scope APK over ADB and pull a logcat slice.

    Only runs when the caller passes --run with an explicit APK path.
    Returns a dict with install result and redacted logcat findings.
    """
    adb = shutil.which("adb")
    if not adb:
        return {"ok": False, "error": "adb not found on PATH"}
    install = subprocess.run(
        [adb, "install", "-r", apk_path],
        capture_output=True, text=True, timeout=timeout,
    )
    if install.returncode != 0:
        return {"ok": False, "error": (install.stdout + install.stderr).strip()[:400]}
    log = subprocess.run(
        [adb, "logcat", "-d", "-t", "500"],
        capture_output=True, text=True, timeout=timeout,
    )
    lines = [ln for ln in log.stdout.splitlines() if package in ln]
    count, samples = scan_logcat(lines)
    return {"ok": True, "package": package, "log_lines": len(lines),
            "secret_log_hits": count, "samples": samples}


def self_test():
    cases = [
        ({"debuggable": True, "ram_budget_mb": 1024}, "tinydroid"),
        ({"ram_budget_mb": 6000}, "tinydroid"),
        ({"play_integrity": True, "debuggable": True}, "device"),
        ({"hardware": True}, "device"),
        ({"min_android": 13}, "avd"),
        ({"root_frida": True, "debuggable": False}, "avd"),
        ({"root_frida": True, "debuggable": True}, "tinydroid"),
    ]
    for needs, want in cases:
        lane, reasons = decide_runtime(needs)
        assert lane == want, (needs, lane, want)
        assert reasons, needs
    assert manifest_is_debuggable(
        '<application android:debuggable="true" android:label="lab">')
    assert not manifest_is_debuggable(
        '<application android:label="prod">')
    assert not manifest_is_debuggable(
        '<uses-permission android:name="x"/><application android:label="p">')
    count, samples = scan_logcat([
        "I/lab: token=abc123secret starting",
        "I/lab: normal line",
        "D/lab: OTP=998877 entered",
    ])
    assert count == 2, count
    assert all("abc123secret" not in s and "998877" not in s for s in samples)
    env = probe_environment()
    print(f"environment probe: tinydroid={env['tinydroid']} adb={env['adb']}")
    print("PASS tinydroid-lab fixtures: 7 decision cases, debuggable "
          "parsing, logcat secret scan with redaction")
    print("NOTE: fixture proof only. No tinydroid binary was run; "
          "use --probe / --run on the test box with a lab APK.")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--probe", action="store_true",
                    help="report tinydroid/adb presence on this box")
    ap.add_argument("--apk", help="lab or in-scope APK path for --run")
    ap.add_argument("--package", help="package id for logcat filtering")
    ap.add_argument("--run", action="store_true",
                    help="actually install --apk over ADB and scan logcat")
    args = ap.parse_args(argv)
    if args.probe:
        print(probe_environment())
        return 0
    if args.run:
        if not args.apk or not args.package:
            ap.error("--run needs --apk and --package")
        result = adb_triage(args.apk, args.package)
        print(result)
        return 0 if result["ok"] else 1
    return self_test()


if __name__ == "__main__":
    sys.exit(main())
