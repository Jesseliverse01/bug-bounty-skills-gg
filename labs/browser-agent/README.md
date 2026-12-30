# Browser agent lab

Offline replay of the browser-agent loop on recorded snapshots.
No browser runs here and no network is dialed. The lab proves the
plan gate (own test accounts, env-var credential names, scope
allowlist), scope and destructive-action skipping, screenshot
hashing, HAR redaction, and the NOT RUN verdict without snapshots.

Run: `python3 labs/browser-agent/run_lab.py`
