---
name: detection-behavior
description: Read offensive behavior the way a defender catalogs it, by attack stage and log source, then write the detection. Covers fixed framework artifacts, user agents, cookie and header markers, and where each behavior shows up in logs. Use for detection engineering, blue-team review, and checking your own hunt traffic.
---

# Detection behavior

Defender catalogs such as LOLAOFs list agentic offensive
frameworks by the artifacts they leave: fixed user agents,
cookie names, header values, updater strings, and behaviors per
attack stage, each with the log to look in. This skill reads a
run the same way and turns it into detections.

## Stage map

Work the stages in order and name the log for each:

1. Setup: new binaries, containers, scheduled tasks. Host and
   process logs.
2. Reconnaissance: scan patterns, DNS bursts, path wordlists.
   Web access logs, DNS logs, WAF events.
3. Initial access: auth failures then success, token replay.
   Identity provider and application auth logs.
4. Execution: shell spawns from web workers, encoded commands.
   EDR process telemetry.
5. Credential access: secret file reads, metadata endpoint
   hits. File access and cloud audit logs.
6. Privilege escalation: role changes, policy edits. Cloud
   control-plane audit trail.
7. Discovery and lateral movement: internal port scans, SMB
   and LDAP enumeration. Network flow logs.
8. Persistence: new keys, webhooks, cron entries. Config
   change logs.
9. Command and control: beacon intervals, rare user agents.
   Proxy and egress logs.
10. Collection: bulk reads, archive creation, large egress.
    Storage and DLP logs.

## Artifact discipline

- Fixed strings are the cheapest detection. A user agent, cookie
  name, or header that never changes across installs matches
  forever.
- Behavior beats strings: rate shape, sequence, and identity
  swaps survive a rename.
- Every detection ships with its false-positive story. A rule
  that fires on the backup job gets deleted, not tuned.

## Check your own traffic

Run `machine/self_fingerprint.py` over your hunt headers before
a program run. Attributable and clean beats anonymous and
flagged: a researcher header where the program allows it, an
identifiable user agent, and no framework or scanner-default
markers.
