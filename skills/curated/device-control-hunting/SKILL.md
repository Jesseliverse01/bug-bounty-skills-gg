---
name: device-control-hunting
description: Dynamic mobile testing on own Android and iOS devices through a device-control backend - element-tree driven actions, settled-screen evidence, deep-link and intent exercising, parser payload delivery with crash-report capture. Use after static mapping, on own devices and own accounts only.
---

# Device Control Hunting

Static mapping says where the doors are. The device is where
you prove a door opens. Drive the app the way a user would,
by the element tree instead of blind coordinates, and let
every action return the settled screen so the evidence shows
what the app actually did, not what the plan assumed.

## Session discipline

- Own device, own accounts, attestation recorded before the
  session opens. `machine/device_control.py` refuses without
  an own-device record, and that refusal is the feature.
- Look before acting: screenshot reference plus element list.
  Tap by element text, exact first, unique prefix second.
  Ambiguous text stops the step; guessing between two
  identical labels is how evidence gets contaminated.
- Type, then read back. Autocorrect, truncation, and input
  filters silently change what landed in a field. A read-back
  mismatch stops the batch and says the screen state is not
  what the plan assumed.
- Batch at most 20 steps, each returning its settled screen.
  The batch stops at the first blocked or mismatched step.
  The owner redirects from there; the worker does not
  improvise past a gate.
- Several devices run as named instances with isolated
  state, so parallel fragments never share a screen.

## Exercising the surface on device

- Deep links and URL schemes from the static map: open each
  one on device, record which internal screen it reaches and
  whether authentication was checked on the way in.
- Exported components and intents: drive them from a second
  own app or the backend's intent tooling, watch for
  confused-deputy file access and privileged WebView loads.
- Parser payloads: deliver the fuzz corpus file through the
  same path a stranger's file would take (share sheet,
  message attachment, link preview), then collect crash
  reports before clearing any state. A crash on receipt,
  zero taps, is the expensive shape.
- Crash reports and logs go into receipts linked to the
  recorded run. The crash is a lead for parser triage and
  the proof harness; two rounds, attack and clean control,
  decide whether it is a finding.

## Health and recovery

- Run the layered doctor (`machine/device_health.py`)
  before blaming the app: transport, pairing, agent
  service, app under test, evidence store. A missing layer
  is NOT RUN, never healthy.
- Disconnect, replug, reboot, and transport handoff recover
  inside a small retry budget, then escalate to the owner.
  Looping forever on a dead cable burns the hunt clock.
- Diagnostics bundles are redacted before they exist:
  serials, account identifiers, tokens, and owner paths
  masked. The bundle is a local artifact, never an upload.

## Hard lines

Own devices and own accounts only. No auto-unlock, no
credential handling, no remote exposure of the control
session. Pay, delete, send, and install actions wait for an
owner approval record, and the agent never approves its own
task. CAPTCHA, phone, KYC, and payment stop for the owner.
