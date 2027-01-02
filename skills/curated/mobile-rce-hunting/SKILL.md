---
name: mobile-rce-hunting
description: Hunt mobile remote-code-execution surface on any app - media and document parsers, native libraries, deep links, exported components, URL schemes, intent and IPC abuse - and triage crashes toward proven RCE. Use on Android and iOS targets in scope, with own accounts and own devices.
---

# Mobile RCE Hunting

The expensive mobile bug is bytes from a stranger decoded in
native code before the user taps anything: an image, a sticker
pack, a document preview, a link unfurl. Map that surface
first, then fuzz it under budget. A crash is a lead. RCE is a
crash you can steer, reproduced on an own device with a clean
control.

## Surface map first

- Run `machine/mobile_static.py` on the extracted package
  fixture. Exported components, deep links, dangerous
  permissions, native libraries, endpoints, secret-shaped
  strings come out as redacted leads.
- Rank native libraries by what they eat. Image, video, audio,
  font, archive, and document parsers that process remote
  content outrank everything else.
- Note which parsers run automatically on receipt and which
  need a tap. Zero-click reach is what separates a Critical
  from a curiosity.

## Deep links and exported components

- Every exported activity, service, receiver, and provider is
  an entry point another app can drive. Unguarded ones that
  reach authenticated flows, file access, or WebView bridges
  are the chain starters.
- Deep links and URL schemes: parameter injection into
  internal screens, open redirects into OAuth flows, scheme
  handlers that load attacker URLs in a privileged WebView.
- Intent and IPC abuse: confused-deputy file providers,
  pending-intent hijack, broadcast receivers trusting extras,
  content providers with path traversal in openFile.
- iOS equivalents: URL schemes without caller validation,
  universal-link path confusion, app-extension data sharing,
  pasteboard and keychain access-group overreach.

## Parser fuzzing

- Plan with `machine/fuzz_lane.py parser-plan`: format
  template, seed shape, oracle, minute and execution caps,
  spend-ledger reservation. Unknown cost stops dispatch.
- Seeds: valid minimal files per codec, then corrupt headers,
  oversized dimensions, nested objects, decompression shapes.
  Structure-aware mutation beats random bytes on parsers.
- Differential oracle where a reference decoder exists: same
  file, two decoders, divergence is the lead.
- Heavy campaigns stay NOT RUN without recorded owner compute
  approval. Fuzzing on an own device or fixture only.

## Crash to RCE triage

- Classify with `parser-triage`: crash, divergence, memory
  blowup, and hang pay differently everywhere; do not merge
  them into one severity story.
- Minimize, then read the fault: write-what-where, controlled
  length, use-after-free with attacker-shaped heap, and
  out-of-bounds write outrank a null deref.
- Check the mitigations on the actual build: ASLR, NX, stack
  canaries, CFI, sandbox profile, and whether the parser runs
  in a sandboxed helper process or the main app.
- Proof is two rounds on an own device or fixture: attack
  input crashes or executes, benign twin stays clean, output
  hash recorded. Severity claimed verbatim; the program's own
  criteria decide the rating.

## Hard lines

Own accounts, own devices, scope supplied per hunt. No
downloading other people's data, no testing against accounts
that are not yours, no store or device-farm abuse. CAPTCHA,
phone, KYC, and payment stop for the owner.
