---
name: rce-hunting
description: Hunt remote code execution through command injection, unsafe deserialization, SSTI, XXE, and upload-to-shell. Use when a surface shells out, parses objects or templates, accepts XML, or stores uploads.
---

# RCE Hunting

Run `machine/web_critical.py auto <path> --lanes rce` first. It
finds the sinks; this skill decides which sink is reachable and
what proof closes it. Deeper class material lives in
`cbh-hunt-rce`; this lane is the machine-backed route.

## Order of work

1. Inventory sinks: shell calls, eval, deserializers, template
   compilers, XML parsers, upload storage. A sink with no user
   input path is a note, not a finding.
2. Trace taint from request data to each sink. Argument
   injection counts: a fixed binary with user-controlled flags
   is still execution control.
3. Check the guard, not the claim. Allowlist on extension,
   SafeLoader on YAML, external entities off, uploads outside
   the webroot with random names. One missing guard on a
   reachable sink is the hypothesis.
4. Deserialization needs a gadget. Sink plus classpath or
   dependency gadgets is the chain; sink alone is potential.
5. SSTI proof climbs: arithmetic marker, then object access,
   then command. Stop at the inert marker for the report.

## Proof

Inert marker output or a lab-path file, captured with the
request that caused it, plus the same input refused by a
patched or allowlisted control. Never drop a shell, never
persist, never read data beyond the marker. Severity follows
the program's own table; unauthenticated RCE is usually the
top band, authenticated admin RCE often is not.
