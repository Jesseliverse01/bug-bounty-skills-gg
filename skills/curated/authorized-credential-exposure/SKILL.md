---
name: authorized-credential-exposure
description: Audit authorized internal credential exposure across Windows, Active Directory, cloud workloads, CI, and shared storage by proving which principal can reach which secret and what that secret unlocks. Use only inside published scope or an approved internal assessment.
---

# Authorized Credential Exposure

A readable secret is not automatically a finding. The finding is the
reach: a lower principal can read credential material, the credential is
live, and it unlocks a boundary the program cares about.

Start with scope and ownership. Map where credential material tends to
sit: service configuration, scheduled tasks, deployment shares, CI
variables, cloud metadata paths, backup folders, scripts, tickets, and
workload identity files. Record the principal that can read each item
before touching the value. Redact values in notes and evidence.

For each candidate, answer four questions. Who can reach it? Is it live
or stale? What identity does it become? What can that identity do next?
A dead password in an old script is hygiene. A live service account key
readable by every workstation, with rights into production, is a chain.

Use the narrowest proof the program allows. Prefer metadata, ACLs, key
age, last-used signals, and a harmless identity check over dumping
secrets or logging in broadly. Never collect stealer logs, never buy or
trade credential dumps, and never test credentials against third-party
services. Those routes sit outside authorized hunting.

Report the chain in order: exposed location, reading principal, live
identity, reachable asset, and impact. Include the negative control that
shows a principal without the exposure cannot make the same jump.
