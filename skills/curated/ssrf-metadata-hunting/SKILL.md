---
name: ssrf-metadata-hunting
description: Hunt SSRF to cloud metadata and internal services. Use when the server fetches user-influenced URLs, imports from links, renders webhooks, or resolves hostnames it then connects to.
---

# SSRF Metadata Hunting

Run `machine/web_critical.py auto <path> --lanes ssrf` first.
Deeper material lives in `cbh-hunt-ssrf`; this lane binds the
checks to the machine verdict.

## Order of work

1. Find server-side fetches of user-influenced URLs: importers,
   link previewers, webhook testers, PDF renderers, image
   proxies. Client-side fetch is not SSRF.
2. Test the guard shape. String blocklists fall to redirects,
   DNS rebinding, alternate IP encodings, and URL parser
   differentials. An allowlist checked before redirects does
   not bind the final destination.
3. Climb destinations in order: out-of-band callback you own,
   internal-only service banner, cloud metadata. Metadata
   with a token header requirement (IMDSv2 shape) changes the
   chain; a header-injection primitive reopens it.
4. Blind SSRF still pays when timing or error oracles separate
   open from closed internal ports. Record the oracle.

## Proof

Server-side callback or metadata-shaped response, redacted,
plus an allowlisted control refusing the same destination.
Never use harvested credentials; showing reachability is the
finding, using the keys is a different act. Chain to cloud
account impact only as far as the program's rules allow
demonstrating.
