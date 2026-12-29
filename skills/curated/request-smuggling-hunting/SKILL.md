---
name: request-smuggling-hunting
description: Hunt HTTP request smuggling and desync between front-end and back-end parsers. Use when a CDN, load balancer, or reverse proxy fronts an origin.
---

# Request Smuggling Hunting

Run `machine/web_critical.py auto <path> --lanes smuggling`
first. Deeper material lives in `cbh-hunt-http-smuggling`.

## Order of work

1. Map the chain: CDN, load balancer, reverse proxy, origin,
   and which HTTP versions each hop speaks. Desync lives in
   disagreement, so one parser alone cannot have it.
2. Test length-signal disagreement in order: CL.TE, TE.CL,
   duplicate Content-Length, obfuscated Transfer-Encoding,
   chunk extensions, HTTP/2 pseudo-header translation.
3. Detection before exploitation: timing or differential
   responses on your own requests first. A second-request
   effect is confirmation.
4. Chain value: desync to cache poisoning, auth bypass, or
   request queue poisoning. Rate by the chain you proved,
   not the one you imagine.

## Proof and safety

Desync on a shared production queue harms other users.
Confirm in a lab, a staging chain, or a program-approved
window, with inert markers. Without that permission, report
the differential evidence and stop; do not poison a live
queue to make the report stronger.
