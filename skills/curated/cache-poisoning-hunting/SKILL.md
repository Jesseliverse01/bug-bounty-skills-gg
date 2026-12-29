---
name: cache-poisoning-hunting
description: Hunt web cache poisoning and deception through unkeyed inputs and cache-key gaps. Use when a CDN or reverse proxy caches dynamic responses.
---

# Cache Poisoning Hunting

Run `machine/web_critical.py auto <path> --lanes cache` first.
Deeper material lives in `cbh-hunt-cache-poison`.

## Order of work

1. Confirm caching exists and learn the key: path, query,
   host, cookies, headers. Cache-buster parameters keep your
   tests off other users.
2. Find unkeyed inputs that reflect: forwarded host, forwarded
   scheme, custom headers, fat GET bodies, parameter cloaking
   between CDN and origin parsers.
3. Deception is the mirror: private responses cached under
   static-looking extensions or path suffixes. Two own
   accounts prove it.
4. Poisoning needs a victim-shaped second request served from
   cache. Your own reflected response is only potential.

## Proof

Second clean client receiving the poisoned response with
cache headers captured, then expiry or purge shown. Keep the
poison inert and uniquely marked, target a cache-busted URL
first, and never leave a live poison on a shared production
path without program permission.
