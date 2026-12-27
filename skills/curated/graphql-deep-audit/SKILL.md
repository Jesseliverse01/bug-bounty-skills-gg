---
name: graphql-deep-audit
description: Deep GraphQL audit — clairvoyance (Apache-2.0) blind schema reconstruction when introspection is off but field suggestions leak, plus graphql-cop (MIT) config checks (batching, alias/directive overloading, GET mutations, IDE, tracing). Use on any in-scope /graphql endpoint. Scopeguard-gated; suggestion brute force is noisy — Jesse's go + verified scope first.
---

# GraphQL deep audit

Tools (external installs, not vendored):
- `clairvoyance` 2.5.5 (nikitastupin/clairvoyance, **Apache-2.0**) — pip, venv-graphql.
- `graphql-cop` 1.15 (dolevf/graphql-cop, **MIT**) — source checkout in
  hunt-machine + wrapper in `bin/` (not on PyPI; `pip install git+...`
  fails, it has no setup.py/pyproject).

## Order of operations
1. Scopeguard-check the host. Confirm GraphQL path (`/graphql`, `/api/graphql`…).
2. Introspection on? Just take the schema. Off? Check suggestions:
   `{"query":"{ usr { id } }"}` → `Did you mean "user"?` means clairvoyance works.
3. Config audit first (cheap, ~12 probes), schema reconstruction second (noisy).

```bash
graphql-cop -t https://HOST/graphql -o json          # config checks
clairvoyance -w wordlist.txt -o schema.json -p slow https://HOST/graphql
# -p slow on live targets (rate limits); -H 'Authorization: Bearer …' for own test acct
```
Wordlist quality = reconstruction quality. Seed it from JS bundles
(jsmine output), apimap, and domain nouns — clairvoyance can only find
fields whose names (or near-misses) are in the list.

## What counts as a finding
- graphql-cop `result:true` rows are **config signals, not bugs**: batching /
  alias / directive overloading → DoS only if you prove impact within program
  rules; GET mutation → CSRF only with a real state-changing mutation +
  cookie auth; IDE/tracing/suggestions → info leak, usually low.
- A reconstructed hidden field (e.g. `secretFlag`, `adminUsers`) is surface.
  The bug is what it returns to an unauthorized/low-priv test account (IDOR/authz).
- Never self-claim severity; quote program criteria or defer.

## Lab proof (2026-12-27, local only)
Lab GraphQL (`tests/lab_server.py`): introspection OFF, suggestions ON,
batching + GET enabled, planted `secretFlag` field.
- clairvoyance (11-word list, exit 0) reconstructed all 7 Query fields
  incl. `secretFlag`, plus User{id,name} Product{id,name,price} Order{id}.
  Subfields not in the wordlist (email/total/status) were missed — expected.
- graphql-cop: true = Array Batching (HIGH), Directive Overloading (HIGH),
  GET Query (MEDIUM), Mutation-over-GET (MEDIUM); false = Introspection,
  IDE, Trace, alias, url-encoded POST, circular, unhandled errors.
  Caveat: Field Suggestions reported false because its probe goes through
  `__schema{…}`, which the lab blocks as introspection — suggestions were
  in fact on. Verify that one manually on real targets.
Evidence: `evidence/clairvoyance-{lab.txt,schema.json}`,
`evidence/graphql-cop-{lab.json,summary.txt}` (staging slice-b).
