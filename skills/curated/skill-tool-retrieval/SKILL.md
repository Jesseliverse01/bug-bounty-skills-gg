---
name: skill-tool-retrieval
description: Pick the few relevant skills and tools for a task from a catalogue of hundreds by retrieval instead of loading everything or guessing. Use at hunt start, when a new surface appears mid-hunt, or when an MCP server exposes more tools than fit in context. Adapted from the MCP RAG tool optimizer in GH05TCREW/pentestagent (MIT).
---

# Skill and Tool Retrieval

This repo has 431 skills. Loading them all is impossible; loading the
same ten every time misses the long tail. Retrieval is the middle
path, adapted from the MCP RAG tool optimizer in
GH05TCREW/pentestagent (MIT, see LICENSES.md), which swaps a tool
catalogue larger than 128 entries for one retrieval tool and injects
the matches into the next turn.

## The pattern

1. **Index once.** Embed or keyword-index each skill's name and
   description (frontmatter is enough) and each tool's name and help
   summary. Cache the index; rebuild only when the catalogue changes.
   Local embeddings keep it free and offline; a hosted embedding model
   is optional, never required.
2. **Query per capability.** One focused query per capability needed,
   not one blended query. "broken access control on REST endpoints"
   and "stored XSS reaching an admin panel" as two queries beat one
   query mentioning both. Specific queries retrieve specific skills.
3. **Top-k, then dedupe.** Take roughly 10-20 matches per query,
   merge, drop duplicates and near-duplicates (same class, different
   bundle). The preset's always-on core stays loaded regardless;
   retrieval adds the surface-specific layer on top.
4. **Load next turn.** Retrieved skills enter context for the work
   that follows, and leave when the phase ends. Retrieval is per
   phase, not per hunt.

## Applied to this repo

- Start from `bug-bounty-preset-gacor` for the phase skeleton, then
  retrieve against the actual fingerprint: framework, stack, auth
  type, money flow. A Laravel target with a wallet should surface the
  Laravel, payment-logic, and race skills without being told.
- The dupe-index in this repo is the keyword fallback: name, path, and
  description for the old 945-skill corpus. When embeddings are not
  available, keyword search over descriptions still beats guessing.
- Threshold matters. A match below the similarity floor is noise;
  returning three strong skills beats padding to twenty. If retrieval
  returns nothing strong, say so and fall back to the preset instead
  of forcing a pick.

## Failure modes

- Description quality caps retrieval quality. A skill with a vague
  description is invisible; fix the description, not the query.
- Retrieval finds skills, not judgment. Scope, severity, and dupe
  calls still go through `agent-scope-safety`, triage, and
  `dupe-check`.
- Do not retrieve mid-exploit to justify a class already chosen.
  Retrieve when the surface changes, then commit to the phase plan in
  `hunt-playbook-phases`.
