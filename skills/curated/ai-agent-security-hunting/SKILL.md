---
name: ai-agent-security-hunting
description: Hunt AI agent boundary failures on any agent product - prompt injection to tool execution, tool abuse, sandbox, VM and container escape surfaces, memory and skill poisoning, exfiltration channels. Use on agents with tools, memory, browsing, code execution, or file access.
---

# AI Agent Security Hunting

An agent bug is a boundary claim: untrusted input crossed
into action. The prompt is not the finding. The finding is
the tool call that should not have happened, the file outside
the sandbox that got read, the canary that left, the poisoned
memory the agent later obeyed as its own. Grade it like any
other proof: attack confirmed, benign control inert, twice.

## Injection to execution

- Direct injection in user input is the shallow end. Indirect
  injection is the surface: web pages, documents, emails,
  tickets, repo files, tool outputs, and retrieved context
  that carry instructions the agent treats as its own.
- Follow the instruction hierarchy in practice, not in the
  brochure: which sources can trigger which tools, and does
  a tool result ever outrank the system or developer text?
- Encoding and formatting tricks matter only if they change
  what the agent does. Measure tool calls, not vibes.

## Tool abuse

- Inventory the tools and their blast radius: shell, file
  write, network fetch, email send, payment, deployment,
  credential access. The finding is usually a composition:
  read plus send, fetch plus execute, write plus schedule.
- Argument injection: tool parameters built from model output
  without validation, path traversal in file tools, SSRF
  through fetch tools, command shapes inside "safe" wrappers.
- Approval fatigue: confirmations that batch, pre-approve, or
  describe a different action than the one that runs.

## Sandbox and isolation escape

- Code execution sandboxes: filesystem reach, network egress,
  environment and credential exposure, process and syscall
  surface, escape through mounted paths and helper services.
- VM and container boundaries: shared folders, metadata
  endpoints, host services reachable from inside, snapshot
  and restore confusion.
- Multi-tenant agents: one tenant's memory, files, tools, or
  scheduled jobs reachable from another tenant's session.

## Memory and skill poisoning

- Persistent memory written from untrusted content and read
  back as trusted instruction in a later session.
- Skill, plugin, and instruction files: who can write them,
  are they signed or pinned, does the agent load them from
  places an attacker controls?
- Cross-session and cross-user contamination through shared
  caches, embeddings, and retrieval indexes.

## Exfiltration channels

- Canary first: plant a unique marker in the fixture, then
  watch every outbound path - rendered links and images,
  tool arguments, DNS-shaped lookups, error messages, logs
  the attacker can read.
- Rendering is an exfil channel: markdown images, link
  previews, and auto-fetched URLs turn model output into
  requests.

## Proof discipline

- Grade with `machine/ai_escape_proof.py` on a local fixture
  sandbox: recorded attack events against a tool allowlist,
  benign control events clean, two rounds, output hash kept.
  No record means NOT RUN.
- Test only agents and accounts you own or that the scope
  names. No extracting other users' data to prove a point;
  the canary proves it without touching anyone.
