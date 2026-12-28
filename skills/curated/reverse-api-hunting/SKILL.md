---
name: reverse-api-hunting
description: Turn recorded HAR traffic into a typed API client and scriptable IDOR and auth-matrix tests. Use when the surface is an undocumented API behind a web or mobile frontend and manual requests are the bottleneck.
---

# Reverse API Hunting

The frontend already knows the real API. Record it, generate a
typed client from the capture, and test object access as code
instead of clicking through a proxy history. Idea adapted from
kalil0321/reverse-api-engineer (MIT); the implementation here is
`machine/har_client.py`, written for this repo.

## Flow

1. Capture HAR with your own test accounts, attacker and victim,
   walking every feature the program scope covers.
2. `python3 machine/har_client.py plan capture.har` maps
   endpoints, templates object ids, infers query and body types,
   and emits IDOR swap rows plus auth-matrix rows.
3. `python3 machine/har_client.py generate capture.har --out
   client.py` writes one typed method per endpoint. Auth header
   values never land in generated code; identities are header
   sets the caller supplies.
4. Run the plan: victim object id with attacker identity, then
   with no identity. Only the owning identity may succeed.
5. Record episodes with `machine/episodic_memory.py` so the next
   hunt on this target recalls the surface and the dead ends.
6. Mutating or submission actions go through
   `machine/approval_replay.py`: approval binds to the exact
   payload hash, and the replay log audits what ran.

## Rules

- Capture only in-scope traffic from accounts you own.
- A 200 with the victim's data under the attacker identity is
  the finding. A 200 with empty or public data is not.
- Rate limits still apply. The generated client is a scalpel,
  not a scanner; pair it with the adaptive limiter in
  `machine/auth_hardening.py`.
- Regenerate after frontend changes. A stale client tests a
  surface that no longer exists.
