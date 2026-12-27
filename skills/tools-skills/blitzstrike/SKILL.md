---
name: blitzstrike
description: Blitz Strike (shinthink/blitzstrike) MCP security-audit toolbelt, installed locally at pinned npm 2.4.198. BLITZ recon, EAGLE-EYE source-to-sink tracing, STRIKE live validation, taint analysis, kill-list, benchmark, Web3 audit, IDOR sibling prober. Use for authorized source audits and validation; treat scanner output as hypotheses until reproduced.
---

# Blitz Strike

Source: https://github.com/shinthink/blitzstrike (MIT, TypeScript).
Installed 2026-12-27 from the official npm package, pinned
`blitzstrike@2.4.198` (npm latest that day; GitHub main was already
2.4.204 and not yet published). Local install lives outside this
repo at `~/workspace/hunt-machine/blitzstrike/`, wrapper at
`~/workspace/hunt-machine/bin/blitzstrike`. `machine/install.sh`
reproduces it. Node 24 ran it fine; no API key or account needed.
FOFA (`fofa_search`) and the HackerOne research header are optional
env vars and stay unset unless Jesse provides them.

Verified locally 2026-12-27: `blitzstrike version` prints 2.4.198,
MCP initialize + `tools/list` over stdio returns 198 tools,
`kill_list` rejects missing-headers standalone, `run_benchmark`
scores its own 149-case corpus 149/149, PHP taint finds an unsanitized
`$_GET` to `db->query` flow with CWE-89. Doctor reports degraded:
19/141 catalog tools installed, FOFA/H1 unset, Burp MCP absent.
That is expected. Do not install the other 122 catalog tools.

Honest limits from the same local test: `blitz_scan` on a tiny
Express lab returned no endpoints, flagged `require(` as LFI, and
`taint_scan` missed an obvious string-concatenated SQL query in JS.
PHP taint worked. The benchmark is perfect on its own corpus, which
proves consistency, not accuracy on unseen code. Use BlitzStrike for
breadth, taint on PHP, doctrine and validation tools. Do not treat
it as a better scanner than the hunt machine.

## Model

- **BLITZ** — attack-surface mapping: unauthenticated entry points,
  dangerous sinks, auth boundaries (`blitz_scan`, `blitz_file`).
- **EAGLE-EYE** — source-to-sink reachability (`eagle_eye`,
  `eagle_grep`, `taint_scan`, `taint_file`, `trace_data_flow`).
  A sink must be reachable and unguarded, not merely present.
- **STRIKE** — live verification with marker reflection plus
  negative control before anything is reported (`strike_verify`,
  `strike_resolve`, `scope_check`, `run_engagement`).

Extras worth calling: `kill_list` (always-rejected standalone
classes), `sibling_scan` (differential IDOR + auth matrix),
`dedup_findings`, `cvss_score`, `web3_audit` + `foundry_poc`,
`oob_start/oob_poll` (interactsh), `submission_gate`,
`severity_calibrate`, `run_benchmark`, `coverage_matrix`.

Duplicates of the hunt machine, prefer ours: recon/live_recon
(subfinder/httpx/katana/nuclei pipeline), scope_check (scopeguard
plus DNS-rebinding guard), race_test (`machine/race.py`),
oob tools (interactsh-poll), generate_report (`machine/report.py`
plus `machine/validation_gate.py`), tool catalog/manuals (gg skills),
memory tools (attack-graph + vault). FOFA search is skipped: it
needs an account key Jesse has not provided.

## Run

```bash
export BLITZSTRIKE_HOME=$HOME/workspace/hunt-machine/blitzstrike-home
~/workspace/hunt-machine/bin/blitzstrike version
~/workspace/hunt-machine/bin/blitzstrike doctor
~/workspace/hunt-machine/bin/blitzstrike serve --mcp
```

MCP client config: command `blitzstrike`, args `serve --mcp`, with
`~/workspace/hunt-machine/bin` on PATH. Do not run its `install`
command blindly; it writes MCP config into detected agent clients.
Register it deliberately, per client, when Jesse asks.

Modes: `bug-bounty` (strict scope, no-DoS) for other people's
targets, `red-team`, `ctf`.

## Guardrails

Authorized in-scope targets only; our scopeguard decides first,
BlitzStrike scope_check second. A scan hit is a hypothesis. A
finding enters a report only after live reproduction, a negative
control that stayed inert, evidence in the vault, dupe-check, and
`machine/validation_gate.py` passing. Jesse submits; tools prepare.
