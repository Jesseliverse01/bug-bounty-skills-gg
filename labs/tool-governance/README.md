# Tool governance lab

Local fixtures for `machine/tool_governance.py`: the governed
execution gate (allowlist registry, blocked flags, CLI grammar
that keeps headers and wordlists from reading as targets, rate
caps injected, scope checked before any process opens), tool
output injection sanitization (terminal controls stripped,
AI-addressed lines replaced by hash markers), and installer
care (read-only doctor, dry-run that writes nothing, session
snapshot with exact-byte rollback, dependency cooldown).

Run it:

```bash
python3 labs/tool-governance/run_lab.py
```

The fake `httpx` binary is a shell script in a temp directory;
nothing dials a target. Patterns own-written after
26zl/cybersec-toolkit (MIT); no code or text copied.
