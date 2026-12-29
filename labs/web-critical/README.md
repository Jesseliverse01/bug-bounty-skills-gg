# Web critical lab

Fixtures for `machine/web_critical.py`. `vulnerable.py` fires
every lane; `safe.py` fires none. Run:

```bash
python3 machine/web_critical.py auto labs/web-critical/vulnerable.py
python3 machine/web_critical.py auto labs/web-critical/safe.py
python3 machine/web_critical.py self-test
```

Findings are potential, never proven. Each lane names the
proof that upgrades it in the `next_plan` output.
