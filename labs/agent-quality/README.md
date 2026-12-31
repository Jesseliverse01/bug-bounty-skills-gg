# Agent quality lab

Runs `machine/agent_quality.py` end to end on the disclosed
seed pack in `eval/agent-quality/cases.json`: provenance
validation, per-lane scoring for a strong and a weak recorded
run, a partial run that must stay NOT RUN in the denominator,
the 2-of-3 reliability rule, the regression quality lock
passing on no drop and blocking on a real drop, and model
comparison ranking a complete model above a partial one.

```bash
python3 labs/agent-quality/run_lab.py
```
