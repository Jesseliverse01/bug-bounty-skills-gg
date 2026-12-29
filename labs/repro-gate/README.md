# repro-gate lab

Fixtures for `machine/repro_gate.py`.

`finding-confirmed.json` passes the independent reproduction
gate: second agent, fresh context, attack run shows the effect,
control run stays inert, outputs hash-bound.

`finding-self-rerun.json` fails it: the reproducer is the
finder, which is a rerun, not independent reproduction.

`dual-run-record.json` is executed by the harness itself: the
attack command prints the effect marker, the control command
does not. The gate grades what the harness ran, not what the
finder claims.

Resume binding: fingerprint this folder, record the hash, then
change any file and `resume` refuses. A partial record keeps
its partial label either way.

```bash
python3 machine/repro_gate.py evaluate labs/repro-gate/finding-confirmed.json
python3 machine/repro_gate.py evaluate labs/repro-gate/finding-self-rerun.json
python3 machine/repro_gate.py dual-run labs/repro-gate/dual-run-record.json
python3 machine/repro_gate.py fingerprint labs/repro-gate
python3 machine/repro_gate.py self-test
```
