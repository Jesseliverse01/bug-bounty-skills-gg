# sc-profiler-ci lab

Deterministic triage profiler plus pinned SC-CI template.
Vault.sol (delegatecall and selfdestruct reachable from
external entries) must rank before Token.sol. The rendered
workflow must pass its own pin check. The normalizer must
fail on a High Slither finding and label Mythril NOT RUN
when no Mythril report is supplied.

Run: `python3 labs/sc-profiler-ci/run_lab.py`
