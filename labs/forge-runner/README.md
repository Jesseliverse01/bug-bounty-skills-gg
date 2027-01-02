# Forge runner lab

The fork proof lane used to stop at a plan because forge was
never wired to run. `machine/forge_runner.py` closes that:
the doctor finds the Foundry binary on PATH or in
`~/.foundry/bin` (where foundryup installs it, off PATH by
default) and reports NOT RUN with the install step when it
is absent. Runs are argv-only `forge test`, scope
fail-closed, timeout and output capped, recorded with exit
code, pass and fail counts, duration, and an output hash.
Fork mode needs the RPC endpoint as an env var name only, a
pinned block, and a recorded owner approval; the endpoint
value never enters the record. There is no broadcast path.

Run `run_lab.py`. With Foundry installed it executes the
local Vault fixture for real; without it, the lab asserts
NOT RUN and still passes, so CI stays honest either way.
