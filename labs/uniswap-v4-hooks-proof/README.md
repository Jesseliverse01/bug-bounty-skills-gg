# Uniswap v4 hooks proof lab

An original Python model of four hook failure shapes, each run as
attacker action on a vulnerable model, same action on a safe model,
and the honest path on the safe model as a negative control. A small
Solidity fixture shows the same checks in v4 shape.

Cases: hook permission flags that do not match the bits encoded in
the hook address, a hook delta left unsettled at unlock exit, hook
callback reentrancy into value-moving manager calls during unlock,
and a hook fee skim above the declared cap that slips past a
pre-hook minimum-out check.

Run it with:

```bash
python3 labs/uniswap-v4-hooks-proof/run_lab.py
```

If `solc` is on the path, the runner also compiles the fixture as a
syntax check. That is compile only. Nothing executes.

What this proves: the accounting and permission shapes, and that each
check rejects the attack while the honest swap still settles, in a
small deterministic model.

What this does not prove: behavior of the real PoolManager. No
v4-core code is imported, no Foundry test or fork ran, and real delta
accounting, transient storage, ERC-6909 claims, and hook address
mining need the actual v4 contracts in a local Foundry project.
Forge was available while writing this lab, but a full v4 harness
would mean vendoring or depending on external hook libraries, so the
honest scope here is model plus syntax-checked fixture.
