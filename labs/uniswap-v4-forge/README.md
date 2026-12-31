# Uniswap v4 Forge lab: hook fee skim above the declared cap

This lab runs the real Uniswap v4 `PoolManager` in Foundry. Two pools
are created on it, identical except for the hook. Both hooks charge a
fee in `afterSwap` by returning a hook delta, and both advertise the
same cap to traders: 10 bps. The fee each hook wants to charge sits
in a storage variable the hook owner can set, the way a dynamic fee
hook might read it from an oracle or a governance vote.

The vulnerable hook trusts that variable. Set it to 2000 and traders
pay a 20% skim on every swap, with no on-chain check anywhere in the
path. The safe hook enforces the cap in `afterSwap`, at the point
where the delta is created, so the same hostile value changes
nothing. That placement is the whole lesson. A cap checked only in a
setter, or only written in documentation, does not survive a
compromised owner key or a manipulated fee source. A cap checked
where the money moves does.

The Python model in `labs/uniswap-v4-hooks-proof` sketches this shape
along with three others. This lab is the compiled version, with real
delta accounting: the hook calls `take` to pull its fee out of the
manager and returns the matching delta, and the manager subtracts it
from what the trader receives.

## Run it

```bash
bash labs/uniswap-v4-forge/run.sh
```

You need Foundry (`forge`) and network access for the first run.
`run.sh` fetches the dependencies pinned, into
`~/.cache/gg-labs/uniswap-v4-forge/` by default (override with
`GG_LAB_DEPS`), and symlinks them into the lab as `.deps`. Nothing
from upstream is vendored in this repo, and `.deps`, `out/`, and
`cache/` are gitignored. The dependency checkouts came to about
27 MB on the machine where this was proven.

| Dependency | Pin | License |
| --- | --- | --- |
| Uniswap v4-core | v4.0.0, commit `e50237c43811bd9b526eff40f26772152a42daba` | BUSL-1.1 for the core, MIT for the interfaces |
| forge-std | commit `1de6eecf821de7fe2c908cc48d3ab3dced20717f`, the submodule pin in v4-core v4.0.0 | MIT / Apache-2.0 |
| solmate | commit `4b47a19038b798b4a33d9749d25e570443520647`, likewise pinned by v4-core | AGPL-3.0 |

The license split matters. v4-core's `PoolManager` is BUSL-1.1,
which allows non-production use, and local testing like this is
exactly that. It is not MIT, so the code stays outside the repo and
is fetched at the pinned commit instead of copied in. The lab's own
contracts are original AGPL-3.0 code written against the MIT-licensed
interfaces. Solmate is AGPL-3.0 and is only present because
`PoolManager`'s protocol-fee code imports it; it is fetched the same
way and never vendored. If you fork this lab for production use,
read the BUSL terms first. The change date in the v4.0.0 license is
the earlier of 2027-06-15 or a date Uniswap specifies, after which
that version converts to MIT.

## What the tests check

Six tests in `test/FeeHooks.t.sol`, all against the real manager:

1. `testVulnerableHookSkimsAboveDeclaredCap` sets the fee to
   2000 bps and swaps 1e18 of token0. The hook keeps
   197,431,606,879,412,259 wei of token1 and the trader receives
   789,726,427,517,649,039. A fifth of the gross output went to a
   hook that advertises 0.10%.
2. `testSafeHookCapsFeeAtDeclaredCap` runs the same attack on the
   safe pool. The hook keeps 987,158,034,397,061 wei, the 10 bps it
   is allowed, and the trader receives 986,170,876,362,664,237.
3. `testHonestFeeWorksOnBothHooks` is the negative control. At an
   honest 10 bps both hooks collect the identical fee and both
   traders receive the identical output, so the safe hook is not
   simply broken.
4. `testHookAddressFlagsEnforcedByManager` initializes a pool whose
   hook address carries the return-delta flag without the callback
   flag. The manager reverts with `HookAddressNotValid`.
5. `testUnsettledDeltaRevertsUnlock` swaps through a router that
   returns from the unlock callback without settling. The manager
   reverts the whole unlock with `CurrencyNotSettled`.
6. `testHookRejectsDirectCallers` calls `afterSwap` from an attacker
   address instead of the manager. The hook reverts.

One test shortcut to know about: hook bytecode is etched onto
addresses carrying the `AFTER_SWAP | AFTER_SWAP_RETURNS_DELTA` flags
(low bits `0x44`) instead of mining CREATE2 salts. The manager reads
the flags and accounts the deltas exactly as it would for a mined
deployment. What etching does not prove is anything about salt
mining or deployment, and the hooks carry an `initialize` step for
the owner because etched bytecode starts with empty storage.

## Recorded result

Run on 2026-12-28 00:28 WIB with forge 1.5.1 and solc 0.8.26. First
run, including the three pinned fetches, took under a minute. Later
runs reuse the cache and finish in a few seconds.

```text
Ran 6 tests for test/FeeHooks.t.sol:FeeHooksTest
[PASS] testHonestFeeWorksOnBothHooks()
[PASS] testHookAddressFlagsEnforcedByManager()
[PASS] testHookRejectsDirectCallers()
[PASS] testSafeHookCapsFeeAtDeclaredCap()
[PASS] testUnsettledDeltaRevertsUnlock()
[PASS] testVulnerableHookSkimsAboveDeclaredCap()
Suite result: ok. 6 passed; 0 failed; 0 skipped
```

## Limits

This proves the fee-cap shape on the real manager, plus the flag and
settlement invariants. It does not cover `beforeSwap` return deltas,
liquidity hooks, donations, ERC-6909 claims, native currency pools,
or dynamic LP fees, and the pools here are two mock ERC20s at a 1:1
price with one liquidity position. On a real target, the questions
this lab trains are: where does the hook's fee value come from, who
can move it, and is the bound enforced in the callback that creates
the delta or only somewhere upstream?
