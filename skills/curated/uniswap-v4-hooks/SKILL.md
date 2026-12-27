---
name: uniswap-v4-hooks
description: Uniswap v4 hook audit lane — permission flags encoded in the hook address, PoolManager unlock and delta accounting, callback reentrancy, hook fees, and dynamic fee or access-control hooks. Use when a target ships a v4 hook or a pool that trusts one.
---

# Uniswap v4 Hooks

A v4 hook is code the PoolManager calls mid-swap with the pool's
money in motion. The hook address itself encodes which callbacks
are enabled, deltas must settle to zero before unlock ends, and
every callback is a reentrancy surface. Auditors who treat hooks
like ordinary contracts miss the accounting.

## Permission flags and deployment

- The hook address low bits declare enabled callbacks. Check the
  deployed address flags match the callbacks actually implemented.
  A flag set without a safe implementation, or an implementation
  reachable without its flag, is a deployment bug (see
  `deployment-config-audit`).
- CREATE2 salt mining means the address was chosen; verify the
  deployed bytecode is the audited hook, not a lookalike.
- Upgradeable hooks: a proxy hook can change behavior for every
  pool using it. Who upgrades, with what delay, and can LPs exit
  before a hostile upgrade lands?

## Delta accounting

- Every swap, liquidity change, and donation creates deltas that
  must net to zero inside unlock. Invariant-test conservation:
  sum of deltas per currency is zero at unlock end, across all
  paths including partial fills and hook fees.
- Hook fees taken in beforeSwap or afterSwap: fee currency,
  rounding direction, fee taken on amounts the hook did not
  actually move.
- Return-delta hooks that override swap amounts: specified versus
  unspecified currency confusion, sign errors, amounts returned
  larger than the pool can settle.
- Donations and sync/settle ordering: balance read before settle,
  reserves desync, ERC-6909 claim tokens minted against unsettled
  deltas.

## Callback reentrancy

- Hooks run inside PoolManager unlock. A hook that calls back
  into the manager, another pool, or an external protocol holding
  transient state can reenter mid-settlement. Read-only reentrancy
  against price or share readers counts.
- Access-control hooks (allowlist, KYC, time windows): checks in
  beforeSwap but not beforeAddLiquidity, or the reverse. Every
  entry point needs the same gate.
- Dynamic fee hooks: fee set from an oracle or state an attacker
  moves in the same block, fee bounds missing, fee griefing that
  locks LPs in.
- Limit-order and TWAMM-style hooks: order execution price,
  keeper incentives, partial fill accounting, expired order funds
  stuck or claimable by others.

## Proof and kill criteria

Fork-test with the real PoolManager, not a mock. Fuzz swap and
liquidity sequences asserting delta conservation and LP principal
safety. Park it when flags match code, deltas settle to zero on
every path, callbacks cannot move funds outside pool accounting,
and access gates cover every entry point uniformly.

## Lab

`labs/uniswap-v4-forge/` runs the real v4-core `PoolManager`
(v4.0.0, fetched pinned outside the repo because the core is
BUSL-1.1) with two `afterSwap` fee hooks. The vulnerable hook
charges whatever its stored fee value says, so pushing it to
2000 bps skims 20% of swap output past an advertised 10 bps cap.
The safe hook enforces the cap inside `afterSwap`, where the delta
is created. The tests also pin the manager invariants: inconsistent
hook-address flags revert at initialize, and an unsettled delta
reverts the whole unlock. Run it with
`bash labs/uniswap-v4-forge/run.sh`. The older
`labs/uniswap-v4-hooks-proof/` Python model covers the same shapes
plus callback reentrancy in miniature.
