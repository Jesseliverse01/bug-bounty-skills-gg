---
name: deployment-config-audit
description: Census of what is actually deployed versus what was audited — initializer state, proxy admin, privileged addresses, timelocks, multisig signers, config values, chain ids, and feature flags. Use on every Web3 target before deep code review and on Web2 targets with environment-driven trust decisions.
---

# Deployment and Config Audit

Audited code deployed wrong is still wrong. A large share of real
Criticals are not logic bugs; they are an uninitialized proxy, an
EOA holding an admin key, a config value nobody rotated, or a
deployment that never matched the audited commit. Census first.
It is cheap and it pays.

## The census

List every trust-bearing fact and where it lives:

- Proxy type, implementation address, proxy admin, upgrade path,
  and who can call it today, on-chain, not in the docs.
- Initializer state: initialized once, reinitializer version,
  initialization locked on the implementation itself.
- Every privileged role: owner, guardian, pauser, minter, oracle
  setter, fee setter, bridge relayer. Address, type (EOA, multisig,
  timelock, contract), signer count and threshold for multisigs.
- Timelock delay per action. A timelock that guards upgrades but
  not parameter changes guards the wrong door.
- Config values that move money: collateral factors, liquidation
  thresholds, fee rates, caps, oracle addresses, heartbeat and
  deviation bounds, allowlists.
- Chain id, domain separators, and cross-chain counterparts. A
  config copied from testnet or another chain is a finding waiting
  for a signature.
- Feature flags and environment switches that change trust
  decisions: debug modes, bypass lists, maintenance switches,
  admin backdoors left from launch.

## Diff against the audited state

1. Compare deployed bytecode to the audited commit. Verified source
   on an explorer is a claim; bytecode hash is evidence.
2. Compare constructor and initializer arguments to the deployment
   script in the repo. Drift here is where wrong oracle and wrong
   owner bugs live.
3. Read recent privileged transactions. A parameter changed last
   week by an EOA tells you more than the governance docs.
4. Snapshot everything with `machine/manifest.py create
   --config-file deployment.json`. JSON keys are recorded with
   secret-looking values redacted, so a retest diff shows exactly
   which keys moved.

## What pays

- Uninitialized or reinitializable proxy, implementation takeover.
- Admin or owner still an EOA, or a multisig with threshold 1,
  or signers that are the same person wearing three hats.
- Timelock delay zero, or bypassable through a second privileged
  path with no delay.
- Oracle, router, or vault address pointing at a contract nobody
  audited, a test deployment, or an address the team does not
  control.
- Config values outside the documented safe range: collateral
  factor at 100%, caps at zero or infinity, heartbeat so long the
  price is archaeology.
- Upgrade performed without the announced delay, or implementation
  changed while the docs still show the old one.
- Web2 mirror: production running debug flags, staging credentials
  valid in production, admin allowlist containing a shared or
  departed account.

## Negative control and kill criteria

The census is clean when deployed bytecode matches audited source,
every privileged address is the documented timelock or multisig
with a sane threshold, initializer state is locked, and config
values sit inside documented ranges. If all of that holds, record
it in the manifest and move to code review. Do not report
"centralization risk" as a finding unless the program pays for it;
report the concrete reachable abuse or park it.
