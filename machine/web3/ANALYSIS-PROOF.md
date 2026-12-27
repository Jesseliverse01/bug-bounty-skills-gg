# Analysis proof: machine/web3

Run locally on this VM, 2026-12-27 16:34 WIB. No live RPC, no mainnet,
no keys.

## Tools

| Tool | Version | Location |
|---|---|---|
| slither | 0.11.6 | `~/workspace/hunt-machine/bin/slither` → venv `~/workspace/hunt-machine/venv-web3` (105M) |
| solc | 0.8.26+commit.8a97fa7a.Linux.g++ | `~/workspace/hunt-machine/bin/solc` (official binary from binaries.soliditylang.org) |
| forge | 1.11.0 (commit a85487150c92bfc121bd8e574288c60373253c0c) | `~/workspace/hunt-machine/bin/forge` → `~/workspace/hunt-machine/foundry` (327M, via foundryup with `FOUNDRY_DIR` pointed at hunt-machine) |
| aderyn | not installed | see the note below |
| cargo | absent from this VM | left uninstalled (heavy, and aderyn is retired anyway) |
| python3 / pip | 3.12.3 / 24.0 | already present from the start |

A note on aderyn: the last Cyfrin/aderyn release is `aderyn-v0.6.8`,
but its binary assets were withdrawn. All that remains is a `.sha256`
file, `source.tar.gz`, and `aderyn-installer.sh`, and the installer now
says only this:

```text
Aderyn has been retired and is no longer maintained.
Official CLI installation and update downloads have been withdrawn.
```

The `aderyn-x86_64-unknown-linux-gnu.tar.xz` tarball URL in that
release answers 404, so aderyn can no longer be installed from a
binary release. `analyze.sh` still tries aderyn optionally if a binary
ever turns up in `~/workspace/hunt-machine/bin` or on PATH, but that
path has not been proven on this VM.

## Static analysis: vulnerable vs safe

Command:

```bash
cd machine/web3
./analyze.sh
```

Output verbatim (exit code 1, because High findings exist):

```text
slither: 0.11.6  (/home/hatch/workspace/hunt-machine/bin/slither)
solc:    Version: 0.8.26+commit.8a97fa7a.Linux.g++  (/home/hatch/workspace/hunt-machine/bin/solc)

=== /home/hatch/workspace/bug-bounty-skills-reset/machine/web3/contracts/VulnerableVault.sol ===
  [High] arbitrary-send-eth (Medium confidence) VulnerableVault.drainAll(address) (contracts/VulnerableVault.sol#43-46) sends eth to arbitrary user
  [High] reentrancy-eth (Medium confidence) Reentrancy in VulnerableVault.withdraw() (contracts/VulnerableVault.sol#26-35):
  [Low] missing-zero-check (Medium confidence) VulnerableVault.setOwner(address).newOwner (contracts/VulnerableVault.sol#38) lacks a zero-check on :
  [Low] missing-zero-check (Medium confidence) VulnerableVault.drainAll(address).to (contracts/VulnerableVault.sol#43) lacks a zero-check on :
  [Informational] low-level-calls (High confidence) Low level call in VulnerableVault.drainAll(address) (contracts/VulnerableVault.sol#43-46):
  [Informational] low-level-calls (High confidence) Low level call in VulnerableVault.withdraw() (contracts/VulnerableVault.sol#26-35):
  total: 6 findings, 2 High

=== /home/hatch/workspace/bug-bounty-skills-reset/machine/web3/contracts/SafeVault.sol ===
  [Informational] low-level-calls (High confidence) Low level call in SafeVault.withdraw() (contracts/SafeVault.sol#42-51):
  total: 1 findings, 0 High

RESULT: 2 High findings. Exit 1.
```

Reading the result honestly:

- Reentrancy gets flagged exactly: `reentrancy-eth` High in
  `withdraw()`.
- Slither has no generic detector for missing access control. What it
  flags is the impact: `arbitrary-send-eth` High in `drainAll()`
  (anyone can drain to any address), plus `missing-zero-check` Low in
  `setOwner()` and `drainAll()`. So "no access-control finding" tells
  you nothing about whether access control is sound. Read it manually.
- SafeVault is not finding-free either. One Informational
  `low-level-calls` remains, which is expected since withdraw uses
  `.call`. Zero High/Medium/Low, though.

## Foundry template: local build + test

Command (no `MAINNET_RPC_URL`, so the fork test skips by design):

```bash
cd machine/web3/foundry
~/workspace/hunt-machine/bin/forge test --use ~/workspace/hunt-machine/bin/solc -vv
```

Output verbatim (exit code 0):

```text
Compiling 3 files with Solc 0.8.26
Compiler run successful!
[PASS] test_fork_pocSkeleton() (gas: 2287)
[PASS] test_fork_targetHasCode() (gas: 2309)
Suite result: ok. 2 passed; 0 failed; 0 skipped
[PASS] invariant_ghostConsistent
[PASS] invariant_solvency
 InvariantTest invariants (runs: 64, calls: 2048, reverts: 0)
Suite result: ok. 1 passed; 0 failed; 0 skipped
```

What this proves: the template compiles, the invariant fuzz really
runs (64 runs, 2048 handler calls across deposit and withdraw), and
the fork test skips cleanly without an RPC. What it does not prove: a
fork against a real mainnet RPC, deliberately untested here under the
no-live-RPC rule. The `--use` flag makes forge pick up the existing
solc instead of downloading its own; without it, forge downloads solc
0.8.26 into its cache, which is normal.
