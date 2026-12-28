# machine/web3: static analysis harness plus Foundry fork/invariant templates

Smart contract hunting kit: quick static analysis with slither, a fork
test template, and an invariant fuzz template. Everything runs locally.
Proof that it ran on this VM lives in
[ANALYSIS-PROOF.md](ANALYSIS-PROOF.md).

## Contents

```text
machine/web3/
├── analyze.sh                  # runs slither (aderyn optional) on contracts
├── contracts/
│   ├── VulnerableVault.sol     # deliberately vulnerable example: reentrancy + missing access control
│   └── SafeVault.sol           # the fixed version, for comparison
├── foundry/
│   ├── foundry.toml            # sample config (solc 0.8.26, fuzz/invariant runs)
│   ├── src/Vault.sol           # sample target for the invariant test
│   └── test/
│       ├── Fork.t.sol          # mainnet fork template via the MAINNET_RPC_URL env var
│       └── ForkReadOnly.t.sol  # read-only fork proof (WETH state, no key, no tx)
│       └── Invariant.t.sol     # invariant fuzz template: handler + ghost variable
├── fork-proof.sh               # public-RPC fork proof + local anvil fixture
├── ANALYSIS-PROOF.md           # real output captured on this VM
└── README.md                   # this file
```

## Tools in use

On this VM the tools already sit in `~/workspace/hunt-machine/bin`
(slither 0.11.6, solc 0.8.26, forge 1.11.0; versions and locations are
in ANALYSIS-PROOF.md). `analyze.sh` looks there first, then on PATH.
Override with `WEB3_BIN=/path/to/bin ./analyze.sh`.

Fresh install from scratch, say after a VM swap:

```bash
# slither + solc
python3 -m venv ~/workspace/hunt-machine/venv-web3
~/workspace/hunt-machine/venv-web3/bin/pip install slither-analyzer
ln -sf ~/workspace/hunt-machine/venv-web3/bin/slither ~/workspace/hunt-machine/bin/slither
curl -fsSL -o ~/workspace/hunt-machine/bin/solc \
  "https://binaries.soliditylang.org/linux-amd64/solc-linux-amd64-v0.8.26+commit.8a97fa7a"
chmod +x ~/workspace/hunt-machine/bin/solc

# forge (foundryup pointed at hunt-machine, away from ~/.foundry)
export FOUNDRY_DIR="$HOME/workspace/hunt-machine/foundry"
curl -fsSL https://foundry.paradigm.xyz | bash
"$FOUNDRY_DIR/bin/foundryup"
for b in forge cast anvil chisel; do ln -sf "$FOUNDRY_DIR/bin/$b" ~/workspace/hunt-machine/bin/$b; done
```

Aderyn is retired and its binary downloads were withdrawn; the v0.6.8
installer says as much and nothing more. Skip chasing it. Slither does
the work here. `analyze.sh` still tries aderyn when a binary happens to
exist, though that path remains unproven.

## Usage

### 1. Static analysis

```bash
cd machine/web3
./analyze.sh                          # the two sample contracts
./analyze.sh path/ToContract.sol      # target contract (several files allowed)
```

Output runs one finding per line, ordered High to Informational.
Exit code: `1` when a High finding shows up, `0` when clean, `2` when
slither is missing. The vulnerable sample draws 6 findings (2 High:
`reentrancy-eth` and `arbitrary-send-eth`); the safe one draws a single
Informational. Keep in mind that slither has no generic "missing access
control" detector. It flags the impact instead, so access control still
needs a manual read.

Real targets with Foundry imports and remappings need slither run from
the project root (`slither .`) so the remappings resolve. Per-file runs
will miss them.

### 2. Invariant fuzz (local, no network)

```bash
cd machine/web3/foundry
~/workspace/hunt-machine/bin/forge test --match-contract InvariantTest -vvv
```

The template pairs a handler with a ghost variable. The handler calls
deposit and withdraw at random, the ghost tracks the totals, and the
invariant checks that the vault balance always matches the ghost. On a
real target, swap `src/Vault.sol` for the target contract, add a handler
function per important entry point, and write invariants that fit the
properties at stake (solvency, totalSupply == sum of balances,
debt <= collateral, and so on). Run count and depth live in the
`[invariant]` section of `foundry.toml`.

### 3. Fork proof (keyless public RPC, or fully local)

```bash
cd machine/web3
./fork-proof.sh public   # fork mainnet at a recent pinned block, read WETH
./fork-proof.sh local    # anvil + sample Vault, fork it, read balance back
```

Proven 2026-12-27: `public` forked block 26722549 through
`https://ethereum-rpc.publicnode.com` with no API key and read WETH
`symbol()` = "WETH" and `totalSupply()` on the fork; the forge test
passed. `local` deployed the sample Vault to a local anvil, deposited
1 ether from anvil's unlocked dev account, forked that anvil at
block 2, and read the balance back through the same test. Honest
limits: public RPCs refuse old archive blocks without a paid token
(block 19000000 returned 403 "Archive requests require a personal
token"), so pin a recent block or bring an archive RPC. The local
fixture proves harness mechanics only, not mainnet state. Neither
mode sends a mainnet transaction or uses a private key.

### 4. Fork test on a real target (bring your own RPC)

```bash
export MAINNET_RPC_URL="https://..."   # your own RPC, never commit the key
export FORK_BLOCK="19000000"           # optional: pin a block for a stable repro
cd machine/web3/foundry
~/workspace/hunt-machine/bin/forge test --match-contract ForkTest -vvv
```

Without `MAINNET_RPC_URL` the fork test skips and local `forge test`
stays green. That skip is deliberate. In `test/Fork.t.sol`, point
`TARGET` at the target contract, fill in the PoC, and assert a measured
impact (balance or state actually changed). "It did not revert" proves
nothing.

The template deliberately avoids forge-std and reaches cheatcodes
through a minimal `Vm` interface, so build and test work offline with
no `forge install`. When the target project already uses forge-std,
swap the interface for a plain `import "forge-std/Test.sol";`.

## Proven working on this VM

- slither 0.11.6 + solc 0.8.26: the vulnerable contract gets flagged
  with 2 High findings, the safe contract comes back clean of
  High/Medium/Low. Verbatim output is in ANALYSIS-PROOF.md.
- forge 1.11.0: the template compiles, the invariant fuzz really runs
  (64 runs, 2048 calls, passing), and the fork test skips cleanly
  without an RPC.

## Unproven bits, stated plainly

- A fork PoC against a real in-scope target contract has not been
  run here. The read-only proof above covers forking and reading
  state; writing a target PoC in Fork.t.sol is still on you, and
  archive-depth forks need an archive RPC.
- Aderyn is not installed, so the aderyn path in `analyze.sh` is
  unproven. Upstream retired it and pulled the binaries.
- Per-file `analyze.sh` suits standalone contracts. A Foundry project
  with complex remappings is better analyzed from the project root.
- The sample contracts are very simple. Other bug classes (oracle
  issues, accounting desync, signature replay, and friends) fall
  outside them; the invariant template is the tool for those.

## Warning

Fork PoCs are for in-scope bounty targets only. A fork is a local
simulation; it never touches mainnet. Never use a real private key or
send a transaction from this harness. Whatever you find here, the
submit decision stays with Jesse.
