# Uniswap v4 CREATE2 salt mining: the hook address is the permission set

A v4 hook's permissions are not stored in a registry. They are the
low 14 bits of the hook address: `ALL_HOOK_MASK = (1 << 14) - 1`,
`AFTER_SWAP_FLAG = 1 << 6`, `AFTER_SWAP_RETURNS_DELTA_FLAG = 1 << 2`,
and one bit per callback down to `1 << 0`. The PoolManager reads
those bits to decide which callbacks to invoke, and a hook whose
constructor validates its permissions reverts unless the address
bits match the declared set exactly, no missing bits and no extra
ones. A plain CREATE deployment therefore reverts with probability
16,383 in 16,384. Deploying a hook means mining a CREATE2 salt
until `keccak256(0xff ++ deployer ++ salt ++ keccak256(initCode))`
lands on an address carrying exactly the wanted bits. This lab does
that search for real, twice: in Solidity inside a Forge test that
then deploys through CREATE2 and checks the landed address, and in
a standalone Python miner run against the compiled hook bytecode.

Note the arithmetic auditors get wrong: exact match on 14 bits
costs about 16,384 tries on average no matter how few permissions
the hook wants, because every unwanted bit also has to come out
zero. A two-flag hook is not cheaper to mine than a ten-flag hook.

## Run it

```bash
bash labs/uniswap-v4-create2/run.sh
```

That runs the Forge tests, the Python miner's self-test (Keccak-256
vectors plus the EIP-1014 CREATE2 example, since `hashlib.sha3_256`
is NIST SHA-3 and would silently mine for the wrong addresses), and
then the miner itself against the Foundry artifact's creation code
with the test fixture's manager argument, through the canonical
CREATE2 deployer. For your own hook:

```bash
python3 labs/uniswap-v4-create2/mine_salt.py \
    --forge-artifact out/YourHook.sol/YourHook.json \
    --args <abi-encoded constructor arguments, hex> \
    --deployer 0x4e59b44847b379578588920cA78FbF26c0B4956C \
    --flags afterSwap,afterSwapReturnDelta
```

The miner refuses flag sets the PoolManager would reject, such as a
return-delta flag without its action flag. Pure Python runs at
roughly 2,800 tries per second here, so a typical search takes
seconds; production miners parallelize the same loop in Rust or on
a GPU, but the search space does not change.

## Recorded result

Run on 2026-12-28 WIB with forge 1.5.1, solc 0.8.24, Python 3.12:

```text
Ran 3 tests for test/Create2Mining.t.sol:Create2MiningTest
[PASS] testMinedSaltDeploysHookOnFlaggedAddress()
[PASS] testPlainCreateAlmostAlwaysMissesFlags()
[PASS] testUnminedSaltRevertsInConstructor()
Suite result: ok. 3 passed; 0 failed; 0 skipped

self-test PASS: keccak256 vectors and EIP-1014 CREATE2 example
deployer:       0x4e59b44847b379578588920ca78fbf26c0b4956c
init code:      out/AfterSwapHook.sol/AfterSwapHook.json creation code (510 bytes) + args
init code hash: 0x7958b324fecb47d07e9f758fd7582a360bfbc25524ea76eafa7d27c4c4efcae2
flags:          afterSwap, afterSwapReturnDelta = 0x0044 (exact match on low 14 bits, mask 0x3fff)
salt:           3830 (0x0000000000000000000000000000000000000000000000000000000000000ef6)
hook address:   0xbe30368f9584f5b02973bcbac455c0b856a40044
address flags:  0x0044 == wanted 0x0044
tries:          3831 in 1.36s (2,819/s, pure Python)
```

The mined address ends in `0044`, which is the flag set showing
through. `cast compute-address` with the same salt, init code hash,
and deployer returns the same address, so the Python Keccak and the
EVM agree. The Forge test mines against its own freshly deployed
CREATE2 deployer, deploys the hook at the predicted address, and
checks the manager-only callback; an unmined salt reverts in the
hook constructor, which is the failure mining exists to avoid.

## Audit notes and limits

The hook here is a minimal shape, one callback and the constructor
flag check, not the full `IHooks` surface; `labs/uniswap-v4-forge`
runs real hooks against v4-core interfaces, and
`labs/uniswap-v4-hooks-proof` models the accounting failures. What
this lab proves is the deployment mechanics: flag encoding, salt
search, address prediction, and constructor enforcement.

For an audit, the mined address cuts both ways. It proves the
deployer chose the address, so verify the deployed bytecode is the
audited hook and not a lookalike with the same flags. Check the
flag bits against the callbacks actually implemented, including
return-delta bits that let a hook move amounts. And remember the
salt commits to the init code: constructor arguments are part of
the mined hash, so a hook mined for one PoolManager address cannot
be redeployed for another without mining again.
