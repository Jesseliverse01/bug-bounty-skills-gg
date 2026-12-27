// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

// ============================================================================
// READ-ONLY FORK PROOF
// ============================================================================
// Proves the fork harness can fork a chain and read real state, without
// sending any transaction and without a private key or API key.
//
// Public RPC, pinned recent block (archive blocks usually need a paid
// token on public endpoints; that failure is expected, not a bug):
//   export MAINNET_RPC_URL="https://ethereum-rpc.publicnode.com"
//   export FORK_BLOCK="<recent block number>"
//   cd machine/web3/foundry
//   forge test --match-contract ForkReadOnlyTest -vvv
//
// Defaults: FORK_TARGET is WETH on Ethereum mainnet, and the test reads
// symbol() and totalSupply() at the fork block. Point FORK_TARGET at
// any ERC-20 to read a different token. For the local anvil fixture
// (see ../fork-proof.sh) set FORK_TARGET to the deployed Vault and
// FORK_BALANCE_OF to the depositor; then balances(address) is read
// instead of totalSupply().
//
// Without MAINNET_RPC_URL the test skips, so local `forge test` stays
// green offline. A fork is a local simulation; nothing here can send
// a mainnet transaction.
// ============================================================================

interface VmFork {
    function createFork(string calldata urlOrAlias, uint256 blockNumber)
        external
        returns (uint256);
    function createFork(string calldata urlOrAlias) external returns (uint256);
    function selectFork(uint256 forkId) external;
    function envOr(string calldata name, string calldata defaultValue)
        external
        returns (string memory);
    function envOr(string calldata name, uint256 defaultValue)
        external
        returns (uint256);
    function envOr(string calldata name, address defaultValue)
        external
        returns (address);
}

interface IERC20Read {
    function symbol() external view returns (string memory);
    function totalSupply() external view returns (uint256);
}

interface IVaultRead {
    function balances(address user) external view returns (uint256);
}

contract ForkReadOnlyTest {
    VmFork internal constant vm =
        VmFork(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    // WETH on Ethereum mainnet: a stable, well-known read target.
    address internal constant DEFAULT_TARGET =
        0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2;

    bool internal forked;
    address internal target;
    address internal balanceOf;

    function setUp() public {
        string memory rpc = vm.envOr("MAINNET_RPC_URL", string(""));
        if (bytes(rpc).length == 0) {
            forked = false; // no RPC: skip, do not fail
            return;
        }
        uint256 forkBlock = vm.envOr("FORK_BLOCK", uint256(0));
        uint256 forkId = forkBlock == 0
            ? vm.createFork(rpc)
            : vm.createFork(rpc, forkBlock);
        vm.selectFork(forkId);
        target = vm.envOr("FORK_TARGET", DEFAULT_TARGET);
        balanceOf = vm.envOr("FORK_BALANCE_OF", address(0));
        forked = true;
    }

    function test_fork_readOnlyState() public view {
        if (!forked) return; // skip locally without an RPC
        require(target.code.length > 0, "target has no code on fork");
        if (balanceOf != address(0)) {
            // Local anvil fixture: the deposit must be visible on fork.
            uint256 bal = IVaultRead(target).balances(balanceOf);
            require(bal > 0, "vault balance is zero on fork");
        } else {
            string memory sym = IERC20Read(target).symbol();
            require(bytes(sym).length > 0, "empty symbol on fork");
            uint256 supply = IERC20Read(target).totalSupply();
            require(supply > 0, "totalSupply is zero on fork");
        }
    }
}
