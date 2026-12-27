// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

// ============================================================================
// FORK TEST TEMPLATE (mainnet fork via an RPC from the environment)
// ============================================================================
// Usage:
//   1. Bring your own RPC endpoint (any provider). Never commit the key.
//   2. export MAINNET_RPC_URL="https://..."        # in the shell, never in a file
//   3. (optional) export FORK_BLOCK="19000000"     # pin a block for a stable repro
//   4. cd machine/web3/foundry && forge test --match-contract ForkTest -vvv
//
// Without MAINNET_RPC_URL the tests in this file skip by returning early,
// so local `forge test` stays green with no network. That is deliberate.
//
// The template avoids forge-std on purpose: cheatcodes come through the
// minimal Vm interface below, so `forge build/test` works offline with no
// `forge install`. When the target project already uses forge-std, swap
// this interface for a plain `import "forge-std/Test.sol";`.
//
// WARNING: fork PoCs are for in-scope bounty targets only. A fork is a
// local simulation; it never sends a mainnet transaction. The submit
// decision stays with Jesse. No private key is used here either, since
// vm.prank and vm.deal are local fork cheatcodes, with no access to any
// real account on mainnet.
// ============================================================================

/// @notice Minimal cheatcode interface (a subset of forge-std's Vm).
interface Vm {
    function createFork(string calldata urlOrAlias) external returns (uint256);
    function createFork(string calldata urlOrAlias, uint256 blockNumber) external returns (uint256);
    function selectFork(uint256 forkId) external;
    function envOr(string calldata name, string calldata defaultValue) external returns (string memory);
    function envOr(string calldata name, uint256 defaultValue) external returns (uint256);
    function deal(address account, uint256 newBalance) external;
    function prank(address msgSender) external;
    function label(address account, string calldata newLabel) external;
}

contract ForkTest {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    bool internal forked;

    // TODO(target): point this at the in-scope target contract.
    // address(0) means unset, and the sample tests below skip their asserts.
    address internal constant TARGET = address(0);

    function setUp() public {
        string memory rpc = vm.envOr("MAINNET_RPC_URL", string(""));
        if (bytes(rpc).length == 0) {
            forked = false; // local run without an RPC: skip, do not fail.
            return;
        }
        uint256 forkBlock = vm.envOr("FORK_BLOCK", uint256(0));
        uint256 forkId = forkBlock == 0 ? vm.createFork(rpc) : vm.createFork(rpc, forkBlock);
        vm.selectFork(forkId);
        forked = true;
        if (TARGET != address(0)) vm.label(TARGET, "TARGET");
    }

    /// @notice The most basic check there is: on the fork, the target really has code.
    function test_fork_targetHasCode() public view {
        if (!forked || TARGET == address(0)) return; // skip locally / while unset
        require(TARGET.code.length > 0, "target has no code on fork");
    }

    /// @notice PoC skeleton: fill in the exploit steps here.
    /// The usual shape:
    ///   address attacker = address(0xA77AC6);
    ///   vm.deal(attacker, 10 ether);
    ///   vm.prank(attacker);
    ///   ITarget(TARGET).vulnerableFunction(...);
    ///   require(balanceAfter > balanceBefore, "no profit: bug not reproduced");
    /// The final assert must show a measured impact (balance or state
    /// actually changed). "It did not revert" proves nothing.
    /// (Drop `view` once the PoC calls a state-changing function.)
    function test_fork_pocSkeleton() public view {
        if (!forked || TARGET == address(0)) return; // skip locally / while unset
        // TODO(target): write the PoC here, then assert the impact.
        require(TARGET.code.length > 0, "target has no code on fork");
    }
}
