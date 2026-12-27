// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

// ============================================================================
// INVARIANT FUZZ TEST TEMPLATE (handler + ghost variable)
// ============================================================================
// Usage:
//   cd machine/web3/foundry && forge test --match-contract InvariantTest -vvv
//   Run count and depth live in the [invariant] section of foundry.toml.
//
// The basic idea:
//   - The handler is the contract that calls target functions at random
//     (fuzzing), with inputs bounded to sensible ranges.
//   - Ghost variables are the handler's shadow ledger (total deposits and
//     withdrawals), and they must always agree with target state.
//   - Foundry checks every invariant_* function after each call sequence.
//     When a sequence breaks an invariant, Foundry hands back a
//     counterexample with the exact call order, ready to reproduce.
//
// For a real target, swap Vault for the in-scope contract, add a handler
// function per important entry point (deposit, withdraw, borrow, repay,
// liquidate, and so on), and write invariants that match the properties
// at stake (solvency, totalSupply == sum of balances, debt <= collateral).
//
// No forge-std here either, same as Fork.t.sol: cheatcodes via the Vm
// interface.
// ============================================================================

import {Vault} from "../src/Vault.sol";

/// @notice Minimal cheatcode interface (a subset of forge-std's Vm).
interface Vm {
    function deal(address account, uint256 newBalance) external;
    function prank(address msgSender) external;
}

/// @notice Handler: the only contract Foundry fuzzes.
contract VaultHandler {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    Vault public vault;
    address[] public actors;

    // Ghost variables: the shadow ledger everything gets checked against.
    uint256 public ghost_deposited;
    uint256 public ghost_withdrawn;
    uint256 public ghost_depositCalls;
    uint256 public ghost_withdrawCalls;

    constructor(Vault _vault) {
        vault = _vault;
        actors.push(address(0xA11CE));
        actors.push(address(0xB0B));
        actors.push(address(0xCAFE));
    }

    function _actor(uint8 seed) internal view returns (address) {
        return actors[uint256(seed) % actors.length];
    }

    /// @dev Hand-rolled bound, standing in for forge-std's StdUtils.bound.
    function _bound(uint256 x, uint256 lo, uint256 hi) internal pure returns (uint256) {
        if (x < lo) return lo + (x % (hi - lo + 1));
        if (x > hi) return lo + (x % (hi - lo + 1));
        return x;
    }

    function deposit(uint256 amount, uint8 actorSeed) external {
        amount = _bound(amount, 1, 10 ether);
        address actor = _actor(actorSeed);
        vm.deal(actor, amount);
        vm.prank(actor);
        vault.deposit{value: amount}();
        ghost_deposited += amount;
        ghost_depositCalls++;
    }

    function withdraw(uint8 actorSeed) external {
        address actor = _actor(actorSeed);
        uint256 bal = vault.balances(actor);
        if (bal == 0) return;
        vm.prank(actor);
        vault.withdraw();
        ghost_withdrawn += bal;
        ghost_withdrawCalls++;
    }
}

contract InvariantTest {
    Vault internal vault;
    VaultHandler internal handler;
    address[] private _targets;

    function setUp() public {
        vault = new Vault();
        handler = new VaultHandler(vault);
        // Only the handler gets fuzzed, never the vault directly.
        _targets.push(address(handler));
    }

    /// @notice Forge reads this getter to learn which contracts to fuzz
    /// (the StdInvariant pattern from forge-std; this is no cheatcode).
    function targetContracts() external view returns (address[] memory) {
        return _targets;
    }

    /// @notice Solvency: ETH in the vault must equal deposits minus
    /// withdrawals, exactly. A reentrancy or accounting bug breaks this.
    function invariant_solvency() public view {
        uint256 expected = handler.ghost_deposited() - handler.ghost_withdrawn();
        require(address(vault).balance == expected, "solvency broken: vault balance != ghost net");
    }

    /// @notice The ghost must never go negative: withdrawals stay under deposits.
    function invariant_ghostConsistent() public view {
        require(
            handler.ghost_withdrawn() <= handler.ghost_deposited(),
            "ghost broken: withdrawn > deposited"
        );
    }
}
