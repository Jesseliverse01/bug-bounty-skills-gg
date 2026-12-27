// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Vault, VulnerableVault} from "../src/Vault.sol";

interface Vm {
    function deal(address, uint256) external;
    function prank(address) external;
    function assume(bool) external;
}

/// @notice Symbolic-style properties, written the way Kontrol
/// consumes Foundry tests: amounts arrive as test arguments, which
/// Kontrol treats as symbolic values and Forge treats as fuzz
/// inputs. The same file therefore runs concretely under
/// `forge test` today and symbolically under `kontrol prove` once
/// Kontrol is installed. The concrete run samples the property; it
/// does not prove it, and the README says so plainly.
contract VaultSymbolicTest {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    address internal constant USER = address(0x1234);
    address internal constant ATTACKER = address(0xA77AC);

    /// @notice For all deposit/withdraw pairs, withdrawing at most
    /// the deposit leaves accounting exact.
    function testWithdrawNeverExceedsDeposit(uint256 _deposit, uint256 _withdraw) public {
        vm.assume(_deposit <= 100 ether);
        vm.assume(_withdraw <= _deposit);

        Vault vault = new Vault();
        vm.deal(USER, _deposit);
        vm.prank(USER);
        vault.deposit{value: _deposit}();

        uint256 before = USER.balance;
        vm.prank(USER);
        vault.withdraw(_withdraw);

        require(USER.balance == before + _withdraw, "payout mismatch");
        require(vault.balances(USER) == _deposit - _withdraw, "balance mismatch");
        require(vault.totalOwed() == _deposit - _withdraw, "total mismatch");
    }

    /// @notice For all amounts, withdrawing more than the deposit
    /// reverts and moves nothing. This is the property the
    /// vulnerable twin breaks.
    function testOverdrawAlwaysReverts(uint256 _deposit, uint256 _extra) public {
        vm.assume(_deposit <= 100 ether);
        vm.assume(_extra > 0 && _extra <= 100 ether);

        Vault vault = new Vault();
        vm.deal(USER, _deposit);
        vm.prank(USER);
        vault.deposit{value: _deposit}();
        vm.deal(address(vault), address(vault).balance + 100 ether);

        vm.prank(USER);
        try vault.withdraw(_deposit + _extra) {
            revert("overdraw should have reverted");
        } catch {}
        require(vault.balances(USER) == _deposit, "balance changed on revert");
    }

    /// @notice Concrete counterexample against the vulnerable twin,
    /// so the lab shows the bug even without a symbolic engine:
    /// deposit 1, withdraw 5, keep the difference.
    function testVulnerableVaultConcreteDrain() public {
        VulnerableVault vault = new VulnerableVault();
        vm.deal(address(vault), 10 ether);
        vm.deal(ATTACKER, 1 ether);

        vm.prank(ATTACKER);
        vault.deposit{value: 1 ether}();
        vm.prank(ATTACKER);
        vault.withdraw(5 ether);

        require(ATTACKER.balance == 5 ether, "attacker should hold the drain");
    }
}
