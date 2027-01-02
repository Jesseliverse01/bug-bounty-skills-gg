// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.26;

import {Vault} from "../src/Vault.sol";

/// Plain forge test, no forge-std dependency: a test passes
/// when it returns, fails when it reverts.
contract VaultTest {
    Vault internal vault;

    function setUp() public {
        vault = new Vault();
    }

    function testDepositWithdraw() public {
        vault.deposit{value: 1 ether}();
        require(vault.balanceOf(address(this)) == 1 ether, "bal");
        require(vault.total() == 1 ether, "total");
        vault.withdraw(1 ether);
        require(vault.balanceOf(address(this)) == 0, "drained");
        require(vault.total() == 0, "total zero");
    }

    function testOverdrawReverts() public {
        vault.deposit{value: 1 ether}();
        try vault.withdraw(2 ether) {
            revert("overdraw should revert");
        } catch {
            require(vault.total() == 1 ether, "funds intact");
        }
    }

    receive() external payable {}
}
