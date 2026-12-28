// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Small symbolic-execution target for the Kontrol lab.
///
/// The property under test is the one symbolic execution is good at
/// and fuzzing only samples: for every deposit and withdrawal
/// amount, a user can never withdraw more than they deposited, and
/// the vault's accounting total always equals the sum it owes. The
/// vulnerable twin drops the balance check, so the same property
/// has a counterexample a symbolic run should find and a concrete
/// run only finds if it happens to pick the right amounts.
contract Vault {
    mapping(address => uint256) public balances;
    uint256 public totalOwed;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
        totalOwed += msg.value;
    }

    function withdraw(uint256 _amount) external {
        require(balances[msg.sender] >= _amount, "insufficient balance");
        balances[msg.sender] -= _amount;
        totalOwed -= _amount;
        (bool success,) = msg.sender.call{value: _amount}("");
        require(success, "transfer failed");
    }

    receive() external payable {}
}

contract VulnerableVault {
    mapping(address => uint256) public balances;
    uint256 public totalOwed;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
        totalOwed += msg.value;
    }

    /// @notice No balance check. Solidity 0.8 checked arithmetic
    /// still reverts on underflow, so the drain needs the unchecked
    /// block, which is exactly the shape this bug takes in the wild
    /// when someone "optimizes" a subtraction they believe is safe.
    function withdraw(uint256 _amount) external {
        unchecked {
            balances[msg.sender] -= _amount;
            totalOwed -= _amount;
        }
        (bool success,) = msg.sender.call{value: _amount}("");
        require(success, "transfer failed");
    }

    receive() external payable {}
}
