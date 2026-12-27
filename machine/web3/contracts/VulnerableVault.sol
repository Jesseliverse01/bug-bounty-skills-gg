// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

/// @title VulnerableVault
/// @notice Deliberately vulnerable example for testing static analysis
///         (slither/aderyn). Never use it anywhere outside a local lab.
/// @dev Two planted bugs:
///      1. Reentrancy in withdraw(): ETH goes out before the balance is
///         zeroed, so the receiving contract can call withdraw() again
///         and again.
///      2. Missing access control: anyone can call setOwner() and
///         drainAll(), with no owner check at all.
contract VulnerableVault {
    address public owner;
    mapping(address => uint256) public balances;

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    /// @notice VULNERABLE (reentrancy): external interaction before the state update.
    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "no balance");

        // BUG: ETH is sent first, the balance zeroed only afterwards.
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");

        balances[msg.sender] = 0;
    }

    /// @notice VULNERABLE (missing access control): anyone can replace the owner.
    function setOwner(address newOwner) external {
        owner = newOwner;
    }

    /// @notice VULNERABLE (missing access control): anyone can drain the vault.
    function drainAll(address payable to) external {
        (bool ok, ) = to.call{value: address(this).balance}("");
        require(ok, "drain failed");
    }
}
