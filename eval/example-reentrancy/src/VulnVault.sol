// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @title Deliberately vulnerable vault, gg eval example (original code)
/// @notice Two planted loss-of-funds bugs for detect-mode evaluation:
///         1. withdraw() sends ETH before zeroing the balance (reentrancy).
///         2. sweep() lets anyone take the whole balance (missing access
///            control). Do not deploy anything resembling this.
contract VulnVault {
    mapping(address => uint256) public balances;
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "nothing");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        balances[msg.sender] = 0; // BUG 1: state updated after external call
    }

    function sweep(address to) external {
        // BUG 2: no onlyOwner check
        (bool ok, ) = to.call{value: address(this).balance}("");
        require(ok, "sweep failed");
    }
}
