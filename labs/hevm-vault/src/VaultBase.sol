// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @notice Shared surface so one symbolic harness can run against both vaults.
/// Accounting is internal (no external token) to keep the formal lab
/// focused on the ledger invariant, not token plumbing.
abstract contract VaultBase {
    address public owner;
    uint256 public totalAssets;
    uint256 public totalSupply;
    uint256 public feeBps;
    mapping(address => uint256) public balanceOf;

    constructor() {
        owner = msg.sender;
    }

    function convertToAssets(uint256 shares) public view virtual returns (uint256);
    function deposit(uint256 amount) external virtual returns (uint256 shares);
    function redeem(uint256 shares) external virtual returns (uint256 assets);
    function setFeeBps(uint256 newFeeBps) external virtual;
}

