// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {VaultBase} from "./VaultBase.sol";

/// @notice Deliberately broken twin. Two planted bugs:
/// 1. Accounting desync: deposit credits full shares but only books
///    half the assets, while convertToAssets still prices shares 1:1.
///    Claims (convertToAssets(totalSupply)) exceed held assets.
/// 2. Access control: anyone can set the fee.
contract VulnerableVault is VaultBase {
    function convertToAssets(uint256 shares) public pure override returns (uint256) {
        return shares; // BUG: ignores the real asset backing
    }

    function deposit(uint256 amount) external override returns (uint256 shares) {
        require(amount > 0, "zero deposit");
        shares = amount;
        totalAssets += amount / 2; // BUG: books half, credits full
        totalSupply += shares;
        balanceOf[msg.sender] += shares;
    }

    function redeem(uint256 shares) external override returns (uint256 assets) {
        require(shares > 0 && balanceOf[msg.sender] >= shares, "bad redeem");
        assets = shares;
        balanceOf[msg.sender] -= shares;
        totalSupply -= shares;
        totalAssets -= assets; // underflows once claims exceed assets
    }

    function setFeeBps(uint256 newFeeBps) external override {
        // BUG: no owner check
        require(newFeeBps <= 10_000, "fee too high");
        feeBps = newFeeBps;
    }
}
