// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {VaultBase} from "./VaultBase.sol";

/// @notice Correct share accounting: shares are priced off the live
/// asset/supply ratio, redeem pays the same ratio back, fee config is
/// owner-only. Solvency: convertToAssets(totalSupply) <= totalAssets.
contract SafeVault is VaultBase {
    function convertToAssets(uint256 shares) public view override returns (uint256) {
        if (totalSupply == 0) return shares;
        return (shares * totalAssets) / totalSupply;
    }

    function deposit(uint256 amount) external override returns (uint256 shares) {
        require(amount > 0, "zero deposit");
        shares = totalSupply == 0 ? amount : (amount * totalSupply) / totalAssets;
        require(shares > 0, "zero shares");
        totalAssets += amount;
        totalSupply += shares;
        balanceOf[msg.sender] += shares;
    }

    function redeem(uint256 shares) external override returns (uint256 assets) {
        require(shares > 0 && balanceOf[msg.sender] >= shares, "bad redeem");
        assets = convertToAssets(shares);
        balanceOf[msg.sender] -= shares;
        totalSupply -= shares;
        totalAssets -= assets;
    }

    function setFeeBps(uint256 newFeeBps) external override {
        require(msg.sender == owner, "not owner");
        require(newFeeBps <= 10_000, "fee too high");
        feeBps = newFeeBps;
    }
}

