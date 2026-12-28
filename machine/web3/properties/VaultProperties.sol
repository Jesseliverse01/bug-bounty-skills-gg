// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {MockERC20, Actor} from "./ERC20Properties.sol";

/// @title Share-vault property template (gg original)
/// @notice Mock vault uses a virtual-share offset (ERC-4626 style) against
///         first-depositor inflation. Properties: solvency, share-price
///         monotonicity absent losses, no shares for zero assets, and a
///         bounded deposit->redeem roundtrip loss. When adapting to a real
///         vault, delete the mock, keep handlers/ghosts, and re-derive the
///         roundtrip bound from the target's rounding rules; do not copy
///         the bound blindly.

contract MockVault {
    MockERC20 public asset;
    uint256 public totalShares;
    mapping(address => uint256) public sharesOf;
    uint256 internal constant OFFSET = 1000;

    constructor(MockERC20 asset_) {
        asset = asset_;
    }

    function totalAssets() public view returns (uint256) {
        return asset.balanceOf(address(this));
    }

    function convertToShares(uint256 assets) public view returns (uint256) {
        return (assets * (totalShares + OFFSET)) / (totalAssets() + OFFSET);
    }

    function convertToAssets(uint256 shares) public view returns (uint256) {
        return (shares * (totalAssets() + OFFSET)) / (totalShares + OFFSET);
    }

    function deposit(uint256 assets) external returns (uint256 shares) {
        require(assets > 0, "zero");
        shares = convertToShares(assets);
        require(shares > 0, "dust");
        require(asset.transferFrom(msg.sender, address(this), assets), "pull");
        totalShares += shares;
        sharesOf[msg.sender] += shares;
    }

    function redeem(uint256 shares) external returns (uint256 assets) {
        require(shares > 0 && sharesOf[msg.sender] >= shares, "shares");
        assets = convertToAssets(shares);
        sharesOf[msg.sender] -= shares;
        totalShares -= shares;
        require(asset.transfer(msg.sender, assets), "push");
    }
}

contract VaultProperties {
    MockERC20 public asset;
    MockVault public vault;
    Actor[3] public actors;
    uint256 public ghostLastPrice; // assets per 1e18 shares, scaled

    constructor() {
        asset = new MockERC20();
        vault = new MockVault(asset);
        for (uint256 i = 0; i < 3; i++) {
            actors[i] = new Actor();
            asset.mint(address(actors[i]), 1e24);
            actors[i].callToken(
                address(asset), abi.encodeCall(MockERC20.approve, (address(vault), type(uint256).max))
            );
        }
        ghostLastPrice = _price();
    }

    function _price() internal view returns (uint256) {
        return vault.convertToAssets(1e18);
    }

    function _checkPriceMonotonic() internal {
        uint256 p = _price();
        // No loss handler exists in this mock, so price may only rise
        // (donations/yield) or stay; a drop means value leaked.
        assert(p >= ghostLastPrice);
        ghostLastPrice = p;
    }

    function handler_deposit(uint8 who, uint256 amount) public {
        Actor a = actors[who % 3];
        uint256 bal = asset.balanceOf(address(a));
        if (bal == 0) return;
        amount = 1 + (amount % bal);
        uint256 sharesBefore = vault.sharesOf(address(a));
        bool ok = a.callToken(address(vault), abi.encodeCall(MockVault.deposit, (amount)));
        if (ok) assert(vault.sharesOf(address(a)) > sharesBefore);
        _checkPriceMonotonic();
    }

    function handler_redeem(uint8 who, uint256 shares) public {
        Actor a = actors[who % 3];
        uint256 held = vault.sharesOf(address(a));
        if (held == 0) return;
        shares = 1 + (shares % held);
        bool ok = a.callToken(address(vault), abi.encodeCall(MockVault.redeem, (shares)));
        assert(ok);
        _checkPriceMonotonic();
    }

    /// @notice Donation/yield: assets arrive without new shares.
    function handler_donate(uint8 who, uint256 amount) public {
        Actor a = actors[who % 3];
        uint256 bal = asset.balanceOf(address(a));
        if (bal == 0) return;
        amount = amount % (bal + 1);
        bool ok = a.callToken(
            address(asset), abi.encodeCall(MockERC20.transfer, (address(vault), amount))
        );
        assert(ok);
        _checkPriceMonotonic();
    }

    /// @notice Immediate roundtrip must not create value, and loss is dust.
    function handler_roundtrip(uint8 who, uint256 amount) public {
        Actor a = actors[who % 3];
        uint256 bal = asset.balanceOf(address(a));
        if (bal < 1e12) return;
        amount = 1e12 + (amount % (bal - 1e12 + 1));
        uint256 before = asset.balanceOf(address(a));
        uint256 sharesBefore = vault.sharesOf(address(a));
        bool ok = a.callToken(address(vault), abi.encodeCall(MockVault.deposit, (amount)));
        if (!ok) return;
        uint256 shares = vault.sharesOf(address(a)) - sharesBefore;
        ok = a.callToken(address(vault), abi.encodeCall(MockVault.redeem, (shares)));
        assert(ok);
        uint256 afterBal = asset.balanceOf(address(a));
        assert(afterBal <= before); // no free money
        assert(before - afterBal <= amount / 1000 + 10); // bounded dust
    }

    function echidna_vault_solvent() public view returns (bool) {
        // Everything owed to shareholders is actually in the vault
        // (allow 1 wei of rounding dust per the offset math).
        return vault.totalAssets() + 1 >= vault.convertToAssets(vault.totalShares());
    }

    function echidna_no_shares_without_assets() public view returns (bool) {
        return vault.totalShares() == 0 || vault.totalAssets() > 0;
    }
}
