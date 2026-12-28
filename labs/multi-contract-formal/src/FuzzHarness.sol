// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {System} from "./System.sol";

/// @notice Stateful-fuzz harness shared by Echidna and Medusa. The
/// harness is the funded actor; senders rotate but funds and shares
/// sit here so approvals stay valid across sequences. The system
/// under test is still five contracts talking to each other.
abstract contract FuzzHarnessBase {
    System public system;
    uint256 public ghostDeposited;
    uint256 public ghostWithdrawn;

    constructor(bool vulnerable) {
        system = new System(vulnerable);
        system.token().mint(address(this), 1e30);
        system.token().approve(address(system.router()), type(uint256).max);
        system.token().approve(address(system.vault()), type(uint256).max);
    }

    function _bound(uint256 x, uint256 lo, uint256 hi) internal pure returns (uint256) {
        if (x < lo || x > hi) return lo + (x % (hi - lo + 1));
        return x;
    }

    function depositViaRouter(uint256 amount) external {
        amount = _bound(amount, 100, 1e24);
        system.router().depositVia(system.vault(), amount);
        ghostDeposited += amount;
    }

    function depositDirect(uint256 amount) external {
        amount = _bound(amount, 100, 1e24);
        system.vault().deposit(amount, address(this));
        ghostDeposited += amount;
    }

    function withdraw(uint256 shares) external {
        uint256 held = system.vault().sharesOf(address(this));
        if (held == 0) return;
        shares = _bound(shares, 1, held);
        // The vulnerable vault may not hold enough to pay; a revert
        // here is the insolvency showing up, not a harness bug.
        try system.vault().withdraw(shares) returns (uint256 payout) {
            ghostWithdrawn += payout;
        } catch {}
    }

    function movePrice(uint256 price) external {
        price = _bound(price, 0.5e18, 2e18);
        system.setPrice(price);
    }

    function donate(uint256 amount) external {
        amount = _bound(amount, 1, 1e24);
        system.token().transfer(address(system.vault()), amount);
    }

    function _solvent() internal view returns (bool) {
        return system.vault().solvent();
    }

    function _collectorConsistent() internal view returns (bool) {
        return system.collector().totalCollected()
            == system.token().balanceOf(address(system.collector()));
    }
}

contract SafeFuzzHarness is FuzzHarnessBase {
    constructor() FuzzHarnessBase(false) {}

    function echidna_solvency() public view returns (bool) {
        return _solvent();
    }

    function echidna_collectorLedger() public view returns (bool) {
        return _collectorConsistent();
    }

    function property_solvency() public view returns (bool) {
        return _solvent();
    }

    function property_collectorLedger() public view returns (bool) {
        return _collectorConsistent();
    }
}

contract VulnerableFuzzHarness is FuzzHarnessBase {
    constructor() FuzzHarnessBase(true) {}

    /// Expected to FAIL: the counterexample sequence is the point.
    function echidna_solvency() public view returns (bool) {
        return _solvent();
    }

    function echidna_collectorLedger() public view returns (bool) {
        return _collectorConsistent();
    }

    function property_solvency() public view returns (bool) {
        return _solvent();
    }

    function property_collectorLedger() public view returns (bool) {
        return _collectorConsistent();
    }
}
