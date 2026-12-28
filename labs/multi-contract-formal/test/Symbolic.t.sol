// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {DSTest} from "ds-test/test.sol";
import {System} from "../src/System.sol";

/// Symbolic lanes inherit the deployed system instead of deploying
/// inside the proof, the same shape as labs/hevm-vault: Forge emits
/// a deployCode cheatcode for `new` that symbolic engines do not
/// model. The five contracts still call each other for real.
///
/// Halmos runs `check_*`, hevm runs `prove_*`. Same property, two
/// engines: after a router deposit at any bounded amount and any
/// bounded oracle price, share claims never exceed vault holdings.

contract SafeSymbolicTest is DSTest, System {
    constructor() System(false) {
        token.mint(address(this), 1e30);
        token.approve(address(router), type(uint256).max);
        token.approve(address(vault), type(uint256).max);
    }

    function check_safeSolvency(uint256 amount, uint256 price) public {
        require(amount >= 100 && amount <= 1e12);
        require(price >= 0.5e18 && price <= 2e18);
        this.setPrice(price);
        router.depositVia(vault, amount);
        assert(vault.solvent());
        assert(collector.totalCollected() == token.balanceOf(address(collector)));
    }

    /// hevm lane: direct vault deposit, symbolic amount only. The
    /// router + symbolic-price shape exceeds hevm 0.55.1 iteration
    /// bounds on this system (all branches reverted, max iterations);
    /// Halmos proves that wider shape above. Same five contracts,
    /// narrower symbolic surface, stated honestly.
    function prove_safeSolvency(uint256 amount) public {
        require(amount >= 100 && amount <= 10_000);
        vault.deposit(amount, address(this));
        assert(vault.solvent());
    }
}

contract VulnerableSymbolicTest is DSTest, System {
    constructor() System(true) {
        token.mint(address(this), 1e30);
        token.approve(address(router), type(uint256).max);
        token.approve(address(vault), type(uint256).max);
    }

    /// Expected to FAIL in both engines: counterexample is the point.
    /// Price stays concrete here so the solver reports the minimal
    /// fee-desync counterexample instead of drowning in nonlinear
    /// amount*price terms; the pumped-price case is concrete-tested.
    function check_vulnerableSolvency(uint256 amount) public {
        require(amount >= 100 && amount <= 1e12);
        router.depositVia(vault, amount);
        assert(vault.solvent());
    }

    /// hevm's symbolic counterexample search hits SMT-unknown on the
    /// fee division in this system, so the amount is pinned: hevm
    /// still executes the real five-contract path and the assertion
    /// failure is concrete. Halmos above carries the symbolic
    /// counterexample for this twin.
    function prove_vulnerableSolvency(uint256 amount) public {
        require(amount == 10_000);
        vault.deposit(amount, address(this));
        assert(vault.solvent());
    }
}
