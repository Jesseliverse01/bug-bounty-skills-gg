// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {DSTest} from "ds-test/test.sol";
import {SafeVault} from "../src/SafeVault.sol";
import {VulnerableVault} from "../src/VulnerableVault.sol";

interface CheatCodes {
    function prank(address) external;
}

/// Symbolic harness for hevm: the test contract inherits the vault
/// instead of deploying it, because Forge 1.11 emits a deployCode
/// cheatcode for `new` of an external contract that symbolic engines
/// do not recognize. Same code paths, same invariants either way.
/// hevm proves the safe twin and must produce counterexamples on the
/// vulnerable twin; run.sh asserts both directions.
contract SafeProveTest is DSTest, SafeVault {
    function prove_safeSolvencyAfterDeposit(uint256 amount) public {
        require(amount > 0 && amount < 1e24);
        this.deposit(amount);
        assert(convertToAssets(totalSupply) <= totalAssets);
    }

    function prove_safeOnlyOwnerSetsFee(uint256 fee) public {
        address caller = address(0xBEEF);
        require(caller != owner);
        require(fee <= 10_000);
        CheatCodes(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D).prank(caller);
        try this.setFeeBps(fee) {
            assert(false);
        } catch {}
        assert(feeBps == 0);
    }
}

contract VulnProveTest is DSTest, VulnerableVault {
    /// Expected to FAIL under hevm: the counterexample is the point.
    function prove_vulnerableSolvencyAfterDeposit(uint256 amount) public {
        require(amount > 1 && amount < 1e24);
        this.deposit(amount);
        assert(convertToAssets(totalSupply) <= totalAssets);
    }

    /// Expected to FAIL under hevm: anyone can set the fee.
    function prove_vulnerableOnlyOwnerSetsFee(uint256 fee) public {
        address caller = address(0xBEEF);
        require(caller != owner);
        require(fee <= 10_000);
        CheatCodes(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D).prank(caller);
        try this.setFeeBps(fee) {
            assert(false);
        } catch {}
        assert(feeBps == 0);
    }
}
