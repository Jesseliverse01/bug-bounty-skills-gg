// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @title Vacuity twins for HalmosChecks (gg original)
/// @notice A symbolic proof is worthless if its `require` assumptions
///         can never hold: Halmos would prove anything over an empty
///         input set. Each function here repeats the assumptions of
///         one HalmosChecks check and then asserts false. Halmos MUST
///         find a counterexample for every function in this contract.
///         If one passes, the matching real check is vacuous and its
///         assumptions need fixing before anyone trusts it.
///         Run via check_vacuity.py, which expects failure here and
///         success on HalmosChecks. Do not add these to a normal
///         halmos run and expect green.
contract VacuityChecks {
    function check_fee_split_nonvacuous(uint256 amount, uint256 bps) public pure {
        require(bps <= 10_000);
        require(amount <= 1e30);
        assert(false);
    }

    function check_percent_split_nonvacuous(uint256 total, uint256 pct) public pure {
        require(pct <= 100);
        require(total <= 1e30);
        assert(false);
    }

    function check_allowance_spend_nonvacuous(uint256 allowed, uint256 amount) public pure {
        require(amount <= allowed);
        assert(false);
    }

    function check_clamp_bounds_nonvacuous(uint256 x, uint256 max) public pure {
        require(max < type(uint256).max);
        assert(false);
    }
}
