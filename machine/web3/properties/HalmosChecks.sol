// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @title Symbolic property checks for Halmos (gg original)
/// @notice Halmos proves `check_*` for ALL inputs satisfying the `require`
///         assumptions, unlike fuzzing which samples. Keep assumptions
///         explicit and tight: an over-wide assumption that makes the code
///         revert is a vacuous proof, an over-narrow one proves nothing
///         about production ranges. Run: forge build && halmos --contract HalmosChecks
contract HalmosChecks {
    /// @notice Fee in basis points never exceeds the amount, and the
    ///         recipient + fee split conserves the total exactly.
    function check_fee_split_conserves(uint256 amount, uint256 bps) public pure {
        require(bps <= 10_000);
        require(amount <= 1e30); // amount * bps fits in uint256 under this bound
        uint256 fee = feeOf(amount, bps);
        uint256 net = amount - fee;
        assert(fee <= amount);
        assert(net + fee == amount);
    }

    /// @dev Fee formula in one place so mutation testing has a
    ///      single anchor. Conservation alone would also hold for a
    ///      systematically wrong rate, so the exact boundary values
    ///      (0 bps -> 0, 10_000 bps -> full amount) are pinned by
    ///      sample tests in test/Properties.t.sol. A symbolic version
    ///      of that boundary check timed out in Halmos 0.3.3 on the
    ///      division equality, even at a 1e12 bound, so it is not
    ///      claimed as proven here.
    function feeOf(uint256 amount, uint256 bps) public pure returns (uint256) {
        return (amount * bps) / 10_000;
    }

    /// @notice Percentage split: parts sum to total, neither part exceeds it.
    function check_percent_split(uint256 total, uint256 pct) public pure {
        require(pct <= 100);
        require(total <= 1e30);
        uint256 a = (total * pct) / 100;
        uint256 b = total - a;
        assert(a + b == total);
        assert(a <= total && b <= total);
    }

    /// @notice Allowance accounting: spending part of a finite allowance
    ///         leaves exactly the remainder; spending more is impossible.
    /// @dev Nonlinear share math (shares = assets*supply/totalAssets,
    ///      assert shares*totalAssets <= assets*supply) was tried here and
    ///      timed out in Halmos 0.3.3 at 1e24, 1e12, and uint32 bounds.
    ///      Prove that class with invariant fuzzing instead
    ///      (VaultProperties roundtrip/solvency), not symbolic execution.
    function check_allowance_spend(uint256 allowed, uint256 amount) public pure {
        require(amount <= allowed);
        uint256 remaining = allowed - amount;
        assert(remaining + amount == allowed);
        assert(remaining <= allowed);
    }

    /// @notice Clamp helper used by handlers: output always within bounds.
    function check_clamp_bounds(uint256 x, uint256 max) public pure {
        require(max < type(uint256).max);
        uint256 y = max == 0 ? 0 : x % (max + 1);
        assert(y <= max);
    }
}
