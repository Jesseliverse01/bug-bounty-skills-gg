// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Stand-in for the two ScrollChain views the real
/// L1ScrollMessenger reads during relay: whether a batch is
/// finalized, and the withdraw root committed for that batch.
///
/// Honest limit: this mock does not run Scroll's batch commitment,
/// ZK validity proof verification, or finalization logic. It only
/// answers those two questions with values the test sets, so the
/// lab proves the messenger's proof, finalization, and replay
/// checks, not the rollup verifier behind them. Original code.
contract MockScrollChain {
    mapping(uint256 => bytes32) public withdrawRoots;
    mapping(uint256 => bool) internal _finalized;

    function setBatch(uint256 batchIndex, bytes32 withdrawRoot, bool finalized) external {
        withdrawRoots[batchIndex] = withdrawRoot;
        _finalized[batchIndex] = finalized;
    }

    function isBatchFinalized(uint256 batchIndex) external view returns (bool) {
        return _finalized[batchIndex];
    }
}
