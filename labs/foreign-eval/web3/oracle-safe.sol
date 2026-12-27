// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Original gg snippet: TWAP price with a staleness check.
interface ITwap {
    function consult(address token, uint256 amountIn)
        external view returns (uint256 amountOut, uint256 updatedAt);
}

interface IToken {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract LenderSafe {
    ITwap public twap;
    IToken public asset;
    address public collateralToken;
    uint256 public heartbeat = 3600;
    mapping(address => uint256) public collateral;

    function borrow(uint256 amount) external {
        (uint256 value, uint256 updatedAt) =
            twap.consult(collateralToken, collateral[msg.sender]);
        require(block.timestamp - updatedAt <= heartbeat, "stale price");
        require(amount <= value, "too much");
        asset.transfer(msg.sender, amount);
    }
}
