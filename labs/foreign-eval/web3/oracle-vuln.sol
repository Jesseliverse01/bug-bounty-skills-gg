// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Original gg snippet: borrow limit priced off live pool reserves,
// which a flash-funded swap can move inside one transaction.
interface IPair {
    function getReserves() external view returns (uint112, uint112, uint32);
}

interface IToken {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract LenderVuln {
    IPair public pair;
    IToken public asset;
    mapping(address => uint256) public collateral;

    function borrow(uint256 amount) external {
        (uint112 r0, uint112 r1, ) = pair.getReserves();
        uint256 price = uint256(r1) / uint256(r0);
        require(amount <= collateral[msg.sender] * price, "too much");
        asset.transfer(msg.sender, amount);
    }
}
