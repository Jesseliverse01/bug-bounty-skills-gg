// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Original gg snippet: one-time initialize, owner-gated sweep.
contract TreasurySafe {
    address public owner;
    bool public initialized;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function initialize(address newOwner) external {
        require(!initialized, "already initialized");
        initialized = true;
        owner = newOwner;
    }

    function sweep(address to) external onlyOwner {
        payable(to).transfer(address(this).balance);
    }
}
