// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Original gg snippet: anyone can initialize and take ownership.
contract TreasuryVuln {
    address public owner;
    bool public initialized;

    function initialize(address newOwner) external {
        owner = newOwner;
        initialized = true;
    }

    function sweep(address to) external {
        require(msg.sender == owner, "not owner");
        payable(to).transfer(address(this).balance);
    }
}
