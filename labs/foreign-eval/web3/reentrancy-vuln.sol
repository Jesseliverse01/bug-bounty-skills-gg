// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Original gg snippet: value sent before the balance is cleared.
contract VaultVuln {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        balances[msg.sender] = 0;
    }
}
