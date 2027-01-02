// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.26;

/// Local fixture only. A tiny vault so the forge runner lab
/// has a real test to execute and record; no target code.
contract Vault {
    mapping(address => uint256) public balanceOf;
    uint256 public total;

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
        total += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "insufficient");
        balanceOf[msg.sender] -= amount;
        total -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
    }
}
