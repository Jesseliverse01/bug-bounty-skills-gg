// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;
contract Vault {
    address public impl;
    function exec(bytes calldata data) external {
        (bool ok, ) = impl.delegatecall(data);
        require(ok);
    }
    function kill() external { selfdestruct(payable(msg.sender)); }
}
