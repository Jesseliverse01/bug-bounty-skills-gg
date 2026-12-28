// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

/// @title Vault
/// @notice Sample local target for the invariant test in test/Invariant.t.sol.
///         This is the safe version (checks-effects-interactions +
///         nonReentrant). For a real target, replace this file or import
///         the in-scope contract, then adapt the handler to match.
contract Vault {
    mapping(address => uint256) public balances;
    bool private _locked;

    event Deposited(address indexed user, uint256 amount);
    event Withdrawn(address indexed user, uint256 amount);

    modifier nonReentrant() {
        require(!_locked, "reentrant call");
        _locked = true;
        _;
        _locked = false;
    }

    function deposit() external payable {
        require(msg.value > 0, "zero deposit");
        balances[msg.sender] += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    function withdraw() external nonReentrant {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "no balance");
        balances[msg.sender] = 0;
        emit Withdrawn(msg.sender, amount);
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
    }
}
