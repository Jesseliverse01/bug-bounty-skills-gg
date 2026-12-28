// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

/// @title SafeVault
/// @notice The safe counterpart to VulnerableVault, kept for static
///         analysis comparison. It follows checks-effects-interactions
///         (balance zeroed before any ETH moves), plus a simple
///         reentrancy lock and onlyOwner.
contract SafeVault {
    address public owner;
    mapping(address => uint256) public balances;

    bool private _locked;

    event Deposited(address indexed user, uint256 amount);
    event Withdrawn(address indexed user, uint256 amount);
    event OwnerChanged(address indexed oldOwner, address indexed newOwner);

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    modifier nonReentrant() {
        require(!_locked, "reentrant call");
        _locked = true;
        _;
        _locked = false;
    }

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        require(msg.value > 0, "zero deposit");
        balances[msg.sender] += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    /// @notice Safe: the balance is zeroed first (effects), ETH moves last (interaction).
    function withdraw() external nonReentrant {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "no balance");

        balances[msg.sender] = 0;
        emit Withdrawn(msg.sender, amount);

        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
    }

    /// @notice Safe: owner only, and the zero address is rejected.
    function setOwner(address newOwner) external onlyOwner {
        require(newOwner != address(0), "zero address");
        emit OwnerChanged(owner, newOwner);
        owner = newOwner;
    }
}
