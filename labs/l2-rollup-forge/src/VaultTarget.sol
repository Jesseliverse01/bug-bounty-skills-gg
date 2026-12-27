// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IXDomainMessenger {
    function xDomainMessageSender() external view returns (address);
}

/// @notice An L1 vault that releases ETH when the messenger relays
/// an instruction from one trusted L2 sender. This is the standard
/// bridge pattern: the vault cannot see L2, so it trusts the
/// messenger to only relay messages that really were sent there.
/// If the messenger relays forgeries, this check is worthless,
/// because the forger picks the claimed sender. Original code.
contract VaultTarget {
    error OnlyMessenger();
    error UntrustedSender();
    error TransferFailed();

    IXDomainMessenger public immutable messenger;
    address public immutable trustedL2Sender;

    constructor(address _messenger, address _trustedL2Sender) {
        messenger = IXDomainMessenger(_messenger);
        trustedL2Sender = _trustedL2Sender;
    }

    function release(address to, uint256 amount) external {
        if (msg.sender != address(messenger)) revert OnlyMessenger();
        if (messenger.xDomainMessageSender() != trustedL2Sender) revert UntrustedSender();
        (bool success,) = to.call{value: amount}("");
        if (!success) revert TransferFailed();
    }

    receive() external payable {}
}
