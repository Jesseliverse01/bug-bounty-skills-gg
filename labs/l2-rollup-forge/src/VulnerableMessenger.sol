// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice A cross-domain messenger with the checks stripped out.
/// It has the same relay shape as a real L1 messenger (sender,
/// target, value, nonce, message) but verifies nothing: no Merkle
/// proof against a finalized batch's withdraw root, no finalization
/// check, and no replay record. Anyone can relay a message that was
/// never sent on L2, claiming any L2 sender, as many times as they
/// like. Original code, written as the vulnerable twin of the real
/// Scroll L1ScrollMessenger used in the tests.
contract VulnerableMessenger {
    address public xDomainMessageSender;

    event RelayedMessage(address indexed from, address indexed to, uint256 value, uint256 nonce);

    function relayMessage(address from, address to, uint256 value, uint256 nonce, bytes calldata message)
        external
    {
        xDomainMessageSender = from;
        (bool success, bytes memory returndata) = to.call{value: value}(message);
        xDomainMessageSender = address(1);
        if (!success) {
            assembly {
                revert(add(returndata, 0x20), mload(returndata))
            }
        }
        emit RelayedMessage(from, to, value, nonce);
    }

    receive() external payable {}
}
