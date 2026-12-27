// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {OpMessenger, VulnerableOpMessenger} from "./OpMessenger.sol";
import {ArbOutbox, VulnerableArbOutbox} from "./ArbOutbox.sol";

/// @notice The standard bridge receiver shape, once per stack. The
/// vault cannot see L2, so it trusts two things: the call really
/// came through the messenger or outbox, and the sender that
/// contract reports for the cross-domain message is the one trusted
/// L2 address. Everything in this lab is about whether an attacker
/// can fake either half.

contract OpVault {
    address public immutable messenger;
    address public immutable trustedL2Sender;

    constructor(address _messenger, address _trustedL2Sender) {
        messenger = _messenger;
        trustedL2Sender = _trustedL2Sender;
    }

    function release(address _to, uint256 _amount) external {
        require(msg.sender == messenger, "only messenger");
        require(
            OpMessenger(payable(messenger)).xDomainMessageSender() == trustedL2Sender,
            "untrusted L2 sender"
        );
        (bool success,) = _to.call{value: _amount}("");
        require(success, "release failed");
    }

    receive() external payable {}
}

contract VulnerableOpVault {
    address public immutable messenger;
    address public immutable trustedL2Sender;

    constructor(address _messenger, address _trustedL2Sender) {
        messenger = _messenger;
        trustedL2Sender = _trustedL2Sender;
    }

    function release(address _to, uint256 _amount) external {
        require(msg.sender == messenger, "only messenger");
        require(
            VulnerableOpMessenger(payable(messenger)).xDomainMessageSender() == trustedL2Sender,
            "untrusted L2 sender"
        );
        (bool success,) = _to.call{value: _amount}("");
        require(success, "release failed");
    }

    receive() external payable {}
}

contract ArbVault {
    address public immutable outbox;
    address public immutable trustedL2Sender;

    constructor(address _outbox, address _trustedL2Sender) {
        outbox = _outbox;
        trustedL2Sender = _trustedL2Sender;
    }

    function release(address _to, uint256 _amount) external {
        require(msg.sender == outbox, "only outbox");
        require(ArbOutbox(payable(outbox)).l2ToL1Sender() == trustedL2Sender, "untrusted L2 sender");
        (bool success,) = _to.call{value: _amount}("");
        require(success, "release failed");
    }

    receive() external payable {}
}

contract VulnerableArbVault {
    address public immutable outbox;
    address public immutable trustedL2Sender;

    constructor(address _outbox, address _trustedL2Sender) {
        outbox = _outbox;
        trustedL2Sender = _trustedL2Sender;
    }

    function release(address _to, uint256 _amount) external {
        require(msg.sender == outbox, "only outbox");
        require(
            VulnerableArbOutbox(payable(outbox)).l2ToL1Sender() == trustedL2Sender,
            "untrusted L2 sender"
        );
        (bool success,) = _to.call{value: _amount}("");
        require(success, "release failed");
    }

    receive() external payable {}
}
