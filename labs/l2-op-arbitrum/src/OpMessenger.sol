// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice OP Stack cross-domain relay, modeled on the upstream shape.
///
/// Upstream split (ethereum-optimism/optimism, contracts-bedrock):
/// `CrossDomainMessenger.relayMessage(nonce, sender, target, value,
/// minGasLimit, message)` only accepts a first relay when the caller
/// is the other messenger, which on L1 means `msg.sender` is the
/// OptimismPortal and `portal.l2Sender()` is the L2 messenger. The
/// portal is where a withdrawal is proven against an output root and
/// finalized after the challenge delay. A relay that fails lands in
/// `failedMessages` and may be replayed by anyone with zero value; a
/// relay that succeeds lands in `successfulMessages` and can never
/// run again. During the target call, `xDomainMessageSender()` is
/// the claimed L2 sender, which is what receiving contracts check.
///
/// This file keeps those checks and signatures and replaces the
/// output-root proof with a mock portal the test drives. It is a
/// pattern model, not vendored upstream code. See README for limits.

interface IOptimismPortalModel {
    function l2Sender() external view returns (address);
}

contract MockOptimismPortal {
    address public immutable proposer;
    uint256 public immutable finalizationDelay;

    /// @notice Withdrawal hash -> timestamp it was proven. The real
    /// portal stores this after verifying the withdrawal against a
    /// proposed output root; here only the proposer may mark a hash
    /// proven, standing in for that verification.
    mapping(bytes32 => uint256) public provenWithdrawals;
    mapping(bytes32 => bool) public finalizedWithdrawals;

    /// @notice Set only while the portal relays, mirroring the real
    /// portal's `l2Sender`. The messenger reads it to decide whether
    /// the caller really is the other messenger.
    address public l2Sender;
    address public otherMessenger;

    constructor(address _proposer, uint256 _finalizationDelay) {
        proposer = _proposer;
        finalizationDelay = _finalizationDelay;
    }

    function setOtherMessenger(address _otherMessenger) external {
        require(msg.sender == proposer, "only proposer");
        otherMessenger = _otherMessenger;
    }

    function proveWithdrawal(bytes32 _hash) external {
        require(msg.sender == proposer, "only proposer");
        require(provenWithdrawals[_hash] == 0, "already proven");
        provenWithdrawals[_hash] = block.timestamp;
    }

    /// @notice Finalize a proven withdrawal by relaying it through
    /// the messenger. Reverts before the delay, and for hashes that
    /// were never proven, which is the forged-message case.
    function finalizeWithdrawal(
        OpMessenger _messenger,
        uint256 _nonce,
        address _sender,
        address _target,
        uint256 _value,
        uint256 _minGasLimit,
        bytes memory _message
    ) external {
        bytes32 hash = _messenger.hashMessage(_nonce, _sender, _target, _value, _minGasLimit, _message);
        require(provenWithdrawals[hash] != 0, "withdrawal not proven");
        require(
            block.timestamp >= provenWithdrawals[hash] + finalizationDelay,
            "withdrawal not finalized"
        );
        require(!finalizedWithdrawals[hash], "withdrawal already finalized");
        finalizedWithdrawals[hash] = true;
        l2Sender = otherMessenger;
        _messenger.relayMessage{value: _value}(_nonce, _sender, _target, _value, _minGasLimit, _message);
        l2Sender = address(0);
    }

    receive() external payable {}
}

contract OpMessenger {
    address public immutable portal;
    address public immutable otherMessenger;

    mapping(bytes32 => bool) public successfulMessages;
    mapping(bytes32 => bool) public failedMessages;
    address internal xDomainMsgSender;

    constructor(address _portal, address _otherMessenger) {
        portal = _portal;
        otherMessenger = _otherMessenger;
    }

    /// @notice V1 message hash shape: commits to nonce, sender,
    /// target, value, gas limit, and message. Changing any field,
    /// including claiming a different sender, changes the hash, so a
    /// proof for one message cannot be spent on another.
    function hashMessage(
        uint256 _nonce,
        address _sender,
        address _target,
        uint256 _value,
        uint256 _minGasLimit,
        bytes memory _message
    ) public pure returns (bytes32) {
        return keccak256(abi.encode(_nonce, _sender, _target, _value, _minGasLimit, _message));
    }

    function _isOtherMessenger() internal view returns (bool) {
        return msg.sender == portal
            && IOptimismPortalModel(portal).l2Sender() == otherMessenger;
    }

    function relayMessage(
        uint256 _nonce,
        address _sender,
        address _target,
        uint256 _value,
        uint256 _minGasLimit,
        bytes memory _message
    ) external payable {
        bytes32 hash = hashMessage(_nonce, _sender, _target, _value, _minGasLimit, _message);
        if (_isOtherMessenger()) {
            require(msg.value == _value, "value mismatch");
            require(!failedMessages[hash], "already failed");
        } else {
            // Anyone may replay a failed relay, with zero value.
            // A message that never failed cannot be relayed this way,
            // which is what stops a forged first relay.
            require(msg.value == 0, "value must be zero");
            require(failedMessages[hash], "message cannot be replayed");
        }
        require(_target != address(this) && _target != portal, "unsafe target");
        require(!successfulMessages[hash], "message has already been relayed");

        xDomainMsgSender = _sender;
        (bool success,) = _target.call{value: _value}(_message);
        xDomainMsgSender = address(0);

        if (success) {
            successfulMessages[hash] = true;
        } else {
            failedMessages[hash] = true;
        }
    }

    function xDomainMessageSender() external view returns (address) {
        require(xDomainMsgSender != address(0), "xDomainMessageSender is not set");
        return xDomainMsgSender;
    }

    receive() external payable {}
}

/// @notice Same relay signature with the checks stripped: no portal
/// caller check, no proof, no replay record. Anyone relays anything
/// while claiming any L2 sender, as many times as the vault can pay.
contract VulnerableOpMessenger {
    address internal xDomainMsgSender;

    function relayMessage(
        uint256,
        address _sender,
        address _target,
        uint256 _value,
        uint256,
        bytes memory _message
    ) external payable {
        xDomainMsgSender = _sender;
        (bool success,) = _target.call{value: _value}(_message);
        xDomainMsgSender = address(0);
        require(success, "relay failed");
    }

    function xDomainMessageSender() external view returns (address) {
        require(xDomainMsgSender != address(0), "xDomainMessageSender is not set");
        return xDomainMsgSender;
    }

    receive() external payable {}
}
