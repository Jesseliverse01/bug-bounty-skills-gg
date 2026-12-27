// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Arbitrum L2-to-L1 outbox, modeled on the upstream shape.
///
/// Upstream split (OffchainLabs/nitro-contracts, BUSL-1.1, so this
/// is an original model of the pattern and nothing is copied): the
/// rollup confirms a send root through the bridge, and
/// `AbsOutbox.executeTransaction(proof, index, l2Sender, to, l2Block,
/// l1Block, l2Timestamp, value, data)` recomputes the item hash from
/// every field, folds the Merkle proof to a root, refuses roots the
/// bridge never confirmed, and marks the index spent in a packed
/// bitmap (255 indexes per word, MSB reserved) before executing.
/// During execution `l2ToL1Sender()` returns the L2 sender, which is
/// what receiving contracts check. The Inbox side is the mirror:
/// `createRetryableTicket` escrows value on L1 for an L2 call, and
/// the aliasing and refund rules there are a separate audit lane.
///
/// Leaf hashing follows upstream: the item hash is
/// `keccak256(abi.encodePacked(l2Sender, to, l2Block, l1Block,
/// l2Timestamp, value, data))` and the Merkle leaf is that hash
/// hashed once more, so an internal node cannot be passed off as a
/// leaf.

contract ArbOutbox {
    address public immutable bridge;

    /// @notice Confirmed send roots: root -> L2 block hash. Only the
    /// bridge (standing in for the rollup's confirmed assertion) may
    /// add one. A proof that folds to anything else is forged or
    /// from an unconfirmed assertion, and both revert the same way.
    mapping(bytes32 => bytes32) public roots;

    /// @notice Packed spent bitmap, upstream layout: word index/255,
    /// bit index%255.
    mapping(uint256 => bytes32) public spent;

    address internal contextSender;

    error UnknownRoot(bytes32 root);
    error AlreadySpent(uint256 index);
    error ProofTooLong(uint256 length);
    error PathNotMinimal(uint256 index, uint256 bound);

    constructor(address _bridge) {
        bridge = _bridge;
    }

    function updateSendRoot(bytes32 _root, bytes32 _l2BlockHash) external {
        require(msg.sender == bridge, "only bridge");
        roots[_root] = _l2BlockHash;
    }

    function calculateItemHash(
        address _l2Sender,
        address _to,
        uint256 _l2Block,
        uint256 _l1Block,
        uint256 _l2Timestamp,
        uint256 _value,
        bytes calldata _data
    ) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(_l2Sender, _to, _l2Block, _l1Block, _l2Timestamp, _value, _data));
    }

    function calculateMerkleRoot(bytes32[] memory _proof, uint256 _path, bytes32 _item)
        public
        pure
        returns (bytes32)
    {
        bytes32 node = keccak256(abi.encodePacked(_item));
        for (uint256 i = 0; i < _proof.length; i++) {
            if (_path % 2 == 0) {
                node = keccak256(abi.encodePacked(node, _proof[i]));
            } else {
                node = keccak256(abi.encodePacked(_proof[i], node));
            }
            _path /= 2;
        }
        return node;
    }

    function isSpent(uint256 _index) external view returns (bool) {
        return ((spent[_index / 255] >> (_index % 255)) & bytes32(uint256(1))) != bytes32(0);
    }

    function executeTransaction(
        bytes32[] calldata _proof,
        uint256 _index,
        address _l2Sender,
        address _to,
        uint256 _l2Block,
        uint256 _l1Block,
        uint256 _l2Timestamp,
        uint256 _value,
        bytes calldata _data
    ) external {
        bytes32 item = calculateItemHash(_l2Sender, _to, _l2Block, _l1Block, _l2Timestamp, _value, _data);
        if (_proof.length >= 256) revert ProofTooLong(_proof.length);
        if (_index >= 2 ** _proof.length) revert PathNotMinimal(_index, 2 ** _proof.length);

        bytes32 root = calculateMerkleRoot(_proof, _index, item);
        if (roots[root] == bytes32(0)) revert UnknownRoot(root);

        uint256 word = _index / 255;
        uint256 bit = _index % 255;
        if (((spent[word] >> bit) & bytes32(uint256(1))) != bytes32(0)) {
            revert AlreadySpent(_index);
        }
        // Mark spent before the external call, so a reentrant or
        // repeated execution of the same index cannot pay twice.
        spent[word] = spent[word] | bytes32(1 << bit);

        contextSender = _l2Sender;
        (bool success, bytes memory returndata) = _to.call{value: _value}(_data);
        contextSender = address(0);
        if (!success) {
            assembly {
                revert(add(returndata, 32), mload(returndata))
            }
        }
    }

    function l2ToL1Sender() external view returns (address) {
        return contextSender;
    }

    receive() external payable {}
}

/// @notice Same execution signature with the checks stripped: no
/// proof, no confirmed root, no spent record. Anyone executes any
/// claimed L2 message, repeatedly, until the outbox is empty.
contract VulnerableArbOutbox {
    address internal contextSender;

    function executeTransaction(
        bytes32[] calldata,
        uint256,
        address _l2Sender,
        address _to,
        uint256,
        uint256,
        uint256,
        uint256 _value,
        bytes calldata _data
    ) external {
        contextSender = _l2Sender;
        (bool success,) = _to.call{value: _value}(_data);
        contextSender = address(0);
        require(success, "execution failed");
    }

    function l2ToL1Sender() external view returns (address) {
        return contextSender;
    }

    receive() external payable {}
}
