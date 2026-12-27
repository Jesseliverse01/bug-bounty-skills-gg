// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {L1ScrollMessenger} from "scroll-contracts/src/L1/L1ScrollMessenger.sol";
import {IL1ScrollMessenger} from "scroll-contracts/src/L1/IL1ScrollMessenger.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {VulnerableMessenger} from "../src/VulnerableMessenger.sol";
import {VaultTarget} from "../src/VaultTarget.sol";
import {MockScrollChain} from "../src/MockScrollChain.sol";

/// @notice The safe side is the real Scroll L1ScrollMessenger,
/// deployed behind a proxy the way Scroll deploys it, relaying
/// against a withdraw root the test commits in a mock ScrollChain.
/// The vulnerable side is a stripped relay with the same shape and
/// none of the checks. Both guard an identical vault.
contract RelayProofTest is Test {
    uint256 internal constant BATCH = 7;
    uint256 internal constant NONCE = 0;

    MockScrollChain internal chain;
    L1ScrollMessenger internal messenger; // real Scroll contract, via proxy
    VulnerableMessenger internal vulnMessenger;
    VaultTarget internal vault; // guarded by the real messenger
    VaultTarget internal vulnVault; // guarded by the stripped relay

    address internal trustedL2Sender = makeAddr("trustedL2Sender");
    address internal attacker = makeAddr("attacker");
    address internal recipient = makeAddr("recipient");

    function setUp() public {
        chain = new MockScrollChain();

        address counterpart = makeAddr("l2Messenger");
        L1ScrollMessenger impl = new L1ScrollMessenger(
            counterpart,
            address(chain),
            makeAddr("messageQueueV1"),
            makeAddr("messageQueueV2"),
            makeAddr("enforcedTxGateway")
        );
        ERC1967Proxy proxy = new ERC1967Proxy(
            address(impl),
            abi.encodeCall(
                L1ScrollMessenger.initialize,
                (counterpart, makeAddr("feeVault"), address(chain), makeAddr("messageQueueV1"))
            )
        );
        messenger = L1ScrollMessenger(payable(address(proxy)));
        vulnMessenger = new VulnerableMessenger();

        vault = new VaultTarget(address(messenger), trustedL2Sender);
        vulnVault = new VaultTarget(address(vulnMessenger), trustedL2Sender);
        vm.deal(address(vault), 10 ether);
        vm.deal(address(vulnVault), 10 ether);
    }

    function _releaseMessage(address to, uint256 amount) internal pure returns (bytes memory) {
        return abi.encodeCall(VaultTarget.release, (to, amount));
    }

    /// The leaf the real messenger hashes: keccak of the encoded
    /// cross-domain calldata, exactly as Scroll encodes it.
    function _leaf(address from, address to, uint256 value, uint256 nonce, bytes memory message)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(
            abi.encodeWithSignature("relayMessage(address,address,uint256,uint256,bytes)", from, to, value, nonce, message)
        );
    }

    /// Commit a 4-leaf withdraw tree whose leaf 0 is the given
    /// message, and return the proof for leaf 0.
    function _commitTree(bytes32 leaf0, bool finalized) internal returns (bytes memory proof) {
        bytes32 leaf1 = keccak256("other withdrawal 1");
        bytes32 leaf2 = keccak256("other withdrawal 2");
        bytes32 leaf3 = keccak256("other withdrawal 3");
        bytes32 node01 = keccak256(abi.encodePacked(leaf0, leaf1));
        bytes32 node23 = keccak256(abi.encodePacked(leaf2, leaf3));
        bytes32 root = keccak256(abi.encodePacked(node01, node23));
        chain.setBatch(BATCH, root, finalized);
        proof = abi.encodePacked(leaf1, node23);
    }

    /// The attack on the stripped relay: no L2 message ever existed,
    /// the attacker just claims the trusted sender. It works, and
    /// because nothing records execution, it works again.
    function testVulnerableRelayAcceptsForgedMessageAndReplay() public {
        bytes memory message = _releaseMessage(attacker, 4 ether);

        vm.prank(attacker);
        vulnMessenger.relayMessage(trustedL2Sender, address(vulnVault), 0, NONCE, message);
        assertEq(attacker.balance, 4 ether, "forged relay should drain the vault");

        vm.prank(attacker);
        vulnMessenger.relayMessage(trustedL2Sender, address(vulnVault), 0, NONCE, message);
        assertEq(attacker.balance, 8 ether, "replay should drain it again");
        assertEq(address(vulnVault).balance, 2 ether);
    }

    /// Same forgery against the real messenger: the batch is
    /// finalized, but the message is not in its withdraw tree, so
    /// the Merkle proof cannot verify.
    function testRealMessengerRejectsForgedMessage() public {
        bytes memory legitMessage = _releaseMessage(recipient, 4 ether);
        bytes memory proof = _commitTree(_leaf(trustedL2Sender, address(vault), 0, NONCE, legitMessage), true);

        bytes memory forgedMessage = _releaseMessage(attacker, 4 ether);
        vm.prank(attacker);
        vm.expectRevert(bytes("Invalid proof"));
        messenger.relayMessageWithProof(
            trustedL2Sender,
            address(vault),
            0,
            NONCE,
            forgedMessage,
            IL1ScrollMessenger.L2MessageProof({batchIndex: BATCH, merkleProof: proof})
        );
        assertEq(attacker.balance, 0);
        assertEq(address(vault).balance, 10 ether);
    }

    /// A valid proof is not enough on its own. Until the batch is
    /// finalized, the real messenger refuses to relay.
    function testRealMessengerRejectsUnfinalizedBatch() public {
        bytes memory message = _releaseMessage(recipient, 4 ether);
        bytes memory proof = _commitTree(_leaf(trustedL2Sender, address(vault), 0, NONCE, message), false);

        vm.expectRevert(bytes("Batch is not finalized"));
        messenger.relayMessageWithProof(
            trustedL2Sender,
            address(vault),
            0,
            NONCE,
            message,
            IL1ScrollMessenger.L2MessageProof({batchIndex: BATCH, merkleProof: proof})
        );
        assertEq(address(vault).balance, 10 ether);
    }

    /// Negative control plus replay: the honest message relays once
    /// with its proof, and the second relay of the same message
    /// reverts even though the proof is still valid.
    function testRealMessengerRelaysHonestMessageOnce() public {
        bytes memory message = _releaseMessage(recipient, 4 ether);
        bytes memory proof = _commitTree(_leaf(trustedL2Sender, address(vault), 0, NONCE, message), true);
        IL1ScrollMessenger.L2MessageProof memory l2Proof =
            IL1ScrollMessenger.L2MessageProof({batchIndex: BATCH, merkleProof: proof});

        messenger.relayMessageWithProof(trustedL2Sender, address(vault), 0, NONCE, message, l2Proof);
        assertEq(recipient.balance, 4 ether, "honest withdrawal should land");
        assertEq(address(vault).balance, 6 ether);

        vm.expectRevert(bytes("Message was already successfully executed"));
        messenger.relayMessageWithProof(trustedL2Sender, address(vault), 0, NONCE, message, l2Proof);
        assertEq(recipient.balance, 4 ether, "replay must not pay twice");
    }

    /// The proof binds every field. Keeping the proof but changing
    /// the claimed L2 sender breaks the leaf, so sender spoofing
    /// fails even with a real proof for a similar message.
    function testRealMessengerProofBindsSender() public {
        bytes memory message = _releaseMessage(recipient, 4 ether);
        bytes memory proof = _commitTree(_leaf(trustedL2Sender, address(vault), 0, NONCE, message), true);

        vm.prank(attacker);
        vm.expectRevert(bytes("Invalid proof"));
        messenger.relayMessageWithProof(
            attacker,
            address(vault),
            0,
            NONCE,
            message,
            IL1ScrollMessenger.L2MessageProof({batchIndex: BATCH, merkleProof: proof})
        );
    }
}
