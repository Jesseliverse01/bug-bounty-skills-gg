// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {MockOptimismPortal, OpMessenger, VulnerableOpMessenger} from "../src/OpMessenger.sol";
import {ArbOutbox, VulnerableArbOutbox} from "../src/ArbOutbox.sol";
import {OpVault, VulnerableOpVault, ArbVault, VulnerableArbVault} from "../src/VaultTarget.sol";

interface Vm {
    function warp(uint256) external;
    function prank(address) external;
    function deal(address, uint256) external;
    function expectRevert(bytes calldata) external;
    function expectRevert(bytes4) external;
}

/// @notice Target that refuses until switched on, for the OP
/// failed-relay replay path.
contract FlakyTarget {
    bool public open;
    uint256 public calls;

    function setOpen(bool _open) external {
        open = _open;
    }

    function ping() external {
        require(open, "closed");
        calls++;
    }
}

contract OpArbRelayTest {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    address internal constant ATTACKER = address(0xA77AC);
    address internal constant RECIPIENT = address(0xB0B);
    address internal constant TRUSTED_L2 = address(0x71257ED);
    address internal constant L2_MESSENGER = address(0x02E55);
    address internal constant PROPOSER = address(0x9001);
    address internal constant BRIDGE = address(0xB21D6E);

    uint256 internal constant DELAY = 7 days;

    // ---------- OP Stack pattern ----------

    function _opSetup()
        internal
        returns (MockOptimismPortal portal, OpMessenger messenger, OpVault vault)
    {
        portal = new MockOptimismPortal(PROPOSER, DELAY);
        messenger = new OpMessenger(address(portal), L2_MESSENGER);
        vault = new OpVault(address(messenger), TRUSTED_L2);
        vm.prank(PROPOSER);
        portal.setOtherMessenger(L2_MESSENGER);
        vm.deal(address(vault), 10 ether);
        vm.deal(address(portal), 10 ether);
    }

    function _releaseMessage(address _to, uint256 _amount) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("release(address,uint256)", _to, _amount);
    }

    function testOpVulnerableRelayAcceptsForgedMessageAndReplay() public {
        VulnerableOpMessenger messenger = new VulnerableOpMessenger();
        VulnerableOpVault vault = new VulnerableOpVault(address(messenger), TRUSTED_L2);
        vm.deal(address(vault), 10 ether);

        bytes memory message = _releaseMessage(ATTACKER, 4 ether);
        vm.prank(ATTACKER);
        messenger.relayMessage(1, TRUSTED_L2, address(vault), 0, 100_000, message);
        vm.prank(ATTACKER);
        messenger.relayMessage(1, TRUSTED_L2, address(vault), 0, 100_000, message);

        require(ATTACKER.balance == 8 ether, "forged relay plus replay should drain 8");
        require(address(vault).balance == 2 ether, "vault should keep 2");
    }

    function testOpSafeRelayRejectsForgedDirectRelay() public {
        (, OpMessenger messenger, OpVault vault) = _opSetup();
        bytes memory message = _releaseMessage(ATTACKER, 4 ether);

        vm.prank(ATTACKER);
        vm.expectRevert(bytes("message cannot be replayed"));
        messenger.relayMessage(1, TRUSTED_L2, address(vault), 0, 100_000, message);
        require(address(vault).balance == 10 ether, "vault untouched");
    }

    function testOpSafePortalRejectsUnprovenAndUnfinalized() public {
        (MockOptimismPortal portal, OpMessenger messenger, OpVault vault) = _opSetup();
        bytes memory message = _releaseMessage(RECIPIENT, 4 ether);
        bytes32 hash = messenger.hashMessage(1, TRUSTED_L2, address(vault), 0, 100_000, message);

        // Never proven: the forged-withdrawal case.
        vm.expectRevert(bytes("withdrawal not proven"));
        portal.finalizeWithdrawal(messenger, 1, TRUSTED_L2, address(vault), 0, 100_000, message);

        // Proven but still inside the finalization delay.
        vm.prank(PROPOSER);
        portal.proveWithdrawal(hash);
        vm.expectRevert(bytes("withdrawal not finalized"));
        portal.finalizeWithdrawal(messenger, 1, TRUSTED_L2, address(vault), 0, 100_000, message);
        require(address(vault).balance == 10 ether, "vault untouched");
    }

    function testOpSafeRelaysHonestMessageOnce() public {
        (MockOptimismPortal portal, OpMessenger messenger, OpVault vault) = _opSetup();
        bytes memory message = _releaseMessage(RECIPIENT, 4 ether);
        bytes32 hash = messenger.hashMessage(1, TRUSTED_L2, address(vault), 0, 100_000, message);

        vm.prank(PROPOSER);
        portal.proveWithdrawal(hash);
        vm.warp(block.timestamp + DELAY);
        portal.finalizeWithdrawal(messenger, 1, TRUSTED_L2, address(vault), 0, 100_000, message);
        require(RECIPIENT.balance == 4 ether, "honest relay pays");
        require(messenger.successfulMessages(hash), "recorded successful");

        // Replay through the portal and directly both fail.
        vm.expectRevert(bytes("withdrawal already finalized"));
        portal.finalizeWithdrawal(messenger, 1, TRUSTED_L2, address(vault), 0, 100_000, message);
        vm.prank(ATTACKER);
        vm.expectRevert(bytes("message cannot be replayed"));
        messenger.relayMessage(1, TRUSTED_L2, address(vault), 0, 100_000, message);
        require(RECIPIENT.balance == 4 ether, "paid exactly once");
    }

    function testOpSafeProofBindsSenderAndTarget() public {
        (MockOptimismPortal portal, OpMessenger messenger, OpVault vault) = _opSetup();
        bytes memory honest = _releaseMessage(RECIPIENT, 4 ether);
        bytes32 hash = messenger.hashMessage(1, TRUSTED_L2, address(vault), 0, 100_000, honest);
        vm.prank(PROPOSER);
        portal.proveWithdrawal(hash);
        vm.warp(block.timestamp + DELAY);

        // Same proof, attacker claimed as sender: different hash.
        vm.expectRevert(bytes("withdrawal not proven"));
        portal.finalizeWithdrawal(messenger, 1, ATTACKER, address(vault), 0, 100_000, honest);
        // Same sender, payout redirected inside the message.
        bytes memory redirected = _releaseMessage(ATTACKER, 4 ether);
        vm.expectRevert(bytes("withdrawal not proven"));
        portal.finalizeWithdrawal(messenger, 1, TRUSTED_L2, address(vault), 0, 100_000, redirected);
        require(address(vault).balance == 10 ether, "vault untouched");
    }

    function testOpFailedRelayCanBeReplayedOnce() public {
        (MockOptimismPortal portal, OpMessenger messenger,) = _opSetup();
        FlakyTarget flaky = new FlakyTarget();
        bytes memory message = abi.encodeWithSignature("ping()");
        bytes32 hash = messenger.hashMessage(2, TRUSTED_L2, address(flaky), 0, 100_000, message);

        vm.prank(PROPOSER);
        portal.proveWithdrawal(hash);
        vm.warp(block.timestamp + DELAY);
        portal.finalizeWithdrawal(messenger, 2, TRUSTED_L2, address(flaky), 0, 100_000, message);
        require(messenger.failedMessages(hash), "failed relay recorded");
        require(flaky.calls() == 0, "target refused");

        flaky.setOpen(true);
        vm.prank(ATTACKER); // anyone may replay a failed relay
        messenger.relayMessage(2, TRUSTED_L2, address(flaky), 0, 100_000, message);
        require(flaky.calls() == 1, "replay lands");

        vm.prank(ATTACKER);
        vm.expectRevert(bytes("message has already been relayed"));
        messenger.relayMessage(2, TRUSTED_L2, address(flaky), 0, 100_000, message);
    }

    // ---------- Arbitrum pattern ----------

    struct ArbFixture {
        ArbOutbox outbox;
        ArbVault vault;
        bytes32[] proof;
        bytes32 root;
        bytes data;
    }

    /// @notice Four-leaf send tree; the honest withdrawal is index 1.
    function _arbSetup() internal returns (ArbFixture memory f) {
        f.outbox = new ArbOutbox(BRIDGE);
        f.vault = new ArbVault(address(f.outbox), TRUSTED_L2);
        vm.deal(address(f.vault), 10 ether);
        f.data = _releaseMessage(RECIPIENT, 4 ether);

        bytes32[4] memory items;
        for (uint256 i = 0; i < 4; i++) {
            items[i] = i == 1
                ? f.outbox.calculateItemHash(TRUSTED_L2, address(f.vault), 100, 200, 300, 0, f.data)
                : keccak256(abi.encodePacked("filler", i));
        }
        bytes32[4] memory leaves;
        for (uint256 i = 0; i < 4; i++) {
            leaves[i] = keccak256(abi.encodePacked(items[i]));
        }
        bytes32 left = keccak256(abi.encodePacked(leaves[0], leaves[1]));
        bytes32 right = keccak256(abi.encodePacked(leaves[2], leaves[3]));
        f.root = keccak256(abi.encodePacked(left, right));
        f.proof = new bytes32[](2);
        f.proof[0] = leaves[0];
        f.proof[1] = right;
    }

    function testArbVulnerableOutboxAcceptsForgedAndReplay() public {
        VulnerableArbOutbox outbox = new VulnerableArbOutbox();
        VulnerableArbVault vault = new VulnerableArbVault(address(outbox), TRUSTED_L2);
        vm.deal(address(vault), 10 ether);
        bytes memory data = _releaseMessage(ATTACKER, 4 ether);
        bytes32[] memory proof = new bytes32[](0);

        vm.prank(ATTACKER);
        outbox.executeTransaction(proof, 0, TRUSTED_L2, address(vault), 0, 0, 0, 0, data);
        vm.prank(ATTACKER);
        outbox.executeTransaction(proof, 0, TRUSTED_L2, address(vault), 0, 0, 0, 0, data);

        require(ATTACKER.balance == 8 ether, "forged execution plus replay drains 8");
    }

    function testArbSafeOutboxRejectsUnconfirmedRoot() public {
        ArbFixture memory f = _arbSetup();
        // Proof is well formed, but the bridge never confirmed the
        // root: an unconfirmed assertion pays nothing.
        vm.expectRevert(abi.encodeWithSelector(ArbOutbox.UnknownRoot.selector, f.root));
        f.outbox.executeTransaction(f.proof, 1, TRUSTED_L2, address(f.vault), 100, 200, 300, 0, f.data);
        require(address(f.vault).balance == 10 ether, "vault untouched");
    }

    function testArbSafeOutboxRejectsForgedSenderAndRedirect() public {
        ArbFixture memory f = _arbSetup();
        vm.prank(BRIDGE);
        f.outbox.updateSendRoot(f.root, bytes32(uint256(0xB10C)));

        // Honest proof, attacker claimed as L2 sender.
        vm.prank(ATTACKER);
        vm.expectRevert(
            abi.encodeWithSelector(
                ArbOutbox.UnknownRoot.selector,
                f.outbox.calculateMerkleRoot(
                    f.proof,
                    1,
                    f.outbox.calculateItemHash(ATTACKER, address(f.vault), 100, 200, 300, 0, f.data)
                )
            )
        );
        f.outbox.executeTransaction(f.proof, 1, ATTACKER, address(f.vault), 100, 200, 300, 0, f.data);

        // Honest sender, payout redirected inside the data.
        bytes memory redirected = _releaseMessage(ATTACKER, 4 ether);
        vm.prank(ATTACKER);
        try f.outbox.executeTransaction(
            f.proof, 1, TRUSTED_L2, address(f.vault), 100, 200, 300, 0, redirected
        ) {
            revert("redirected execution should have reverted");
        } catch {}
        require(address(f.vault).balance == 10 ether, "vault untouched");
        require(!f.outbox.isSpent(1), "index not spent by forgeries");
    }

    function testArbSafeOutboxExecutesHonestOnce() public {
        ArbFixture memory f = _arbSetup();
        vm.prank(BRIDGE);
        f.outbox.updateSendRoot(f.root, bytes32(uint256(0xB10C)));

        f.outbox.executeTransaction(f.proof, 1, TRUSTED_L2, address(f.vault), 100, 200, 300, 0, f.data);
        require(RECIPIENT.balance == 4 ether, "honest execution pays");
        require(f.outbox.isSpent(1), "index marked spent");
        require(!f.outbox.isSpent(0), "neighbour index unspent");

        vm.expectRevert(abi.encodeWithSelector(ArbOutbox.AlreadySpent.selector, 1));
        f.outbox.executeTransaction(f.proof, 1, TRUSTED_L2, address(f.vault), 100, 200, 300, 0, f.data);
        require(RECIPIENT.balance == 4 ether, "paid exactly once");
    }

    function testArbSafeOutboxBindsIndex() public {
        ArbFixture memory f = _arbSetup();
        vm.prank(BRIDGE);
        f.outbox.updateSendRoot(f.root, bytes32(uint256(0xB10C)));

        // Honest item and proof presented at the wrong index folds
        // to a different root.
        vm.prank(ATTACKER);
        try f.outbox.executeTransaction(
            f.proof, 0, TRUSTED_L2, address(f.vault), 100, 200, 300, 0, f.data
        ) {
            revert("wrong-index execution should have reverted");
        } catch {}
        require(address(f.vault).balance == 10 ether, "vault untouched");
    }
}
