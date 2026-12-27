// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {MockERC20, Actor} from "./ERC20Properties.sol";

/// @title Access-control / pause property template (gg original)
/// @notice Negative properties matter as much as invariants: a stranger must
///         NEVER succeed at a privileged call, and pause must actually block
///         the value path. Pattern: try the forbidden call through an actor
///         proxy and assert it failed. Adapt the privileged surface list to
///         the target (mint, pause, setFee, upgrade, sweep, ...); a surface
///         you forget to list is a surface the fuzzer never attacks.

contract MockPausableToken is MockERC20 {
    address public owner;
    bool public paused;

    constructor() {
        owner = msg.sender;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function setPaused(bool p) external onlyOwner {
        paused = p;
    }

    function mintPrivileged(address to, uint256 amount) external onlyOwner {
        require(!paused, "paused");
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function transfer(address to, uint256 amount) public override returns (bool) {
        require(!paused, "paused");
        return super.transfer(to, amount);
    }
}

contract AccessControlProperties {
    MockPausableToken public token;
    Actor public ownerActor;
    Actor public stranger;

    constructor() {
        // Owner must be an actor proxy, not this harness, so owner and
        // stranger calls go through the same call path.
        ownerActor = new Actor();
        stranger = new Actor();
        token = new MockPausableToken(); // owner = this harness initially
    }

    /// @notice Harness is owner in this mock; stranger calls must all fail.
    function handler_stranger_cannot_mint(uint256 amount) public {
        uint256 balBefore = token.balanceOf(address(stranger));
        bool ok = stranger.callToken(
            address(token),
            abi.encodeCall(MockPausableToken.mintPrivileged, (address(stranger), amount % 1e24))
        );
        assert(!ok);
        assert(token.balanceOf(address(stranger)) == balBefore);
    }

    function handler_stranger_cannot_pause(bool p) public {
        bool before = token.paused();
        bool ok = stranger.callToken(
            address(token), abi.encodeCall(MockPausableToken.setPaused, (p))
        );
        assert(!ok);
        assert(token.paused() == before);
    }

    function handler_pause_blocks_value_path(uint256 amount) public {
        token.mintPrivileged(address(ownerActor), 1e18);
        token.setPaused(true);
        bool ok = ownerActor.callToken(
            address(token),
            abi.encodeCall(MockERC20.transfer, (address(stranger), 1 + (amount % 1e18)))
        );
        assert(!ok); // paused: even a funded holder cannot move value
        token.setPaused(false);
        ok = ownerActor.callToken(
            address(token), abi.encodeCall(MockERC20.transfer, (address(stranger), uint256(1)))
        );
        assert(ok); // unpause restores the path (no permanent brick)
    }

    function echidna_owner_is_harness() public view returns (bool) {
        return token.owner() == address(this);
    }
}
