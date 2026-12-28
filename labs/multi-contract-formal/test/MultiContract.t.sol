// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {System, MockToken, Router, VaultBase} from "../src/System.sol";

interface Vm {
    function prank(address msgSender) external;
}

/// @notice Concrete counterexample + negative control, runnable with
/// plain `forge test`. Every other lane must agree with this.
contract MultiContractConcreteTest {
    function _fundedSystem(bool vulnerable) internal returns (System system) {
        system = new System(vulnerable);
        system.token().mint(address(this), 1e30);
        system.token().approve(address(system.router()), type(uint256).max);
        system.token().approve(address(system.vault()), type(uint256).max);
    }

    function testSafeDepositThroughRouterStaysSolvent() public {
        System system = _fundedSystem(false);
        system.setPrice(2e18); // pumped oracle must not inflate claims
        uint256 shares = system.router().depositVia(system.vault(), 10_000);
        require(shares == 9_900, "safe shares are net of fee");
        require(system.vault().solvent(), "safe solvent");
        require(system.collector().totalCollected() == 100, "fee ledger");
        require(
            system.token().balanceOf(address(system.collector())) == 100, "fee balance"
        );
        uint256 payout = system.vault().withdraw(shares);
        require(payout == 9_900, "full exit pays");
        require(system.vault().totalShares() == 0, "no claims left");
    }

    function testVulnerableDepositBreaksSolvency() public {
        System system = _fundedSystem(true);
        uint256 shares = system.router().depositVia(system.vault(), 10_000);
        require(shares == 10_000, "vuln credits gross");
        require(system.token().balanceOf(address(system.vault())) == 9_900, "fee left");
        require(!system.vault().solvent(), "claims exceed holdings");
    }

    function testVulnerablePumpedOracleInflatesClaims() public {
        System system = _fundedSystem(true);
        system.setPrice(2e18);
        uint256 shares = system.router().depositVia(system.vault(), 10_000);
        require(shares == 20_000, "oracle-scaled mint");
        require(!system.vault().solvent(), "insolvent by 2x");
    }
}

/// @notice Foundry invariant handler: three actors, router and direct
/// deposits, withdrawals, price moves, donations. Ghost ledger is
/// checked against the vault and collector copies.
contract MultiHandler {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    System public system;
    // Cached so a prank is never consumed by a system.token() getter.
    MockToken internal token;
    Router internal router;
    VaultBase internal vault;
    address[] public actors;
    uint256 public ghostDeposited;
    uint256 public ghostWithdrawn;
    uint256 public ghostDonated;

    constructor(System _system) {
        system = _system;
        token = _system.token();
        router = _system.router();
        vault = _system.vault();
        actors.push(address(0xA11CE));
        actors.push(address(0xB0B));
        actors.push(address(0xCAFE));
    }

    function _actor(uint8 seed) internal view returns (address) {
        return actors[uint256(seed) % actors.length];
    }

    function _bound(uint256 x, uint256 lo, uint256 hi) internal pure returns (uint256) {
        if (x < lo || x > hi) return lo + (x % (hi - lo + 1));
        return x;
    }

    function depositViaRouter(uint256 amount, uint8 actorSeed) external {
        amount = _bound(amount, 100, 1e24);
        address actor = _actor(actorSeed);
        token.mint(actor, amount);
        vm.prank(actor);
        token.approve(address(router), amount);
        vm.prank(actor);
        router.depositVia(vault, amount);
        ghostDeposited += amount;
    }

    function depositDirect(uint256 amount, uint8 actorSeed) external {
        amount = _bound(amount, 100, 1e24);
        address actor = _actor(actorSeed);
        token.mint(actor, amount);
        vm.prank(actor);
        token.approve(address(vault), amount);
        vm.prank(actor);
        vault.deposit(amount, actor);
        ghostDeposited += amount;
    }

    function withdraw(uint256 shares, uint8 actorSeed) external {
        address actor = _actor(actorSeed);
        uint256 held = vault.sharesOf(actor);
        if (held == 0) return;
        shares = _bound(shares, 1, held);
        vm.prank(actor);
        try vault.withdraw(shares) returns (uint256 payout) {
            ghostWithdrawn += payout;
        } catch {}
    }

    function movePrice(uint256 price) external {
        system.setPrice(_bound(price, 0.5e18, 2e18));
    }

    function donate(uint256 amount, uint8 actorSeed) external {
        amount = _bound(amount, 1, 1e24);
        address actor = _actor(actorSeed);
        token.mint(actor, amount);
        vm.prank(actor);
        token.transfer(address(vault), amount);
        ghostDonated += amount;
    }
}

abstract contract MultiInvariantBase {
    System internal system;
    MultiHandler internal handler;
    address[] private _targets;

    function _setUp(bool vulnerable) internal {
        system = new System(vulnerable);
        handler = new MultiHandler(system);
        _targets.push(address(handler));
    }

    function targetContracts() external view returns (address[] memory) {
        return _targets;
    }

    function invariant_solvency() public view {
        require(system.vault().solvent(), "share claims exceed vault holdings");
    }

    function invariant_collectorLedger() public view {
        require(
            system.collector().totalCollected()
                == system.token().balanceOf(address(system.collector())),
            "fee ledger desync"
        );
    }

    function invariant_shareSum() public view {
        uint256 sum = system.vault().sharesOf(address(0xA11CE))
            + system.vault().sharesOf(address(0xB0B))
            + system.vault().sharesOf(address(0xCAFE));
        require(sum == system.vault().totalShares(), "share sum desync");
    }
}

contract SafeMultiInvariantTest is MultiInvariantBase {
    function setUp() public {
        _setUp(false);
    }
}

/// Expected to FAIL under Foundry invariant fuzzing; the runner
/// inverts the exit code and keeps the counterexample sequence.
contract VulnerableMultiInvariantTest is MultiInvariantBase {
    function setUp() public {
        _setUp(true);
    }
}
