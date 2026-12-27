// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {PoolManager} from "v4-core/src/PoolManager.sol";
import {IPoolManager} from "v4-core/src/interfaces/IPoolManager.sol";
import {IHooks} from "v4-core/src/interfaces/IHooks.sol";
import {Hooks} from "v4-core/src/libraries/Hooks.sol";
import {PoolKey} from "v4-core/src/types/PoolKey.sol";
import {Currency} from "v4-core/src/types/Currency.sol";
import {BalanceDelta} from "v4-core/src/types/BalanceDelta.sol";
import {MockERC20} from "../src/MockERC20.sol";
import {VulnerableFeeHook, SafeFeeHook} from "../src/FeeHooks.sol";
import {UnlockRouter} from "../src/UnlockRouter.sol";

/// @notice Real PoolManager, real pools, real swaps. The only test
/// shortcut is etching hook bytecode onto flagged addresses instead
/// of mining CREATE2 salts, which changes nothing about how the
/// manager reads the flags or accounts the deltas.
contract FeeHooksTest is Test {
    // AFTER_SWAP (1 << 6) | AFTER_SWAP_RETURNS_DELTA (1 << 2)
    uint160 internal constant HOOK_FLAGS = 0x44;
    uint160 internal constant SQRT_PRICE_1_1 = 79228162514264337593543950336; // 2^96

    PoolManager internal manager;
    UnlockRouter internal router;
    MockERC20 internal token0;
    MockERC20 internal token1;
    VulnerableFeeHook internal vulnHook;
    SafeFeeHook internal safeHook;
    PoolKey internal vulnKey;
    PoolKey internal safeKey;
    address internal trader = makeAddr("trader");

    function setUp() public {
        manager = new PoolManager(address(this));
        router = new UnlockRouter(manager);

        MockERC20 a = new MockERC20("Token A", "TKA");
        MockERC20 b = new MockERC20("Token B", "TKB");
        (token0, token1) = address(a) < address(b) ? (a, b) : (b, a);
        token0.mint(address(router), 1e24);
        token1.mint(address(router), 1e24);

        vulnHook = VulnerableFeeHook(_etchHook(address(new VulnerableFeeHook(manager)), 0x1000));
        safeHook = SafeFeeHook(_etchHook(address(new SafeFeeHook(manager)), 0x2000));
        vulnHook.initialize(address(this));
        safeHook.initialize(address(this));

        vulnKey = _poolKey(IHooks(address(vulnHook)));
        safeKey = _poolKey(IHooks(address(safeHook)));
        manager.initialize(vulnKey, SQRT_PRICE_1_1);
        manager.initialize(safeKey, SQRT_PRICE_1_1);

        router.addLiquidity(vulnKey, -6000, 6000, 1e20);
        router.addLiquidity(safeKey, -6000, 6000, 1e20);
    }

    function _etchHook(address impl, uint160 tag) internal returns (address hook) {
        hook = address((tag << 160 - 16) | HOOK_FLAGS);
        vm.etch(hook, impl.code);
    }

    function _poolKey(IHooks hooks) internal view returns (PoolKey memory) {
        return PoolKey({
            currency0: Currency.wrap(address(token0)),
            currency1: Currency.wrap(address(token1)),
            fee: 3000,
            tickSpacing: 60,
            hooks: hooks
        });
    }

    /// The attack: the fee source is pushed to 2000 bps (20%) on a
    /// pool that advertises a 10 bps cap. On the vulnerable hook the
    /// trader pays it.
    function testVulnerableHookSkimsAboveDeclaredCap() public {
        vulnHook.setFeeBps(2000);
        router.swapExactInput(vulnKey, true, 1e18, trader);

        uint256 hookTake = token1.balanceOf(address(vulnHook));
        uint256 traderOut = token1.balanceOf(trader);
        emit log_named_uint("vulnerable hook take (token1 wei)", hookTake);
        emit log_named_uint("trader received (token1 wei)", traderOut);

        // Roughly a fifth of the gross output went to the hook, far
        // above the advertised 0.10% cap.
        assertGt(hookTake, 1e17, "hook should skim well above the cap");
        assertGt(hookTake * 10, traderOut, "skim should exceed 10% of trader output");
    }

    /// Same attack, safe hook: the stored value is just as hostile,
    /// but the cap is enforced where the delta is created.
    function testSafeHookCapsFeeAtDeclaredCap() public {
        safeHook.setFeeBps(2000);
        router.swapExactInput(safeKey, true, 1e18, trader);

        uint256 hookTake = token1.balanceOf(address(safeHook));
        uint256 traderOut = token1.balanceOf(trader);
        emit log_named_uint("safe hook take (token1 wei)", hookTake);
        emit log_named_uint("trader received (token1 wei)", traderOut);

        // 10 bps of a ~1e18 output is ~1e15. Allow slack for price
        // impact, but it must be nowhere near the 20% skim.
        assertGt(hookTake, 0, "honest capped fee should still be collected");
        assertLt(hookTake, 2e15, "fee must stay at the declared cap");
        assertGt(traderOut, 9e17, "trader keeps the output");
    }

    /// Negative control: at the honest 10 bps both hooks behave the
    /// same, so the safe hook is not just broken for everyone.
    function testHonestFeeWorksOnBothHooks() public {
        vulnHook.setFeeBps(10);
        safeHook.setFeeBps(10);

        address trader2 = makeAddr("trader2");
        router.swapExactInput(vulnKey, true, 1e18, trader);
        router.swapExactInput(safeKey, true, 1e18, trader2);

        uint256 vulnTake = token1.balanceOf(address(vulnHook));
        uint256 safeTake = token1.balanceOf(address(safeHook));
        assertGt(vulnTake, 0);
        assertEq(vulnTake, safeTake, "identical pools, identical honest fee");
        assertEq(token1.balanceOf(trader), token1.balanceOf(trader2));
    }

    /// The manager itself rejects a hook address whose flags are
    /// inconsistent: return-delta without the callback flag.
    function testHookAddressFlagsEnforcedByManager() public {
        address badHook = address((uint160(0x3000) << 144) | (1 << 2));
        vm.etch(badHook, address(vulnHook).code);
        PoolKey memory key = _poolKey(IHooks(badHook));
        vm.expectRevert(abi.encodeWithSelector(Hooks.HookAddressNotValid.selector, badHook));
        manager.initialize(key, SQRT_PRICE_1_1);
    }

    /// Delta accounting is not advisory: leaving a swap unsettled
    /// reverts the whole unlock in the real manager.
    function testUnsettledDeltaRevertsUnlock() public {
        vulnHook.setFeeBps(10);
        vm.expectRevert(IPoolManager.CurrencyNotSettled.selector);
        router.swapWithoutSettling(vulnKey, true, 1e18);
    }

    /// Only the manager may drive the hook. A direct call from an
    /// attacker cannot fabricate a fee delta.
    function testHookRejectsDirectCallers() public {
        IPoolManager.SwapParams memory params = IPoolManager.SwapParams({
            zeroForOne: true,
            amountSpecified: -1e18,
            sqrtPriceLimitX96: SQRT_PRICE_1_1
        });
        BalanceDelta delta = BalanceDelta.wrap(0);
        vm.prank(makeAddr("attacker"));
        vm.expectRevert();
        vulnHook.afterSwap(address(this), vulnKey, params, delta, "");
    }
}
