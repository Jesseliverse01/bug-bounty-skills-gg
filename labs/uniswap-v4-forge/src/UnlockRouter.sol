// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IPoolManager} from "v4-core/src/interfaces/IPoolManager.sol";
import {IUnlockCallback} from "v4-core/src/interfaces/callback/IUnlockCallback.sol";
import {PoolKey} from "v4-core/src/types/PoolKey.sol";
import {Currency} from "v4-core/src/types/Currency.sol";
import {BalanceDelta} from "v4-core/src/types/BalanceDelta.sol";
import {TickMath} from "v4-core/src/libraries/TickMath.sol";
import {MockERC20} from "./MockERC20.sol";

/// @notice Minimal unlock router for the lab. The router holds the
/// tokens, pays what it owes the PoolManager, and takes what it is
/// owed, all inside the unlock callback. Original code.
contract UnlockRouter is IUnlockCallback {
    error OnlyPoolManager();

    IPoolManager public immutable manager;

    struct Action {
        uint8 kind; // 0 = add liquidity, 1 = swap, 2 = swap without settling
        PoolKey key;
        int24 tickLower;
        int24 tickUpper;
        int256 liquidityDelta;
        bool zeroForOne;
        int256 amountSpecified;
        address recipient;
    }

    constructor(IPoolManager _manager) {
        manager = _manager;
    }

    function addLiquidity(PoolKey calldata key, int24 tickLower, int24 tickUpper, int256 liquidityDelta)
        external
        returns (BalanceDelta)
    {
        bytes memory result = manager.unlock(
            abi.encode(
                Action({
                    kind: 0,
                    key: key,
                    tickLower: tickLower,
                    tickUpper: tickUpper,
                    liquidityDelta: liquidityDelta,
                    zeroForOne: false,
                    amountSpecified: 0,
                    recipient: msg.sender
                })
            )
        );
        return abi.decode(result, (BalanceDelta));
    }

    /// @notice Exact-input swap. Output goes to `recipient`.
    function swapExactInput(PoolKey calldata key, bool zeroForOne, uint256 amountIn, address recipient)
        external
        returns (BalanceDelta)
    {
        bytes memory result = manager.unlock(
            abi.encode(
                Action({
                    kind: 1,
                    key: key,
                    tickLower: 0,
                    tickUpper: 0,
                    liquidityDelta: 0,
                    zeroForOne: zeroForOne,
                    amountSpecified: -int256(amountIn),
                    recipient: recipient
                })
            )
        );
        return abi.decode(result, (BalanceDelta));
    }

    /// @notice Same swap, but the callback returns without settling
    /// any delta. The real PoolManager must revert the whole unlock
    /// with CurrencyNotSettled. Used as an invariant check.
    function swapWithoutSettling(PoolKey calldata key, bool zeroForOne, uint256 amountIn) external {
        manager.unlock(
            abi.encode(
                Action({
                    kind: 2,
                    key: key,
                    tickLower: 0,
                    tickUpper: 0,
                    liquidityDelta: 0,
                    zeroForOne: zeroForOne,
                    amountSpecified: -int256(amountIn),
                    recipient: msg.sender
                })
            )
        );
    }

    function unlockCallback(bytes calldata data) external returns (bytes memory) {
        if (msg.sender != address(manager)) revert OnlyPoolManager();
        Action memory action = abi.decode(data, (Action));

        BalanceDelta delta;
        if (action.kind == 0) {
            (delta,) = manager.modifyLiquidity(
                action.key,
                IPoolManager.ModifyLiquidityParams({
                    tickLower: action.tickLower,
                    tickUpper: action.tickUpper,
                    liquidityDelta: action.liquidityDelta,
                    salt: bytes32(0)
                }),
                ""
            );
        } else {
            delta = manager.swap(
                action.key,
                IPoolManager.SwapParams({
                    zeroForOne: action.zeroForOne,
                    amountSpecified: action.amountSpecified,
                    sqrtPriceLimitX96: action.zeroForOne
                        ? TickMath.MIN_SQRT_PRICE + 1
                        : TickMath.MAX_SQRT_PRICE - 1
                }),
                ""
            );
        }

        if (action.kind == 2) {
            // Deliberately leave every delta open.
            return abi.encode(delta);
        }

        _settle(action.key.currency0, delta.amount0(), action.recipient);
        _settle(action.key.currency1, delta.amount1(), action.recipient);
        return abi.encode(delta);
    }

    /// @dev Negative delta: the router owes the manager, so sync,
    /// transfer, settle. Positive delta: the manager owes the
    /// router, so take it straight to the recipient.
    function _settle(Currency currency, int128 delta, address recipient) internal {
        if (delta < 0) {
            uint256 owed = uint256(uint128(-delta));
            manager.sync(currency);
            MockERC20(Currency.unwrap(currency)).transfer(address(manager), owed);
            manager.settle();
        } else if (delta > 0) {
            manager.take(currency, recipient, uint256(uint128(delta)));
        }
    }
}
