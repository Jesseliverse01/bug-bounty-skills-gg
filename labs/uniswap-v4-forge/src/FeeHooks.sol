// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IHooks} from "v4-core/src/interfaces/IHooks.sol";
import {IPoolManager} from "v4-core/src/interfaces/IPoolManager.sol";
import {PoolKey} from "v4-core/src/types/PoolKey.sol";
import {BalanceDelta} from "v4-core/src/types/BalanceDelta.sol";
import {BeforeSwapDelta} from "v4-core/src/types/BeforeSwapDelta.sol";
import {Currency} from "v4-core/src/types/Currency.sol";

/// @notice Shared base for the two lab hooks. Original code written
/// against the MIT-licensed v4 interfaces. Only `afterSwap` is
/// implemented, so the hook address must encode exactly the
/// AFTER_SWAP and AFTER_SWAP_RETURNS_DELTA permission flags
/// (low bits 0x44). Every other callback reverts.
abstract contract BaseFeeHook is IHooks {
    error HookNotImplemented();
    error OnlyPoolManager();
    error OnlyOwner();
    error AlreadyInitialized();

    /// @notice The fee cap the pool advertises to traders: 10 bps.
    uint256 public constant DECLARED_CAP_BPS = 10;

    IPoolManager public immutable manager;
    address public owner;

    /// @notice The fee the hook currently wants to charge, in bps.
    /// Set by the hook owner. In a real hook this value might come
    /// from an oracle, a governance vote, or a dynamic fee model,
    /// which is exactly why the cap has to be enforced where the
    /// money moves and not only where the value is set.
    uint256 public feeBps;

    constructor(IPoolManager _manager) {
        manager = _manager;
    }

    /// @dev The lab etches this bytecode onto an address carrying the
    /// permission flags, which wipes constructor storage, so the
    /// owner is set here instead. A production hook mines a CREATE2
    /// salt for the flagged address and needs no such step.
    function initialize(address _owner) external {
        if (owner != address(0)) revert AlreadyInitialized();
        owner = _owner;
    }

    function setFeeBps(uint256 _feeBps) external {
        if (msg.sender != owner) revert OnlyOwner();
        feeBps = _feeBps;
    }

    /// @dev The one line that differs between the two hooks.
    function _effectiveFeeBps() internal view virtual returns (uint256);

    function afterSwap(
        address,
        PoolKey calldata key,
        IPoolManager.SwapParams calldata params,
        BalanceDelta delta,
        bytes calldata
    ) external returns (bytes4, int128) {
        if (msg.sender != address(manager)) revert OnlyPoolManager();

        // The fee is taken in the unspecified currency: the output
        // token on an exact-input swap, the input token on an
        // exact-output swap.
        bool specifiedIsCurrency0 = (params.amountSpecified < 0) == params.zeroForOne;
        Currency feeCurrency = specifiedIsCurrency0 ? key.currency1 : key.currency0;
        int128 unspecifiedDelta = specifiedIsCurrency0 ? delta.amount1() : delta.amount0();
        uint256 unspecifiedAmount =
            unspecifiedDelta < 0 ? uint256(uint128(-unspecifiedDelta)) : uint256(uint128(unspecifiedDelta));

        uint256 feeAmount = (unspecifiedAmount * _effectiveFeeBps()) / 10_000;
        if (feeAmount > 0) {
            // take() sends real tokens to the hook and books a
            // negative delta against it. Returning the same amount
            // as the hook delta books the offsetting positive delta
            // and subtracts it from what the trader receives, so the
            // hook nets to zero and the trader pays the fee.
            manager.take(feeCurrency, address(this), feeAmount);
        }
        return (IHooks.afterSwap.selector, int128(uint128(feeAmount)));
    }

    // --- Unimplemented callbacks: flags are off, manager never calls.
    function beforeInitialize(address, PoolKey calldata, uint160) external pure returns (bytes4) {
        revert HookNotImplemented();
    }

    function afterInitialize(address, PoolKey calldata, uint160, int24) external pure returns (bytes4) {
        revert HookNotImplemented();
    }

    function beforeAddLiquidity(
        address,
        PoolKey calldata,
        IPoolManager.ModifyLiquidityParams calldata,
        bytes calldata
    ) external pure returns (bytes4) {
        revert HookNotImplemented();
    }

    function afterAddLiquidity(
        address,
        PoolKey calldata,
        IPoolManager.ModifyLiquidityParams calldata,
        BalanceDelta,
        BalanceDelta,
        bytes calldata
    ) external pure returns (bytes4, BalanceDelta) {
        revert HookNotImplemented();
    }

    function beforeRemoveLiquidity(
        address,
        PoolKey calldata,
        IPoolManager.ModifyLiquidityParams calldata,
        bytes calldata
    ) external pure returns (bytes4) {
        revert HookNotImplemented();
    }

    function afterRemoveLiquidity(
        address,
        PoolKey calldata,
        IPoolManager.ModifyLiquidityParams calldata,
        BalanceDelta,
        BalanceDelta,
        bytes calldata
    ) external pure returns (bytes4, BalanceDelta) {
        revert HookNotImplemented();
    }

    function beforeSwap(address, PoolKey calldata, IPoolManager.SwapParams calldata, bytes calldata)
        external
        pure
        returns (bytes4, BeforeSwapDelta, uint24)
    {
        revert HookNotImplemented();
    }

    function beforeDonate(address, PoolKey calldata, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        revert HookNotImplemented();
    }

    function afterDonate(address, PoolKey calldata, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        revert HookNotImplemented();
    }
}

/// @notice Vulnerable: the advertised 10 bps cap exists only in
/// documentation. Whatever `feeBps` currently says is what traders
/// pay, so a compromised owner key, a bad governance vote, or a
/// manipulated fee oracle turns a 0.10% hook fee into a 20% skim
/// with no on-chain check anywhere in the path.
contract VulnerableFeeHook is BaseFeeHook {
    constructor(IPoolManager _manager) BaseFeeHook(_manager) {}

    function _effectiveFeeBps() internal view override returns (uint256) {
        return feeBps;
    }
}

/// @notice Safe: the cap is enforced in `afterSwap`, at the point
/// where the delta is created. Setting `feeBps` above the cap has
/// no effect on what traders actually pay.
contract SafeFeeHook is BaseFeeHook {
    constructor(IPoolManager _manager) BaseFeeHook(_manager) {}

    function _effectiveFeeBps() internal view override returns (uint256) {
        uint256 requested = feeBps;
        return requested > DECLARED_CAP_BPS ? DECLARED_CAP_BPS : requested;
    }
}
