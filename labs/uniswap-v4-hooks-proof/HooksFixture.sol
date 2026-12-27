// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @notice Reading fixture in Uniswap v4 shape. Original gg code, no
/// v4-core imports, not a deployable hook. It shows where the four
/// checks from run_lab.py live in Solidity form: address-encoded
/// permission flags, delta settlement, callback reentrancy, fee cap.
contract HooksFixture {
    // Permission bits live in the low bits of the hook address.
    uint160 internal constant BEFORE_SWAP_FLAG = 1 << 7;
    uint160 internal constant BEFORE_SWAP_RETURNS_DELTA_FLAG = 1 << 3;

    error PermissionsMismatch();
    error CurrencyNotSettled();
    error ReentrantCallback();
    error HookFeeAboveCap();

    bool internal inCallback;
    uint256 public constant HOOK_FEE_CAP_BPS = 10;

    /// Declared permissions must equal the flags encoded in the
    /// hook's own address, or pool creation must revert.
    function validatePermissions(address hook, uint160 declared) external pure {
        uint160 encoded = uint160(hook) & 0x3FFF;
        if (encoded != declared) revert PermissionsMismatch();
    }

    /// Every currency delta must net to zero before unlock returns.
    function requireSettled(int256 delta0, int256 delta1) external pure {
        if (delta0 != 0 || delta1 != 0) revert CurrencyNotSettled();
    }

    /// Value-moving manager calls are blocked while a hook callback
    /// is on the stack.
    modifier notInCallback() {
        if (inCallback) revert ReentrantCallback();
        _;
    }

    function take(uint256 amount) external notInCallback returns (uint256) {
        return amount;
    }

    /// The hook delta is capped at the declared fee; anything above
    /// the cap reverts instead of silently skimming the trader.
    function capHookFee(uint256 amount, uint256 feeBps) external pure returns (uint256) {
        if (feeBps > HOOK_FEE_CAP_BPS) revert HookFeeAboveCap();
        return (amount * feeBps) / 10_000;
    }
}
