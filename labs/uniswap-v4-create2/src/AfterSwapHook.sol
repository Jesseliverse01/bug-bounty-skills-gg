// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Minimal v4 hook shape for the CREATE2 mining lab.
///
/// The permission bits are v4-core's (Hooks.sol, checked against
/// upstream 2026-12-28): ALL_HOOK_MASK is the low 14 bits,
/// AFTER_SWAP_FLAG is 1 << 6 and AFTER_SWAP_RETURNS_DELTA_FLAG is
/// 1 << 2, so this hook must live at an address whose low 14 bits
/// are exactly 0x0044. The constructor enforces that the way
/// `Hooks.validateHookPermissions` does, which is why a plain CREATE
/// deployment almost always reverts and the salt has to be mined.
/// Only the afterSwap callback is modeled; the full IHooks surface
/// lives in labs/uniswap-v4-forge against the real interfaces.
contract AfterSwapHook {
    uint160 internal constant ALL_HOOK_MASK = uint160((1 << 14) - 1);
    uint160 internal constant AFTER_SWAP_FLAG = 1 << 6;
    uint160 internal constant AFTER_SWAP_RETURNS_DELTA_FLAG = 1 << 2;
    uint160 public constant REQUIRED_FLAGS = AFTER_SWAP_FLAG | AFTER_SWAP_RETURNS_DELTA_FLAG;

    error HookAddressNotValid(address hook);
    error OnlyPoolManager();

    address public immutable poolManager;

    constructor(address _poolManager) {
        if (uint160(address(this)) & ALL_HOOK_MASK != REQUIRED_FLAGS) {
            revert HookAddressNotValid(address(this));
        }
        poolManager = _poolManager;
    }

    /// @notice Stand-in for the v4 afterSwap callback: manager-only,
    /// returns its selector and a zero hook delta.
    function afterSwap() external view returns (bytes4, int128) {
        if (msg.sender != poolManager) revert OnlyPoolManager();
        return (this.afterSwap.selector, 0);
    }
}

/// @notice CREATE2 deployer with address prediction, the same shape
/// as the canonical deployer at 0x4e59b44847b379578588920cA78FbF26c0B4956C.
contract Create2Deployer {
    error DeployFailed();

    function deploy(bytes32 _salt, bytes memory _initCode) external returns (address deployed) {
        assembly {
            deployed := create2(0, add(_initCode, 0x20), mload(_initCode), _salt)
        }
        if (deployed == address(0)) revert DeployFailed();
    }

    function predict(bytes32 _salt, bytes32 _initCodeHash) external view returns (address) {
        return address(
            uint160(
                uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), _salt, _initCodeHash)))
            )
        );
    }
}
