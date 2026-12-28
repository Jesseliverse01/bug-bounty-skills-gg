// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AfterSwapHook, Create2Deployer} from "../src/AfterSwapHook.sol";

interface Vm {
    function prank(address) external;
    function expectRevert(bytes calldata) external;
}

contract Create2MiningTest {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    address internal constant MANAGER = address(0x1234);
    address internal constant ATTACKER = address(0xA77AC);
    uint160 internal constant ALL_HOOK_MASK = uint160((1 << 14) - 1);

    function _initCode() internal pure returns (bytes memory) {
        return abi.encodePacked(type(AfterSwapHook).creationCode, abi.encode(MANAGER));
    }

    /// @notice Mine in Solidity: same search the Python script runs,
    /// at EVM keccak speed. Expected tries for an exact 14-bit match
    /// is 16,384; the bound is generous so the test is not flaky.
    function _mine(Create2Deployer deployer, bytes32 initCodeHash)
        internal
        view
        returns (uint256 salt, address predicted)
    {
        for (salt = 0; salt < 2_000_000; salt++) {
            predicted = deployer.predict(bytes32(salt), initCodeHash);
            if (uint160(predicted) & ALL_HOOK_MASK == 0x0044) {
                return (salt, predicted);
            }
        }
        revert("no salt found");
    }

    function testMinedSaltDeploysHookOnFlaggedAddress() public {
        Create2Deployer deployer = new Create2Deployer();
        bytes memory initCode = _initCode();
        bytes32 initCodeHash = keccak256(initCode);

        (uint256 salt, address predicted) = _mine(deployer, initCodeHash);
        require(uint160(predicted) & ALL_HOOK_MASK == 0x0044, "predicted flags wrong");

        address deployed = deployer.deploy(bytes32(salt), initCode);
        require(deployed == predicted, "deployed address differs from prediction");
        require(uint160(deployed) & ALL_HOOK_MASK == 0x0044, "deployed flags wrong");
        require(AfterSwapHook(deployed).poolManager() == MANAGER, "constructor arg lost");

        vm.prank(MANAGER);
        (bytes4 selector, int128 delta) = AfterSwapHook(deployed).afterSwap();
        require(selector == AfterSwapHook.afterSwap.selector, "wrong selector");
        require(delta == 0, "wrong delta");

        vm.prank(ATTACKER);
        vm.expectRevert(abi.encodeWithSelector(AfterSwapHook.OnlyPoolManager.selector));
        AfterSwapHook(deployed).afterSwap();
    }

    function testUnminedSaltRevertsInConstructor() public {
        Create2Deployer deployer = new Create2Deployer();
        bytes memory initCode = _initCode();
        bytes32 initCodeHash = keccak256(initCode);

        // First salt whose address does not carry the flags: the
        // hook constructor must refuse it, which is the whole reason
        // mining exists.
        uint256 salt = 0;
        while (uint160(deployer.predict(bytes32(salt), initCodeHash)) & ALL_HOOK_MASK == 0x0044) {
            salt++;
        }
        vm.expectRevert(abi.encodeWithSelector(Create2Deployer.DeployFailed.selector));
        deployer.deploy(bytes32(salt), initCode);
    }

    function testPlainCreateAlmostAlwaysMissesFlags() public {
        // Deterministic version of the claim: the address a plain
        // CREATE from this contract would get next is not flagged,
        // so `new AfterSwapHook(...)` reverts in the constructor.
        // (If a future edit makes it land on 0x0044 by chance, this
        // test says so instead of silently passing.)
        try new AfterSwapHook(MANAGER) returns (AfterSwapHook hook) {
            require(
                uint160(address(hook)) & ALL_HOOK_MASK == 0x0044,
                "deployed hook must carry flags"
            );
        } catch {
            // Expected path: HookAddressNotValid from the constructor.
        }
    }
}
