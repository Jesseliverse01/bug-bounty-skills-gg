// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {ERC20Properties} from "../ERC20Properties.sol";
import {VaultProperties} from "../VaultProperties.sol";
import {AMMProperties} from "../AMMProperties.sol";
import {AccessControlProperties} from "../AccessControlProperties.sol";
import {HalmosChecks} from "../HalmosChecks.sol";

/// @notice Foundry smoke test without forge-std: drive handlers with a
///         deterministic pseudo-random sequence and check invariants after
///         every step. This proves the templates are internally consistent;
///         it is not a substitute for Echidna/Medusa exploration.
contract PropertiesTest {
    uint256 internal _seed = 0xC0FFEE;

    function _rand() internal returns (uint256) {
        _seed = uint256(keccak256(abi.encode(_seed)));
        return _seed;
    }

    function test_erc20_handlers_keep_invariants() public {
        ERC20Properties p = new ERC20Properties();
        for (uint256 i = 0; i < 200; i++) {
            uint256 r = _rand();
            uint8 a = uint8(r);
            uint8 b = uint8(r >> 8);
            uint256 amt = r >> 16;
            uint256 op = r % 4;
            if (op == 0) p.handler_mint(a, amt);
            else if (op == 1) p.handler_burn(a, amt);
            else if (op == 2) p.handler_transfer(a, b, amt);
            else p.handler_approveAndTransferFrom(a, b, amt);
            require(p.echidna_supply_reconciles(), "supply");
            require(p.echidna_balances_sum_to_supply(), "balances");
        }
    }

    function test_vault_handlers_keep_invariants() public {
        VaultProperties p = new VaultProperties();
        for (uint256 i = 0; i < 200; i++) {
            uint256 r = _rand();
            uint8 a = uint8(r);
            uint256 amt = r >> 16;
            uint256 op = r % 4;
            if (op == 0) p.handler_deposit(a, amt);
            else if (op == 1) p.handler_redeem(a, amt);
            else if (op == 2) p.handler_donate(a, amt % 1e20);
            else p.handler_roundtrip(a, amt);
            require(p.echidna_vault_solvent(), "solvent");
            require(p.echidna_no_shares_without_assets(), "shares");
        }
    }

    function test_amm_handlers_keep_invariants() public {
        AMMProperties p = new AMMProperties();
        for (uint256 i = 0; i < 200; i++) {
            uint256 r = _rand();
            uint8 a = uint8(r);
            uint256 amt = r >> 16;
            uint256 op = r % 3;
            if (op == 0) p.handler_swap(a, amt % 1e22);
            else if (op == 1) p.handler_addLiquidity(a, amt % 1e21, (amt >> 32) % 1e21);
            else p.handler_removeLiquidity(a, amt);
            require(p.echidna_reserves_match_balances(), "reserves");
            require(p.echidna_lp_reconciles(), "lp");
        }
    }

    function test_access_control_negative_properties() public {
        AccessControlProperties p = new AccessControlProperties();
        for (uint256 i = 0; i < 20; i++) {
            uint256 r = _rand();
            p.handler_stranger_cannot_mint(r);
            p.handler_stranger_cannot_pause(r % 2 == 0);
            p.handler_pause_blocks_value_path(r);
            require(p.echidna_owner_is_harness(), "owner");
        }
    }

    function test_halmos_checks_on_samples() public {
        HalmosChecks h = new HalmosChecks();
        h.check_fee_split_conserves(1e18, 30);
        h.check_percent_split(12345, 37);
        h.check_allowance_spend(1000, 370);
        h.check_clamp_bounds(999, 10);
    }

    /// Exact fee boundaries. Conservation properties alone survive a
    /// systematically wrong fee rate, so pin 0 bps and 10_000 bps
    /// here. Sample-based on purpose: the symbolic version timed out
    /// in Halmos on the division equality (see HalmosChecks.feeOf).
    function test_fee_boundaries_exact() public {
        HalmosChecks h = new HalmosChecks();
        uint256[5] memory amounts = [uint256(0), 1, 999, 1e18, 1e30];
        for (uint256 i = 0; i < amounts.length; i++) {
            require(h.feeOf(amounts[i], 0) == 0, "fee at 0 bps");
            require(h.feeOf(amounts[i], 10_000) == amounts[i], "fee at 10000 bps");
            require(h.feeOf(amounts[i], 5_000) == amounts[i] / 2, "fee at 5000 bps");
        }
    }
}
