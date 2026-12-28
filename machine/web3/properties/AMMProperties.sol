// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {MockERC20, Actor} from "./ERC20Properties.sol";

/// @title Constant-product AMM property template (gg original)
/// @notice Properties: k never decreases across a swap (fee stays in pool),
///         reserves always equal actual token balances, LP shares reconcile,
///         and a swap never pays out >= the whole reserve. Adapt by pointing
///         handlers at the target pair/router; keep the ghost k and the
///         reserves-vs-balances check; that pair catches fee-on-transfer,
///         rebasing, and donation desyncs.

contract MockPool {
    MockERC20 public tokenA;
    MockERC20 public tokenB;
    uint256 public reserveA;
    uint256 public reserveB;
    uint256 public totalLP;
    mapping(address => uint256) public lpOf;

    constructor(MockERC20 a, MockERC20 b) {
        tokenA = a;
        tokenB = b;
    }

    function addLiquidity(uint256 amountA, uint256 amountB) external returns (uint256 lp) {
        require(amountA > 0 && amountB > 0, "zero");
        require(tokenA.transferFrom(msg.sender, address(this), amountA), "pullA");
        require(tokenB.transferFrom(msg.sender, address(this), amountB), "pullB");
        if (totalLP == 0) {
            lp = _sqrt(amountA * amountB);
        } else {
            uint256 lpA = (amountA * totalLP) / reserveA;
            uint256 lpB = (amountB * totalLP) / reserveB;
            lp = lpA < lpB ? lpA : lpB;
        }
        require(lp > 0, "dust lp");
        reserveA += amountA;
        reserveB += amountB;
        totalLP += lp;
        lpOf[msg.sender] += lp;
    }

    function removeLiquidity(uint256 lp) external returns (uint256 amountA, uint256 amountB) {
        require(lp > 0 && lpOf[msg.sender] >= lp, "lp");
        amountA = (lp * reserveA) / totalLP;
        amountB = (lp * reserveB) / totalLP;
        lpOf[msg.sender] -= lp;
        totalLP -= lp;
        reserveA -= amountA;
        reserveB -= amountB;
        require(tokenA.transfer(msg.sender, amountA), "pushA");
        require(tokenB.transfer(msg.sender, amountB), "pushB");
    }

    /// @notice Swap A -> B with a 0.3% fee retained in the pool.
    function swapAForB(uint256 amountIn) external returns (uint256 amountOut) {
        require(amountIn > 0 && reserveA > 0 && reserveB > 0, "empty");
        require(tokenA.transferFrom(msg.sender, address(this), amountIn), "pull");
        uint256 inWithFee = amountIn * 997;
        amountOut = (inWithFee * reserveB) / (reserveA * 1000 + inWithFee);
        require(amountOut > 0 && amountOut < reserveB, "out");
        reserveA += amountIn;
        reserveB -= amountOut;
        require(tokenB.transfer(msg.sender, amountOut), "push");
    }

    function _sqrt(uint256 x) internal pure returns (uint256 y) {
        if (x == 0) return 0;
        y = x;
        uint256 z = (x + 1) / 2;
        while (z < y) {
            y = z;
            z = (x / z + z) / 2;
        }
    }
}

contract AMMProperties {
    MockERC20 public tokenA;
    MockERC20 public tokenB;
    MockPool public pool;
    Actor[3] public actors;

    constructor() {
        tokenA = new MockERC20();
        tokenB = new MockERC20();
        pool = new MockPool(tokenA, tokenB);
        for (uint256 i = 0; i < 3; i++) {
            actors[i] = new Actor();
            tokenA.mint(address(actors[i]), 1e24);
            tokenB.mint(address(actors[i]), 1e24);
            actors[i].callToken(
                address(tokenA), abi.encodeCall(MockERC20.approve, (address(pool), type(uint256).max))
            );
            actors[i].callToken(
                address(tokenB), abi.encodeCall(MockERC20.approve, (address(pool), type(uint256).max))
            );
        }
        // Seed liquidity from actor 0 so swaps have a pool to trade against.
        actors[0].callToken(
            address(pool), abi.encodeCall(MockPool.addLiquidity, (uint256(1e21), uint256(1e21)))
        );
    }

    function _k() internal view returns (uint256) {
        return pool.reserveA() * pool.reserveB();
    }

    function handler_swap(uint8 who, uint256 amountIn) public {
        Actor a = actors[who % 3];
        uint256 bal = tokenA.balanceOf(address(a));
        if (bal == 0 || pool.reserveB() == 0) return;
        amountIn = 1 + (amountIn % bal);
        uint256 kBefore = _k();
        uint256 reserveBBefore = pool.reserveB();
        bool ok = a.callToken(address(pool), abi.encodeCall(MockPool.swapAForB, (amountIn)));
        if (!ok) return;
        assert(_k() >= kBefore); // fee accrual: k must not shrink on a swap
        assert(pool.reserveB() < reserveBBefore); // paid something out
        assert(pool.reserveB() > 0); // never drained to zero by one swap
    }

    function handler_addLiquidity(uint8 who, uint256 amountA, uint256 amountB) public {
        Actor a = actors[who % 3];
        uint256 balA = tokenA.balanceOf(address(a));
        uint256 balB = tokenB.balanceOf(address(a));
        if (balA == 0 || balB == 0) return;
        amountA = 1 + (amountA % balA);
        amountB = 1 + (amountB % balB);
        a.callToken(address(pool), abi.encodeCall(MockPool.addLiquidity, (amountA, amountB)));
    }

    function handler_removeLiquidity(uint8 who, uint256 lp) public {
        Actor a = actors[who % 3];
        uint256 held = pool.lpOf(address(a));
        if (held == 0) return;
        lp = 1 + (lp % held);
        bool ok = a.callToken(address(pool), abi.encodeCall(MockPool.removeLiquidity, (lp)));
        assert(ok);
    }

    function echidna_reserves_match_balances() public view returns (bool) {
        return pool.reserveA() == tokenA.balanceOf(address(pool))
            && pool.reserveB() == tokenB.balanceOf(address(pool));
    }

    function echidna_lp_reconciles() public view returns (bool) {
        uint256 sum = pool.lpOf(address(this));
        for (uint256 i = 0; i < 3; i++) sum += pool.lpOf(address(actors[i]));
        return sum == pool.totalLP();
    }
}
