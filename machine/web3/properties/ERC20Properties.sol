// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @title ERC20 property template (Echidna/Medusa style, gg original)
/// @notice Pattern: actor proxies + ghost accounting + handler asserts +
///         echidna_* invariants. Replace MockERC20 with the target token
///         (same surface) and widen the actor/recipient set; keep the ghost
///         updates in every handler that can move value, or invariants lie.

contract MockERC20 {
    string public name = "Mock";
    string public symbol = "MCK";
    uint8 public decimals = 18;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    function mint(address to, uint256 amount) external {
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function burn(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "burn>bal");
        balanceOf[msg.sender] -= amount;
        totalSupply -= amount;
        emit Transfer(msg.sender, address(0), amount);
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) public virtual returns (bool) {
        _move(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        require(allowed >= amount, "allowance");
        if (allowed != type(uint256).max) allowance[from][msg.sender] = allowed - amount;
        _move(from, to, amount);
        return true;
    }

    function _move(address from, address to, uint256 amount) internal {
        require(to != address(0), "zero to");
        require(balanceOf[from] >= amount, "bal");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
    }
}

/// @notice Proxy so the fuzzer can act as distinct token holders.
contract Actor {
    function callToken(address token, bytes calldata data) external returns (bool ok) {
        (ok, ) = token.call(data);
    }
}

contract ERC20Properties {
    MockERC20 public token;
    Actor[3] public actors;

    // Ghost accounting: only handlers below may mint/burn, so these must
    // always reconcile with the token's own totalSupply.
    uint256 public ghostMinted;
    uint256 public ghostBurned;

    constructor() {
        token = new MockERC20();
        for (uint256 i = 0; i < 3; i++) actors[i] = new Actor();
    }

    function _actor(uint8 seed) internal view returns (Actor) {
        return actors[seed % 3];
    }

    function handler_mint(uint8 who, uint256 amount) public {
        amount = _clamp(amount, 1e24);
        token.mint(address(_actor(who)), amount);
        ghostMinted += amount;
    }

    function handler_burn(uint8 who, uint256 amount) public {
        Actor a = _actor(who);
        amount = _clamp(amount, token.balanceOf(address(a)));
        bool ok = a.callToken(address(token), abi.encodeCall(MockERC20.burn, (amount)));
        assert(ok);
        ghostBurned += amount;
    }

    function handler_transfer(uint8 fromSeed, uint8 toSeed, uint256 amount) public {
        Actor from = _actor(fromSeed);
        address to = address(_actor(toSeed));
        amount = _clamp(amount, token.balanceOf(address(from)));
        uint256 supplyBefore = token.totalSupply();
        uint256 fromBefore = token.balanceOf(address(from));
        uint256 toBefore = token.balanceOf(to);
        bool ok = from.callToken(address(token), abi.encodeCall(MockERC20.transfer, (to, amount)));
        assert(ok);
        // Transfer conserves supply; self-transfer is a no-op.
        assert(token.totalSupply() == supplyBefore);
        if (address(from) == to) {
            assert(token.balanceOf(to) == toBefore);
        } else {
            assert(token.balanceOf(address(from)) == fromBefore - amount);
            assert(token.balanceOf(to) == toBefore + amount);
        }
    }

    function handler_approveAndTransferFrom(uint8 ownerSeed, uint8 spenderSeed, uint256 amount) public {
        Actor owner = _actor(ownerSeed);
        Actor spender = _actor(spenderSeed);
        amount = _clamp(amount, token.balanceOf(address(owner)));
        bool ok = owner.callToken(
            address(token), abi.encodeCall(MockERC20.approve, (address(spender), amount))
        );
        assert(ok);
        ok = spender.callToken(
            address(token),
            abi.encodeCall(MockERC20.transferFrom, (address(owner), address(spender), amount))
        );
        assert(ok);
        // Finite allowance is spent exactly, never silently kept or doubled.
        assert(token.allowance(address(owner), address(spender)) == 0);
    }

    // --- Invariants (Echidna: echidna_* must always return true) ---

    function echidna_supply_reconciles() public view returns (bool) {
        return token.totalSupply() == ghostMinted - ghostBurned;
    }

    function echidna_balances_sum_to_supply() public view returns (bool) {
        uint256 sum = token.balanceOf(address(this));
        for (uint256 i = 0; i < 3; i++) sum += token.balanceOf(address(actors[i]));
        return sum == token.totalSupply();
    }

    function _clamp(uint256 x, uint256 max) internal pure returns (uint256) {
        if (max == 0) return 0;
        return x % (max + 1);
    }
}
