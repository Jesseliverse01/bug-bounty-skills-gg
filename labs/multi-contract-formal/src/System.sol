// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @notice Minimal ERC20-shaped token. Public mint is a lab faucet so
/// every fuzzer/symbolic lane can fund actors without cheatcodes.
contract MockToken {
    string public name = "Mock Token";
    string public symbol = "MOCK";
    uint8 public decimals = 18;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        totalSupply += amount;
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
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
        require(balanceOf[from] >= amount, "balance");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
    }
}

/// @notice Spot price oracle, 1e18 == 1.0. Owner is whoever deploys
/// the system (the harness), so fuzz actions can move the price.
contract PriceOracle {
    address public owner;
    uint256 public price = 1e18;

    constructor() {
        owner = msg.sender;
    }

    function setPrice(uint256 newPrice) external {
        require(msg.sender == owner, "owner");
        require(newPrice >= 0.5e18 && newPrice <= 2e18, "bounds");
        price = newPrice;
    }
}

/// @notice Fee sink with its own ledger copy. The invariant checks
/// this ledger against the token balance actually held here.
contract FeeCollector {
    MockToken public token;
    uint256 public totalCollected;

    constructor(MockToken _token) {
        token = _token;
    }

    function collect(uint256 amount) external {
        totalCollected += amount;
    }
}

/// #invariant totalShares <= token.balanceOf(address(this));
abstract contract VaultBase {
    MockToken public token;
    PriceOracle public oracle;
    FeeCollector public collector;
    uint256 public constant FEE_BPS = 100; // 1%
    uint256 public totalShares;
    mapping(address => uint256) public sharesOf;

    constructor(MockToken _token, PriceOracle _oracle, FeeCollector _collector) {
        token = _token;
        oracle = _oracle;
        collector = _collector;
    }

    function deposit(uint256 amount, address receiver) external virtual returns (uint256 shares);

    function withdraw(uint256 shares) external returns (uint256 payout) {
        require(shares > 0 && sharesOf[msg.sender] >= shares, "shares");
        sharesOf[msg.sender] -= shares;
        totalShares -= shares;
        payout = shares; // claims are denominated 1:1 in token units
        require(token.transfer(msg.sender, payout), "pay");
    }

    /// @notice The solvency equation every lane checks: outstanding
    /// share claims never exceed tokens actually held by the vault.
    function solvent() public view returns (bool) {
        return totalShares <= token.balanceOf(address(this));
    }

    function _pullAndFee(uint256 amount) internal returns (uint256 net) {
        require(amount >= 100, "dust");
        require(token.transferFrom(msg.sender, address(this), amount), "pull");
        uint256 fee = (amount * FEE_BPS) / 10_000;
        net = amount - fee;
        require(token.transfer(address(collector), fee), "fee");
        collector.collect(fee);
    }

    function _mintShares(address receiver, uint256 shares) internal {
        sharesOf[receiver] += shares;
        totalShares += shares;
    }
}

/// @notice Safe twin: shares are minted on the net amount that stays
/// in the vault. The oracle is read for reporting only, never for
/// minting, so a pumped price cannot inflate claims.
contract SafeVault is VaultBase {
    constructor(MockToken t, PriceOracle o, FeeCollector c) VaultBase(t, o, c) {}

    function deposit(uint256 amount, address receiver) external override returns (uint256 shares) {
        uint256 net = _pullAndFee(amount);
        shares = net;
        _mintShares(receiver, shares);
    }
}

/// @notice Vulnerable twin: shares are minted on the gross amount
/// scaled by the spot oracle price, while the fee has already left
/// the vault. Two ledgers desync at once: fee collector vs vault,
/// oracle price vs token balance. Any deposit of 100+ breaks
/// solvency; a pumped price breaks it harder.
contract VulnerableVault is VaultBase {
    constructor(MockToken t, PriceOracle o, FeeCollector c) VaultBase(t, o, c) {}

    function deposit(uint256 amount, address receiver) external override returns (uint256 shares) {
        _pullAndFee(amount);
        shares = (amount * oracle.price()) / 1e18;
        _mintShares(receiver, shares);
    }
}

/// @notice Router entry point, the way real users arrive. Pulls from
/// the user, approves the vault, deposits for the user.
contract Router {
    MockToken public token;

    constructor(MockToken _token) {
        token = _token;
    }

    function depositVia(VaultBase vault, uint256 amount) external returns (uint256 shares) {
        require(token.transferFrom(msg.sender, address(this), amount), "pull");
        require(token.approve(address(vault), amount), "approve");
        shares = vault.deposit(amount, msg.sender);
    }
}

/// @notice One deployed system per twin, shared by every lane.
contract System {
    MockToken public token;
    PriceOracle public oracle;
    FeeCollector public collector;
    Router public router;
    VaultBase public vault;

    constructor(bool vulnerable) {
        token = new MockToken();
        oracle = new PriceOracle();
        collector = new FeeCollector(token);
        router = new Router(token);
        vault = vulnerable
            ? VaultBase(new VulnerableVault(token, oracle, collector))
            : VaultBase(new SafeVault(token, oracle, collector));
    }

    /// @notice Lab price lever. In a real target this is the keeper /
    /// market move the hunter models, not a public function.
    function setPrice(uint256 newPrice) external {
        oracle.setPrice(newPrice);
    }
}
