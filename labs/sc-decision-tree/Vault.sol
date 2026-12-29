// Lab fixture: one contract lighting all seven decision-tree
// surfaces. Not deployable code, a routing target.
contract Vault is UUPSUpgradeable {
    address public owner;

    function initialize() public initializer {
        owner = msg.sender;
    }

    function withdraw() external {
        (bool ok,) = msg.sender.call{value: 1 ether}("");
        require(ok);
    }

    function kill() external {
        selfdestruct(payable(msg.sender));
    }

    function claim(bytes32 h, uint8 v, bytes32 r, bytes32 s) external {
        require(ecrecover(h, v, r, s) == owner);
    }

    function draw() external view returns (uint256) {
        return uint256(blockhash(block.number - 1)) % 10;
    }

    function poke() external {
        pool.flashLoan(1 ether);
    }

    function deploy(bytes32 salt) external {
        bytes memory code = type(Child).creationCode;
        assembly {
            let a := create2(0, add(code, 32), mload(code), salt)
        }
    }
}
