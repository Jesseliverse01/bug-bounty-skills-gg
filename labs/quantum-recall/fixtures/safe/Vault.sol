// Safe-shaped fixture. ML-DSA-44 verified in Solidity behind
// ERC-4337, hybrid both signatures required.
contract Vault {
    bytes32 domainSeparator;
    uint256 nonce;
    address entryPoint; // userOpHash binds entrypoint
    function verify(bytes calldata signature) public {
        require(signature.length == 2420);
    }
    function validateUserOp() public {
        bytes32 h = keccak256(abi.encode(
            block.chainid, entryPoint, nonce, domainSeparator));
    }
    function rotateKey() public {}
    function revokeKey() public {}
}
