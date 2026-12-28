// Deliberately vulnerable fixture. Falcon vault that trusts
// RIP-7212 as post-quantum, delegates through EIP-7702, and
// accepts either hybrid leg.
contract Vault {
    address constant P256 = address(0x100); // RIP7212
    function verifyFalcon(bytes calldata signature) public {
        require(signature[0] != 0);
    }
    // eip-7702 delegation, either leg valid
}
