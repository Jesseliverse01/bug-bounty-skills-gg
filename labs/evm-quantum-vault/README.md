# EVM quantum vault lab

Spec-model lab for `machine/evm_quantum.py`. The vulnerable twin
assumes RIP-7212 is post-quantum, delegates through EIP-7702 with
classical control, accepts either hybrid leg, and leaves chainId
unbound. The safe twin verifies ML-DSA-44 in Solidity behind
ERC-4337 with full binding. Run `python3 run_lab.py`.
