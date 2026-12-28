# Quantum recall lab

End-to-end lab for `machine/quantum_recall.py`, the automation
that takes an address, a GitHub repo, or a local path, fetches
verified source and ABI read-only, infers the audit spec from
evidence in the source, runs the EVM quantum lane plus the
general quantum machine, and records the episode so the next run
recalls it.

The vulnerable fixture trusts RIP-7212 as post-quantum, delegates
through EIP-7702, and accepts either hybrid leg. The safe fixture
verifies ML-DSA-44 in Solidity behind ERC-4337 with chain binding
and key rotation. A mocked Sourcify fetch and an offline fetch
cover the address path; offline is incomplete with `source-fetch`
in NOT RUN, never a silent pass.

Run `python3 run_lab.py`. Local and deterministic, no network in
the lab, no transaction, no submit path anywhere in the script.
