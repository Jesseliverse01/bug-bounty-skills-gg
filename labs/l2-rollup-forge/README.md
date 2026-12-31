# L2 rollup Forge lab: withdrawal relay without proof, finalization, or replay checks

This lab runs the real Scroll `L1ScrollMessenger` in Foundry,
deployed behind an ERC1967 proxy the way Scroll deploys it. Next to
it sits a stripped relay with the same shape and none of the checks.
Both guard an identical L1 vault that releases ETH when the
messenger relays an instruction from one trusted L2 sender, which
is the standard bridge pattern: the vault cannot see L2, so it
trusts the messenger to only relay messages that were really sent
there.

Against the stripped relay, an attacker relays a message that never
existed on L2, claims the trusted sender, and drains 4 ETH from the
vault. Nothing records that the message executed, so the same call
drains 4 more. Against the real messenger, the same forgery fails
three separate ways. The message is not in the finalized batch's
withdraw tree, so the Merkle proof does not verify. A valid proof
for a batch that is not finalized yet is refused. And the honest
message, relayed once with its proof, cannot be relayed again even
though the proof still verifies, because the messenger records
execution. The proof also binds the claimed sender, so borrowing a
real proof and swapping in your own address breaks the leaf.

The Python model in `labs/l2-rollup-proof` sketches the operator
trust shapes behind this. This lab is the compiled version of the
withdrawal path itself.

## Run it

```bash
bash labs/l2-rollup-forge/run.sh
```

You need Foundry (`forge`) and network access for the first run.
`run.sh` fetches the dependencies pinned, into
`~/.cache/gg-labs/l2-rollup-forge/` by default (override with
`GG_LAB_DEPS`), and symlinks them into the lab as `.deps`. Nothing
from upstream is vendored in this repo, and `.deps`, `out/`, and
`cache/` are gitignored. The dependency checkouts came to about
29 MB on the machine where this was proven.

| Dependency | Pin | License |
| --- | --- | --- |
| Scroll contracts | commit `34e1e8035169b8cd8870881a9faadd349e87428d` | MIT |
| OpenZeppelin contracts | v4.9.6, commit `dc44c9f1a4c3b10af99492eed84f83ed244203f6` | MIT |
| OpenZeppelin contracts-upgradeable | v4.9.6, commit `2d081f24cac1a867f6f73d512f2022e1fa987854` | MIT |
| forge-std | commit `1de6eecf821de7fe2c908cc48d3ab3dced20717f` | MIT / Apache-2.0 |

Everything upstream here is MIT, so vendoring would be allowed with
attribution. The lab fetches pinned checkouts anyway, for the same
reason as the other toolchain labs: the repo stays small, the exact
upstream code under test is reproducible, and nobody has to wonder
whether a copied file drifted from upstream. The lab's own
contracts, the stripped relay, the vault, and the mock chain, are
original AGPL-3.0 code.

Scroll was picked over a full OP Stack or Arbitrum Nitro deployment
because the messenger is a real, self-contained piece of rollup
infrastructure that compiles and deploys locally in seconds. A full
stack, sequencer, batcher, prover, and dispute game, is a devnet,
not a lab.

## What the tests check

Five tests in `test/RelayProof.t.sol`:

1. `testVulnerableRelayAcceptsForgedMessageAndReplay` drains the
   vault twice with a forged message, 8 of its 10 ETH, no proof of
   any kind.
2. `testRealMessengerRejectsForgedMessage` commits a finalized
   batch whose withdraw tree holds an honest message, then relays a
   forged one paying the attacker with the honest proof. The real
   messenger reverts with `Invalid proof`.
3. `testRealMessengerRejectsUnfinalizedBatch` relays the honest
   message with a valid proof before the batch is finalized. The
   messenger reverts with `Batch is not finalized`.
4. `testRealMessengerRelaysHonestMessageOnce` is the negative
   control and the replay check together. The honest withdrawal
   lands, 4 ETH to the recipient, and the identical second relay
   reverts with `Message was already successfully executed`.
5. `testRealMessengerProofBindsSender` keeps the honest proof and
   message but claims the attacker as the L2 sender. The leaf
   changes, the proof fails, the relay reverts.

The withdraw tree in the tests is a real 4-leaf Merkle tree built
the way Scroll's `WithdrawTrieVerifier` checks it: the leaf is the
keccak hash of the encoded cross-domain calldata, sender, target,
value, nonce, and message included.

## Recorded result

Run on 2026-12-28 00:28 WIB with forge 1.5.1 and solc 0.8.24, the
compiler version Scroll contracts pin. First run, including the
four pinned fetches, took under a minute. Later runs reuse the
cache and finish in a few seconds.

```text
Ran 5 tests for test/RelayProof.t.sol:RelayProofTest
[PASS] testRealMessengerProofBindsSender()
[PASS] testRealMessengerRejectsForgedMessage()
[PASS] testRealMessengerRejectsUnfinalizedBatch()
[PASS] testRealMessengerRelaysHonestMessageOnce()
[PASS] testVulnerableRelayAcceptsForgedMessageAndReplay()
Suite result: ok. 5 passed; 0 failed; 0 skipped
```

## Limits

Read this part before quoting the lab. The messenger, its proof
verification, its finalization check, and its replay record are the
real Scroll contracts. The rollup behind them is not. A mock,
`MockScrollChain`, answers the two questions the messenger asks,
whether a batch is finalized and what its withdraw root is, with
values the test sets. No batch commitment, ZK validity proof,
sequencer, batcher, or L2 execution ran. So this proves the relay
checks hold when the committed root is honest. It says nothing
about whether a real rollup can be made to commit a dishonest root,
which is the prover and verifier question, and nothing about
forced inclusion, data availability, or upgrade keys. Those stay
with the model lab and with reading the target's L1 contracts.
