# L2 lab: OP Stack messenger and Arbitrum outbox, forged and replayed

`labs/l2-rollup-forge` runs the real Scroll messenger. This lab
covers the other two relay shapes a bridge auditor meets constantly:
the OP Stack cross-domain messenger and the Arbitrum outbox. Each
guards an identical L1 vault that releases ETH when the relay
reports one trusted L2 sender, because the vault cannot see L2 and
has to trust the relay to only deliver messages that were really
sent there.

Against the stripped relays, an attacker delivers a message that
never existed on L2, claims the trusted sender, and drains 4 ETH,
then replays the identical call for 4 more. Against the safe
versions the same moves fail at the checks each stack actually
relies on. On the OP side, a first relay is only accepted from the
portal while it reports the L2 messenger as `l2Sender`, the
withdrawal must be proven and past its finalization delay, the
message hash binds sender, target, value, and payload, and a
successful relay is recorded so it cannot run twice. A failed relay
is the one deliberate exception: anyone may replay it, once, which
the tests also exercise. On the Arbitrum side, execution recomputes
the item hash from every field, folds the Merkle proof to a root,
refuses roots the bridge never confirmed, binds the index into the
proof path, and marks the index spent in the packed bitmap before
paying.

## Run it

```bash
bash labs/l2-op-arbitrum/run.sh
```

Foundry only. There are no dependencies to fetch: the contracts are
original pattern models and the tests use a minimal cheatcode
interface instead of forge-std, so the lab runs offline in about a
second.

## What is modeled, and against what

Signatures and check order were read against upstream on
2026-12-28: `CrossDomainMessenger.relayMessage` and
`L1CrossDomainMessenger` in ethereum-optimism/optimism
(contracts-bedrock, MIT), and `AbsOutbox.executeTransaction`,
`calculateItemHash`, the double-hashed Merkle leaf, and the
255-per-word spent bitmap in OffchainLabs/nitro-contracts. The
Arbitrum contracts are BUSL-1.1, so nothing from them is copied;
the outbox here is an original implementation of the same pattern.
The OP contracts are MIT, but the real messenger drags in the
portal, SystemConfig, and proxy wiring, so this lab models the
relay checks with a mock portal instead of vendoring that graph.
The Scroll lab next door is the one that runs real upstream code.

The Inbox side of Arbitrum, `createRetryableTicket` with its
escrow, address aliasing, and refund rules, is named in the source
comments but not modeled. Neither is the OP deposit path through
`OptimismPortal.depositTransaction`. Both are L1-to-L2 lanes with
their own failure shapes; this lab is the withdrawal direction,
where forged and replayed messages take money out.

## Recorded result

Run on 2026-12-28 WIB with forge 1.5.1 and solc 0.8.24:

```text
Ran 11 tests for test/OpArbRelay.t.sol:OpArbRelayTest
[PASS] testArbSafeOutboxBindsIndex()
[PASS] testArbSafeOutboxExecutesHonestOnce()
[PASS] testArbSafeOutboxRejectsForgedSenderAndRedirect()
[PASS] testArbSafeOutboxRejectsUnconfirmedRoot()
[PASS] testArbVulnerableOutboxAcceptsForgedAndReplay()
[PASS] testOpFailedRelayCanBeReplayedOnce()
[PASS] testOpSafePortalRejectsUnprovenAndUnfinalized()
[PASS] testOpSafeProofBindsSenderAndTarget()
[PASS] testOpSafeRelayRejectsForgedDirectRelay()
[PASS] testOpSafeRelaysHonestMessageOnce()
[PASS] testOpVulnerableRelayAcceptsForgedMessageAndReplay()
Suite result: ok. 11 passed; 0 failed; 0 skipped
```

## Limits

Read this before quoting the lab. The relay checks, hash binding,
replay records, and spent bitmap are modeled faithfully. The
rollups behind them are not. The mock portal marks a withdrawal
proven when the proposer says so; no output root, inclusion proof,
fault proof, or dispute game ran. The mock bridge confirms a send
root when told; no assertion, sequencer, batcher, or L2 execution
ran. So this proves the L1 relay refuses forged, unfinalized,
unconfirmed, redirected, and replayed messages when the committed
root is honest. It says nothing about whether a real rollup can be
made to commit a dishonest root, and nothing about forced
inclusion, data availability, sequencer censorship, or upgrade
keys. Those stay with reading the target's L1 contracts and the
`l2-rollup-security` skill.
