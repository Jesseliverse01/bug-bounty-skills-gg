---
name: ethereum-protocol-hunting
description: Hunt Ethereum protocol Criticals across EL/CL specs and the twelve clients, Glamsterdam upgrade changes, fork choice, finality, slashing conditions, and p2p networking. Covers the Ethereum Foundation bounty scope, severity criteria, and differential client testing. Use on Ethereum client, spec, or upgrade targets.
---

# Ethereum Protocol Hunting

Ethereum Criticals are measured in fractions of the network:
slash more than half the validators, finalize infinite ETH,
or crash every client with one transaction. The bugs that do
that live in specs, client implementations, and the seams
between them, not in ordinary contracts. ERC-20 bugs, exposed
JSON-RPC, and the Engine API are out of scope on the
Foundation program; do not spend hunt budget there.

## Know the program before the code

`machine/ethereum_hunt.py profile` records the program's own
words: scope, reward caps, the post-quantum five-times
multiplier with its deadline, Glamsterdam phase multipliers,
and severity criteria verbatim. Claim severity against those
criteria or defer to the panel. Known public issues are
ineligible, so the known-issue corpus check in
`machine/github_dupe_corpus.py` runs before the hunt and
again before the draft.

## Where Criticals live

- Spec bugs: safety and finality arguments, slashing
  conditions that honest validators can trip, parameter
  inconsistencies between the EL and CL specs.
- Client divergence: one client accepts a block, attestation,
  or gossip message the others reject. On a consensus
  network, divergence is a split, whichever side is right.
  Newer clients and upgrade branches have had fewer eyes.
- Upgrade changes: Glamsterdam EIPs land in unstable client
  branches first. New code paths, new message types, and new
  state transitions are where the unreviewed surface is.
- P2P layer: devp2p and discv5 message parsing, peer scoring
  that can eclipse honest nodes, resource exhaustion from a
  single crafted packet. Sustained high-effort single-peer
  DoS is out of scope; one packet that downs a large share
  of the network is the payable shape.
- Fork choice and finality: proposer boost, attestation
  timing, and checkpoint handling under adversarial
  scheduling. Honest-validator slashing through inconsistent
  assumptions pays at every severity band.
- Dependencies: C-KZG-4844 and go-eth-kzg verification edge
  cases, batch proof compensating errors, trusted setup
  parsing.

## Method

Fragment the target with `machine/ethereum_hunt.py plan` and
harvest the fragments through the spore swarm: one fragment
per client or spec area. Read spec against code with the
spec-vs-code-differential skill. Run spec test vectors
against each client. Then differential fuzz through
`machine/fuzz_lane.py`: same blocks, transactions, and gossip
messages into two clients, divergence triaged with the
control side clean.

Compute is the honest constraint. Multi-client devnets and
serious fuzzing do not fit a small VPS; plan campaigns with
caps, mark heavy ones NOT RUN until the owner approves the
compute, and spend the cheap hours on spec review and the
small-surface targets first.

## Proof shape

Local testnet and fixtures only, never mainnet. The proof is
a deterministic local reproduction: the crafted input, the
target client crashing or diverging, the control client
behaving, in two rounds, with hashes recorded. A claim
without that record is NOT RUN. The draft stops with the
owner; submission is the owner's decision, and payout on this
program requires proof of identity.
