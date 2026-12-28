---
name: evm-quantum-vault-audit
description: Audit EVM post-quantum vaults and quantum-resistant smart accounts, especially dual-signature designs pairing a classical key with Falcon (FN-DSA) or ML-DSA. Covers draft precompile assumptions (EIP-8051, EIP-8052, EIP-8355, EIP-8141), RIP-7212 confusion, Solidity verifier parsing, ERC-4337 UserOp binding, EIP-7702 classical control, hybrid leg removal, proxy admin keys, CREATE2 pubkey binding, and verify-gas griefing. Use when an EVM vault or account moves funds only after a post-quantum signature verifies.
---

# EVM Quantum Vault Audit

An EVM quantum vault makes the same promise as its Solana cousin:
funds move only when the right keys signed the right order. The
EVM version has an extra trap. Ethereum L1 has no live
post-quantum signature precompile today, so every design either
verifies in Solidity at somewhere between half a million and five
million gas, or trusts a chain-specific precompile whose address,
input layout, and pricing exist on exactly one chain. The bugs
live in that glue, and in the account layer around it.

Run `machine/evm_quantum.py` first. It encodes the checks below
as a spec audit with a NOT RUN denominator. Then read code.

## Precompile reality check

- EIP-8051 proposes ML-DSA-44 verification at 4,500 gas with a
  pre-expanded 20,512-byte public key. Draft, not scheduled.
- EIP-8052 splits Falcon-512 into hash-to-point (1,000 gas) and
  core (2,000 gas) precompiles. Draft, not scheduled.
- EIP-8355 proposes ML-DSA-44/65/87 with standard encodings at
  6,500/9,000/13,500 gas plus 6 per message word. It was declined
  for the Hegota fork over lattice concerns.
- EIP-8141 frame transactions are the roadmap path: VERIFY frames
  let account code define authorization, PROOF frames carry
  signature claims, and the native verifier being built is
  hash-based, not lattice. ML-DSA acceleration on L1 has been
  explicitly deferred.
- RIP-7212 at 0x100 is P-256. It is classical. A vault that
  claims post-quantum security through RIP-7212 is confused or
  lying, and either way the finding writes itself.
- Some chains ship their own PQ precompiles at reserved
  addresses with their own layouts. That is fine on that chain.
  The audit question is portability: the same bytecode deployed
  elsewhere calls an empty account, and a staticcall to an empty
  account succeeds with empty returndata. Check what the vault
  does with empty or short returndata from the verifier call.
  Treating empty as valid is the classic precompile-assumption
  drain.

## Solidity verifier parsing

Falcon-512 in Solidity measures roughly 447k gas on an
experimental branch and up to 4.8M for a NIST-compliant build.
ML-DSA-44 sits around 0.79M to 1.6M. At those prices, teams cut
corners, and the corners are the audit surface.

- Exact lengths. Signature and public key byte lengths enforced
  exactly, before any parsing. Falcon signatures are variable
  length by design, which makes the bound check load-bearing:
  what is the accepted range, and does the parser read past the
  supplied bytes into calldata padding?
- Canonical encoding. Coefficient ranges checked, hint weights
  bounded, norm bound enforced with the right comparison
  direction. An off-by-one in the norm check is a forgery class,
  not a nit.
- Hash variant. Several EVM verifiers swap SHAKE for a
  Keccak-based generator to save gas. That is a different
  signature scheme, not interoperable with FIPS 204 or Falcon.
  If the marketing says FIPS and the code hashes with Keccak,
  the claim is false and signatures from standard libraries will
  not verify, which usually means a custom signer somewhere with
  its own bugs.
- Expanded keys. EIP-8051 style designs register a 20KB expanded
  public key once. Who can register or replace it, is the
  registration bound to the account, and can an attacker register
  their key over a victim account that has not registered yet?

## Account layer

- ERC-4337. The UserOp hash must bind chainId, entrypoint, and
  nonce, and the PQ signature must sign that hash, not a
  home-grown digest of sender and calldata. Unbound chainId means
  one signature drains the same CREATE2 account on every chain.
  Check validateUserOp returns the right validationData encoding
  and that signature failure cannot be read as success through
  aggregator or paymaster paths.
- EIP-7702. A delegated EOA stays ECDSA-controlled. The
  classical key can re-delegate, and a quantum-broken or leaked
  classical key drains regardless of the PQ verifier in the
  delegation target. Any design that calls 7702 quantum-safe
  without removing classical control is wrong at the root.
- Hybrid legs. Both legs required, enforced in one place, with
  no recovery path that accepts the classical leg alone. Recovery
  flows, guardian flows, and session keys are where the PQ leg
  quietly becomes optional.
- Session keys and paymasters. A session key with spend limits
  is a classical backdoor with a budget. A paymaster policy that
  sponsors only classical-path ops creates downgrade pressure
  that users will follow.
- Proxy admin. A PQ vault behind an upgradeable proxy whose
  admin is one ECDSA key is a classical vault with extra steps.
  Same for a verifier contract that is itself upgradeable.
- CREATE2 binding. The counterfactual address must commit to the
  PQ public key (or its hash) in the salt or init code hash.
  Otherwise a funded address can be claimed at deploy time with
  an attacker key.
- Rotation and revocation. A leaked PQ key with no rotation
  path is permanent. A scheme that cannot be deprecated cannot
  survive its own cryptanalysis. Check both exist and that
  rotation itself requires the PQ leg, not just the classical
  one.

## Gas as an attack surface

Verification gas decides whether operations land. A 4.8M gas
verify inside validateUserOp collides with bundler validation
gas limits and simulation rules, so ops fail in ways users route
around, usually by falling back to a classical path. Attackers
grief the other direction: invalid signatures that still burn
full verification gas in simulation, charged to the paymaster or
the bundler. Check where verification happens relative to cheap
rejection checks (length, nonce, expiry) and who pays for a
failed verify.

## Challenge-vault pattern

The live EVM pattern mirrors the Solana one: publish the
classical private key, lock funds behind a second PQ signature,
pay whoever moves them. Two were live in December 2026, a Falcon
vault on HyperEVM and an ML-DSA-87 vault on a Cosmos-EVM chain.
For these, the classical key is free, so the entire audit is:
can anything move funds with only the classical leg, through
recovery, admin, proxy, token approval, or a second withdrawal
path the PQ check does not cover? Enumerate every state-changing
function that touches the balance and prove each one passes the
PQ gate. One ungated path is the whole bounty.

## Proof shape

Lab first with `labs/evm-quantum-vault/`, then a fork test
against the real verifier bytecode. A finding needs the exact
calldata or UserOp that moves funds without a valid PQ
signature, replayed on a fork, with the honest path as negative
control. Severity follows the program's own table; for
challenge vaults the reward is the moved amount, first mover
wins, and method disclosure usually waits for the fix.
