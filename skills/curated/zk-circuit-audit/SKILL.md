---
name: zk-circuit-audit
description: Audit zero-knowledge circuits and their on-chain verifiers (Circom, Noir, Halo2, Groth16/PLONK) for under-constrained signals, unbound public inputs, nullifier reuse, and broken trusted setup that let an attacker forge proofs and drain pools. Use for ZK bridges, mixers/privacy pools, ZK rollups, identity/credential systems, and any contract that releases funds on proof verification.
---

# ZK Circuit Audit Hunter

A ZK bug is the cleanest Critical in web3: the contract checks a proof,
the proof checks out, and the statement proven is not the statement the
contract thinks it is. Funds move, no keys leaked, no oracle touched.
The circuit is the code — audit it like code, then audit the seam
between circuit, verifier contract, and application logic, which is
where most payable bugs actually sit.

Companion skills in this repo: `web3-cross-chain-bridge` (ZK bridge
message flow around the proof), `quillshield-signature-replay-analysis`
(replay thinking that transfers to nullifiers), `formal-verification`
(spec the statement the circuit SHOULD prove), `web3-poc-foundry`
(fork PoC once a forged proof verifies), `cbh-web3-audit` (general
web3 pass around the verifier contract).

## When to use / target signals

- Contract releases funds, mints, or unlocks on `verifyProof(...)`
  returning true: bridges, privacy pools, rollup withdrawal bridges,
  ZK-gated airdrops/claims, credential-gated access.
- Circuit source is public (Circom `.circom`, Noir `.nr`, Halo2 Rust)
  or the verifier contract is deployed with a readable verifying key.
- Public inputs include amounts, recipients, roots, or nullifiers that
  the application also reads from calldata — two sources of truth.
- A trusted setup ceremony is mentioned (Groth16): who ran it, how many
  contributors, is the transcript public, was phase-2 per-circuit?
- Recent circuit upgrade or new verifier deployment: old proofs, old
  roots, or old verifying keys may still be accepted somewhere.
- Skip deep circuit review when the ZK part is a library circuit
  (e.g. stock Semaphore/World ID) used unmodified — hunt the
  integration seam instead; that is where the money bug will be.

## Hunting checklist

### Statement and public inputs

1. Write the statement in plain words: "prover knows secret S such that
   commitment C is in tree root R, nullifier N = H(S, scope), and
   recipient/amount are X." Every clause must map to a constraint.
2. List public inputs in circuit order vs verifier calldata order.
   Off-by-one or swapped inputs (root vs nullifier, amount vs fee) is a
   classic integration Critical.
3. Every value the contract acts on (recipient, amount, token, chain
   id, deadline) must be a public input AND constrained inside the
   circuit, or hashed into one. If the contract reads it from calldata
   only, the prover can change it after proof generation — front-run /
   redirect the withdrawal.
4. Check field-element range: amounts/addresses packed into one field
   element without bit-length constraints can overflow the scalar field
   and alias another value (mod-p wrap).
5. Domain separation: does the statement bind chain id, contract
   address, and application scope? A proof valid on testnet/fork/another
   deployment must not verify on mainnet.

### Constraints (Circom / Noir / Halo2)

6. Every signal that matters is constrained with `===` (Circom), not
   just assigned with `<--`. Hint/assignment without constraint =
   prover picks any value. Grep for `<--` and audit each one.
7. Under-constrained templates: comparators (`LessThan`, `GreaterThan`)
   need correct bit widths; a comparator with n bits fed a value >= 2^n
   wraps and lies. Check every `Num2Bits(n)` width against input range.
8. Division and inverse hints: `inv <-- 1/x; inv * x === 1` fails to
   constrain x != 0 behavior the way authors expect; check zero cases.
9. Conditional logic: selectors must be constrained boolean
   (`s * (s - 1) === 0`). An unconstrained selector lets the prover
   blend both branches.
10. Merkle path: leaf index bits constrained, path elements hashed in
    the right order, root recomputed and constrained equal to the
    public root — not merely computed and exposed.
11. Hash choice inside circuit (Poseidon/MiMC/Pedersen) must match the
    off-chain/on-chain tree implementation exactly: same arity, same
    padding, same domain tags. Mismatch = prover builds a tree the
    contract never had.
12. Noir: `assert` vs unconstrained `unsafe` / oracle calls; values
    returned from unconstrained functions must be re-constrained before
    use. Halo2: lookup arguments cover the full range claimed; copy
    constraints actually connect the cells the author thinks they do;
    unused columns/rows in the permutation argument are free variables.
13. Randomness/blinding: witness values derived from prover randomness
    must not be load-bearing for soundness.

### Nullifiers and replay

14. Nullifier derivation binds secret + scope (pool id, chain, epoch).
    Same secret reusable across pools/chains = double-spend across
    deployments.
15. Contract marks nullifier spent BEFORE releasing funds, in the same
    tx, and checks the spent-set with the exact nullifier from the
    proof's public inputs — not a calldata copy.
16. Root history: old Merkle roots accepted for how long? A root from
    before a deposit was... or after a pool migration, can resurrect
    spent notes. Check root expiry and whether spent nullifiers carry
    over across migrations/upgrades.
17. Proof malleability: Groth16 proofs are malleable in some encodings;
    if the contract keys replay protection on proof hash instead of
    nullifier, a re-encoded proof replays.

### Verifier and setup

18. Verifier contract: pairing checks use the real verifying key;
    check for hardcoded/test keys, `verifyProof` that returns true on
    empty input, or a fallback path when verification "fails soft".
19. Public input count in verifier matches circuit; extra/missing
    inputs silently ignored by generated verifiers is a known trap.
20. Trusted setup: single-contributor ceremony, reused toxic waste
    across circuits, or phase-2 done by the team alone = forgeable
    proofs by insiders; report as setup risk only if program scope
    covers it, with evidence, not speculation.
21. Upgrade path: who can swap the verifier/verifying key, timelock or
    not, and does swapping reset nullifier/root state?

## Critical/High bug patterns

- **Under-constrained signal**: withdrawal amount or recipient is a
  witness signal assigned but never constrained to the note/commitment.
  Prover withdraws any amount to anyone. The canonical ZK Critical.
- **Unbound public input**: recipient/amount in calldata, not in proof.
  Attacker front-runs a victim's proof tx, swaps recipient, collects.
- **Nullifier not bound to secret**: nullifier is a free public input;
  prover invents a fresh nullifier per withdrawal from one deposit.
- **Comparator overflow**: balance/amount check with too few bits;
  amount = 2^n + small passes "amount <= balance" while paying out the
  wrapped interpretation on-chain.
- **Field aliasing**: address/amount packed without range checks;
  value + p (field modulus) truncates to a different address on-chain.
- **Fake root acceptance**: contract accepts prover-supplied root
  without checking it against known roots, or root history includes a
  root the attacker seeded via a cheap deposit path.
- **Cross-domain replay**: same proof verifies on another chain,
  another pool, or after redeployment because scope/chain id is not in
  the statement. Bridge double-mint.
- **Verifier bypass**: empty/short proof, zero points, or a pairing
  equation that holds trivially for crafted points (e.g. identity
  elements) in a hand-rolled verifier.
- **Setup compromise / test key in prod**: verifying key from a local
  dev ceremony; whoever has the toxic waste forges at will.
- **Privacy break as High**: witness leakage via public inputs that
  encode the secret's hash without blinding, enabling deposit-
  withdrawal linking. Only report if program rewards privacy impact.

## Proving it (PoC/lab steps)

1. Build the circuit locally (circom + snarkjs, `nargo` for Noir,
   `cargo test` for Halo2). Generate an honest proof; verify on a fork
   against the real verifier. This proves your toolchain matches prod.
2. Mutation test the statement: change ONE public input at a time
   (amount +1, recipient = you, root = fake) and try to still produce
   a verifying proof by editing witness generation. Each success is a
   candidate Critical.
3. For suspected under-constraint: write a malicious witness generator
   that sets the suspect signal to an attacker value while satisfying
   all constraints. If `snarkjs wtns check` / Noir constraint solver
   accepts the witness and the proof verifies on-chain (fork), done.
4. Automated under-constraint hunting: run circuit analyzers
   (circomspect, Ecne, ZKAP / `picus` uniqueness checks) to flag signals
   not uniquely determined by inputs. Treat flags as leads; confirm by
   constructing two valid witnesses differing in the payout-relevant
   signal.
5. Replay test: take one valid proof, replay it (a) same contract,
   (b) other chain fork, (c) after nullifier spent, (d) with mutated
   calldata around identical proof bytes. Record which the contract
   accepts.
6. Final PoC: fork test that starts from a real deposit state, submits
   the forged/replayed proof, and ends with attacker balance increased.
   One tx, real verifier, real pool state.

## Dupe & false-positive traps

- **Library circuit, custom integration**: bugs in stock Semaphore/
  Tornado-style circuits are known and duped; the payable bug is in how
  THIS target wires public inputs. Say which layer your bug is in.
- **Analyzer noise**: under-constraint tools flag intentionally free
  signals (blinding factors, hints later constrained). No witness pair
  = no finding.
- **Privacy-only impact** in a funds-focused program: linking deposits
  is real but often out of scope or Low. Check rules first.
- **Setup speculation**: "ceremony had few contributors" without
  evidence of retained toxic waste is usually informational. A test
  verifying key on mainnet is the opposite — prove it by verifying a
  proof made with the dev key.
- **Gas/DoS in verifier**: expensive pairing inputs are usually
  accepted risk unless the program explicitly rewards it.
- **Old root acceptance by design**: many pools accept recent roots for
  UX. It is a bug only if a spent note or removed deposit becomes
  spendable again — demonstrate that, not just root age.
- **Prover-side bugs**: witness generation crashing or leaking secrets
  client-side matters only if the program scopes the client.

## Tools

- circom + snarkjs — compile, witness, Groth16/PLONK setup and proofs
- circomspect — static analysis for Circom constraint bugs
- Ecne / Picus — under-constraint / signal uniqueness checking
- Noir (`nargo`) + Barretenberg — Noir circuit build/prove/verify
- Halo2 (`halo2_proofs`) + `halo2-analyzer`-style layout inspection
- Foundry fork tests — replay forged proofs against the real verifier
- `formal-verification` skill — spec the intended statement first

Real toolchain lab: `labs/circom-toolchain/` compiles vulnerable and safe Circom circuits with circom 2.2.3 and snarkjs 0.8.1, then proves the counterexample verifies only on the vulnerable circuit.
