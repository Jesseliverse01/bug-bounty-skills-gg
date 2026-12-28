# Web3 property corpus: Echidna / Medusa / Halmos templates (written for gg)

Property templates for fuzzing and symbolic testing of EVM contracts,
written from scratch for gg 9.9. The general "pre-built security
properties" idea comes from crytic/properties (AGPL-3.0), but no AGPL
file or code was copied. Every contract in this folder is original gg
work under MIT; see the SPDX headers. Keep it that way: never paste
code from an AGPL repo into this corpus, rewrite the pattern instead.

## Contents

| File | Pattern | Core properties |
|---|---|---|
| `ERC20Properties.sol` | actor proxy + ghost mint/burn + handler asserts | supply reconciliation, actor balances sum to supply, transfer conservation, allowance spent exactly |
| `VaultProperties.sol` | share vault with virtual offset + ghost price | solvency, share price monotonic (absent a loss handler), deposit-to-redeem roundtrip with no profit and dust-only loss |
| `AMMProperties.sol` | constant-product + ghost k | k never drops on a swap, reserves equal actual token balances, LP reconciliation, swaps cannot drain reserves |
| `AccessControlProperties.sol` | negative properties via actor proxy | a stranger can never mint or pause, pause really blocks value paths, unpause restores them |
| `HalmosChecks.sol` | symbolic `check_*` | fee/split conservation, allowance accounting, clamp within bounds, proven for all inputs under the assumptions (nonlinear share math times out in the solver; prove that part by fuzzing, see the comments in the file) |
| `test/Properties.t.sol` | Foundry smoke test without forge-std | handler called pseudo-randomly, invariants checked at every step |
| `echidna.yaml`, `medusa.json` | sample configs | a starting point; adjust contract and paths to the target |

## Using these on a real target

1. Replace the mocks (`MockERC20`, `MockVault`, `MockPool`,
   `MockPausableToken`) with the target interfaces. Handlers and ghosts
   stay as they are.
2. Register every path that can move value as a handler. A path you
   forget to register is a path the fuzzer never attacks, and a ghost
   left stale in even one handler turns the invariant into a lie.
3. Widen the actor and recipient set. The templates restrict recipients
   to the actors so balances can be reconciled; on a real target, track
   new recipients or relax the invariant to `sum <= supply` with the
   reasoning written down.
4. Re-derive roundtrip and rounding bounds from the target's own rules.
   Copying the template numbers will bite you.
5. Add hostile handlers that match the target's bug classes: donation
   before the first deposit, fee-on-transfer or rebasing tokens, stale
   oracle, callback reentrancy, amounts of 0 / 1 wei / max, and a
   recipient contract that reverts.

## Running

```bash
# Compile every template
solc --bin ERC20Properties.sol VaultProperties.sol AMMProperties.sol \
     AccessControlProperties.sol HalmosChecks.sol

# Local smoke test (Foundry, no forge-std)
forge test

# Symbolic (build first)
forge build && halmos --contract HalmosChecks

# Fuzzing
echidna ERC20Properties.sol --contract ERC20Properties --config echidna.yaml
medusa fuzz --config medusa.json
```

Local proof on 2026-12-27 used Echidna 2.4.0 and Medusa 1.5.1 against
`ERC20Properties` in a temp copy with a 2,000-call smoke limit. Echidna
finished 2,000 calls with its assertion checks passing. Medusa passed
10 tests and failed 0, including both `echidna_` property tests. The
checked-in configs keep the stronger 50,000-call default for real work.

Halmos and hevm are the local symbolic paths, with Echidna and
Medusa covering stateful fuzzing. The hevm vault lab lives in
`labs/hevm-vault/`; everything runs offline, no account or key.

## Vacuity and mutation checks

A property suite that cannot fail is decoration, and a symbolic proof
over unsatisfiable assumptions proves nothing. Two scripts guard
against both, working in temp copies so no build artifacts land here:

```bash
python3 machine/web3/properties/check_vacuity.py
python3 machine/web3/properties/check_mutation.py
```

`check_vacuity.py` proves `HalmosChecks` with Halmos, then requires
Halmos to find counterexamples for every twin in `VacuityChecks.sol`,
where the same assumptions end in `assert(false)`. Counterexamples
there mean the assumptions can hold, so the real proofs are not
vacuous.

`check_mutation.py` confirms the baseline passes, then applies six
mutations one at a time and requires the checks to fail: a transfer
that creates a token, a wrong invariant statement, a vault redeem
that overpays, an AMM swap that shrinks k, a removed owner guard,
and a wrong fee denominator. Writing this check found a real gap:
conservation alone survives a systematically wrong fee rate, so the
exact fee boundaries are now pinned by sample tests, with the reason
recorded in `HalmosChecks.sol`.

Both scripts need Foundry (and Halmos for the vacuity check) on the
path or in `~/workspace/hunt-machine/bin`, and skip honestly when a
tool is missing. No account or API key is used.
