---
name: formal-verification
description: Hunt Critical/High smart-contract bugs by writing formal specs (Halmos and hevm symbolic tests, Echidna/Medusa invariants) and stateful invariants that prove or break solvency, accounting, and access-control properties. Use when a target is math-heavy (lending, vaults, AMMs, staking, bridges) and manual review or unit tests leave state-space corners unproven.
---

# Formal Verification Hunter

Manual review reads paths. Formal verification asks whether a property can
break on ANY path, including the weird sequence nobody wrote a test for.
The bounty move is not "run the prover and submit its output" — it is
picking the one invariant whose violation equals money, encoding it
tightly, and turning a counterexample into a runnable PoC.

Companion skills in this repo: `lending-accounting-desync` (invariant
catalog for lending ledgers), `web3-fork-harness` and `web3-poc-foundry`
(turn a counterexample into a fork PoC), `quillshield-state-invariant-detection`
(candidate invariants from code), `trailofbits/property-based-testing`
(fuzz-first workflow), `pashov/x-ray` (detects whether the target already
has halmos/hevm coverage — if it does, hunt the properties they did
NOT spec).

## When to use / target signals

- Lending, vault, AMM, staking, CDP, bridge, or restaking code where
  solvency is an equation: assets >= liabilities, shares * price == value.
- Interest-index, exchange-rate, or reward-accumulator math with rounding.
- A fresh audit report exists but only unit/fuzz tests — properties were
  sampled, never proven. Corners: empty pool, 1 wei, max uint, same-block
  sequences, donate-then-deposit.
- Code with many entry points mutating shared totals (deposit, withdraw,
  liquidate, harvest, migrate, emergency exit). More writers = more ways
  one copy of a number desyncs from another.
- Upgradeable or multi-contract systems where a property spans contracts
  (vault + strategy + oracle). Cross-contract invariants are where teams
  spec least.
- Skip it when: the bug class is obviously access control with one admin
  function, or the target is a thin wrapper with no stateful math. A
  grep and a fork test beat a spec there.

## Hunting checklist

1. List every state variable that represents money or shares. For each,
   write who else stores a copy (per-user vs total, recorded vs actual
   token balance, cached vs live oracle price).
2. Write the solvency equation first, before reading implementation:
   `sum(user claims) <= assets actually held`, per asset.
3. Enumerate all writers of each total. Any writer that updates the total
   but not the per-user copy (or vice versa) is a candidate counterexample.
4. Mark every division: what rounds, in whose favor, and can a user loop
   it? Rounding that favors the caller on both entry and exit is drainable.
5. Mark every external call inside a state transition. Reentrancy breaks
   invariants mid-transition; spec the property at function boundaries
   AND check whether a callback can observe the broken intermediate state.
6. Check monotonicity claims: index, exchange rate, cumulative rewards
   should never decrease (or increase only bounded by rate * time).
7. Check the empty and dust states explicitly: totalSupply == 0,
   totalSupply == 1, first depositor, last withdrawer, supply drained
   while debt remains.
8. Read existing specs/tests for what they assume: `require` clauses that
   assume away the attack (e.g. assuming no donations, assuming oracle
   price sane, assuming caller is not a contract).
9. For each admin/keeper function, spec what it must NOT be able to do
   to user balances even when called by the legitimate role.
10. Diff spec vs code on fee paths: fees skimmed to treasury must still
    satisfy solvency; a fee taken from principal but credited as yield
    breaks the equation slowly.

## Critical/High bug patterns

- **Solvency break via ledger desync**: sum of user claims exceeds held
  assets after some sequence (failed-op rollback, partial update, double
  credit). The EVAA pattern; see `lending-accounting-desync`.
- **Exchange-rate manipulation**: donate assets directly to the vault,
  inflate share price, victim deposits get ~0 shares (first-depositor /
  inflation attack). Property: deposit of X always mints shares worth
  >= X * (1 - epsilon), even after arbitrary donations.
- **Rounding loop drain**: deposit/withdraw or borrow/repay cycle that
  nets +1 wei (or more) per loop; 10k loops in one tx via flash loan
  capital makes it Critical.
- **Index jump**: interest/reward index increases faster than
  maxRate * elapsed, usually via utilization near 100% with near-zero
  supply, or accrual callable repeatedly in one block.
- **Unauthorized state transition**: a function reachable without the
  role the spec assumes — prover finds the alternate path (proxy
  fallback, multicall, permit, callback) manual review missed.
- **Liquidation invariant break**: position liquidatable while healthy,
  or unliquidatable while insolvent, at boundary prices/rounding.
- **Share/asset conversion asymmetry**: `convertToShares(convertToAssets(x))`
  drifts upward; preview functions disagree with actual execution
  (ERC-4626 preview-vs-actual mismatch is a classic High).
- **Pause/emergency path breaks accounting**: emergency withdraw skips a
  totals update, so post-unpause solvency is broken for everyone else.
- **Cross-contract ghost**: strategy reports profit that was never
  realized; vault mints against it. Spec must use actual balances, not
  reported numbers, on at least one side of the equation.

## Proving it (PoC/lab steps)

Pick the tool by question shape:

- **Halmos** (symbolic execution over Foundry tests): best first move.
  Write `check_*` functions with symbolic inputs; Halmos explores all
  values. Fast to set up if the repo already uses Foundry.
- **hevm** (symbolic execution over EVM bytecode, Foundry `prove_`
  tests): best when the property must hold on the deployed bytecode
  itself, or for equivalence of two implementations after an upgrade.
  Fully local, no account. Pin hevm 0.55.1; 0.58.0 crashes on
  symbolic-caller storage in this repo's lab.
- **Echidna/Medusa stateful fuzz**: best for long action sequences with
  many actors. Cheaper than proving; a fuzz counterexample is still a
  valid PoC. Run this in parallel, not instead.

Minimal Halmos example — vault deposit must never mint zero shares for a
nonzero deposit, even after donations:

```solidity
function check_depositMintsShares(uint256 donate, uint256 amount) public {
    vm.assume(amount > 0 && amount < 1e24);
    vm.assume(donate < 1e24);
    token.mint(address(vault), donate);          // direct donation
    uint256 sharesBefore = vault.balanceOf(address(this));
    token.approve(address(vault), amount);
    vault.deposit(amount, address(this));
    assert(vault.balanceOf(address(this)) > sharesBefore);
}
```

Minimal hevm sketch — solvency as a `prove_` test the solver must
hold for every symbolic amount:

```solidity
function prove_solvencyAfterDeposit(uint256 amount) public {
    require(amount > 0 && amount < 1e24);
    this.deposit(amount);
    assert(convertToAssets(totalSupply) <= totalAssets);
}
```

Lab in this repo: `labs/hevm-vault/` runs solvency and access-control
invariants against a safe and a deliberately broken vault. hevm
proves the safe twin and produces counterexamples on the broken one.
Everything is local: `INSTALL_HEVM=1 bash machine/install.sh` fetches
the pinned hevm binary and z3, no account or key anywhere.

When the property spans contracts, load
`multi-contract-formal-automation` and run
`labs/multi-contract-formal/`: one solvency invariant across token,
oracle, fee collector, router, and vault, checked by Foundry
invariant, Echidna, Medusa, Halmos, and hevm lanes that must agree.

Workflow:

1. Encode ONE property. Run the prover/fuzzer. A counterexample is a
   lead, not a finding — replay it as a concrete Foundry test.
2. If the property holds, tighten it: remove `require`/assumptions one
   at a time (donations allowed, caller is a contract, price moves
   between calls). Each removed assumption is a new attack surface.
3. If the prover times out, shrink state: 2 actors, bounded amounts,
   mock the oracle, abstract token transfers. Timeout != safe.
4. Convert the counterexample to a fork PoC with real balances and a
   profit number. Report the broken invariant in one sentence plus the
   minimal sequence that breaks it.

## Dupe & false-positive traps

- **Vacuous spec**: rule passes because preconditions are unsatisfiable
  (contradictory `require`s). Always sanity-check with a deliberately
  broken version of the contract — the spec must FAIL there.
- **Assumption-hidden bug**: you assumed `msg.sender` is an EOA, price is
  fresh, or no reentrancy. The real bug lives inside your assumption.
  List assumptions in the report; triagers will ask.
- **Mock divergence**: mock token/oracle behaves nicer than production
  (fee-on-transfer, rebasing, pausable, decimals). Counterexample that
  only works against the mock is not a finding; one that only works
  against production behavior is a missed finding.
- **Known-issue specs**: teams often spec the properties from their last
  audit. Re-proving those is a dupe. Hunt the un-spec'd property:
  emergency paths, migration, fee switch, new integration.
- **Rounding dust**: +1 wei per loop is only a finding if loopable at
  scale inside gas/flash-loan limits with net profit after fees. Do the
  arithmetic before claiming High.
- **Admin-can-break-it**: if only a timelocked multisig can violate the
  invariant, most programs call it centralization, not Critical. Check
  program rules before spending prover time.
- **Prover unsoundness/timeouts**: "verified" with a timeout or with
  loop unrolling bounds is not verified. State bounds honestly.

## Tools

- Halmos — symbolic testing on Foundry (`halmos --function check_`)
- hevm — symbolic execution on bytecode, Foundry `prove_` tests, local only
- Echidna / Medusa — stateful invariant fuzzing with ghost variables
- Foundry invariant tests — handler-based sequences, shrink to minimal
- Scribble — inline annotations compiled to runtime checks (quick specs)
- Kontrol (Runtime Verification) — KEVM proofs for high-value targets
