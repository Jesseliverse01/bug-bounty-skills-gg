---
name: multi-contract-formal-automation
description: Automate multi-contract invariant hunting without any signup or cloud prover. Route solvency, accounting-desync, oracle, fee, and cross-contract ghost invariants across Foundry invariant handlers, Echidna, Medusa, Halmos, and hevm, with Kontrol, Wake, Mythril, Manticore, and Scribble as evaluated optional lanes. Use when a property spans vault, token, oracle, router, strategy, or fee contracts and one-contract review keeps missing the desync.
---

# Multi-Contract Formal Automation

The bugs that pay Critical in DeFi rarely live inside one contract.
They live between contracts: the vault credits shares against a price
the oracle no longer holds, the fee collector's ledger and the
vault's balance drift apart, the router path skips a check the direct
path enforces. Manual review reads each contract and finds each one
reasonable. Automation checks the equation that spans all of them.

Everything here runs locally. No account, no API key, no cloud
prover, no signup. That is the point: the lane must work on the
hunting machine, offline, against a fork or a local deployment.

Companion skills: `formal-verification` (single-contract symbolic
and invariant work), `formal-spec-adequacy` (whether the spec proves
anything), `lending-accounting-desync` (the invariant catalog),
`web3-fork-harness` (turn a counterexample into a fork PoC).

Runnable shape in this repo: `labs/multi-contract-formal/` — token,
oracle, fee collector, router, and safe/vulnerable vault twins, one
solvency invariant, five lanes that must agree. Run it before
trusting any lane on a real target:

```bash
bash labs/multi-contract-formal/run.sh
```

## Route by invariant class

| Invariant class | First lane | Second lane | Why |
|---|---|---|---|
| Solvency across contracts (claims <= holdings) | Foundry invariant handler | Echidna or Medusa | Long actor sequences, ghost ledger, shrink to minimal sequence |
| Accounting desync (two ledgers, one number) | Echidna/Medusa stateful | Halmos symbolic | Fuzz finds the sequence, symbolic proves the boundary |
| Oracle-priced mint/redeem | Halmos `check_*` symbolic price | Foundry invariant with price moves | Symbolic price covers the pump range, fuzz covers sequencing |
| Fee split conservation | Halmos or hevm symbolic amount | Foundry concrete boundary tests | Linear arithmetic proves fast; pin 0 bps and max bps concretely |
| Access control on config across contracts | hevm `prove_*` | Halmos | Bytecode-level, caller symbolic |
| Long multi-actor sequences, donations, partial exits | Medusa | Echidna | Coverage-guided, parallel workers |
| Bytecode equivalence after upgrade | hevm | Kontrol (optional, heavy) | Same property, two implementations |
| Deep parametric multi-contract rules | Kontrol (optional, heavy) | Halmos with mocks | Only lane that models symbolic storage across contracts well |

## The five proven lanes

1. **Foundry invariant handler.** Handler contract, three actors,
   ghost variables for deposited/withdrawn/donated. Cache contract
   addresses in the handler constructor: a `vm.prank` is consumed by
   the next external call, and a `system.token()` getter counts.
   That one bug makes every deposit revert and the invariant pass
   vacuously. Check the call table: deposit reverts must be zero.
2. **Echidna property mode.** `echidna_` properties on a harness that
   deploys the whole system. Bound actions inside the harness so
   sequences stay meaningful. A shrunk one-call reproducer is the
   report's PoC seed.
3. **Medusa property mode.** Same harness, `property_` prefixes.
   Keep coverage enabled in the config: Medusa 1.5.1 panics in its
   coverage tracer on multi-contract harnesses when coverage is
   disabled. Parallel workers find desyncs Echidna misses and vice
   versa; run both, they are cheap.
4. **Halmos symbolic.** `check_*` with symbolic amount and symbolic
   oracle price. Best lane for oracle-priced minting: it proves the
   whole price range at once. Watch nonlinear terms
   (amount * price) — bound amounts, keep the vulnerable twin's
   price concrete so the counterexample stays minimal.
5. **hevm symbolic.** `prove_*` on bytecode. Narrower symbolic
   surface than Halmos on multi-contract systems: router plus
   symbolic price exceeds hevm 0.55.1 iteration bounds in this
   repo's lab, direct deposit with symbolic amount proves the safe
   twin cleanly, and the vulnerable twin's counterexample search
   hits SMT-unknown on the fee division, so its amount is pinned
   and Halmos carries the symbolic counterexample. State bounds
   honestly; a partial exploration is not a proof.

Every lane runs both directions: safe twin must pass, vulnerable
twin must fail with a counterexample. A suite that cannot fail is
decoration. The lab runner enforces this and exits nonzero if the
vulnerable twin ever passes.

## Optional lanes, evaluated locally 2026-12-28

- **Wake** 5.0.0 (Ackee): PASS, 238 MB venv. Detector suite runs
  on the lab system in seconds; exit 3 means detections fired, not
  failure. Python fuzz handlers (`wake test`) are the second
  stateful-fuzz surface. Blocker: Wake cannot fetch its solc list
  through some proxies (urllib truncation crash), so
  `INSTALL_WAKE=1` seeds the solc list and pinned 0.8.29 binary
  with curl first. Never rely on its auto-download.
- **Scribble** 0.7.10 (ConsenSys): PASS, 92 MB. The lab vault
  carries a `#invariant` annotation; Scribble instruments it into
  runtime checks (`__scribble_check_state_invariants`) that any
  fuzzer lane can then break. Annotation layer, not a prover. Use
  `--output-mode files` with an explicit metadata file; flat mode
  crashes on multi-contract files.
- **Mythril** 0.24.8: PASS with conditions, 624 MB, needs
  `setuptools<81`. Symbolic per-contract analysis completed on the
  vulnerable vault bytecode in ~55s and found nothing, correctly:
  accounting desync has no SWC class and Mythril has no custom
  invariant language. Optional timeboxed stage per priority
  contract, `RUN_MYTHRIL=1` in the lab runner, first candidate to
  drop when the stack must stay slim. Last release 2024.
- **Kontrol** (Runtime Verification, KEVM): not installed, pointer
  only. The closest local equivalent to a cloud prover for
  parametric multi-contract rules, symbolic storage across
  contracts. Also the heaviest: official route needs Nix
  (non-root, system-wide daemon) or a Docker image, first run
  fetches and compiles 30-60 minutes, multi-GB. No signup or key.
  Tier-2 opt-in on a machine that already has Nix or Docker; never
  claim a Kontrol result without a real `kontrol prove` run.
- **Manticore** 0.3.7: FAIL, pointer only. Broken on Python 3.12
  (pysha3 build failure, collections.Callable removal, API crash),
  last release 2022. Needs a legacy Python environment that is not
  worth maintaining for this lane.

## Workflow on a real target

1. Census the system: every contract that holds, prices, routes, or
   skims value. Draw who stores a copy of each number.
2. Write the solvency equation with actual token balances on at
   least one side. Reported numbers on both sides prove nothing.
3. Build the harness: deploy or fork the system, fund actors,
   actions for every entry point including router and direct paths,
   price moves, donations, partial exits.
4. Run stateful lanes first (Foundry invariant, Echidna, Medusa) —
   they find sequence bugs. Then symbolic lanes (Halmos, hevm) on
   the properties that must hold for all amounts and prices.
5. Tighten: remove assumptions one at a time. Donations allowed,
   caller is a contract, price moves mid-sequence, fee at max.
6. Convert the counterexample to a concrete Foundry test, then a
   fork PoC with a profit number. Report the broken invariant in
   one sentence plus the minimal sequence.

## Traps

- **Vacuous handler.** Deposits revert, invariant passes, nothing
  was tested. Read the call table, demand zero deposit reverts.
- **Mock divergence.** Mock token without fee-on-transfer, mock
  oracle that never goes stale. The desync lives in the difference.
- **Assumption-hidden bug.** Price assumed fresh, caller assumed
  EOA, router assumed the only entry. List assumptions in the
  report.
- **Timeout is not safe.** Symbolic lane that times out or hits
  iteration bounds proved nothing. Shrink state, bound amounts,
  split the property.
- **Coverage-off Medusa panic.** Known 1.5.1 crash on
  multi-contract harnesses; keep coverage on.
- **Known-issue specs.** Re-proving the last audit's invariants is
  a dupe. Hunt the un-spec'd equation: emergency path, migration,
  fee switch, new integration.
