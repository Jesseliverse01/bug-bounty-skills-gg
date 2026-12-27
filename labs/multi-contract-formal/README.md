# Multi-contract formal lab

One solvency invariant, five contracts, five automation lanes, no
account, no key, no cloud, no signup.

The system: `MockToken`, `PriceOracle`, `FeeCollector`, `Router`,
and a vault in safe and vulnerable twins. Deposits pay a 1% fee to
the collector. The safe vault mints shares on the net amount that
stays in the vault and never prices mints off the oracle. The
vulnerable vault mints on the gross amount scaled by the spot
oracle price, while the fee has already left. Two ledgers desync at
once: fee collector vs vault, oracle price vs token balance.

The invariant every lane checks:

```
totalShares <= token.balanceOf(vault)
collector.totalCollected == token.balanceOf(collector)
```

Run everything:

```bash
bash machine/install.sh            # core tools incl. echidna/medusa/halmos
INSTALL_HEVM=1 bash machine/install.sh
bash labs/multi-contract-formal/run.sh
```

The runner prints a PASS/FAIL/SKIP summary per lane and exits
nonzero if any installed lane disagrees. Safe must pass, vulnerable
must fail with a counterexample. Logs and corpora land in a temp
work directory, never in the repo.

## Lanes and verified results

Verified locally 2026-12-28 with Forge 1.11.0, Echidna 2.4.0,
Medusa 1.5.1, Halmos 0.3.3, hevm 0.55.1, solc 0.8.26:

- **Foundry concrete**: safe deposit through the router at a pumped
  2x oracle price mints 9,900 shares on 10,000 and exits fully;
  vulnerable mints 10,000 against 9,900 held, and 20,000 at the
  pumped price.
- **Foundry invariant handler**: three actors, router and direct
  deposits, withdrawals, price moves, donations, 64 runs x 32 depth.
  Safe holds; vulnerable shrinks to one `depositViaRouter` call.
  Handler caches contract addresses so `vm.prank` is never consumed
  by a getter call — without that, every deposit reverts and the
  invariant passes vacuously.
- **Echidna property mode**: safe `echidna_solvency` passing at
  5,000 calls; vulnerable fails, shrunk to `depositViaRouter(0)`
  (bounded to 100 inside the harness, vault holds 99).
- **Medusa property mode**: safe 12/12 tests pass; vulnerable
  solvency property fails with a full cross-contract trace. Keep
  coverage enabled in the Medusa configs: 1.5.1 panics in its
  coverage tracer on this harness when coverage is disabled.
- **Halmos symbolic**: safe proven for symbolic amount and symbolic
  oracle price through the router; vulnerable counterexample at
  amount `0x8000000000`.
- **hevm symbolic**: safe proven for symbolic amount on direct
  deposit. Router plus symbolic price exceeds hevm 0.55.1 iteration
  bounds on this system, and symbolic counterexample search on the
  vulnerable twin hits SMT-unknown on the fee division, so the
  vulnerable amount is pinned to 10,000 and hevm reports that
  concrete counterexample. Halmos carries the symbolic
  counterexample for this twin. Bounds are stated, not hidden.

## Optional lanes

Evaluated locally 2026-12-28, no signup anywhere. The runner runs
these only when present and never claims a result it did not run:

- **Wake** 5.0.0, 238 MB: detector suite PASS on this system
  (exit 3 = detections fired). `INSTALL_WAKE=1` seeds its solc list
  and pinned 0.8.29 binary with curl; Wake's own download crashes
  through some proxies.
- **Scribble** 0.7.10, 92 MB: PASS. The vault's `#invariant`
  annotation instruments into runtime checks for the fuzz lanes.
- **Mythril** 0.24.8, 624 MB, `setuptools<81`: analysis completed
  on the vulnerable vault in ~55s, no issues found, correctly —
  accounting desync is outside its SWC scope. Slow, so the runner
  skips it unless `RUN_MYTHRIL=1`.
- **Kontrol**: not installed. Needs Nix (non-root, system-wide) or
  Docker, 30-60 minute first run, multi-GB. Pointer only.
- **Manticore** 0.3.7: FAIL on Python 3.12, last release 2022.
  Pointer only.

Install sizes on the hunting machine: echidna 36 MB, medusa 23 MB,
hevm 16 MB, halmos inside the shared hunt venv. Core install stays
light; Foundry, hevm, Wake, Scribble, and Mythril are opt-in
sections in `machine/install.sh`.
