---
name: offchain-keeper-relayer
description: Hunt bugs in the off-chain actors a protocol depends on — oracle updaters, keepers, liquidators, relayers, sequencer/bridge messengers, and gasless meta-tx forwarders. Use when a contract trusts an external bot to push prices, trigger liquidations/rebalances, relay signed messages, or stay alive, and the on-chain code alone looks clean.
---

# Off-Chain Keeper / Relayer Hunter

Most audits read the contract and stop. The contract is only half the system: someone off-chain must push the price, call `liquidate()`, relay the bridge message, or submit the user's signed intent. That actor has keys, a nonce, a gas budget, a race against MEV searchers, and failure modes no Solidity review sees. This skill hunts that half.

Companions, do not duplicate them: `web3-oracle-data-feeds` (feed integration/freshness), `web3-cross-chain-bridge` (bridge verification), auditmos `audit-liquidation*` (on-chain liquidation math), `lending-accounting-desync` (ledger invariants), `web3-fork-harness` (fork PoC), `quillshield-signature-replay-analysis` (signature schemes).

## When to use / target signals

Trigger when any of these appear in scope, docs, or code:

- Roles named keeper, relayer, updater, operator, executor, solver, filler,
  guardian, sequencer, prover, watcher, or `onlyKeeper` / `onlyRelayer` modifiers.
- Functions nobody calls for free: `updatePrice`, `performUpkeep`,
  `checkUpkeep`, `liquidate`, `rebalance`, `harvest`, `settle`, `executeBatch`,
  `relayMessage`, `submitProof`, `poke`, `sync`, `finalize`.
- A price that is *pushed* on-chain by a bot (custom oracle, TWAP updater,
  mark-price pusher) instead of read from Chainlink/Pyth at call time.
- Gasless UX: meta-transactions (EIP-2771 forwarder), ERC-4337 bundler/paymaster,
  permit relayers, intent solvers (CoW/UniswapX-style fillers).
- Docs saying "our keeper network", "decentralized relayers" (future tense),
  "anyone can call this" (check whether anyone actually profits by calling it).
- L2/rollup dependencies: sequencer uptime feed, forced-inclusion path,
  withdrawal finalizer, challenge-period watcher.
- Incentive token or fee split paid to whoever triggers a state transition.

First move: draw the actor table. For every privileged/load-bearing off-chain actor: who holds the key, what it can call, what happens if it stops, lies, or is slow, who else can do its job. Every empty cell is a hunting lane.

## Hunting checklist

### Map the trust surface
- [ ] Enumerate every `onlyX` role and every function with no access control
      that still assumes an honest/frequent caller.
- [ ] For each role: single EOA, multisig, or contract? Key in hot wallet?
      Same key across chains/environments (testnet key reused on mainnet)?
- [ ] Is the role rotatable/revocable, and how fast? Timelock on rotation
      means a compromised key keeps working during the delay.
- [ ] Does the keeper also hold admin/upgrade/pauser rights bundled into one
      key? Bundling turns a liveness key into a custody key.
- [ ] Check deployment scripts and `.env.example` in repos for keeper key
      handling, hardcoded RPC endpoints, and fallback RPC providers.

### Price / oracle updater
- [ ] Staleness bound: does the consumer check `updatedAt` against a heartbeat
      tighter than the updater's real push interval? Read both numbers.
- [ ] Deviation bound: can one push move price arbitrarily, or is there a
      per-update cap / sanity band vs a second source?
- [ ] Who can push: single updater EOA = single point of price truth. Check
      for quorum (m-of-n signers), medianization, or only a bare `onlyUpdater`.
- [ ] Push trigger: time-based, deviation-based, or manual? Deviation-only
      updaters go stale in slow bleeds that never cross the threshold per step.
- [ ] Sequencer-down handling on L2: price frozen while sequencer is down,
      then a jump on restart — are liquidations paused during the gap?
- [ ] Round/phase handling: `answeredInRound < roundId`, incomplete rounds,
      negative or zero answers, decimals assumed instead of read.

### Keeper liveness and incentives
- [ ] If the keeper stops for 1h / 24h / forever, what breaks: stale price,
      unliquidated bad debt, expired options, stuck withdrawals, missed
      rebalances? Quantify per hour of downtime.
- [ ] Is calling the function permissionless *and profitable* for a stranger?
      Permissionless-but-unprofitable (caller pays gas, protocol keeps the
      bonus) means in practice only the team's bot calls it.
- [ ] Keeper reward vs gas cost on congested days: fixed reward + gas spike =
      rational keeper stops exactly when liquidations matter most.
- [ ] Single keeper vs competing keepers: one bot = liveness risk; many bots
      racing = the winner is whoever pays priority fee, check for griefing.
- [ ] Fallback path: after N minutes of keeper silence, can users self-serve
      (self-liquidate, force-settle, emergency withdraw)? No fallback + no
      keeper = funds frozen by omission.
- [ ] Keeper funding: who tops up the keeper's gas wallet, is there an alert,
      what is its current balance on-chain? An empty keeper wallet is public.

### Race conditions and MEV around the keeper
- [ ] Keeper tx in mempool is a free signal: liquidation target, rebalance
      direction, and price update are all visible before landing. Who can
      front-run it and is that extraction bounded?
- [ ] Price-update sandwich: attacker trades against stale price, keeper
      update lands, attacker exits. Measure the window between real market
      move and on-chain update.
- [ ] Liquidation race: bonus goes to first caller; can a searcher copy the
      keeper's calldata and outbid gas? If yes the keeper subsidizes searchers
      and eventually stops running.
- [ ] `checkUpkeep`/`performUpkeep` split: state checked off-chain, executed
      later on-chain — does `performUpkeep` re-validate conditions, or trust
      stale `performData` anyone can craft?
- [ ] Batch execution: one reverting item in a keeper batch blocks the rest?
      Partial-failure handling decides whether one bad position DoSes all.

### Relayer / meta-tx / bridge messenger
- [ ] Replay: nonce per sender, domain separator (chainId + verifying
      contract), deadline/expiry on every signed payload. Missing any one is
      a finding; check cross-chain replay where the same forwarder address
      exists on two chains.
- [ ] Nonce gaps: out-of-order or stuck nonce blocks the user's later txs;
      can a relayer censor selectively (skip one user, serve others)?
- [ ] Relayer can reorder within a batch: swap-then-liquidate vs
      liquidate-then-swap ordering is value. Who picks order, is it committed?
- [ ] Fee extraction: relayer fee taken in token — can it be inflated,
      front-run with a worse rate, or charged on a reverted inner call?
- [ ] Signature malleability / `ecrecover` returning `address(0)`, EIP-712
      typehash mismatches between frontend signer and contract verifier.
- [ ] Paymaster/bundler (4337): validation-phase storage access rules,
      paymaster deposit drain via griefing ops that revert in execution.
- [ ] Bridge relayer: message executed exactly once? Proof verified on-chain
      or trusted because "our relayer submitted it"? Replay across forks.

### Key management signals (public evidence only)
- [ ] Keeper EOA funded from a known team wallet, nonce history shows bot
      cadence — confirm it is one key, not a rotating set.
- [ ] Same keeper address on mainnet and a fork/testnet with a leaked or
      well-known test key pattern.
- [ ] Role held by an EOA that also signs unrelated txs (NFT mints, swaps):
      hot key used as a personal wallet is a compromise waiting to happen.
- [ ] No monitoring: keeper missed pushes in the past (gaps in tx history)
      and nothing on-chain reacted.

## Critical/High bug patterns

1. **Single updater, no deviation cap.** One hot key pushes any price;
   compromise or fat-finger = instant bad-debt liquidation cascade or
   borrow-against-fake-collateral drain. Critical if borrow/liquidate reads it.
2. **Stale price consumed as fresh.** Heartbeat check missing or looser than
   real push cadence; attacker trades/liquidates against a price the market
   left hours ago. Fork-prove with the actual stale window.
3. **Keeper liveness = fund lock.** Withdrawals/settlement only progress when
   the keeper calls; no permissionless fallback, no timeout escape hatch.
   Keeper death (or censorship) freezes user funds indefinitely.
4. **Unprofitable permissionless liquidation.** Bonus < gas at realistic
   congestion, or bonus paid in illiquid token. Bad debt accumulates because
   no rational liquidator shows up; the "anyone can liquidate" claim is false.
5. **Relayer replay.** Signed intent executable twice, on another chain, or
   after expiry: double-spend of permit, repeated gasless transfer, bridge
   message minted twice.
6. **Craftable `performData`.** Keeper entrypoint trusts caller-supplied
   parameters (target, amount, price) instead of recomputing on-chain;
   anyone becomes the keeper with attacker-chosen inputs.
7. **Batch DoS.** One poisoned item (reverting receiver, blacklisted token,
   dust position) reverts the whole keeper batch every block; liquidations
   for healthy positions never land.
8. **Ordering extraction by relayer/solver.** Relayer sees signed intents,
   inserts its own trade first, or fills at the worst allowed price and keeps
   the spread beyond the quoted bound.
9. **Paymaster drain.** Sponsored ops that pass validation but revert or burn
   max gas in execution; attacker empties the paymaster deposit, gasless UX
   dies, or worse, user deposits subsidize it.
10. **Sequencer-gap liquidation.** L2 sequencer down, prices frozen, users
    cannot add collateral; sequencer restarts, price jumps, mass liquidation
    with no grace period. Check for uptime-feed + grace logic.
11. **Role bundling.** Keeper key also holds `pause`, `setOracle`, or upgrade
    rights; a liveness-key compromise escalates to protocol takeover.
12. **Nonce-censorship freeze.** Relayer is the only submission path (app
    hides direct contract calls) and can silently drop a user's withdrawal
    intent while serving everyone else.

## Proving it (PoC/lab steps)

Local fork only; never mainnet tx, never touch the real keeper.

1. Fork at a block where the keeper recently acted. Identify keeper address
   from tx history (`from` of `updatePrice`/`liquidate` calls).
2. Stale-price proof: `vm.warp` past the heartbeat without an updater push,
   then execute the borrow/liquidate/trade that should have reverted. Assert
   it succeeds and record profit vs the fresh-price outcome.
3. Liveness proof: fork, simply never call the keeper function, warp time,
   show user withdrawal/settlement reverts or stays pending, and show no
   permissionless alternative exists (try calling as a random address).
4. Incentive proof: compute liquidation bonus minus gas at a congested-block
   base fee from fork history; show net-negative for a third-party liquidator.
5. Replay proof: capture a valid signed payload shape from tests/fixtures,
   execute it twice / on a fork with different chainId / after deadline in
   the harness; second execution must revert — if it does not, that is the bug.
6. Race proof: in fork, submit keeper-style liquidation from address A with
   low priority fee semantics simulated by ordering: attacker tx first using
   the same calldata, keeper tx second reverts or gets nothing.
7. Batch DoS proof: insert one reverting item, call the batch entrypoint,
   show healthy items never process across repeated calls.
8. Quantify: dollars at risk per hour of keeper downtime, TVL readable at a
   stale price, max extractable from one bad push. Numbers, not adjectives.

## Dupe & false-positive traps

- "Centralized keeper" alone is usually out of scope or informational.
  It pays only when tied to a concrete loss: no fallback + fund lock, or
  single key + unbounded price. Read the program's privileged-role exclusion
  first (see `web3-audit-kill-signals`).
- Stale price with a working heartbeat check that you misread: verify the
  consumer, not the feed. Some protocols check staleness in the lending
  market, not the oracle wrapper.
- Liquidation bonus looks small at today's gas price; recompute at stressed
  base fee before claiming unprofitable, and check for keeper subsidies.
- Relayer censorship where users can submit directly on-chain with the same
  signed payload: inconvenience, not a freeze. Prove the direct path is absent.
- MEV extraction that is the documented design (open liquidation race,
  solver competition) is not a bug; unbounded or keeper-subsidizing
  extraction beyond the stated bound is.
- Testnet keeper keys, staging relayers, and dead deployments are noise.
  Confirm the actor serves the in-scope mainnet contracts.
- Chainlink Automation / Gelato / OpenZeppelin Defender as keeper: the
  network's liveness is not the target's bug; the target's `performUpkeep`
  validation and funding of its upkeep balance are.

## Tools

- Fork harness: Foundry (`forge test --fork-url`), `vm.warp`, `vm.prank` as
  keeper / random user; see `web3-fork-harness`.
- Actor discovery: block explorer tx history for role addresses, `cast call`
  for role getters, event logs (`RoleGranted`, `PriceUpdated`, `Liquidated`).
- Cadence analysis: pull keeper tx timestamps via explorer API or `cast logs`,
  diff intervals to find real push frequency and past downtime gaps.
- Mempool/race reading: `cast tx` / `cast receipt` on past keeper txs,
  priority-fee comparison against competing liquidations in the same block.
- Signature checks: EIP-712 domain separator recomputation, `cast wallet`
  sign/verify in the lab, replay across forked chainIds.
- Gas economics: fork at congested blocks, `forge test --gas-report`,
  bonus-vs-gas spreadsheet from real position sizes.
