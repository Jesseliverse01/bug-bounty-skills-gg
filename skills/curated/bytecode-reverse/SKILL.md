---
name: bytecode-reverse
description: Reverse-engineer unverified or partially verified EVM contracts from bytecode — heimdall decompilation, selector and storage-layout recovery, proxy admin slots, unverified-target triage. Use when a bounty target has no verified source, source does not match deployed bytecode, or a proxy implementation is hidden.
---

# Bytecode Reverse Engineering Hunter

Unverified contracts are where lazy hunters stop and where real Criticals
sit unexamined: clone tokens, stealth launches, proxies whose implementation
was never verified, "audited" protocols with one unverified helper holding
the funds. You do not need perfect source. You need selectors, storage
layout, fund-flow paths, and one provable invariant break — all recoverable
from bytecode with a disciplined workflow and honest accuracy limits.

Companions in this repo: `quillshield-proxy-upgrade-safety` (proxy patterns,
storage collision), `web3-fork-harness` (fork PoC), `web3-audit-kill-signals`
(triage), `auditors/DarkNavySecurity-web3-skills/exploit-investigator`
(Gigahorse TAC pipeline — heavier alternative when heimdall output is not
enough), `dupe-check` before submitting.

## When to use / target signals

- Explorer shows "Contract source code not verified" but the contract holds
  meaningful TVL, is in bounty scope, or is called by an in-scope verified
  contract.
- Verified source exists but deployed bytecode hash does not match a local
  compile (different compiler settings, or source is decoy).
- Proxy with unknown implementation: `implementation()` reverts, admin slot
  points somewhere unexpected, beacon pattern, diamond with many facets.
- Minimal-proxy clones (EIP-1167) of an unverified master; factory-deployed
  vaults/pools where each clone's init data differs.
- Bytecode contains selectors absent from the published ABI — hidden
  functions are the whole point of looking.
- Recent deployment, large balance, no verification: either sloppy or hiding
  something. Both are huntable.

## Hunting checklist

### Triage the target first (30 minutes, no decompiler yet)

- [ ] Balance, token holdings, recent tx volume, deployer history. Empty
      unverified contract = skip unless it can receive funds later.
- [ ] Is it a proxy? Check EIP-1967 slots directly (below), EIP-1167
      bytecode pattern, `delegatecall` presence in disassembly.
- [ ] Metadata hash: Solidity CBOR trailer gives compiler version and IPFS
      hash of metadata — sometimes source is fetchable from IPFS/Sourcify
      even when the explorer says unverified. Check Sourcify first, always.
- [ ] Similar-contract search: same bytecode hash or near-identical runtime
      code verified elsewhere (other chain, other address). Clone detection
      via bytecode similarity saves hours.
- [ ] Call graph from tx history: which selectors actually get called, by
      whom, moving how much value. Prioritize decompiling hot paths.

### Selector recovery

- [ ] Extract dispatcher: heimdall / `cast` disassembly lists `PUSH4`
      comparisons in the function dispatcher. Collect every selector.
- [ ] Resolve selectors against open signature databases (4byte.directory,
      OpenChain). Unresolved selectors are the interesting ones — brute-force
      plausible names from context (admin, mint, withdraw, rescue, setFee...)
      by hashing candidate signatures.
- [ ] Compare recovered selectors vs published ABI/docs. Extra selectors =
      hidden surface: `withdrawAll`, `setOwner`, `mint`, `pause`, backdoor
      names rarely resolve in 4byte because they were never published.
- [ ] Fallback/receive behavior: does fallback `delegatecall` (proxy), revert,
      or execute logic (payable trap, token-receiver hooks)?
- [ ] Selector collisions / dispatcher quirks: functions reachable only via
      fallback, `msg.sig` checks inside functions, assembly dispatch tables
      (Vyper, Huff, optimized Solidity) where PUSH4 scan misses entries.

### Storage layout recovery

- [ ] Read raw slots with `eth_getStorageAt` / `cast storage`: slot 0..20
      first. Owner/admin addresses, packed bools, counters, totalSupply
      usually live there. Cross-check values against known state (supply,
      owner from tx history).
- [ ] Mapping slots: value at `keccak256(key . slot)` — confirm a guessed
      layout by reading a known user's balance at the computed slot. A match
      proves both slot number and mapping structure.
- [ ] Packed slots: multiple small types in one slot — decompiler output plus
      raw value bit-slicing. Misread packing = wrong owner/flag conclusions.
- [ ] Dynamic arrays, strings, structs: length slot + data at
      `keccak256(slot)`. Recover allowlists, fee recipient lists, oracle sets.
- [ ] Namespaced storage (EIP-7201): slot derived from a namespace string;
      if layout looks empty at low slots, suspect namespaced layout and hunt
      the constant in bytecode (`PUSH32` values that look like hashes).
- [ ] Immutable variables are in bytecode, not storage: extract `PUSH20`
      addresses embedded in runtime code — hardcoded owner, fee wallet,
      oracle, or a second hidden contract.

### Proxy and admin slot analysis

- [ ] EIP-1967 implementation slot
      `0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc`;
      admin/beacon slots are `keccak256("eip1967.proxy.admin") - 1` and
      `keccak256("eip1967.proxy.beacon") - 1` — recompute, never trust memory.
      Read all raw; `implementation()` views can lie or be shadowed.
- [ ] UUPS vs transparent vs beacon vs diamond: who can upgrade, is upgrade
      function in implementation (UUPS — check `proxiableUUID` and whether
      upgrade is access-controlled) or proxy admin only?
- [ ] Uninitialized implementation: call `initialize` on the implementation
      contract directly (on a fork) — classic takeover, then selfdestruct
      or drain via delegatecall context confusion.
- [ ] Uninitialized proxy: initializer not yet called, or reinitializer
      version not bumped after upgrade — anyone initializes with themselves
      as owner.
- [ ] Storage collision between proxy and implementation layouts (slot 0
      owner vs implementation's first variable) — see
      `quillshield-proxy-upgrade-safety` references.
- [ ] Diamond facets: `diamondCut` access control, facet selectors that
      shadow each other, loupe functions lying about facet list.
- [ ] Admin is an EOA / single key / timelock? Read the admin slot, then
      check what that address is. EOA admin on a TVL proxy is a finding only
      if scope/docs promise otherwise — do not overclaim centralization.

### Decompilation workflow

- [ ] Heimdall first pass: `heimdall decompile <addr> --rpc-url ...` for
      Solidity-like output, CFG, and storage guesses. Fast, readable, wrong
      in specific predictable ways (below).
- [ ] Cross-check with a second lens: Gigahorse TAC (DarkNavy
      exploit-investigator pipeline), Panoramix-style output, or raw
      disassembly (`heimdall disassemble`, `cast disassemble`) for the one
      function you intend to report.
- [ ] Reconstruct only what you need: fund-out paths (`CALL` with value,
      `transfer`/`transferFrom` selectors in bytecode), access-control checks
      (`msg.sender` comparisons), arithmetic on balances/shares.
- [ ] Identify external calls: `CALL`/`DELEGATECALL`/`STATICCALL` targets —
      hardcoded addresses vs storage-loaded vs caller-supplied. Caller-
      supplied delegatecall target = instant Critical, verify carefully.
- [ ] Embedded constants: fee percentages, caps, timestamps, merkle roots,
      hardcoded recipient addresses. Constants in bytecode cannot be changed
      by admin — and cannot be fixed either.
- [ ] Event topics (`LOG0`-`LOG4` with `PUSH32` topic hashes): resolve topic0
      against signature DBs to learn function semantics the decompiler missed.

## Critical / High bug patterns

1. **Hidden privileged function.** Selector absent from ABI that mints,
   drains, sets owner, or changes fee recipient, gated by a hardcoded or
   weakly-checked address. The unverified status is the camouflage.
2. **Uninitialized proxy/implementation.** Anyone calls `initialize` and
   becomes owner; or implementation takeover + selfdestruct bricks the proxy
   (pre-Cancun semantics) / drains implementation-held funds.
3. **Caller-supplied delegatecall / arbitrary call.** `execute(target, data)`
   style function with missing or bypassable access control.
4. **Storage-layout misread by the team.** Upgrade shipped with shifted
   layout: owner slot now reads as a counter, balances map to wrong slots.
   Recover both layouts from bytecode and diff them.
5. **Fake verified source.** Explorer source compiles to different bytecode;
   deployed code has extra logic (honeypot sell block, hidden tax, owner
   drain). Diff selector sets: source ABI vs dispatcher.
6. **Clone init front-running.** EIP-1167 clones deployed uninitialized;
   anyone initializes a funded clone with themselves as owner.
7. **Hardcoded oracle/price or fee wallet** in immutables pointing to an
   address the team no longer controls, or a price constant that never
   updates. High where liquidations/mints price off it.

## Proving it (PoC / lab steps)

1. Fork the chain at a recent block (`web3-fork-harness`). All calls against
   the unverified target happen on the fork — never probe mainnet with
   state-changing calls.
2. Build the PoC against recovered ABI: declare an interface with the
   recovered selectors and guessed signatures; if signature is unknown,
   call raw calldata (`address.call(abi.encodeWithSelector(...))`) and
   decode returndata manually.
3. Prove storage claims with `vm.load` in the test: show owner/admin/
   implementation slot values before and after your call.
4. For hidden-function findings, show the selector is absent from published
   ABI/source AND callable by a non-privileged fork account with fund
   movement. Both halves are required; either alone triages as info.
5. Quantify: balance drainable, % of TVL, whether the path needs any
   privileged role. Attach dispatcher selector list and decompiled snippet
   as supporting evidence, with the fork test as primary proof.
6. If source later gets verified mid-hunt, re-diff immediately — your
   finding may become a known/dupe issue, or the diff itself is the finding.

## Dupe & false-positive traps

- Decompiler hallucination: heimdall invents variable names, merges branches,
  and mislabels storage. A "missing access check" in decompiled output must
  be confirmed in disassembly (find the `CALLER` comparison) before reporting.
- Optimizer artifacts: internal functions inlined, checks hoisted, dead code
  from libraries. Absence in decompiled output is not absence in bytecode.
- Assembly-heavy code (Huff, Vyper, hand-optimized) decompiles badly;
  selector scan may miss dispatch entries. Say so in the report instead of
  claiming full coverage.
- Proxy admin = multisig/timelock is design. Unverified implementation of a
  known protocol is often just lazy deployment — check Sourcify/similar
  contracts before claiming hidden logic.
- Honeypot behavior in a token outside program scope is not a bounty finding
  for the protocol that merely lists it. Scope first.
- Read-only probing (`eth_call`, storage reads) is safe; sending test
  transactions to mainnet unverified contracts is not — fork only.

## Accuracy limits (state these in reports)

- Decompiled Solidity is a hypothesis, not source. Control flow around
  `try/catch`, complex memory structs, and inline assembly is reconstructed
  approximately; branch conditions can invert.
- Storage layout recovery proves slots you verified against known values;
  unverified slots are guesses. Label each claim verified vs inferred.
- Selector-to-signature resolution is probabilistic for unpublished
  functions: a 4-byte match can collide. Confirm by calling on fork with
  typed arguments and observing state change.
- Compiler version and optimization level affect everything; identical
  source can produce different bytecode. Bytecode mismatch alone does not
  prove malicious divergence — selector/logic diff does.

## Tools

- Heimdall (`decompile`, `disassemble`, `cfg`, `dump`) — first pass.
- Foundry `cast` (`storage`, `disassemble`, `call`, `4byte`) + fork tests.
- Sourcify and explorer similar-contract search before decompiling anything.
- 4byte.directory / OpenChain signature databases for selectors and topics.
- Gigahorse TAC via DarkNavy exploit-investigator skill when heimdall
  output is too lossy for the function that matters.
- `quillshield-proxy-upgrade-safety` for proxy pattern/storage-collision
  references; `dupe-check` before submitting.
