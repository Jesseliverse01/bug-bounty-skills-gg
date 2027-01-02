---
name: compiler-differential-hunting
description: Hunt Solidity and Vyper compiler miscompiles through differential testing: optimizer on/off, codegen edge cases, ABI boundaries, and inline assembly interactions. Use on compiler targets in the Ethereum Foundation bounty and any smart contract toolchain audit.
---

# Compiler Differential Hunting

A compiler Critical is a contract that does not do what its
source says. The source reads safe, the bytecode is not, and
every contract compiled with that version inherits the bug.
You find these by making the compiler disagree with itself.

## The differential setups

- Optimizer on versus off: compile the same source both ways,
  run the same call sequence against both deployments, and
  diff storage, return values, and revert behavior. Any
  semantic difference is a lead; the optimizer is allowed to
  change gas, never meaning.
- Version versus version: a behavior change between compiler
  releases on unchanged source marks either a fix or a fresh
  bug. Check the changelog before claiming either.
- Compiler versus spec: the language documentation defines
  semantics for arithmetic, ABI encoding, and memory layout.
  Where the docs and the output disagree, one of them is the
  finding.
- Solidity versus Vyper on equivalent logic: weaker signal,
  but a divergence in ABI handling or arithmetic checks
  points at the side that improvised.

## Where miscompiles hide

- Optimizer transformations: constant folding with overflow,
  dead code elimination that removes a side effect, loop
  unrolling and invariant motion across storage writes,
  common subexpression elimination across external calls.
- Inline assembly interaction: Yul blocks that read or write
  memory the optimizer believes it owns, free memory pointer
  assumptions, and stack scheduling around assembly.
- ABI encoder and decoder: nested dynamic types, tight
  packing, calldata validation that accepts what the spec
  rejects, returndata handling for malformed returns.
- Arithmetic edges: signed division and modulo corner cases,
  exponentiation, shifts at boundary widths, checked versus
  unchecked block scoping.
- Storage and memory layout: packed struct fields, transient
  storage, immutable values baked into bytecode, creation
  code versus runtime code confusion.
- New language features and new EVM targets: recently added
  opcodes and recently changed semantics have the thinnest
  test coverage. Compile for the newest target and diff
  against the previous one.

## Fuzzing workflow

Generate small programs from grammar fragments rather than
random bytes; compilers reject random bytes too early to
reach codegen. Seed with programs that already exercise the
optimizer, mutate constants and types at boundaries, and keep
every input where two configurations diverge. Plan campaigns
through `machine/fuzz_lane.py` with caps; compiler fuzzing
is the cheapest compute in the protocol lane, which makes it
the right first campaign on small hardware.

Crash bugs need care on this program: the Foundation does
not reward compiler crashes on maliciously generated data.
A crash is a lead only when it comes with a miscompile, a
wrong-code path, or a reachable denial of service on honest
input.

## Proof shape

The proof is a minimal source program, the compiler version
and settings, the two configurations that diverge, and the
observed semantic difference, reproduced in two rounds with
a control program where both configurations agree. Record
input and output hashes. Check the known-issue corpus before
drafting; compiler bugs are often already filed upstream.
