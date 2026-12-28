---
name: browser-fuzzing-hunting
description: Coverage-guided fuzzing lane for browsers and native parsers. Use when a program pays for memory corruption or sandbox escape, or when the surface is a native parser, codec, or library. Covers sanitizer builds, harness and corpus design, the build-seed-fuzz-triage-minimize-dedupe pipeline in machine/fuzz_pipeline.py, crash classification, and honest odds.
---

# Browser and Native Fuzzing Hunting

This lane is a different class from web targets. Browser programs
pay mostly for memory corruption and sandbox escape, and the
competition is research teams with fuzzing farms. Odds per hour
are low next to web and Web3 lanes. The lane exists for class
completeness and because the same pipeline pays on native parsers,
media codecs, and libraries in ordinary programs, where the
competition is thinner.

Stop at crash triage and classification. A minimized reproducer
with a sanitizer report is the deliverable. Weaponizing a crash
into an exploit is not part of this lane and not needed for a
bounty report; programs pay for the bug and the proof it corrupts
memory, not for a working chain.

## The pipeline

Run it as a state machine, not a pile of shell history.
`machine/fuzz_pipeline.py` tracks the stages and refuses to skip:

1. Build. Sanitizer build of the exact target version, recorded
   with commit, flags, and compiler version in the manifest.
2. Seed. Corpus of valid inputs for the surface, minimized and
   deduplicated before the first run.
3. Fuzz. Coverage-guided engine, timeboxed, resource-capped.
4. Crash triage. Every crash parsed from the sanitizer log,
   classified by bug class, never eyeballed from a stack dump.
5. Minimize. Smallest input that still triggers the same class.
6. Dedupe. Stack hash of the top frames; one report per root
   cause, the rest are corpus.
7. Reproduce. Clean rerun on the recorded build, plus a negative
   control input that does not crash.
8. Classify payable. Bug class, reachability, and program rules
   decide whether this is a report or a note.

A stage that cannot show its artifact does not advance. A crash
without a minimized reproducer is a lead, not a finding.

## Sanitizer builds

AddressSanitizer catches heap, stack, and global buffer overflows,
use-after-free, and double-free. UndefinedBehaviorSanitizer
catches signed overflow, invalid shifts, null dereference, and
misalignment. MemorySanitizer catches uninitialized reads and
needs an instrumented libc, which makes it the expensive one.
ThreadSanitizer is for data races and slows execution enough that
it gets its own campaign.

Build flags that matter: `-fsanitize=address,undefined`,
`-fno-sanitize-recover=all` so the first error aborts with a
report instead of limping on, `-g` for symbolized stacks, and
optimization at `-O1` as the compromise between speed and stack
quality. Record `ASAN_OPTIONS` with the run; `abort_on_error=1`
and a fixed `symbolize=1` keep crash logs parseable.

For a browser, use the project's own sanitizer build
configuration when one exists. Hand-rolled flags on a browser
codebase produce crashes in the build system, not the browser.
Pin the version to what the program pays on; a crash fixed
upstream last month is a duplicate with extra steps.

## Harness and corpus

The harness decides what the fuzzer can reach. One harness per
entry point: the parser entry, the decoder entry, the IPC message
handler. Feed bytes in, call the real entry, free what it returns.
A harness that skips initialization the real product does will
find crashes the product cannot reach, and triage will close them
correctly.

Seeds come from the project's own test files first, then from
real-world samples of the format. Minimize the corpus before
fuzzing: coverage-equivalent seeds waste executions. Keep a
dictionary of format keywords and magic bytes; structure-aware
mutation beats blind byte flips on any format with a header.

Grammar and structure-aware fuzzing earn their setup cost on
formats with checksums, length fields, or nested containers.
Plain coverage-guided mutation is fine for flat formats. Pick by
format, not by fashion.

## Crash triage

Parse the sanitizer log, do not read it raw at scale.
`machine/fuzz_pipeline.py triage` extracts bug class, access
type and size, faulting function, and the top frames, then
hashes the stack for dedupe.

Classification that decides payable:

- Heap buffer overflow, use-after-free, double-free in reachable
  code: the payable core. Write access and attacker-controlled
  size or content raise severity.
- Stack buffer overflow: payable, usually rated below heap.
- Null dereference, assertion failure, out-of-memory abort,
  timeout: denial of service at best, usually informative or
  out of scope. Record and move on.
- UBSan signed overflow and invalid shift: often benign in
  practice; payable only when the program says so or the overflow
  feeds a size or index.
- Crash in test-only code, the harness itself, or an
  initialization path the product never takes: not a finding.
  Fix the harness and note it so the next campaign does not
  rediscover it.

Reachability is half the report. State how attacker-controlled
input reaches the faulting code in the real product: a web page,
a downloaded file, a media stream, an IPC message from a
compromised renderer. A crash nobody can trigger is a code
quality note.

## Sandbox escape lane

Browser sandbox escape is its own class: a renderer bug gets code
execution inside the sandbox, an escape bug crosses into the
browser process or the OS. The payable surface is the boundary:
IPC handlers that trust renderer input, broker services that
perform privileged operations on renderer request, and shared
memory or handle passing that skips validation.

Hunting it means auditing the boundary code and fuzzing the IPC
surface, not chaining exploits. Classify a boundary bug by what
the renderer gains: file access, process creation, credential
access, or only a crash of the browser process. Report the
boundary violation with a minimized trigger. The chain is the
vendor's problem to imagine; the boundary break is the finding.

## Resource budgeting on a small box

Fuzzing eats whatever it is given. On a 6 GB RAM, 50 GB disk VPS
that also runs the agent, budget before starting:

- One campaign at a time, workers capped so total RSS stays
  under half the box. Sanitizer builds use two to three times
  the memory of a release build per worker.
- Corpus and crash directories on a quota. A fuzzer that fills
  the disk kills the agent sharing the box.
- Timebox in hours, recorded in the budget governor, with a
  stop condition: executions, coverage plateau, or wall clock,
  whichever first.
- Coverage plateau is information. Flat coverage for hours means
  the harness or corpus is the bottleneck, not more time.

Browser-scale campaigns do not fit this box honestly. A browser
sanitizer build alone can exceed the disk. The realistic scope
here is native parsers, codecs, and libraries, plus boundary
code audit for the sandbox lane. Say so in the hunt plan instead
of pretending a browser farm fits in 6 GB.

## Odds, honestly

A first payable memory-corruption finding in a browser program
is months of campaigns for most hunters, against teams who do
only this. The same pipeline on a native parser in a smaller
program pays sooner because fewer people run it. Expected value
per hour ranks below the web and Web3 lanes until the pipeline
has a track record. Run this lane timeboxed, in the background,
and let the outcome ledger say whether it earns more hours.

## Wiring

Preset phase: load this skill when target selection finds a
native surface or a memory-corruption program. Machine:
`machine/fuzz_pipeline.py` for stage state, crash triage, stack
dedupe, and payable classification. Lab:
`labs/browser-fuzzing/` proves the pipeline on a deliberately
vulnerable parser compiled with AddressSanitizer. Budget:
`machine/budget_governor.py` caps the campaign. Outcomes go to
`machine/outcome_ledger.py` like every other lane, so the lane's
odds become measured instead of argued.
