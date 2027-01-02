---
name: spec-vs-code-differential
description: Hunt mismatches between a formal specification and its implementation, for crypto and protocol targets. Covers constant-by-constant comparison, test-vector divergence, error-path behavior, and parser acceptance gaps. Use when a spec, reference implementation, or second client exists to diff against.
---

# Spec-vs-Code Differential

Most protocol Criticals are not broken mathematics. They are
two honest readings of one document, or one implementation
that quietly drifted from the spec it claims to follow. The
differential method makes that drift visible: run the same
input through the spec's answer and the code's answer, and
treat every divergence as a lead.

## Build the comparison surface

- Inventory the artifacts: the spec document, the reference
  implementation, the production implementation, and the
  test vectors each one ships. Note versions and commit
  hashes; a divergence against a stale spec is noise.
- Extract the spec's constants into a table before reading
  code: parameter sets, domain separation strings, length
  limits, error codes, state transition rules. Then check
  the code against the table, not against memory.
- List every place the spec says MUST reject, MUST NOT
  accept, or leaves behavior undefined. Undefined behavior
  is where implementations diverge first.

## Where mismatches hide

- Constants: one digit different in a domain tag, a tree
  height, a gas or weight parameter. Diff them mechanically.
- Ordering: fields hashed in a different order, siblings
  consumed left-to-right versus right-to-left, endianness in
  length prefixes.
- Error paths: the spec rejects, the code accepts with a
  default. Parsers that accept trailing bytes, oversized
  lengths, or non-canonical encodings are the classic shape.
- Boundary values: zero, one, maximum, maximum plus one.
  Specs define behavior at boundaries; implementations
  improvise there.
- Version handling: the code accepts a version the spec
  retired, or negotiates down to a weaker parameter set.
- Concurrency and state: the spec assumes atomic index or
  nonce updates; the code increments after use, or not at
  all on the error path.

## Test vectors as the fast lane

Known-answer vectors are the spec made executable. Run them
through `machine/crypto_proof.py vectors` against the
implementation and record every divergence with its input.
Then go one step past the vectors: mutate valid inputs at
the boundaries the spec defines and check the implementation
still agrees with the spec's rule, especially on inputs that
must be rejected.

## Two implementations, no spec answer

When two clients disagree and the spec is ambiguous, the
divergence itself is the finding on a consensus network,
because the network splits on disagreement regardless of who
is right. Record both outputs, the exact input, and the spec
passage each side can cite. Differential fuzzing through
`machine/fuzz_lane.py` finds these at scale; triage keeps
only the ones where the control side stayed clean.

## Proof shape

A divergence lead becomes a finding when it reproduces
locally in two rounds with an inert control: the same input,
the spec answer, the code answer, and a control input where
both agree. Grade with `machine/crypto_proof.py grade`.
Before drafting, check the known-issue corpus; a divergence
already filed upstream is ineligible on programs that exclude
known issues, however real it is.
