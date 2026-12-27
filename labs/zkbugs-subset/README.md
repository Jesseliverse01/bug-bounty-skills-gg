# zkbugs subset: vulnerable ZK lab cases, pointers and notes

A small subset of [zksecurity/zkbugs](https://github.com/zksecurity/zkbugs)
("Reproduce ZKP vulnerabilities", MIT), kept for practicing how ZK
bugs read, stack by stack. Imported 2026-12-27 with Jesse's explicit
approval for gg 9.9 (staging slice A).

## Attribution and license

- Upstream: `zksecurity/zkbugs`, MIT license. The upstream license
  text sits in [`LICENSE.zkbugs-MIT`](LICENSE.zkbugs-MIT) in this
  folder and has to travel with the subset wherever it goes.
- The per-case files (`README.md`, `zkbugs_config.json`,
  `circuit.circom`, `input.json`, `direct_input.json`) are upstream
  copies, unchanged. This README and `cases.json` are gg writing.
- The upstream repo runs about 165 MB; this subset deliberately
  keeps only metadata and small wrappers. The upstream setup and
  compile scripts (`zkbugs_*.sh`) stay out, since they download the
  original project codebases and their toolchains. Pull them from
  upstream if you actually want to reproduce a case, and read them
  before running anything.

## Honest reproduction status

All 6 cases below carry `Reproduced: False` in the upstream
metadata. That makes this reading and analysis material, bug class,
root cause, mitigation. Nobody has proven these run as a lab here.
Do not claim "reproduced" without running the upstream setup
yourself in a sandbox and writing down the evidence.

## The selected cases, 1 to 2 per stack

| Stack | Folder | Bug | Root cause (upstream) | Reading notes |
|---|---|---|---|---|
| circom | `circom/semaphore-no-zero-value/` | A `zeroValue` leaf is accepted by the Semaphore Merkle inclusion proof; the empty leaf becomes an implicit member that can never be revoked | Missing Input Constraints | The classic shape: sentinel and default values need explicit rejection inside the circuit, beyond whatever the contract checks. Upstream mitigation: a non-equality check of the leaf against `zeroValue`. |
| circom | `circom/darkforest-missing-bit-length/` | `LessThan(bits)` assumes inputs stay below 2^(bits-1) with no constraint enforcing it; out-of-range inputs pass and the RangeProof is useless | Unsafe Reuse of Circuit | A caller's range assumption is no constraint. Check every comparator template and ask who forces the input bit length. Mitigation: `Num2Bits`. |
| halo2 | `halo2/summa-constant-assignment-check/` | A constant assignment in summa-solvency is bound by no constraint (assigned but unconstrained) | Assigned but Unconstrained | In halo2, assigning a value to a cell and constraining it are separate acts. Audit rule: every assigned cell has to show up in a gate, lookup, or copy constraint. Detail: issue summa-dev/summa-solvency#32, linked from the case README. |
| gnark | `gnark/non-unique-binary-decomposition/` | A gnark variable comparison is unsound because the binary decomposition is not unique | Missing Input Constraints | Binary decomposition has to be unique, range plus booleanity. Two representations of the same value open a soundness hole. Advisory: GHSA-498w-5j49-vqjg, linked from the case README. |
| cairo | `cairo/stark-perpetual-zero-segments/` | `n_risk_factor_segments = 0` goes unhandled in stark-perpetual; behavior is undefined | Missing Input Constraints | The zero edge case on count and segment parameters needs an explicit assert. The same bug class shows up elsewhere as div-by-zero or an empty loop. |
| risc0 | `risc0/underconstrained-division/` | Signed zkVM division: some inputs have two valid outputs, and div-by-zero is underconstrained (risc0-zkvm >=2.0, <2.2) | Missing Constraint | Arithmetic in a CPU circuit has to be unique for every input, zero included. Upstream fix: upgrade to >=2.2.0. Advisory: GHSA-f6rc-24x4-ppxp. |

The shared pattern across all six is under-constraining. A malicious
witness satisfies every constraint that exists, because one
constraint that should exist was never written. The checklist this
gives a gg ZK audit:

1. Are sentinel and default values (zero leaf, 0 segments,
   div-by-zero) rejected explicitly?
2. Does every input carry a range or bit-length constraint inside
   the circuit, instead of relying on caller assumptions?
3. Does every assigned or witness value actually appear in a
   constraint, beyond merely being assigned?
4. Is every decomposition (binary, limb, digit) unique?
5. Is the output of each operation (div, compare, select) unique
   for every valid input?

## Layout

```
zkbugs-subset/
  README.md            <- this file (gg)
  cases.json           <- machine manifest (gg)
  LICENSE.zkbugs-MIT   <- upstream license
  circom/ halo2/ gnark/ cairo/ risc0/
    <case>/README.md + zkbugs_config.json (+ circuit/input when small)
```

Each case's upstream path is in `cases.json` (`upstream_path`), for
targeted follow-up fetches instead of a full clone.
