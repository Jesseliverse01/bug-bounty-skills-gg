# Browser fuzzing lab

Local proof for `skills/curated/browser-fuzzing-hunting/` and
`machine/fuzz_pipeline.py`. The parser here is a deliberately
vulnerable fixture: a length byte copied into a 16-byte heap
buffer with no bounds check.

Run:

```bash
python3 labs/browser-fuzzing/run_lab.py
```

It compiles `parser.c` with AddressSanitizer (UBSan object-size
checks would fire first on this fixture and mask the class),
feeds a crashing seed and a clean
negative control, triages the crash log through the pipeline
classifier, and runs a short libFuzzer campaign from
`harness.c`. The script probes `clang-18`, `clang-19`,
`clang-17`, then bare `clang`, because a clang whose
compiler-rt runtime (`libclang_rt.fuzzer`, `libclang_rt.asan`)
is missing fails at link time while a versioned clang with
matching runtime works. On Ubuntu that runtime ships in
`libclang-rt-18-dev` and the compiler in `clang-18`. When no
candidate builds, the campaign reports `skipped` with the
linker error and the rest of the lab still passes. Expected:
crash classified `heap-buffer-overflow`, verdict `report`,
clean seed quiet, libFuzzer finds the same crash from one
valid seed and the campaign artifact triages to band `core`.

This proves the pipeline stages on a fixture. It does not prove
browser-scale fuzzing fits a small box; the skill says plainly
that it does not, and scopes the lane to native parsers, codecs,
libraries, and sandbox boundary audit.
