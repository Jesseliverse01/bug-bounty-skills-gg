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
`harness.c` when clang supports it. Expected: crash classified
`heap-buffer-overflow`, verdict `report`, clean seed quiet,
libFuzzer finds the same crash from one valid seed.

This proves the pipeline stages on a fixture. It does not prove
browser-scale fuzzing fits a small box; the skill says plainly
that it does not, and scopes the lane to native parsers, codecs,
libraries, and sandbox boundary audit.
