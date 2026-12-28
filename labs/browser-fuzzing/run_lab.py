#!/usr/bin/env python3
"""Lab proof for the fuzzing pipeline.

Compiles the deliberately vulnerable parser with AddressSanitizer,
feeds a crashing seed and a clean negative control, and runs the
crash log through machine/fuzz_pipeline.py triage. Also builds the
libFuzzer harness when clang supports it and runs a short campaign.
Everything is local; the parser is a fixture, not a real target.
"""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "machine"))
import fuzz_pipeline  # noqa: E402


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def main():
    # gcc first: some clang installs lack the ASAN runtime libraries.
    cc = shutil.which("gcc") or shutil.which("clang")
    if not cc:
        print(json.dumps({"ok": False, "error": "no clang/gcc"}))
        return 1
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        binary = tmp / "parser"
        # ASAN only here: UBSan object-size checks fire first on this
        # fixture and mask the heap-buffer-overflow classification.
        build = run([cc, "-fsanitize=address",
                     "-fno-sanitize-recover=all", "-g", "-O1",
                     "-DLAB_MAIN", str(HERE / "parser.c"),
                     "-o", str(binary)])
        if build.returncode != 0:
            print(json.dumps({"ok": False, "stage": "build",
                              "stderr": build.stderr[-500:]}))
            return 1
        crash_seed = tmp / "crash.bin"
        crash_seed.write_bytes(b"LAB1" + bytes([64]) + b"A" * 64)
        clean_seed = tmp / "clean.bin"
        clean_seed.write_bytes(b"LAB1" + bytes([4]) + b"ABCD")
        crash = run([str(binary), str(crash_seed)])
        clean = run([str(binary), str(clean_seed)])
        triaged = fuzz_pipeline.triage(crash.stderr, reachable="file")
        result = {
            "ok": crash.returncode != 0 and clean.returncode in (0, 1)
                  and "AddressSanitizer" not in clean.stderr
                  and triaged["bug_class"] == "heap-buffer-overflow"
                  and triaged["verdict"] == "report",
            "compiler": cc,
            "crash_exit": crash.returncode,
            "clean_exit": clean.returncode,
            "triage": triaged,
        }
        # Short libFuzzer campaign. Probe clang candidates in order:
        # a bare `clang` may be a newer install whose compiler-rt
        # (libclang_rt.fuzzer / asan) is missing, while a versioned
        # clang-18 with matching runtime works. ASAN only, same
        # masking reason as above. Skip cleanly when none builds.
        result["libfuzzer"] = {"built": False, "skipped": True,
                               "reason": "no clang with fuzzer runtime"}
        for name in ("clang-18", "clang-19", "clang-17", "clang"):
            clang = shutil.which(name)
            if not clang:
                continue
            fuzzer = tmp / "fuzzer"
            fb = run([clang, "-fsanitize=fuzzer,address",
                      "-fno-sanitize-recover=all", "-g", "-O1",
                      str(HERE / "parser.c"), str(HERE / "harness.c"),
                      "-o", str(fuzzer)])
            if fb.returncode != 0:
                result["libfuzzer"] = {
                    "built": False, "skipped": True, "clang": clang,
                    "reason": "fuzzer runtime missing",
                    "stderr": fb.stderr[-300:]}
                continue
            corpus = tmp / "corpus"
            corpus.mkdir(exist_ok=True)
            (corpus / "seed").write_bytes(b"LAB1\x04ABCD")
            camp = run([str(fuzzer), str(corpus),
                        "-max_total_time=30", "-rss_limit_mb=512"],
                       cwd=tmp)
            log = camp.stderr + camp.stdout
            artifacts = sorted(tmp.glob("crash-*"))
            camp_triage = fuzz_pipeline.triage(log, reachable="file")
            found = ("heap-buffer-overflow" in log and bool(artifacts)
                     and camp_triage["bug_class"]
                     == "heap-buffer-overflow")
            result["libfuzzer"] = {
                "built": True, "clang": clang, "found_crash": found,
                "exit": camp.returncode,
                "artifact": artifacts[0].name if artifacts else None,
                "triage": camp_triage}
            result["ok"] = result["ok"] and found
            break
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
