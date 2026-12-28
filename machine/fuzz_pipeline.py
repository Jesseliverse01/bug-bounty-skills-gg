#!/usr/bin/env python3
"""Browser/native fuzzing pipeline: stage state machine + crash triage.

Stages: build -> seed -> fuzz -> triage -> minimize -> dedupe ->
reproduce -> classify. A stage advances only with its artifact
recorded. Crash triage parses AddressSanitizer/UBSan logs into a
bug class, stack hash for dedupe, and a payable classification.
Triage and classification only; nothing here weaponizes a crash.

CLI:
  fuzz_pipeline.py init state.json --target NAME [--version V]
  fuzz_pipeline.py advance state.json --artifact PATH [--note TEXT]
  fuzz_pipeline.py status state.json
  fuzz_pipeline.py triage crash.log [--reachable web|file|media|ipc|unknown]
  fuzz_pipeline.py dedupe crash1.log crash2.log ...
  fuzz_pipeline.py self-test
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

STAGES = ["build", "seed", "fuzz", "triage", "minimize", "dedupe",
          "reproduce", "classify", "done"]

# Bug class -> (payable band, note). Bands: core, likely, weak, no.
CLASS_BANDS = {
    "heap-buffer-overflow": ("core", "heap overflow in reachable code"),
    "heap-use-after-free": ("core", "use-after-free in reachable code"),
    "double-free": ("core", "double-free in reachable code"),
    "stack-buffer-overflow": ("likely", "stack overflow, rated below heap"),
    "global-buffer-overflow": ("likely", "global buffer overflow"),
    "stack-use-after-return": ("likely", "stack use-after-return"),
    "stack-use-after-scope": ("likely", "stack use-after-scope"),
    "container-overflow": ("likely", "container overflow"),
    "object-size-overflow": ("likely", "UBSan object-size overflow; "
                                       "rerun under ASAN for the class"),
    "negative-size-param": ("likely", "negative size reaches allocation"),
    "allocation-size-too-big": ("weak", "oversized allocation abort"),
    "out-of-memory": ("no", "OOM abort is denial of service at best"),
    "null-dereference": ("no", "null deref, usually informative"),
    "segv": ("weak", "bare SEGV without sanitizer class; needs ASAN rerun"),
    "signed-integer-overflow": ("weak", "UBSan overflow, payable only if "
                                         "it feeds a size or index"),
    "invalid-shift": ("weak", "UBSan invalid shift, usually benign"),
    "misalignment": ("weak", "UBSan misalignment, usually benign"),
    "assertion": ("no", "assertion failure is not memory corruption"),
    "timeout": ("no", "timeout is not a finding by itself"),
    "unknown": ("weak", "unclassified crash; rerun under ASAN"),
}

ASAN_CLASS = re.compile(
    r"ERROR: AddressSanitizer: ([a-z\-]+)")
UBSAN_CLASS = re.compile(
    r"runtime error: (signed integer overflow|shift exponent|"
    r"misaligned address|applying non-zero offset|null pointer|"
    r"store to address .* insufficient space|"
    r"load of address .* insufficient space)")
ACCESS = re.compile(r"(READ|WRITE) of size (\d+)")
FRAME = re.compile(r"#(\d+)\s+0x[0-9a-fA-F]+ in (\S+)")


def init_state(target, version=""):
    return {"target": target, "version": version, "stage": "build",
            "artifacts": {}, "notes": []}


def advance(state, artifact, note=""):
    stage = state["stage"]
    if stage == "done":
        return {"ok": False, "error": "pipeline already done"}
    if not artifact:
        return {"ok": False,
                "error": f"stage {stage} needs an artifact to advance"}
    state["artifacts"][stage] = artifact
    if note:
        state["notes"].append({"stage": stage, "note": note})
    state["stage"] = STAGES[STAGES.index(stage) + 1]
    return {"ok": True, "completed": stage, "next": state["stage"]}


def status(state):
    done = [s for s in STAGES[:-1] if s in state["artifacts"]]
    return {"target": state["target"], "version": state.get("version", ""),
            "stage": state["stage"], "completed": done,
            "artifacts": state["artifacts"]}


def parse_crash(text):
    """Parse an ASAN/UBSan log into class, access, frames, stack hash."""
    bug = "unknown"
    m = ASAN_CLASS.search(text)
    if m:
        bug = m.group(1)
        if bug == "attempting":  # "attempting double-free"
            bug = "double-free" if "double-free" in text else bug
        if bug == "heap-buffer-overflow" and "WRITE" in text:
            pass
    elif "double-free" in text:
        bug = "double-free"
    else:
        u = UBSAN_CLASS.search(text)
        if u:
            key = u.group(1)
            bug = {"signed integer overflow": "signed-integer-overflow",
                   "shift exponent": "invalid-shift",
                   "misaligned address": "misalignment",
                   "applying non-zero offset": "null-dereference",
                   "null pointer": "null-dereference"}.get(
                       key, "object-size-overflow")
        elif "SEGV on unknown address" in text or "SEGV" in text:
            bug = "segv"
        elif "allocation-size-too-big" in text:
            bug = "allocation-size-too-big"
        elif "out-of-memory" in text or "Out of memory" in text:
            bug = "out-of-memory"
        elif "Assertion" in text or "assert" in text.lower():
            bug = "assertion"
        elif "timeout" in text.lower():
            bug = "timeout"
    if bug == "attempting":
        bug = "unknown"
    access = ACCESS.search(text)
    frames = [f for _, f in FRAME.findall(text)]
    top = frames[:5]
    stack_hash = hashlib.sha256(
        "|".join(top).encode()).hexdigest()[:16] if top else ""
    return {"bug_class": bug,
            "access": access.group(1).lower() if access else "",
            "access_size": int(access.group(2)) if access else 0,
            "faulting_function": frames[0] if frames else "",
            "top_frames": top, "stack_hash": stack_hash}


def classify(crash, reachable="unknown"):
    band, note = CLASS_BANDS.get(crash["bug_class"],
                                 CLASS_BANDS["unknown"])
    if crash["access"] == "write" and band == "likely":
        band = "core"
        note += "; write access raises it"
    if reachable == "unknown" and band == "core":
        band = "likely"
        note += "; reachability unproven, prove the trigger path"
    verdict = {"core": "report", "likely": "report_after_reachability",
               "weak": "note_only", "no": "discard"}[band]
    return {**crash, "reachable": reachable, "band": band,
            "verdict": verdict, "note": note}


def triage(text, reachable="unknown"):
    return classify(parse_crash(text), reachable)


def dedupe(texts):
    """Group crash logs by stack hash; one report per root cause."""
    groups = {}
    for i, text in enumerate(texts):
        crash = parse_crash(text)
        key = crash["stack_hash"] or f"no-stack-{i}"
        groups.setdefault(key, {"stack_hash": key,
                                "bug_class": crash["bug_class"],
                                "faulting_function":
                                    crash["faulting_function"],
                                "count": 0, "indexes": []})
        groups[key]["count"] += 1
        groups[key]["indexes"].append(i)
    return {"unique": len(groups), "total": len(texts),
            "groups": sorted(groups.values(),
                             key=lambda g: -g["count"])}


SAMPLE_ASAN = """==1234==ERROR: AddressSanitizer: heap-buffer-overflow on address \
0x602000000014 at pc 0x0000004a1b2c bp 0x7ffd0000 sp 0x7ffd0008
WRITE of size 4 at 0x602000000014 thread T0
    #0 0x4a1b2c in parse_header parser.c:42
    #1 0x4a2d10 in decode_frame codec.c:118
    #2 0x4a3000 in LLVMFuzzerTestOneInput harness.c:9
SUMMARY: AddressSanitizer: heap-buffer-overflow parser.c:42 in parse_header
"""


def self_test():
    state = init_state("lab-parser", "1.0")
    assert advance(state, "")["ok"] is False
    for stage in STAGES[:-1]:
        result = advance(state, f"{stage}.artifact")
        assert result["ok"], result
    assert state["stage"] == "done"
    crash = triage(SAMPLE_ASAN, reachable="file")
    assert crash["bug_class"] == "heap-buffer-overflow", crash
    assert crash["access"] == "write" and crash["band"] == "core"
    assert crash["verdict"] == "report"
    # Unproven reachability demotes core to likely until proven.
    assert triage(SAMPLE_ASAN)["band"] == "likely"
    uaf = triage("ERROR: AddressSanitizer: heap-use-after-free\n"
                 "READ of size 8\n    #0 0x1 in use_it a.c:1\n")
    assert uaf["band"] == "likely"  # reachability unproven
    assert triage("runtime error: signed integer overflow: "
                  "2147483647 + 1")["verdict"] == "note_only"
    assert triage("Assertion failed: x > 0")["verdict"] == "discard"
    groups = dedupe([SAMPLE_ASAN, SAMPLE_ASAN,
                     "ERROR: AddressSanitizer: stack-buffer-overflow\n"
                     "    #0 0x2 in other b.c:2\n"])
    assert groups["unique"] == 2 and groups["total"] == 3, groups
    return {"ok": True, "stages": STAGES, "sample": crash}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init")
    p.add_argument("state")
    p.add_argument("--target", required=True)
    p.add_argument("--version", default="")
    p = sub.add_parser("advance")
    p.add_argument("state")
    p.add_argument("--artifact", required=True)
    p.add_argument("--note", default="")
    p = sub.add_parser("status")
    p.add_argument("state")
    p = sub.add_parser("triage")
    p.add_argument("log")
    p.add_argument("--reachable", default="unknown",
                   choices=["web", "file", "media", "ipc", "unknown"])
    p = sub.add_parser("dedupe")
    p.add_argument("logs", nargs="+")
    sub.add_parser("self-test")
    args = parser.parse_args(argv)

    if args.cmd == "self-test":
        print(json.dumps(self_test(), indent=2))
        return 0
    if args.cmd == "init":
        state = init_state(args.target, args.version)
        Path(args.state).write_text(json.dumps(state, indent=2))
        print(json.dumps(status(state), indent=2))
        return 0
    if args.cmd in ("advance", "status"):
        state = json.loads(Path(args.state).read_text())
        if args.cmd == "advance":
            result = advance(state, args.artifact, args.note)
            Path(args.state).write_text(json.dumps(state, indent=2))
            print(json.dumps(result, indent=2))
            return 0 if result["ok"] else 1
        print(json.dumps(status(state), indent=2))
        return 0
    if args.cmd == "triage":
        text = Path(args.log).read_text(errors="replace")
        print(json.dumps(triage(text, args.reachable), indent=2))
        return 0
    if args.cmd == "dedupe":
        texts = [Path(p).read_text(errors="replace") for p in args.logs]
        print(json.dumps(dedupe(texts), indent=2))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
