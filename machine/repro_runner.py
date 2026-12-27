#!/usr/bin/env python3
"""Re-run a recorded PoC command and compare it against its hashes.

A finding record can carry the exact command that reproduced it.
This runner executes that command again in an isolated working
directory with a cleaned environment, hashes stdout, stderr, and
the exit code, and compares them with the expected values in the
record. A negative control command is mandatory: it must run and
stay inert, meaning its output differs from the PoC output (or
matches its own recorded hash, when one is given). A control that
prints the same success as the PoC proves nothing and fails here.

Record shape (JSON object, or {"repro": {...}}):

  {
    "command": ["python3", "poc.py"],          // argv, no shell
    "negative_control_command": ["python3", "control.py"],
    "expected": {"exit_code": 0,
                 "stdout_sha256": "<hex>",
                 "stderr_sha256": "<hex>"},
    "expected_negative_control": {"exit_code": 0,
                                  "stdout_sha256": "<hex>"},
    "timeout_seconds": 30,
    "files": {"poc.py": "...", "control.py": "..."}
  }

command may also be a string; it is split with shlex and still run
without a shell. files are written into the isolated cwd first, so
a self-contained record reproduces anywhere. Expected fields are
each optional, but at least one expected value must be recorded or
there is nothing to compare against.

Honest limits: cwd isolation plus a clean environment is hygiene,
not a security sandbox. The command runs with your user's rights,
can read absolute paths, and network access is not blocked by
anything here. Only re-run commands from records you trust, the
same rule as running any PoC by hand.

Usage:
  repro_runner.py run record.json [--json]
  repro_runner.py record record.json   # fill expected hashes in place
  repro_runner.py self-test

Exit codes: 0 reproduced and control inert, 1 mismatch or control
not inert, 2 bad input. Stdlib only.
"""

import hashlib
import json
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

DEFAULT_TIMEOUT = 30
MAX_TIMEOUT = 600


def _sha256(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _argv(command, label):
    if isinstance(command, str):
        argv = shlex.split(command)
    elif isinstance(command, list) and command and \
            all(isinstance(part, str) for part in command):
        argv = list(command)
    else:
        raise ValueError(f"{label} must be an argv list or a string")
    if not argv:
        raise ValueError(f"{label} is empty")
    return argv


def _clean_env(work):
    # Keep only what a plain interpreter needs to start. Secrets,
    # tokens, and proxy settings from the parent shell stay out.
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
           "HOME": str(work), "TMPDIR": str(work),
           "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
           "PYTHONHASHSEED": "0", "TZ": "UTC"}
    return env


def _run(argv, work, timeout):
    try:
        proc = subprocess.run(argv, cwd=work, env=_clean_env(work),
                              capture_output=True, text=True,
                              timeout=timeout)
        return {"exit_code": proc.returncode,
                "stdout": proc.stdout, "stderr": proc.stderr,
                "stdout_sha256": _sha256(proc.stdout),
                "stderr_sha256": _sha256(proc.stderr),
                "timed_out": False}
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode("utf-8", "replace") \
            if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode("utf-8", "replace") \
            if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return {"exit_code": None, "stdout": stdout, "stderr": stderr,
                "stdout_sha256": _sha256(stdout),
                "stderr_sha256": _sha256(stderr), "timed_out": True}
    except OSError as exc:
        return {"exit_code": None, "stdout": "",
                "stderr": f"could not start: {exc}",
                "stdout_sha256": _sha256(""),
                "stderr_sha256": _sha256(f"could not start: {exc}"),
                "timed_out": False, "start_error": str(exc)}


def _compare(result, expected, label, problems):
    for field in ("exit_code", "stdout_sha256", "stderr_sha256"):
        if field in expected and expected[field] != result[field]:
            problems.append(
                f"{label} {field} mismatch: expected "
                f"{expected[field]}, got {result[field]}")


def run_record(record):
    """Execute a repro record. Returns a result dict with verdict."""
    if isinstance(record, dict) and isinstance(record.get("repro"), dict):
        record = record["repro"]
    if not isinstance(record, dict):
        raise ValueError("record must be a JSON object")
    if not record.get("command"):
        raise ValueError("record has no command")
    if not record.get("negative_control_command"):
        raise ValueError(
            "negative_control_command is mandatory; a PoC without "
            "an inert control is not reproduced, it is just run")
    expected = record.get("expected") or {}
    if not any(k in expected for k in
               ("exit_code", "stdout_sha256", "stderr_sha256")):
        raise ValueError(
            "record carries no expected exit_code or output hash; "
            "use the record command to capture them first")
    timeout = record.get("timeout_seconds", DEFAULT_TIMEOUT)
    if not isinstance(timeout, (int, float)) or \
            isinstance(timeout, bool) or timeout <= 0:
        raise ValueError("timeout_seconds must be a positive number")
    timeout = min(float(timeout), MAX_TIMEOUT)
    poc_argv = _argv(record["command"], "command")
    control_argv = _argv(record["negative_control_command"],
                         "negative_control_command")
    files = record.get("files") or {}
    if not isinstance(files, dict):
        raise ValueError("files must be an object of name -> text")

    problems = []
    with tempfile.TemporaryDirectory(prefix="gg-repro-") as tmp:
        work = Path(tmp)
        for name, content in files.items():
            target = (work / name).resolve()
            if work.resolve() not in target.parents and \
                    target != work.resolve():
                raise ValueError(f"file path escapes the sandbox: {name}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(str(content), encoding="utf-8")
        poc = _run(poc_argv, work, timeout)
        control = _run(control_argv, work, timeout)

    if poc["timed_out"]:
        problems.append(f"PoC timed out after {timeout:.0f}s")
    if control["timed_out"]:
        problems.append(f"negative control timed out after "
                        f"{timeout:.0f}s; inert is unproven")
    _compare(poc, expected, "PoC", problems)
    expected_control = record.get("expected_negative_control") or {}
    if expected_control:
        _compare(control, expected_control, "negative control",
                 problems)
    # Inert means the control did not produce the PoC's success.
    same_output = control["stdout_sha256"] == poc["stdout_sha256"] \
        and control["exit_code"] == poc["exit_code"]
    if same_output and not poc["timed_out"]:
        problems.append(
            "negative control produced the same stdout and exit "
            "code as the PoC; it is not inert, so the PoC output "
            "proves nothing")
    verdict = "PASS" if not problems else "FAIL"
    return {"verdict": verdict, "problems": problems,
            "poc": {k: poc[k] for k in
                    ("exit_code", "stdout_sha256", "stderr_sha256",
                     "timed_out")},
            "negative_control": {k: control[k] for k in
                                 ("exit_code", "stdout_sha256",
                                  "stderr_sha256", "timed_out")},
            "timeout_seconds": timeout}


def capture_expected(record):
    """Run once and return the record with expected hashes filled."""
    if isinstance(record, dict) and isinstance(record.get("repro"), dict):
        inner = capture_expected(record["repro"])
        return {**record, "repro": inner}
    # A throwaway expected lets run_record execute; then we keep
    # only the observed hashes from that run.
    probe = dict(record)
    probe["expected"] = {"exit_code": -999999}
    result = run_record(probe)
    if result["poc"]["timed_out"] or \
            result["negative_control"]["timed_out"]:
        raise ValueError("command timed out while recording; "
                         "fix the PoC or raise timeout_seconds")
    filled = dict(record)
    filled["expected"] = {
        "exit_code": result["poc"]["exit_code"],
        "stdout_sha256": result["poc"]["stdout_sha256"],
        "stderr_sha256": result["poc"]["stderr_sha256"],
    }
    filled["expected_negative_control"] = {
        "exit_code": result["negative_control"]["exit_code"],
        "stdout_sha256": result["negative_control"]["stdout_sha256"],
        "stderr_sha256": result["negative_control"]["stderr_sha256"],
    }
    return filled


def _load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def cmd_self_test():
    poc = "print('victim invoice 1002 returned')\n"
    control = "print('403 denied, nothing returned')\n"
    record = {
        "command": [sys.executable, "poc.py"],
        "negative_control_command": [sys.executable, "control.py"],
        "files": {"poc.py": poc, "control.py": control},
        "timeout_seconds": 10,
    }
    cases = []
    filled = capture_expected(record)
    good = run_record(filled)
    cases.append(("recorded PoC reproduces, control inert",
                  good["verdict"] == "PASS"))
    tampered = json.loads(json.dumps(filled))
    tampered["files"]["poc.py"] = "print('something else')\n"
    cases.append(("changed PoC output is detected",
                  run_record(tampered)["verdict"] == "FAIL"))
    failing = json.loads(json.dumps(filled))
    failing["files"]["poc.py"] = "raise SystemExit(3)\n"
    result = run_record(failing)
    cases.append(("failing command is detected",
                  result["verdict"] == "FAIL"
                  and result["poc"]["exit_code"] == 3))
    same = json.loads(json.dumps(filled))
    same["files"]["control.py"] = poc
    same["expected_negative_control"] = {}
    cases.append(("non-inert control is rejected",
                  run_record(same)["verdict"] == "FAIL"))
    try:
        run_record({"command": ["true"],
                    "expected": {"exit_code": 0}})
        missing_control = False
    except ValueError:
        missing_control = True
    cases.append(("missing negative control is rejected",
                  missing_control))
    slow = {"command": [sys.executable, "-c",
                        "import time; time.sleep(5)"],
            "negative_control_command": [sys.executable, "-c",
                                         "print('inert')"],
            "expected": {"exit_code": 0}, "timeout_seconds": 1}
    cases.append(("timeout is detected",
                  run_record(slow)["verdict"] == "FAIL"))
    failures = 0
    for label, ok in cases:
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")
        failures += 0 if ok else 1
    print(f"self-test: {len(cases) - failures}/{len(cases)} PASS")
    return 0 if failures == 0 else 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv == ["self-test"]:
        return cmd_self_test()
    if len(argv) < 2 or argv[0] not in ("run", "record"):
        print(__doc__, file=sys.stderr)
        return 2
    command, path = argv[0], argv[1]
    try:
        record = _load(path)
        if command == "record":
            filled = capture_expected(record)
            Path(path).write_text(json.dumps(filled, indent=2) + "\n",
                                  encoding="utf-8")
            print(f"expected hashes recorded in {path}")
            return 0
        result = run_record(record)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if "--json" in argv:
        print(json.dumps(result, indent=2))
    else:
        print(f"[{result['verdict']}] PoC exit "
              f"{result['poc']['exit_code']}, stdout sha256 "
              f"{result['poc']['stdout_sha256'][:12]}...")
        print(f"negative control exit "
              f"{result['negative_control']['exit_code']}, stdout "
              f"sha256 "
              f"{result['negative_control']['stdout_sha256'][:12]}...")
        for problem in result["problems"]:
            print(f"  FAIL {problem}")
    return 0 if result["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
