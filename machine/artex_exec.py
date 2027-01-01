#!/usr/bin/env python3
"""Safe command execution lane — port of ARTEX's artex-exec-wrap. Own-written.

ARTEX's artex-exec-wrap runs a worker command inside its own process group so
a timeout kill can reach every descendant (setsid/nohup/double-fork included),
and it never shells out through a string. That discipline is what stops a
probe from leaving a zombie that keeps spending. This module ports the
portable core — process-group isolation + timeout + SIGTERM->SIGKILL — in
plain Python with no panel, no container, no Landlock dependency.

Ported rules (compared against cmd/artex-exec-wrap/main.go, not copied):
  * argv is executed with zero shell interpolation (no string eval).
  * the command runs in its own process group (os.setsid) so the kill signal
    reaches the whole group, not just the leader.
  * a timeout sends SIGTERM, waits a grace period, then SIGKILL, and the
    wrapper exits 124 (the ARTEX timeout exit code) so a caller can tell a
    timeout from a real failure.
  * the wrapper returns the child's exit status untouched; a missing command
    is a failure, never a clean run.

What is deliberately NOT ported: Landlock filesystem policy and PID-1 reaping.
Those are ARTEX worker-container concerns (Linux-only, need CAP/runtime). Here
the lane is a safe runner for probes and local commands; the sandbox itself is
whatever the operator's environment provides. Missing isolation is reported as
"no-isolation", never silently treated as sandboxed.
"""
import os
import signal
import subprocess
import sys

TIMEOUT_EXIT = 124  # ARTEX artex-exec-wrap timeout exit code


def run(argv, timeout=None, grace=5, cwd=None, env=None, input_bytes=None):
    """Run argv (no shell) in its own process group; enforce timeout.

    Returns a dict with the child's returncode, whether it timed out, and
    captured stdout/stderr. A timeout exits with TIMEOUT_EXIT semantics:
    SIGTERM, then SIGKILL after `grace` seconds.
    """
    if not argv:
        return {"ok": False, "reason": "empty argv"}
    start_kw = {}
    if os.name == "posix":
        start_kw["start_new_session"] = True  # own process group (setsid)
    try:
        proc = subprocess.Popen(
            argv, cwd=cwd, env=env, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, **start_kw)
    except FileNotFoundError:
        return {"ok": False, "reason": f"command not found: {argv[0]}"}
    timed_out = False
    try:
        out, err = proc.communicate(input=input_bytes, timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _terminate_group(proc, grace)
        out, err = proc.communicate()
    rc = proc.returncode
    return {
        "ok": not timed_out,
        "timed_out": timed_out,
        "returncode": TIMEOUT_EXIT if timed_out else rc,
        "stdout": out.decode("utf-8", "replace") if out is not None else "",
        "stderr": err.decode("utf-8", "replace") if err is not None else "",
        "isolation": "process-group" if os.name == "posix" else "none",
    }


def _terminate_group(proc, grace):
    """SIGTERM the whole group, wait `grace`, then SIGKILL the group."""
    try:
        pgid = os.getpgid(proc.pid)
    except (ProcessLookupError, AttributeError):
        pgid = None
    def _sig(sig):
        try:
            if pgid is not None:
                os.killpg(pgid, sig)
            else:
                proc.send_signal(sig)
        except (ProcessLookupError, PermissionError, OSError):
            pass
    _sig(signal.SIGTERM)
    import time
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return
        time.sleep(0.2)
    _sig(signal.SIGKILL)


def self_test():
    ok = True
    # normal command returns its status
    r = run([sys.executable, "-c", "import sys; sys.exit(7)"])
    assert r["returncode"] == 7 and not r["timed_out"], r
    # a timeout is reported as timeout + 124, not a clean run
    r = run([sys.executable, "-c", "import time; time.sleep(30)"],
            timeout=1, grace=1)
    assert r["timed_out"] and r["returncode"] == TIMEOUT_EXIT, r
    # stdout is captured
    r = run([sys.executable, "-c", "print('hi')"])
    assert "hi" in r["stdout"], r
    # missing command is a failure, never clean
    r = run(["/nonexistent/cmd_xyz"])
    assert not r["ok"] and "not found" in r["reason"], r
    # empty argv is a failure
    assert not run([])["ok"]
    print("artex_exec self-test ok")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(self_test())
