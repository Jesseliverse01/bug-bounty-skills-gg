#!/usr/bin/env python3
"""interactsh-poll.py - run interactsh-client for a bounded time.

Starts interactsh-client (~/workspace/hunt-machine/bin/interactsh-client
if present, else PATH; override with --bin), prints the callback domain
as soon as the client announces it (line: CALLBACK_DOMAIN=<domain>, so a
caller can trigger a callback while this keeps polling), lets the client
write interactions as JSON lines to --out, and stops the child cleanly
(SIGTERM, then SIGKILL after 5s) when --duration expires. No child
process is left running, including on Ctrl-C.

The callback domain is only useful if the target can reach the public
interactsh server; this wrapper does not prove that. Check --out (and the
client output echoed here) for actual interactions before claiming a
callback fired.

Examples:
    interactsh-poll.py --duration 60 --out interactions.jsonl
    interactsh-poll.py --duration 15 --out /tmp/i.jsonl --server oast.pro

Exit codes: 0 ran for the full duration, 2 usage / binary not found,
otherwise the client's exit code if it died early.
Standard library only.
"""

import argparse
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time

DEFAULT_BIN = os.path.expanduser("~/workspace/hunt-machine/bin/interactsh-client")
# e.g. c123abc.oast.pro / xyz.oast.fun ; also matches self-hosted servers
DOMAIN_RE = re.compile(r"\b([a-z0-9][a-z0-9-]{2,}(?:\.[a-z0-9-]+)+)\b", re.IGNORECASE)
DOMAIN_SKIP = ("projectdiscovery.io", "interactsh", "github.com")


def find_binary(explicit):
    if explicit:
        return explicit if os.access(explicit, os.X_OK) else None
    if os.access(DEFAULT_BIN, os.X_OK):
        return DEFAULT_BIN
    return shutil.which("interactsh-client")


def pick_domain(line):
    for match in DOMAIN_RE.finditer(line):
        domain = match.group(1).lower().rstrip(".")
        if any(skip in domain for skip in DOMAIN_SKIP):
            continue
        # Payloads carry a correlation subdomain (<id>.oast.online, 3+
        # labels); the bare server name in error/banner lines must not win.
        if domain.count(".") >= 2 and not domain.endswith((".json", ".yaml", ".txt")):
            return domain
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="interactsh-poll.py",
        description="Run interactsh-client for --duration seconds, print "
                    "CALLBACK_DOMAIN=<domain> when announced, write "
                    "interactions (JSON lines) to --out, stop cleanly.")
    ap.add_argument("--duration", type=float, default=30,
                    help="seconds to poll (default 30)")
    ap.add_argument("--out", default="interactsh-interactions.jsonl",
                    help="file for interactions, JSON lines "
                         "(default interactsh-interactions.jsonl)")
    ap.add_argument("--bin", help="path to interactsh-client "
                                  f"(default {DEFAULT_BIN} or PATH)")
    ap.add_argument("--server", help="interactsh server(s), passed as -server")
    ap.add_argument("--poll-interval", type=int, default=2,
                    help="client poll interval seconds (default 2)")
    args = ap.parse_args(argv)
    if args.duration <= 0:
        ap.error("--duration must be > 0")

    binary = find_binary(args.bin)
    if not binary:
        print("interactsh-poll: interactsh-client not found "
              f"(looked at {args.bin or DEFAULT_BIN} and PATH)", file=sys.stderr)
        return 2

    # Ensure --out exists even if zero interactions arrive.
    open(args.out, "a", encoding="utf-8").close()
    cmd = [binary, "-json", "-duc", "-pi", str(args.poll_interval),
           "-o", os.path.abspath(args.out)]
    if args.server:
        cmd += ["-server", args.server]
    print(f"interactsh-poll: {' '.join(cmd)} (duration {args.duration:g}s)",
          file=sys.stderr, flush=True)

    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True,
                            start_new_session=True)
    domain = []

    def reader():
        for line in proc.stdout:
            sys.stdout.write(line)
            sys.stdout.flush()
            if not domain:
                found = pick_domain(line)
                if found:
                    domain.append(found)
                    print(f"CALLBACK_DOMAIN={found}", flush=True)

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    deadline = time.monotonic() + args.duration
    interrupted = False
    try:
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            time.sleep(0.2)
    except KeyboardInterrupt:
        interrupted = True
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    proc.kill()
                proc.wait(timeout=5)
    thread.join(timeout=2)

    if not domain:
        print("interactsh-poll: no callback domain seen in client output",
              file=sys.stderr)
    size = os.path.getsize(args.out) if os.path.exists(args.out) else 0
    print(f"interactsh-poll: stopped, domain={domain[0] if domain else '(none)'}, "
          f"interactions file {args.out} ({size} bytes)", file=sys.stderr)
    if interrupted:
        return 130
    if proc.returncode not in (0, -signal.SIGTERM, -signal.SIGKILL) \
            and time.monotonic() < deadline - 0.5:
        return proc.returncode or 1  # client died early; surface it
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
