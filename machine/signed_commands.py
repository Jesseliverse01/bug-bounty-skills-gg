#!/usr/bin/env python3
"""Signed commands: swarm fragments obey the worker, not content.

A fragment reads target content all day: pages, files, tool
results, other agents' output. Any of it can carry text that
looks like an instruction. The defense is architectural, not
a filter: dispatch commands are signed by the operator
authority, fragments verify before executing, and unsigned,
expired, replayed, or wrong-authority commands are refused.

Peer identity is not operator authority. A fragment can prove
who it is and still have no right to command its siblings.
Only the operator key signs dispatch; peers report results.

Keys come from environment variable names, never from the
repo, never from a bundle. Tests generate throwaway keys
in-process. This is injection defense for our own swarm. It
moves no traffic and commands no third-party machine.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

OPERATOR_KEY_ENV = "VULNEXGG_OPERATOR_KEY"
DEFAULT_TTL_SECONDS = 900


def _canonical(command):
    body = {k: command[k] for k in sorted(command)
            if k != "signature"}
    return json.dumps(body, sort_keys=True,
                      default=str).encode()


def _sign(command, key):
    return hmac.new(key, _canonical(command),
                    hashlib.sha256).hexdigest()


def issue(bundle, key=None, now=None):
    """Sign a dispatch command with the operator key.

    Bundle: command_id, fragment_id, action, payload,
    authority (must be "operator"), ttl_seconds optional.
    Key: explicit bytes in tests, else the env-named key.
    """
    bundle = bundle or {}
    if key is None:
        raw = os.environ.get(OPERATOR_KEY_ENV)
        if not raw:
            return {"verdict": "blocked", "findings": 0,
                    "proof": "NOT RUN",
                    "reason": f"no operator key in "
                              f"{OPERATOR_KEY_ENV}; refusing "
                              "to sign with anything else",
                    "submit": "owner-decision-only"}
        key = raw.encode()
    now = int(now if now is not None else time.time())
    ttl = int(bundle.get("ttl_seconds")
              or DEFAULT_TTL_SECONDS)
    command = {
        "command_id": str(bundle.get("command_id") or ""),
        "fragment_id": str(bundle.get("fragment_id") or ""),
        "action": str(bundle.get("action") or ""),
        "payload": bundle.get("payload"),
        "authority": "operator",
        "issued_at": now,
        "expires_at": now + max(1, ttl)}
    if not command["command_id"] or not command["action"]:
        return {"verdict": "rejected", "findings": 0,
                "proof": "NOT RUN",
                "reason": "command_id and action are required",
                "submit": "owner-decision-only"}
    command["signature"] = _sign(command, key)
    return {"verdict": "signed", "command": command,
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


class FragmentExecutor:
    """Verifies dispatch before a fragment may execute it."""

    def __init__(self, key, fragment_id=None):
        self._key = key if isinstance(key, bytes) \
            else str(key).encode()
        self.fragment_id = fragment_id
        self._seen = set()

    def verify(self, command, now=None):
        now = int(now if now is not None else time.time())
        command = command or {}

        def refuse(reason):
            return {"verdict": "refused", "reason": reason,
                    "command_id": command.get("command_id"),
                    "findings": 0, "proof": "NOT RUN",
                    "submit": "owner-decision-only"}

        if command.get("authority") != "operator":
            return refuse(
                "authority is not operator; peer identity "
                "does not carry command rights")
        signature = command.get("signature")
        if not signature:
            return refuse("unsigned command refused")
        expected = _sign(command, self._key)
        if not hmac.compare_digest(str(signature), expected):
            return refuse("signature does not verify")
        if self.fragment_id and command.get("fragment_id") \
                not in (self.fragment_id, "", None):
            return refuse("command addressed to another "
                          "fragment")
        if now > int(command.get("expires_at") or 0):
            return refuse("command expired")
        command_id = command.get("command_id")
        if command_id in self._seen:
            return refuse("replayed command refused")
        self._seen.add(command_id)
        return {"verdict": "accepted",
                "command_id": command_id,
                "action": command.get("action"),
                "fragment_id": command.get("fragment_id"),
                "findings": 0, "proof": "NOT RUN",
                "submit": "owner-decision-only"}


def auto_pipeline(bundle):
    """Bundle commands: verify each against the env key.

    Without an operator key in the environment every command
    is refused, which is the correct failure mode.
    """
    bundle = bundle or {}
    raw = os.environ.get(OPERATOR_KEY_ENV)
    if bundle.get("command") == "issue":
        return issue(bundle)
    commands = bundle.get("commands") or []
    if not raw:
        return {"verdict": "blocked", "findings": 0,
                "proof": "NOT RUN",
                "reason": f"no operator key in "
                          f"{OPERATOR_KEY_ENV}; all dispatch "
                          "refused until the owner sets it",
                "refused": len(commands),
                "submit": "owner-decision-only"}
    executor = FragmentExecutor(
        raw.encode(), fragment_id=bundle.get("fragment_id"))
    results = [executor.verify(c, now=bundle.get("now"))
               for c in commands]
    accepted = sum(1 for r in results
                   if r["verdict"] == "accepted")
    return {"verdict": "verified" if results else "empty",
            "results": results, "accepted": accepted,
            "refused": len(results) - accepted,
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def _load(path):
    if path and path != "-":
        return json.loads(Path(path).read_text())
    return json.loads(sys.stdin.read() or "{}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("issue", "verify", "auto"):
        cmd = sub.add_parser(name)
        cmd.add_argument("bundle", nargs="?", default="-")
    args = parser.parse_args(argv)
    bundle = _load(args.bundle)
    if args.command == "issue":
        bundle["command"] = "issue"
    print(json.dumps(auto_pipeline(bundle), indent=2,
                     default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
