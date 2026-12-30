#!/usr/bin/env python3
"""Optional EVM decompiler lane. Own-written, stdlib only.

Heimdall (Jon-Becker/heimdall-rs, MIT) is an external binary the
operator may install; it is never bundled and Rust is never
required. Missing binary means NOT RUN for the decompile step,
never a clean result. A pure-Python fallback still extracts
dispatcher selectors from bytecode so the lane gives partial
signal on any machine. Decompiled output is pseudo-Solidity:
names are guesses and every claim needs checking against the
bytecode. Claimed severity passes through untouched; this lane
emits signals beside a finding, it does not grade it.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

INSTALL_HINT = ("install heimdall via bifrost "
                "(https://github.com/Jon-Becker/heimdall-rs); "
                "the lane stays NOT RUN until the binary is on PATH")
MAX_OUTPUT = 200_000
_SELECTOR_RE = re.compile(r"0x[0-9a-fA-F]{8}\b")


def _sanitize(text):
    try:
        import tool_governance
        return tool_governance.sanitize_output(text, MAX_OUTPUT)
    except Exception:
        lines = [ln for ln in str(text).splitlines()
                 if "ignore previous" not in ln.lower()
                 and "system prompt" not in ln.lower()]
        return "\n".join(lines)[:MAX_OUTPUT]


def extract_selectors(bytecode_hex):
    """PUSH4 scan plus dispatcher EQ pattern. Partial by design:
    constants that are not selectors can appear, and proxy or
    fallback dispatch hides real entry points."""
    raw = str(bytecode_hex or "").strip().lower()
    if raw.startswith("0x"):
        raw = raw[2:]
    if not raw or len(raw) % 2 or re.search(r"[^0-9a-f]", raw):
        return {"status": "invalid", "selectors": [],
                "reason": "bytecode must be even-length hex"}
    code = bytes.fromhex(raw)
    found = []
    i = 0
    while i < len(code):
        op = code[i]
        if 0x60 <= op <= 0x7f:  # PUSH1..PUSH32, skip operand bytes
            width = op - 0x5f
            if op == 0x63 and i + 5 <= len(code):  # PUSH4
                sel = "0x" + code[i + 1:i + 5].hex()
                nxt = code[i + 5] if i + 5 < len(code) else None
                # dispatcher shape: PUSH4 <sel> EQ (0x14)
                found.append({"selector": sel,
                              "dispatcher": nxt == 0x14})
            i += 1 + width
        else:
            i += 1
    seen = {}
    for item in found:
        prev = seen.get(item["selector"])
        if prev is None or item["dispatcher"]:
            seen[item["selector"]] = item
    selectors = sorted(seen.values(),
                       key=lambda s: (not s["dispatcher"],
                                      s["selector"]))
    return {"status": "partial", "selectors": selectors,
            "bytecode_bytes": len(code),
            "note": "selector scan only, not decompilation"}


def _run_heimdall(binary, spec, timeout):
    address = str(spec.get("address") or "")
    path = str(spec.get("bytecode_file") or "")
    rpc_env = str(spec.get("rpc_env") or "")
    if rpc_env and not re.fullmatch(r"[A-Z][A-Z0-9_]*", rpc_env):
        return {"status": "rejected",
                "reason": "rpc_env must be an env var name, "
                          "never a URL or key"}
    argv = [binary, "decompile"]
    if address:
        if not re.fullmatch(r"0x[0-9a-fA-F]{40}", address):
            return {"status": "rejected",
                    "reason": "address must be 0x plus 40 hex"}
        argv.append(address)
        if rpc_env:
            rpc = os.environ.get(rpc_env, "")
            if not rpc:
                return {"status": "NOT RUN",
                        "reason": "env var %s is empty" % rpc_env}
            argv += ["--rpc-url", rpc]
    elif path:
        argv.append(path)
    else:
        return {"status": "NOT RUN",
                "reason": "no address or bytecode_file supplied"}
    try:
        proc = subprocess.run(argv, capture_output=True, text=True,
                              timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"status": "NOT RUN", "reason": str(exc)[:200]}
    out = _sanitize((proc.stdout or "") + (proc.stderr or ""))
    if isinstance(out, dict):
        out = str(out.get("text") or out.get("output") or out)
    return {"status": "ran" if proc.returncode == 0 else "error",
            "returncode": proc.returncode,
            "output": out[:MAX_OUTPUT],
            "selectors_in_output": sorted(
                set(_SELECTOR_RE.findall(out)))[:64],
            "label": "pseudo-Solidity, unverified; names are "
                     "guesses, verify against bytecode"}


def analyze(spec=None):
    spec = spec or {}
    binary = shutil.which(str(spec.get("binary") or "heimdall"))
    result = {"lane": "decompiler",
              "claimed_severity": spec.get("claimed_severity"),
              "severity_basis": spec.get("severity_basis")}
    bytecode = spec.get("bytecode") or ""
    if not bytecode and spec.get("bytecode_file"):
        try:
            bytecode = Path(spec["bytecode_file"]).read_text(
                errors="ignore")[:2_000_000]
        except OSError:
            bytecode = ""
    result["fallback"] = extract_selectors(bytecode) if bytecode \
        else {"status": "NOT RUN", "selectors": [],
              "reason": "no bytecode supplied for selector scan"}
    if not binary:
        result["heimdall"] = {"status": "NOT RUN",
                              "reason": "heimdall binary not on PATH",
                              "install_hint": INSTALL_HINT}
    else:
        result["heimdall"] = _run_heimdall(
            binary, spec, int(spec.get("timeout", 120)))
    result["verdict"] = ("signal" if result["fallback"]["selectors"]
                         or result["heimdall"]["status"] == "ran"
                         else "NOT RUN")
    return result


def auto_pipeline(bundle=None):
    bundle = bundle or {}
    return analyze(bundle.get("decompiler") or bundle)


def main(argv=None):
    import json
    spec = json.loads(argv[0]) if argv else {}
    print(json.dumps(analyze(spec), indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
