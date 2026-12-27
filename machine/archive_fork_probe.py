#!/usr/bin/env python3
"""Probe free public Ethereum RPC endpoints for archive access.

No API key, no account. For each endpoint this asks for the latest
block, then reads state at an old block (default 15,000,000, from
2022): an account balance, the block itself, contract code, and an
eth_call. A plain full node prunes old state, so those old-block
reads only succeed on an archive node. That is the whole question
for fork testing: `forge test --fork-url <url> --fork-block-number
<old>` needs archive state at the fork block, and most free tiers
gate exactly that behind a token.

Usage:
    python3 machine/archive_fork_probe.py
    python3 machine/archive_fork_probe.py --block 18000000
    python3 machine/archive_fork_probe.py --endpoint https://eth.drpc.org
    python3 machine/archive_fork_probe.py --json

Exit code is 0 when at least one endpoint serves archive state at
the requested block, 1 when none does. Read-only RPC calls only;
nothing is sent on chain.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

DEFAULT_ENDPOINTS = [
    "https://eth.drpc.org",
    "https://rpc.ankr.com/eth",
    "https://ethereum-rpc.publicnode.com",
    "https://1rpc.io/eth",
]

# A well-known public address and the WETH contract, used only as
# read targets for historical state.
PROBE_ADDRESS = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
WETH = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
TOTAL_SUPPLY_SELECTOR = "0x18160ddd"  # totalSupply()


def rpc(url: str, method: str, params: list, timeout: float) -> dict:
    """One JSON-RPC call. Returns the decoded reply or an error dict."""
    body = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    ).encode()
    # curl first: it handles chunked replies and egress proxies that
    # truncate urllib reads. urllib stays as the no-curl fallback.
    if shutil.which("curl"):
        for attempt in range(3):
            if attempt:
                time.sleep(1.0)
            proc = subprocess.run(
                ["curl", "-sS", "-m", str(timeout), "-X", "POST", url,
                 "-H", "content-type: application/json",
                 "-H", "user-agent: archive-fork-probe/1.0",
                 "--data-binary", "@-"],
                input=body, capture_output=True, timeout=timeout + 5,
            )
            try:
                return json.loads(proc.stdout.decode())
            except ValueError:
                last = {"error": {"code": "transport",
                                  "message": (proc.stderr.decode(errors="replace")[:200]
                                              or proc.stdout.decode(errors="replace")[:200])}}
        return last
    req = urllib.request.Request(
        url,
        data=body,
        headers={"content-type": "application/json", "user-agent": "archive-fork-probe/1.0"},
    )
    # Public endpoints behind proxies drop or truncate replies often
    # enough that one retry separates "no archive" from "bad minute".
    # JSON-RPC errors (token required, rate limit) are answers, not
    # transport failures, and are never retried.
    last = None
    for attempt in range(3):
        if attempt:
            time.sleep(1.0)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode())
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode(errors="replace")[:300]
            try:  # a 403 can still carry the JSON-RPC error that matters
                return json.loads(raw)
            except ValueError:
                return {"error": {"code": f"http-{exc.code}", "message": raw}}
        except Exception as exc:  # DNS, TLS, timeout, truncated body
            last = {"error": {"code": "transport",
                              "message": f"{type(exc).__name__}: {exc}"}}
    return last


def probe(url: str, block: int, timeout: float) -> dict:
    block_hex = hex(block)
    checks = {
        "eth_blockNumber": rpc(url, "eth_blockNumber", [], timeout),
        "eth_getBalance@old": rpc(url, "eth_getBalance", [PROBE_ADDRESS, block_hex], timeout),
        "eth_getBlockByNumber@old": rpc(
            url, "eth_getBlockByNumber", [block_hex, False], timeout
        ),
        "eth_getCode@old": rpc(url, "eth_getCode", [WETH, block_hex], timeout),
        "eth_call@old": rpc(
            url,
            "eth_call",
            [{"to": WETH, "data": TOTAL_SUPPLY_SELECTOR}, block_hex],
            timeout,
        ),
    }
    # Archive means historical *state*: a balance and a contract call
    # at the old block. Block headers are kept by pruned nodes too, so
    # eth_getBlockByNumber is reported but does not decide the verdict.
    archive_ok = all(
        "result" in checks[name] and checks[name]["result"] not in (None, "0x")
        for name in ("eth_getBalance@old", "eth_call@old")
    )
    return {"endpoint": url, "block": block, "archive": archive_ok, "checks": checks}


def summarize(result: dict) -> str:
    lines = [f"== {result['endpoint']}  archive@{result['block']}: "
             f"{'PASS' if result['archive'] else 'FAIL'}"]
    for name, reply in result["checks"].items():
        if "result" in reply:
            value = reply["result"]
            if isinstance(value, dict):  # block object: show the binding fields
                value = f"number={value.get('number')} hash={value.get('hash')}"
            elif isinstance(value, str) and len(value) > 90:
                value = value[:90] + f"... ({len(value)} chars)"
            lines.append(f"   {name}: {value}")
        else:
            err = reply.get("error", {})
            lines.append(f"   {name}: ERROR {err.get('code')}: {err.get('message')}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--block", type=int, default=15_000_000,
                        help="historical block to read (default 15000000)")
    parser.add_argument("--endpoint", action="append", dest="endpoints",
                        help="endpoint to probe; repeatable, replaces the defaults")
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--json", action="store_true", help="print raw JSON replies")
    args = parser.parse_args()

    results = [probe(url, args.block, args.timeout)
               for url in (args.endpoints or DEFAULT_ENDPOINTS)]
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for result in results:
            print(summarize(result))
        passing = [r["endpoint"] for r in results if r["archive"]]
        print(f"\narchive endpoints at block {args.block}: "
              f"{', '.join(passing) if passing else 'none'}")
    return 0 if any(r["archive"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
