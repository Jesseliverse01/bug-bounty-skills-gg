#!/usr/bin/env python3
"""Egress containment: resolve-once dial guard anti DNS-rebinding.

Scopeguard matches hostnames as strings; this layer pins the
resolution. Resolve once, check every returned IP against scope
and the special ranges, then dial the pinned IP with the original
Host header and SNI. A second resolution that changes the answer
set is treated as rebinding and refused. Resolver is injectable
for tests; the default uses getaddrinfo. No request is sent here:
the output is a dial plan or a refusal. Kernel namespace jail is
emitted as a plan only and labelled NOT RUN. Pattern idea adapted
from Armur-Ai/Pentest-Swarm-AI (AGPL-3.0, pointer only); original
code, no upstream material.
"""
import argparse
import ipaddress
import json
import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scopeguard  # noqa: E402


def default_resolver(host):
    infos = socket.getaddrinfo(host, None)
    return sorted({info[4][0] for info in infos})


def _special(ip):
    addr = ipaddress.ip_address(ip)
    return (addr.is_loopback or addr.is_link_local
            or addr.is_multicast or addr.is_unspecified
            or addr in scopeguard.METADATA_IPS)


def dial_plan(host, scope, port=443, resolver=None, recheck=True):
    """scope: scopeguard rules list or scope file path."""
    resolver = resolver or default_resolver
    rules = (scopeguard.Scope.from_file(scope)
             if isinstance(scope, (str, Path)) else scope)
    _d = scopeguard.check_target(host, rules)
    host_ok, host_reason = _d.allowed, _d.reason
    if not host_ok:
        return {"verdict": "refused", "stage": "host-scope",
                "host": host, "reason": host_reason}
    try:
        first = sorted(set(resolver(host)))
    except Exception as exc:  # resolution failure is fail-closed
        return {"verdict": "refused", "stage": "resolve",
                "host": host, "reason": f"resolution failed: {exc}"}
    if not first:
        return {"verdict": "refused", "stage": "resolve",
                "host": host, "reason": "no addresses returned"}
    for ip in first:
        if _special(ip):
            exact_ok = scopeguard.check_target(ip, rules).allowed
            if not exact_ok:
                return {"verdict": "refused", "stage": "special-range",
                        "host": host, "ip": ip,
                        "reason": "resolves into loopback/link-local/"
                                  "metadata range not named exactly "
                                  "in scope"}
        _d = scopeguard.check_target(ip, rules)
        ip_ok, ip_reason = _d.allowed, _d.reason
        # Hostname scope does not authorize arbitrary IPs; an IP is
        # dialable when scope names it, or when it is a public
        # address for an in-scope hostname (pinned below).
        if not ip_ok and ipaddress.ip_address(ip).is_private:
            return {"verdict": "refused", "stage": "ip-scope",
                    "host": host, "ip": ip, "reason": ip_reason}
    if recheck:
        try:
            second = sorted(set(resolver(host)))
        except Exception as exc:
            return {"verdict": "refused", "stage": "recheck",
                    "host": host, "reason": f"recheck failed: {exc}"}
        if second != first:
            return {"verdict": "refused", "stage": "rebinding",
                    "host": host, "first": first, "second": second,
                    "reason": "resolution changed between checks; "
                              "possible DNS rebinding, dial refused"}
    return {"verdict": "dial-pinned", "host": host, "port": port,
            "pinned_ip": first[0], "all_ips": first,
            "host_header": host, "sni": host,
            "instruction": "dial pinned_ip only; never re-resolve "
                           "at connect time",
            "kernel_jail": "NOT RUN",
            "kernel_jail_plan": (
                "run the prober in a network namespace whose only "
                "route is to pinned_ip; drop all other egress at "
                "the kernel (nftables output policy drop, accept "
                f"tcp daddr {first[0]} dport {port})")}


def auto_pipeline(host, scope, **kw):
    plan = dial_plan(host, scope, **kw)
    plan["stages"] = {"host-scope": "run", "resolve-once": "run",
                      "ip-scope": "run", "rebinding-recheck": "run",
                      "kernel-jail": "NOT RUN"}
    return plan


def main(argv=None):
    p = argparse.ArgumentParser(prog="egress_guard")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("host")
    c.add_argument("--scope", required=True)
    c.add_argument("--port", type=int, default=443)
    sub.add_parser("self-test")
    args = p.parse_args(argv)
    if args.cmd == "self-test":
        rules = scopeguard.Scope.from_text("example.com\n")
        ok = dial_plan("example.com", rules,
                       resolver=lambda h: ["93.184.216.34"])
        assert ok["verdict"] == "dial-pinned", ok
        bad = dial_plan("example.com", rules,
                        resolver=lambda h: ["169.254.169.254"])
        assert bad["verdict"] == "refused", bad
        print("self-test ok")
        return 0
    plan = auto_pipeline(args.host, args.scope, port=args.port)
    print(json.dumps(plan, indent=2))
    return 0 if plan["verdict"] == "dial-pinned" else 3


if __name__ == "__main__":
    sys.exit(main())
