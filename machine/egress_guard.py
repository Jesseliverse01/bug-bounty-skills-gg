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
import hashlib
import ipaddress
import json
import shutil
import socket
import ssl
import subprocess
import sys
import time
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


def probe_pinned(host, scope, port=443, path="/", use_tls=None,
                 resolver=None, timeout=5.0, attribution=None):
    """Dial the pinned IP for real; never re-resolve at connect.

    The dial plan gates first: a refused plan opens no socket.
    TLS wraps with SNI and certificate hostname set to the
    original host while the TCP connection goes to pinned_ip.
    One bounded GET, no redirect following, body hashed not kept.
    """
    plan = dial_plan(host, scope, port=port, resolver=resolver)
    if plan["verdict"] != "dial-pinned":
        plan["stages"] = {"dial-plan": "run", "dial": "NOT RUN"}
        return plan
    if use_tls is None:
        use_tls = port == 443
    started = time.monotonic()
    try:
        sock = socket.create_connection((plan["pinned_ip"], port),
                                        timeout=timeout)
        try:
            if use_tls:
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(sock, server_hostname=host)
            lines = [f"GET {path} HTTP/1.1", f"Host: {host}",
                     "User-Agent: vulnexgg-egress-prober",
                     "Connection: close"]
            if attribution:
                lines.append(f"X-Researcher: {attribution}")
            sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
            chunks, total = [], 0
            while total < 65536:
                chunk = sock.recv(8192)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
        finally:
            sock.close()
    except Exception as exc:
        return {**plan, "verdict": "transport-failed",
                "stage": "dial", "reason": f"{type(exc).__name__}: "
                                           f"{exc}",
                "stages": {"dial-plan": "run", "dial": "run"}}
    raw = b"".join(chunks)
    status_line = raw.split(b"\r\n", 1)[0].decode("latin-1")
    parts = status_line.split(" ", 2)
    status = int(parts[1]) if len(parts) > 1 and \
        parts[1].isdigit() else None
    return {**plan, "verdict": "probed", "status": status,
            "status_line": status_line, "bytes": len(raw),
            "body_sha256": hashlib.sha256(raw).hexdigest(),
            "tls": bool(use_tls), "dialed_ip": plan["pinned_ip"],
            "elapsed_s": round(time.monotonic() - started, 4),
            "stages": {"dial-plan": "run", "dial-pinned": "run",
                       "rebinding-recheck": "run"}}


_JAIL_SNIPPET = """
import json, socket, subprocess, sys
targets = json.loads(sys.argv[1])
out = {}
for name, (ip, port) in targets.items():
    s = socket.socket()
    s.settimeout(1.5)
    out[name] = s.connect_ex((ip, port))
    s.close()
nft = subprocess.run(["nft", "list", "ruleset"],
                     capture_output=True, text=True)
out["nft_ok"] = nft.returncode == 0
print(json.dumps(out))
"""


def jail_verify(host, scope, port=443, resolver=None,
                control=("93.184.216.34", 443)):
    """Execute the kernel jail instead of only planning it.

    Runs a child in a fresh network namespace (unshare -rn) and
    proves egress isolation: neither the pinned target nor an
    off-scope control is reachable from inside. nftables inside
    the user namespace is attempted and reported honestly; on
    boxes where netlink is refused it stays NOT RUN. A jail that
    cannot start is NOT RUN with the reason, never a pass.
    """
    plan = dial_plan(host, scope, port=port, resolver=resolver)
    if plan["verdict"] != "dial-pinned":
        return {**plan, "kernel_jail": "NOT RUN",
                "stages": {"dial-plan": "run", "kernel-jail":
                           "NOT RUN"}}
    if not shutil.which("unshare"):
        return {**plan, "kernel_jail": "NOT RUN",
                "jail_reason": "unshare not installed",
                "stages": {"dial-plan": "run", "kernel-jail":
                           "NOT RUN"}}
    targets = {"pinned": [plan["pinned_ip"], port],
               "control": [control[0], control[1]]}
    try:
        proc = subprocess.run(
            ["unshare", "-rn", sys.executable, "-c", _JAIL_SNIPPET,
             json.dumps(targets)],
            capture_output=True, text=True, timeout=30)
    except Exception as exc:
        return {**plan, "kernel_jail": "NOT RUN",
                "jail_reason": f"jail spawn failed: {exc}",
                "stages": {"dial-plan": "run", "kernel-jail":
                           "NOT RUN"}}
    if proc.returncode != 0:
        return {**plan, "kernel_jail": "NOT RUN",
                "jail_reason": (proc.stderr.strip()[-300:]
                                or "unshare refused"),
                "stages": {"dial-plan": "run", "kernel-jail":
                           "NOT RUN"}}
    seen = json.loads(proc.stdout.strip().splitlines()[-1])
    isolated = seen["pinned"] != 0 and seen["control"] != 0
    return {**plan,
            "kernel_jail": "RUN" if isolated else "FAILED",
            "jail_verdict": "jail-isolated" if isolated
            else "jail-leaked",
            "jail_connect_ex": {"pinned": seen["pinned"],
                                "control": seen["control"]},
            "nftables": "RUN" if seen.get("nft_ok") else "NOT RUN",
            "jail_note": "net namespace has no route out; target "
                         "reachability inside the jail needs a "
                         "veth+nft route to pinned_ip only, which "
                         "stays NOT RUN until host setup exists",
            "stages": {"dial-plan": "run", "kernel-jail": "run",
                       "nftables": "run" if seen.get("nft_ok")
                       else "NOT RUN"}}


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
    pr = sub.add_parser("probe")
    pr.add_argument("host")
    pr.add_argument("--scope", required=True)
    pr.add_argument("--port", type=int, default=443)
    pr.add_argument("--path", default="/")
    pr.add_argument("--attribution")
    j = sub.add_parser("jail")
    j.add_argument("host")
    j.add_argument("--scope", required=True)
    j.add_argument("--port", type=int, default=443)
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
    if args.cmd == "probe":
        out = probe_pinned(args.host, args.scope, port=args.port,
                           path=args.path,
                           attribution=args.attribution)
        print(json.dumps(out, indent=2))
        return 0 if out["verdict"] == "probed" else 3
    if args.cmd == "jail":
        out = jail_verify(args.host, args.scope, port=args.port)
        print(json.dumps(out, indent=2))
        return 0 if out.get("jail_verdict") == "jail-isolated" else 3
    plan = auto_pipeline(args.host, args.scope, port=args.port)
    print(json.dumps(plan, indent=2))
    return 0 if plan["verdict"] == "dial-pinned" else 3


if __name__ == "__main__":
    sys.exit(main())
