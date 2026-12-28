#!/usr/bin/env python3
"""DNS egress health check with a DoH fallback resolver.

Recon dies quietly when DNS egress is broken: subfinder returns
nothing, httpx marks everything dead, and the run looks like a clean
target instead of a broken resolver. This module checks that first,
loudly, before a hunt trusts empty results.

How it works: resolve a few canary names through the system resolver
and through DNS-over-HTTPS JSON APIs (Cloudflare and Google), then
compare. Verdicts:

  ok        system resolver answers and agrees with DoH
  degraded  something is off but names still resolve somewhere:
            system resolver dead while DoH works (use the fallback),
            DoH unreachable while system works, or the two disagree
            on every canary (split-horizon, hijack, or heavy CDN
            steering -- investigate, do not just trust either side)
  down      nothing resolves anywhere; recon results would be lies

Exit codes for the CLI check: 0 ok, 1 degraded, 2 down.

The fallback resolver (resolve_via_doh / resolve_with_fallback) is
for the Python machine tools. External recon binaries still use the
system resolver; the env flag VULNEXGG_DOH_FALLBACK=1 only tells our
own code to prefer DoH.

Usage:
    dns_health.py check [--canary NAME]... [--timeout SEC] [--json]
    dns_health.py resolve NAME [--type A] [--doh-only]
    dns_health.py self-test
"""
from __future__ import annotations

import argparse
import json
import os
import re
import socket
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request

# Names that should resolve from anywhere with working DNS egress.
DEFAULT_CANARIES = ("one.one.one.one", "dns.google", "example.com")

DOH_PROVIDERS = (
    ("cloudflare", "https://cloudflare-dns.com/dns-query"),
    ("google", "https://dns.google/resolve"),
)

RECORD_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16,
                "AAAA": 28}
_TYPE_NAMES = {v: k for k, v in RECORD_TYPES.items()}

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
    r"(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\.?$",
    re.IGNORECASE)


class DnsHealthError(RuntimeError):
    """Raised when a name cannot be resolved by the requested path."""


def validate_name(name):
    if not isinstance(name, str) or not _HOSTNAME_RE.match(name.strip()):
        raise ValueError(f"invalid DNS name: {name!r}")
    return name.strip().rstrip(".").lower()


# ------------------------------------------------------------ resolvers

def system_resolve(name, timeout=5.0):
    """Resolve via the OS resolver. Returns a sorted list of IPs.

    getaddrinfo has no timeout knob, so it runs in a daemon thread
    and we stop waiting after `timeout` seconds.
    """
    name = validate_name(name)
    box = {}

    def _run():
        try:
            infos = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
            box["ips"] = sorted({info[4][0] for info in infos})
        except OSError as exc:
            box["error"] = exc

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise DnsHealthError(
            f"system resolver timed out after {timeout}s for {name}")
    if "error" in box:
        raise DnsHealthError(f"system resolver failed for {name}: "
                             f"{box['error']}")
    if not box.get("ips"):
        raise DnsHealthError(f"system resolver returned no addresses "
                             f"for {name}")
    return box["ips"]


def _default_doh_fetch(url, timeout):
    req = urllib.request.Request(
        url, headers={"Accept": "application/dns-json",
                      "User-Agent": "vulnexgg-dns-health/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def doh_query(name, record_type="A", provider=DOH_PROVIDERS[0],
              timeout=5.0, fetcher=None):
    """One DoH JSON query against one provider. Returns record strings."""
    name = validate_name(name)
    rtype = record_type.upper()
    if rtype not in RECORD_TYPES:
        raise ValueError(f"unsupported record type: {record_type!r} "
                         f"(supported: {', '.join(sorted(RECORD_TYPES))})")
    provider_name, base = provider
    query = urllib.parse.urlencode({"name": name, "type": rtype})
    fetch = fetcher or _default_doh_fetch
    try:
        payload = fetch(f"{base}?{query}", timeout)
    except Exception as exc:  # network, TLS, JSON: all mean "no answer"
        raise DnsHealthError(
            f"DoH {provider_name} query failed for {name}: {exc}") from exc
    if not isinstance(payload, dict):
        raise DnsHealthError(
            f"DoH {provider_name} returned non-object JSON for {name}")
    status = payload.get("Status")
    if status != 0:
        raise DnsHealthError(
            f"DoH {provider_name} status {status} for {name} "
            f"(3=NXDOMAIN, 2=SERVFAIL)")
    records = []
    for answer in payload.get("Answer") or []:
        if not isinstance(answer, dict):
            continue
        if answer.get("type") != RECORD_TYPES[rtype]:
            continue  # CNAME hops in the chain are not the answer
        data = str(answer.get("data", "")).strip()
        if rtype == "TXT":
            data = data.strip('"')
        elif rtype in ("CNAME", "NS", "MX"):
            data = data.rstrip(".")
        if data:
            records.append(data)
    if not records:
        raise DnsHealthError(
            f"DoH {provider_name} returned no {rtype} records for {name}")
    return sorted(set(records))


def resolve_via_doh(name, record_type="A", timeout=5.0, fetcher=None,
                    providers=DOH_PROVIDERS):
    """Resolve through DoH, trying each provider in order.

    Returns {"name", "type", "records", "provider"}. Raises
    DnsHealthError only when every provider fails.
    """
    errors = []
    for provider in providers:
        try:
            records = doh_query(name, record_type, provider,
                                timeout=timeout, fetcher=fetcher)
            return {"name": validate_name(name),
                    "type": record_type.upper(),
                    "records": records, "provider": provider[0]}
        except DnsHealthError as exc:
            errors.append(str(exc))
    raise DnsHealthError("all DoH providers failed: " + "; ".join(errors))


def resolve_with_fallback(name, timeout=5.0, system_resolver=None,
                          fetcher=None, prefer_doh=None):
    """System resolver first, DoH when it fails (or when told to).

    prefer_doh defaults to the VULNEXGG_DOH_FALLBACK env flag, which
    recon.sh sets when the health check comes back degraded/down.
    Returns {"name", "records", "source"} where source is "system"
    or "doh:<provider>".
    """
    if prefer_doh is None:
        prefer_doh = os.environ.get("VULNEXGG_DOH_FALLBACK") == "1"
    resolve_system = system_resolver or system_resolve
    errors = []
    order = ("doh", "system") if prefer_doh else ("system", "doh")
    for path in order:
        try:
            if path == "system":
                records = resolve_system(name, timeout)
                return {"name": validate_name(name), "records": records,
                        "source": "system"}
            result = resolve_via_doh(name, "A", timeout=timeout,
                                     fetcher=fetcher)
            return {"name": result["name"], "records": result["records"],
                    "source": f"doh:{result['provider']}"}
        except (DnsHealthError, ValueError) as exc:
            errors.append(str(exc))
    raise DnsHealthError(f"cannot resolve {name} by any path: "
                         + "; ".join(errors))


# ------------------------------------------------------------ health check

def check_dns_health(canaries=DEFAULT_CANARIES, timeout=5.0,
                     system_resolver=None, fetcher=None):
    """Compare system resolver vs DoH on canary names.

    Returns {"verdict": ok|degraded|down, "canaries": [...],
    "actions": [...]}. Never raises for network failures; a broken
    resolver is the finding, not an exception.
    """
    resolve_system = system_resolver or system_resolve
    rows = []
    for canary in canaries:
        row = {"name": canary, "system": None, "system_error": None,
               "doh": None, "doh_provider": None, "doh_error": None,
               "agree": None}
        try:
            row["system"] = resolve_system(canary, timeout)
        except Exception as exc:
            row["system_error"] = str(exc)
        try:
            result = resolve_via_doh(canary, "A", timeout=timeout,
                                     fetcher=fetcher)
            row["doh"] = result["records"]
            row["doh_provider"] = result["provider"]
        except Exception as exc:
            row["doh_error"] = str(exc)
        if row["system"] and row["doh"]:
            # Overlap, not equality: CDN answers legitimately differ
            # in size and order between resolvers.
            row["agree"] = bool(set(row["system"]) & set(row["doh"]))
        rows.append(row)

    system_ok = any(r["system"] for r in rows)
    doh_ok = any(r["doh"] for r in rows)
    compared = [r for r in rows if r["agree"] is not None]
    actions = []
    if not system_ok and not doh_ok:
        verdict = "down"
        actions.append(
            "DNS egress is down on every path. Do not trust empty "
            "recon results; fix the resolver/network first.")
    elif not system_ok and doh_ok:
        verdict = "degraded"
        actions.append(
            "System resolver is dead but DoH works. Set "
            "VULNEXGG_DOH_FALLBACK=1 for machine tools and fix "
            "/etc/resolv.conf before trusting external recon tools.")
    elif system_ok and not doh_ok:
        verdict = "degraded"
        actions.append(
            "System resolver works but DoH is unreachable (egress "
            "filtering?). Recon can run; the fallback path is not "
            "available if the system resolver dies mid-run.")
    elif compared and not any(r["agree"] for r in compared):
        verdict = "degraded"
        actions.append(
            "System resolver and DoH disagree on every canary. "
            "Possible split-horizon DNS, resolver hijack, or heavy "
            "CDN steering. Investigate before trusting either.")
    else:
        verdict = "ok"
    if (any(r["agree"] is False for r in compared)
            and any(r["agree"] for r in compared)):
        actions.append(
            "Some canaries disagree between resolvers; treat "
            "single-resolver results with suspicion.")
    return {"verdict": verdict, "canaries": rows, "actions": actions}


def format_report(report):
    lines = [f"DNS health: {report['verdict'].upper()}"]
    for row in report["canaries"]:
        system = (",".join(row["system"]) if row["system"]
                  else f"FAIL ({row['system_error']})")
        doh = (f"{','.join(row['doh'])} via {row['doh_provider']}"
               if row["doh"] else f"FAIL ({row['doh_error']})")
        agree = {True: "agree", False: "DISAGREE", None: "n/a"}[row["agree"]]
        lines.append(f"  {row['name']}: system={system} doh={doh} [{agree}]")
    for action in report["actions"]:
        lines.append(f"  ACTION: {action}")
    return "\n".join(lines)


# ------------------------------------------------------------ CLI

def main(argv=None, system_resolver=None, fetcher=None):
    parser = argparse.ArgumentParser(
        description="DNS egress health check + DoH fallback resolver")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_check = sub.add_parser("check", help="canary health check")
    p_check.add_argument("--canary", action="append", dest="canaries",
                         help="canary name (repeatable)")
    p_check.add_argument("--timeout", type=float, default=5.0)
    p_check.add_argument("--json", action="store_true")

    p_resolve = sub.add_parser("resolve", help="resolve one name")
    p_resolve.add_argument("name")
    p_resolve.add_argument("--type", default="A")
    p_resolve.add_argument("--timeout", type=float, default=5.0)
    p_resolve.add_argument("--doh-only", action="store_true")

    sub.add_parser("self-test", help="offline logic check, no network")
    args = parser.parse_args(argv)

    if args.cmd == "self-test":
        return _self_test()
    if args.cmd == "check":
        report = check_dns_health(
            canaries=tuple(args.canaries or DEFAULT_CANARIES),
            timeout=args.timeout, system_resolver=system_resolver,
            fetcher=fetcher)
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(format_report(report))
        if report["verdict"] == "down":
            print("!!! DNS EGRESS DOWN: empty recon results from here "
                  "mean a broken resolver, not a clean target !!!",
                  file=sys.stderr)
            return 2
        if report["verdict"] == "degraded":
            print("!!! DNS DEGRADED: see ACTION lines above !!!",
                  file=sys.stderr)
            return 1
        return 0
    # resolve
    try:
        if args.doh_only or args.type.upper() != "A":
            result = resolve_via_doh(args.name, args.type,
                                     timeout=args.timeout, fetcher=fetcher)
            print(json.dumps(result, indent=2))
        else:
            result = resolve_with_fallback(
                args.name, timeout=args.timeout,
                system_resolver=system_resolver, fetcher=fetcher)
            print(json.dumps(result, indent=2))
    except (DnsHealthError, ValueError) as exc:
        print(f"resolve failed: {exc}", file=sys.stderr)
        return 2
    return 0


def _self_test():
    def fake_system(name, timeout):
        return ["1.1.1.1"]

    def fake_doh(url, timeout):
        return {"Status": 0, "Answer": [
            {"name": "x", "type": 1, "TTL": 60, "data": "1.1.1.1"}]}

    report = check_dns_health(canaries=("example.com",),
                              system_resolver=fake_system,
                              fetcher=fake_doh)
    assert report["verdict"] == "ok", report
    dead = check_dns_health(
        canaries=("example.com",),
        system_resolver=lambda n, t: (_ for _ in ()).throw(
            DnsHealthError("dead")),
        fetcher=lambda u, t: (_ for _ in ()).throw(OSError("dead")))
    assert dead["verdict"] == "down", dead
    print("dns_health self-test ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
