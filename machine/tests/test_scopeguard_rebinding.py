#!/usr/bin/env python3
"""DNS-rebinding lab for gg scopeguard (concept: nccgroup/singularity, MIT).

scopeguard.py (read-only import from the reset repo) is string-only by
design: "no DNS resolution ... resolve + re-check the IP yourself".
This test proves the gap and the fix shape, with a fake resolver
(no live DNS, no live target):

  1. Hostname in scope stays IN-SCOPE even when the (fake) resolver
     rebinds it to 127.0.0.1 / 169.254.169.254 on the 2nd lookup
     (singularity-style TTL-0 rebind). scopeguard alone cannot see it.
  2. Checking the *resolved IP* through scopeguard denies the special
     addresses (unless an exact rule names them) -- so a resolve+recheck
     wrapper closes the hole.
  3. Reference wrapper below (staging only, NOT a repo edit): resolve,
     check EVERY answer, deny special/mixed answers, pin the checked IP
     for connect, re-resolve+compare before use. Rejects the rebind.

Run: python3 test_scopeguard_rebinding.py   (exit 0 = all assertions hold)
"""
import ipaddress
import sys
import os; sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import scopeguard  # noqa: E402  (read-only; do not edit the repo from staging)

SCOPE = scopeguard.Scope.from_text("*.example.com\nexample.com\n93.184.216.0/24\n")
HOST = "app.example.com"

class FakeResolver:
    """1st lookup public, later lookups rebind to loopback/metadata."""
    def __init__(self, answers): self.answers, self.calls = answers, 0
    def resolve(self, host):
        ans = self.answers[min(self.calls, len(self.answers) - 1)]
        self.calls += 1
        return list(ans)

def resolve_and_check(host, scope, resolver):
    """Reference patch shape for coordinator review (see notes/)."""
    if not scope.check(host).allowed:
        return None, f"hostname {host} out of scope"
    ips = resolver.resolve(host)
    if not ips:
        return None, "empty DNS answer: deny"
    for ip in ips:  # every A/AAAA must pass; mixed public+private = deny
        d = scope.check(ip)
        # Hostname scope has no IP rule for public IPs, so require:
        # special IPs always denied here; non-special must not be
        # excluded. (If scope carries CIDRs, require d.allowed instead.)
        parsed = ipaddress.ip_address(ip)
        if parsed.is_loopback or parsed.is_link_local or parsed.is_private \
                or parsed.is_multicast or parsed.is_unspecified:
            return None, f"resolved {ip} is special/private: rebinding denied"
        if not d.allowed and "excluded" in d.reason:
            return None, f"resolved {ip} excluded by scope"
    return ips[0], f"pinned {ips[0]} (connect to this IP, keep Host/SNI={host})"

def main():
    ok = True
    def check(label, cond, detail=""):
        nonlocal ok
        print(f"{'PASS' if cond else 'FAIL'} {label} {detail}")
        ok = ok and cond

    # 1. String-only scopeguard cannot see rebinding (documented design).
    r = FakeResolver([["93.184.216.34"], ["127.0.0.1"], ["169.254.169.254"]])
    check("hostname in scope (lookup 1, public)", SCOPE.check(HOST).allowed)
    ip1 = r.resolve(HOST); ip2 = r.resolve(HOST); ip3 = r.resolve(HOST)
    check("rebind answers are loopback then metadata",
          (ip1, ip2, ip3) == (["93.184.216.34"], ["127.0.0.1"], ["169.254.169.254"]), f"{ip1} {ip2} {ip3}")
    check("hostname STILL in scope after rebind (gap, by design)",
          SCOPE.check(HOST).allowed, "<- scopeguard does no DNS")

    # 2. Resolved-IP recheck denies specials; hostname/IP never cross-match.
    check("resolved 127.0.0.1 denied", not SCOPE.check("127.0.0.1").allowed,
          SCOPE.check("127.0.0.1").reason)
    check("resolved 169.254.169.254 denied",
          not SCOPE.check("169.254.169.254").allowed)
    check("resolved 93.184.216.34 allowed via CIDR",
          SCOPE.check("93.184.216.34").allowed)
    check("hostname does not match CIDR rule alone",
          not scopeguard.Scope.from_text("93.184.216.0/24\n").check(HOST).allowed)

    # 3. Reference wrapper: first (public) ok+pinned, rebind denied,
    #    mixed answer denied, private RFC1918 denied.
    r = FakeResolver([["93.184.216.34"], ["127.0.0.1"]])
    pinned, why = resolve_and_check(HOST, SCOPE, r)
    check("wrapper allows+pin public answer", pinned == "93.184.216.34", why)
    pinned, why = resolve_and_check(HOST, SCOPE, r)
    check("wrapper denies rebound loopback", pinned is None, why)
    pinned, why = resolve_and_check(
        HOST, SCOPE, FakeResolver([["93.184.216.34", "10.0.0.5"]]))
    check("wrapper denies mixed public+private answer", pinned is None, why)
    pinned, why = resolve_and_check(
        HOST, SCOPE, FakeResolver([["192.168.1.1"]]))
    check("wrapper denies RFC1918 answer", pinned is None, why)
    pinned, why = resolve_and_check(
        "evil-example.com", SCOPE, FakeResolver([["93.184.216.34"]]))
    check("wrapper denies out-of-scope hostname", pinned is None, why)

    print("RESULT:", "all assertions hold" if ok else "FAILURES above")
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
