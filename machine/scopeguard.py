#!/usr/bin/env python3
"""scopeguard -- strict, fail-closed scope validation for hunt targets.

Stdlib only, no network, no DNS resolution. A hostname is matched as a
string against hostname rules; an IP is matched against IP/CIDR rules.
The two kinds never cross-match (resolve + re-check the IP yourself
before connecting if DNS rebinding is in your threat model).

Scope file format (one rule per line, '#' comments, blank lines ok):
    example.com            exact host only (subdomains NOT included)
    *.example.com          any subdomain, any depth (apex NOT included)
    203.0.113.10           exact IP
    203.0.113.0/24         CIDR (IPv4 or IPv6)
    !admin.example.com     exclusion (wins over every inclusion)
    !*.internal.example.com
    !203.0.113.0/25
    exclude: example.com   same as !example.com
    endpoint: GET https://api.example.com/v1/invoices
                           exact endpoint: method, scheme, host,
                           port and path must all match exactly
    !endpoint: POST https://api.example.com/v1/invoices
URL-shaped entries (https://example.com/path) are normalized to host.

Exact-endpoint rules intersect with host scope, they never widen
it. When a scope file carries any endpoint inclusion, a request
checked with check_endpoint must pass host scope AND match an
endpoint inclusion exactly; a sibling path, another method, or a
path prefix does not match. Endpoint exclusions win. Host-only
checks (check_target) ignore endpoint rules, so old scope files
behave exactly as before. Pattern adapted from Monesgoda/
AgntX-Hunter (MIT): exact-endpoint scope intersection.
An invalid scope line is a hard error (fail closed), never skipped.

Rules that always hold:
  * empty scope (or exclusions only) denies everything
  * exclusion beats inclusion
  * label-boundary matching only: evilexample.com != example.com,
    sub.example.com does not match exact rule example.com
  * trailing dot / case / scheme / port / path normalized away
  * userinfo in a URL (https://a@b/) is rejected outright
  * redirect-style query/fragment values pointing at another host
    reject the whole target
  * loopback / link-local (incl. cloud metadata 169.254.169.254) /
    multicast / unspecified IPs and localhost are denied unless an
    exact rule names that very address/host; a broad CIDR that merely
    contains them does not authorize them
  * path traversal, shell metacharacters, wildcard literals, and
    non-canonical IP spellings (decimal/octal/hex) are invalid targets
  * a CIDR target must be fully inside an allowed CIDR and must not
    overlap any exclusion or special range

CLI:
    scopeguard.py check <target> [<target> ...] --scope FILE
    scopeguard.py check --targets-file HOSTS.txt --scope FILE
    scopeguard.py check-list HOSTS.txt --scope FILE
Exit codes: 0 = every target in scope, 3 = a target is out of scope
or invalid, 2 = usage/config error (missing/invalid scope file).
--scope falls back to $SCOPE_FILE. Reasons are printed per target
(IN-SCOPE to stdout, OUT-OF-SCOPE to stderr).
"""

import argparse
import ipaddress
import socket
import os
import re
import sys
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote, urlsplit

ALLOWED_SCHEMES = {"http", "https", "ws", "wss"}
REDIRECT_PARAMS = {
    "redirect", "redirect_uri", "redirect_url", "next", "url", "uri",
    "return", "return_to", "returnurl", "target", "host", "hostname",
    "callback", "continue", "dest", "destination", "goto", "link",
    "out", "ref", "referer", "referrer", "site", "to", "forward",
}
# Cloud metadata endpoints that are not caught by is_link_local alone.
METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
}
SPECIAL_NETS = [
    ipaddress.ip_network(n) for n in (
        "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "0.0.0.0/8",
        "::1/128", "fe80::/10", "ff00::/8", "::/128",
    )
]
LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
HOSTLIKE_RE = re.compile(
    r"^(?:[a-z0-9-]+\.)+[a-z]{2,}$|^(?:\d{1,3}\.){3}\d{1,3}$")
FORBIDDEN_CHARS = set(" \t\r\n\v\f<>\"'`\\$;|(){}^")


class ScopeError(Exception):
    """Scope file is unreadable or contains an invalid rule."""


class InvalidTarget(Exception):
    """Target string is malformed or deceptive; always out of scope."""


@dataclass
class Rule:
    raw: str
    exclude: bool
    kind: str  # 'exact' | 'wildcard' | 'ip' | 'cidr' | 'endpoint'
    host: str = ""
    network: object = None  # ip_network for ip/cidr kinds
    method: str = ""   # endpoint rules only
    scheme: str = ""
    port: object = None
    path: str = ""

    def describe(self):
        return self.raw  # raw already carries any '!'/'exclude:' prefix


@dataclass
class Decision:
    allowed: bool
    target: str
    normalized: str = ""
    reason: str = ""

    def line(self):
        tag = "IN-SCOPE" if self.allowed else "OUT-OF-SCOPE"
        shown = self.normalized or self.target
        return f"{tag} {shown}: {self.reason}"


@dataclass
class Scope:
    rules: list = field(default_factory=list)

    @property
    def inclusions(self):
        return [r for r in self.rules if not r.exclude]

    @classmethod
    def from_text(cls, text):
        rules = []
        for lineno, raw_line in enumerate(text.splitlines(), 1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            # Inline comment: 'example.com  # apex'
            line = re.split(r"\s+#", line, maxsplit=1)[0].strip()
            if not line:
                continue
            try:
                rules.append(parse_scope_entry(line))
            except InvalidTarget as exc:
                raise ScopeError(
                    f"scope line {lineno}: {raw_line.strip()!r}: {exc}")
        return cls(rules)

    @classmethod
    def from_file(cls, path):
        try:
            with open(path, "r", encoding="utf-8", errors="strict") as fh:
                return cls.from_text(fh.read())
        except OSError as exc:
            raise ScopeError(f"cannot read scope file {path}: {exc}")
        except UnicodeDecodeError as exc:
            raise ScopeError(f"scope file {path} is not valid UTF-8: {exc}")

    def check(self, target):
        return check_target(target, self)

    def check_endpoint(self, method, url):
        return check_endpoint(method, url, self)

    def check_many(self, targets):
        targets = list(targets)
        if not targets:
            return [Decision(False, "", "", "empty target list: deny")]
        return [self.check(t) for t in targets]


# ---------------------------------------------------------------- hosts

def _normalize_hostname(host):
    """Lowercase, strip one trailing dot, IDNA-encode, validate labels."""
    host = host.strip().lower()
    if host.endswith("."):
        host = host[:-1]
    if not host:
        raise InvalidTarget("empty host")
    if "%" in host:
        raise InvalidTarget("percent-encoded host is not accepted")
    if "_" in host:
        raise InvalidTarget("underscore is not valid in a hostname")
    if host == "localhost" or host.endswith(".localhost"):
        return host
    try:
        host = host.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        raise InvalidTarget(f"host {host!r} is not valid IDNA")
    if len(host) > 253:
        raise InvalidTarget("hostname too long")
    labels = host.split(".")
    if len(labels) < 2:
        raise InvalidTarget(f"single-label host {host!r} is not accepted")
    for label in labels:
        if not LABEL_RE.match(label):
            raise InvalidTarget(f"invalid DNS label {label!r}")
    if labels[-1].isdigit():
        raise InvalidTarget("numeric TLD: not a hostname (IP spelling?)")
    return host


def _looks_like_noncanonical_ip(host):
    """Decimal/octal/hex IP spellings some resolvers still accept."""
    h = host.lower().rstrip(".")
    if re.fullmatch(r"0x[0-9a-f]+", h):
        return True
    if h.isdigit():
        return True
    parts = h.split(".")
    if all(p.isdigit() or re.fullmatch(r"0x[0-9a-f]+", p) for p in parts):
        # All-numeric dotted form that is not a canonical dotted quad.
        try:
            return str(ipaddress.IPv4Address(h)) != h
        except ValueError:
            return True
    return False


def _classify_host(host):
    """Return (kind, normalized, ip_or_None); kind is 'host' or 'ip'."""
    raw = host.strip()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    if "%" in raw:  # IPv6 zone id or percent-encoding
        raise InvalidTarget("zone id / percent-encoded host not accepted")
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        ip = None
    if ip is not None:
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped  # ::ffff:169.254.169.254 is metadata
        return "ip", str(ip), ip
    if _looks_like_noncanonical_ip(raw):
        raise InvalidTarget(
            f"non-canonical IP spelling {raw!r} is not accepted")
    return "host", _normalize_hostname(raw), None


def _is_special_ip(ip):
    return (
        ip in METADATA_IPS
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or str(ip) == "255.255.255.255"
    )


# --------------------------------------------------------------- targets

@dataclass
class ParsedTarget:
    kind: str  # 'host' | 'ip' | 'cidr'
    normalized: str
    host: str = ""
    ip: object = None
    network: object = None
    scheme: str = ""
    port: object = None
    path: str = "/"


def _embedded_foreign_host(value, main_host):
    """Host named inside a query/fragment value, if it is not main_host."""
    v = value.strip()
    for _ in range(3):  # peel %252f-style double encoding
        decoded = unquote(v)
        if decoded == v:
            break
        v = decoded
    candidates = []
    if "://" in v:
        candidates.append(urlsplit(v).hostname or "")
    elif v.startswith("//"):
        candidates.append(urlsplit("http:" + v).hostname or "")
    elif "@" in v and "/" in v.split("@", 1)[1]:
        candidates.append(v.split("@", 1)[1].split("/", 1)[0])
    for cand in candidates:
        if not cand:
            return "(unparseable embedded URL)"
        try:
            _, norm, _ = _classify_host(cand)
        except InvalidTarget:
            return cand
        if norm != main_host:
            return norm
    return None


def _check_query_and_fragment(parts, main_host):
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        foreign = _embedded_foreign_host(value, main_host)
        if foreign:
            raise InvalidTarget(
                f"query parameter {name!r} points at foreign host "
                f"{foreign!r}; refusing ambiguous target")
        if name.lower() in REDIRECT_PARAMS:
            v = unquote(value).strip().lower().rstrip(".")
            v = v.split(":")[0].split("/")[0]
            if v and HOSTLIKE_RE.match(v) and v != main_host:
                raise InvalidTarget(
                    f"redirect-style parameter {name!r} names foreign "
                    f"host {v!r}; refusing ambiguous target")
    if parts.fragment:
        foreign = _embedded_foreign_host(parts.fragment, main_host)
        if foreign:
            raise InvalidTarget(
                f"fragment points at foreign host {foreign!r}; "
                "refusing ambiguous target")


def parse_target(raw):
    """Parse + normalize a target string, or raise InvalidTarget."""
    if raw is None:
        raise InvalidTarget("empty target")
    s = str(raw).strip()
    if not s:
        raise InvalidTarget("empty target")
    if any(c in FORBIDDEN_CHARS or ord(c) < 0x20 for c in s):
        raise InvalidTarget("target contains whitespace/control/shell "
                            "metacharacters")
    low = s.lower()
    if (".." in s or "%2e" in low or "%252e" in low
            or s.startswith("/") or s.startswith("./")
            or s.startswith("../") or "/../" in s or s.endswith("/..")):
        raise InvalidTarget("path traversal in target name is rejected")
    if "*" in s:
        raise InvalidTarget("wildcard literal is not a target host")

    # CIDR target: 203.0.113.0/24 (before host/path handling).
    if "/" in s and "://" not in s:
        head, _, tail = s.partition("/")
        if tail.isdigit():
            try:
                net = ipaddress.ip_network(s, strict=False)
            except ValueError:
                raise InvalidTarget(f"invalid CIDR target {s!r}")
            # Host bits set (203.0.113.7/24) silently widens the target.
            if str(net.network_address) != head.strip("[]"):
                raise InvalidTarget(
                    "CIDR target has host bits set; name the network "
                    "address exactly")
            return ParsedTarget("cidr", str(net), network=net)

    # Bare IP (incl. unbracketed IPv6).
    try:
        kind, norm, ip = _classify_host(s)
        return ParsedTarget(kind, norm, host=norm, ip=ip)
    except InvalidTarget:
        if "://" not in s and "/" not in s and "?" not in s \
                and "#" not in s and "@" not in s \
                and not re.search(r":\d+$", s) \
                and not (s.startswith("[") and "]" in s):
            raise  # it was meant to be a bare host/IP and it is invalid

    if s.startswith("//"):
        raise InvalidTarget("protocol-relative URL target is ambiguous")
    url = s if "://" in s else "//" + s
    parts = urlsplit(url)
    if "://" in s and parts.scheme.lower() not in ALLOWED_SCHEMES:
        raise InvalidTarget(f"scheme {parts.scheme!r} is not allowed")
    if parts.username is not None or parts.password is not None:
        raise InvalidTarget(
            "userinfo (@) in target URL is rejected: the real host is "
            f"{parts.hostname!r}, not what precedes the @")
    if not parts.hostname:
        raise InvalidTarget("URL target has no host")
    try:
        port = parts.port
    except ValueError:
        raise InvalidTarget("invalid port in target")
    if port is not None and not (1 <= port <= 65535):
        raise InvalidTarget(f"port {port} out of range")
    kind, norm, ip = _classify_host(parts.hostname)
    _check_query_and_fragment(parts, norm)
    scheme = parts.scheme.lower() if "://" in s else ""
    return ParsedTarget(kind, norm, host=norm, ip=ip, scheme=scheme,
                        port=port, path=parts.path or "/")


# ----------------------------------------------------------------- scope

def parse_scope_entry(line):
    exclude = False
    s = line.strip()
    if s.startswith("!"):
        exclude, s = True, s[1:].strip()
    elif s.lower().startswith("exclude:"):
        exclude, s = True, s[len("exclude:"):].strip()
    if s.lower().startswith("endpoint:"):
        return _parse_endpoint_rule(line, exclude, s[len("endpoint:"):])
    if not s:
        raise InvalidTarget("empty scope rule")
    if any(c in FORBIDDEN_CHARS or ord(c) < 0x20 for c in s):
        raise InvalidTarget("scope rule contains forbidden characters")
    if ".." in s or "%2e" in s.lower():
        raise InvalidTarget("path traversal in scope rule")

    # URL-shaped entry -> host part (wildcard may hide in the netloc).
    if "://" in s:
        parts = urlsplit(s)
        if parts.scheme.lower() not in ALLOWED_SCHEMES:
            raise InvalidTarget(f"scheme {parts.scheme!r} not allowed")
        if parts.username is not None or parts.password is not None:
            raise InvalidTarget("userinfo in scope rule")
        if not parts.hostname:
            raise InvalidTarget("scope URL has no host")
        host = parts.hostname  # urlsplit keeps a leading '*.' here
        s = host
    elif not _is_cidr(s) and not _is_ip(s.strip("[]")):
        s = s.split("/")[0]  # host/path entry -> host
        if s.count(":") == 1:  # host:port entry -> host (not bare IPv6)
            s = re.sub(r":\d+$", "", s)

    if _is_cidr(s) or _is_ip(s.strip("[]")):
        try:
            net = ipaddress.ip_network(s.strip("[]"), strict=True)
        except ValueError:
            raise InvalidTarget(
                "CIDR scope rule has host bits set; name the network "
                "address exactly")
        kind = "ip" if net.prefixlen == net.max_prefixlen else "cidr"
        return Rule(line, exclude, kind, network=net)
    if s.startswith("*."):
        base = _normalize_hostname(s[2:])
        if base == "localhost" or base.endswith(".localhost"):
            raise InvalidTarget("wildcard over localhost is not allowed")
        return Rule(line, exclude, "wildcard", host=base)
    if "*" in s:
        raise InvalidTarget("wildcard is only allowed as a '*.' prefix")
    kind, norm, ip = _classify_host(s.strip("[]"))
    if kind == "ip":
        net = ipaddress.ip_network(ip)
        return Rule(line, exclude, "ip", network=net)
    return Rule(line, exclude, "exact", host=norm)


def _is_cidr(s):
    if "/" not in s:
        return False
    try:
        ipaddress.ip_network(s, strict=False)
        return True
    except ValueError:
        return False


def _is_ip(s):
    try:
        ipaddress.ip_address(s.strip("[]"))
        return True
    except ValueError:
        return False


def _rule_matches(rule, parsed):
    if parsed.kind == "host":
        if rule.kind == "exact":
            return parsed.host == rule.host
        if rule.kind == "wildcard":
            return parsed.host.endswith("." + rule.host)
        return False  # hostnames never match IP/CIDR rules
    if parsed.kind == "ip":
        if rule.kind in ("ip", "cidr"):
            return (parsed.ip.version == rule.network.version
                    and parsed.ip in rule.network)
        return False  # IPs never match hostname rules
    # CIDR target: must fit entirely inside the rule network.
    if rule.kind in ("ip", "cidr"):
        return (parsed.network.version == rule.network.version
                and parsed.network.subnet_of(rule.network))
    return False


def _rule_overlaps(rule, parsed):
    """Exclusion test: any overlap between exclusion and target denies."""
    if parsed.kind == "cidr" and rule.kind in ("ip", "cidr"):
        return (parsed.network.version == rule.network.version
                and parsed.network.overlaps(rule.network))
    return _rule_matches(rule, parsed)


def _exact_rule_names(rule, parsed):
    """True only if the rule names this exact address/host, no wider."""
    if parsed.kind == "ip" and rule.kind == "ip":
        return parsed.ip == rule.network.network_address
    if parsed.kind == "host" and rule.kind == "exact":
        return parsed.host == rule.host
    return False


def check_target(raw, scope):
    try:
        parsed = parse_target(raw)
    except InvalidTarget as exc:
        return Decision(False, str(raw), "", f"invalid target: {exc}")
    if not scope.inclusions:
        return Decision(False, str(raw), parsed.normalized,
                        "scope is empty: deny everything")
    for rule in scope.rules:
        if rule.exclude and _rule_overlaps(rule, parsed):
            return Decision(False, str(raw), parsed.normalized,
                            f"excluded by rule {rule.describe()!r} "
                            "(exclusion wins over inclusion)")
    # Special addresses: only an exact rule naming them authorizes.
    special = None
    if parsed.kind == "ip" and _is_special_ip(parsed.ip):
        special = f"{parsed.normalized} is a loopback/link-local/" \
                  "metadata/multicast address"
    elif parsed.kind == "host" and (
            parsed.host == "localhost"
            or parsed.host.endswith(".localhost")):
        special = f"{parsed.normalized} is localhost"
    elif parsed.kind == "cidr" and parsed.network.prefixlen \
            < parsed.network.max_prefixlen and any(
                parsed.network.version == net.version
                and parsed.network.overlaps(net) for net in SPECIAL_NETS):
        special = f"{parsed.normalized} overlaps a loopback/link-local/" \
                  "metadata/multicast range"
    if special and not any(
            _exact_rule_names(r, parsed) for r in scope.inclusions):
        return Decision(False, str(raw), parsed.normalized,
                        special + "; denied unless an exact scope rule "
                        "names it explicitly")
    for rule in scope.inclusions:
        if _rule_matches(rule, parsed):
            return Decision(True, str(raw), parsed.normalized,
                            f"matched scope rule {rule.describe()!r}")
    return Decision(False, str(raw), parsed.normalized,
                    "no inclusion rule matches (subdomains need a "
                    "'*.' wildcard rule; similar names do not match)")



HTTP_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE",
                "OPTIONS"}


def _parse_endpoint_rule(raw, exclude, rest):
    parts = rest.strip().split(None, 1)
    if len(parts) != 2:
        raise InvalidTarget(
            "endpoint rule needs 'endpoint: METHOD https://host/path'")
    method, url = parts[0].upper(), parts[1].strip()
    if method not in HTTP_METHODS:
        raise InvalidTarget(f"endpoint method {method!r} not allowed")
    if "://" not in url:
        raise InvalidTarget("endpoint rule needs a full URL with scheme")
    parsed = parse_target(url)
    if parsed.kind == "cidr":
        raise InvalidTarget("endpoint rule cannot name a CIDR")
    return Rule(raw, exclude, "endpoint", host=parsed.host,
                method=method, scheme=parsed.scheme,
                port=parsed.port, path=parsed.path)


def _endpoint_matches(rule, method, parsed):
    return (rule.method == method.upper()
            and rule.scheme == parsed.scheme
            and rule.host == parsed.host
            and rule.port == parsed.port
            and rule.path == parsed.path)


def check_endpoint(method, raw_url, scope):
    """Exact-endpoint intersection: host scope AND, when endpoint
    inclusions exist, an exact endpoint match. Exclusions win at
    both layers. Returns a Decision."""
    decision = check_target(raw_url, scope)
    if not decision.allowed:
        return decision
    try:
        parsed = parse_target(raw_url)
    except InvalidTarget as exc:
        return Decision(False, str(raw_url), "",
                        f"invalid target: {exc}")
    endpoint_rules = [r for r in scope.rules if r.kind == "endpoint"]
    for rule in endpoint_rules:
        if rule.exclude and _endpoint_matches(rule, method, parsed):
            return Decision(
                False, str(raw_url), decision.normalized,
                f"excluded by endpoint rule {rule.describe()!r}")
    inclusions = [r for r in endpoint_rules if not r.exclude]
    if not inclusions:
        return decision
    for rule in inclusions:
        if _endpoint_matches(rule, method, parsed):
            return Decision(
                True, str(raw_url), decision.normalized,
                f"host scope and exact endpoint rule "
                f"{rule.describe()!r} match")
    return Decision(
        False, str(raw_url), decision.normalized,
        "no exact endpoint rule matches this method/scheme/host/"
        "port/path (endpoint scope is exact, prefixes do not match)")


DOC_NETS = [ipaddress.ip_network(n) for n in
            ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def resolve_and_check(host, scope, resolver=None):
    """DNS-rebinding guard: hostname must be in scope AND every resolved
    IP must be public. Returns (pinned_ip_or_None, reason). Pin the
    returned IP for connect; re-resolve+compare before reuse.
    Concept after nccgroup/singularity (MIT)."""
    if not scope.check(host).allowed:
        return None, f"hostname {host} out of scope"
    if resolver is None:
        try:
            infos = socket.getaddrinfo(host, None)
        except OSError as exc:
            return None, f"DNS resolution failed: {exc}"
        ips = sorted({i[4][0] for i in infos})
    else:
        ips = list(resolver.resolve(host))
    if not ips:
        return None, "DNS returned no answers"
    for raw in ips:
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            return None, f"resolver returned invalid IP {raw!r}"
        if _is_special_ip(ip) or ip in METADATA_IPS:
            return None, f"{host} resolves to special/metadata {ip}: denied"
        if ip.is_private and not any(ip in n for n in DOC_NETS):
            return None, f"{host} resolves to private {ip}: denied (rebinding?)"
    return ips[0], f"{host} in scope, resolved public {', '.join(ips)}"


# ------------------------------------------------------------------- CLI

def _read_targets_file(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError as exc:
        raise ScopeError(f"cannot read targets file {path}: {exc}")
    out = []
    for line in lines:
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(line)
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="scopeguard.py",
        description="Fail-closed scope check. Exit 0 in, 3 out, "
                    "2 config/usage error.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("check", "check-list", "check-endpoint"):
        p = sub.add_parser(name)
        p.add_argument("targets", nargs="*",
                       help="target host/IP/CIDR/URL"
                            + (" (check-list: one hosts file)" 
                               if name == "check-list" else ""))
        p.add_argument("--scope", default=os.environ.get("SCOPE_FILE"),
                       help="scope file (default: $SCOPE_FILE)")
        p.add_argument("--method", default="GET",
                       help="HTTP method (check-endpoint only)")
        p.add_argument("--targets-file",
                       help="file with one target per line; every "
                            "target must be in scope")
    args = parser.parse_args(argv)

    if not args.scope:
        print("error: no scope file (--scope or $SCOPE_FILE); "
              "refusing to guess scope", file=sys.stderr)
        return 2
    try:
        scope = Scope.from_file(args.scope)
        targets = []
        if args.cmd == "check-list":
            if len(args.targets) != 1:
                print("error: check-list takes exactly one hosts file",
                      file=sys.stderr)
                return 2
            targets = _read_targets_file(args.targets[0])
        else:
            for item in args.targets:
                # Comma-separated list in one argument: check each host.
                targets.extend(t for t in item.split(",") if t.strip())
            if args.targets_file:
                targets.extend(_read_targets_file(args.targets_file))
    except ScopeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not targets:
        print("OUT-OF-SCOPE: no targets given: deny", file=sys.stderr)
        return 3

    if args.cmd == "check-endpoint":
        decisions = [scope.check_endpoint(args.method, t)
                     for t in targets]
    else:
        decisions = scope.check_many(targets)
    for d in decisions:
        print(d.line(), file=sys.stdout if d.allowed else sys.stderr)
    return 0 if all(d.allowed for d in decisions) else 3


if __name__ == "__main__":
    sys.exit(main())
