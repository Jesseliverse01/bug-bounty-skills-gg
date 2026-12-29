#!/usr/bin/env python3
"""Bug home map plus pre-hunt duplicate gate.

Every bug class lives somewhere. Hunting SQL injection in a static
marketing page is buying roof tiles at a pharmacy. This module is
the map: 35 classic and 35 modern classes, each with its home area,
the surface signals that say the home exists, and the lane that
hunts it.

The map runs BEFORE the hunter works, not in validation. The
pre-hunt gate checks planned areas against known-issue and duplicate
records first: an area whose bug is already found is skipped with a
written reason before any effort is spent, and the post-finding
dupe check stays as the second anti-duplicate pass. Two passes,
before and after, because finding a bug and then learning it is a
duplicate is wasted work.

Stdlib only, no network. Known records are supplied by the caller
(platform dedup corpus, hacktivity export, prior episodes); an empty
corpus is NOT RUN, never "no duplicates".
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

# (id, title, home area, signals, lane skill)
CLASSIC = [
    ("sql-injection", "SQL injection", "database-backed search, filter, report and login queries",
     ("search", "filter", "query", "report", "login", "sort"), "rce-hunting"),
    ("xss-reflected", "Reflected XSS", "search boxes, error pages and reflected parameters",
     ("search", "error", "reflected", "parameter", "q="), "cbh-hunt-xss"),
    ("xss-stored", "Stored XSS", "comments, profiles, tickets and rich-text fields",
     ("comment", "profile", "ticket", "bio", "rich text"), "cbh-hunt-xss"),
    ("csrf", "CSRF", "state-changing forms without token or SameSite",
     ("form", "settings", "transfer", "cookie"), "auth-bypass-hunting"),
    ("idor", "IDOR / broken object authorization", "object ids in URLs and API paths",
     ("id", "invoice", "order", "document", "account"), "idor-critical-chain"),
    ("auth-bypass", "Authentication bypass", "login, SSO callback and passwordless flows",
     ("login", "sso", "callback", "magic link"), "auth-bypass-hunting"),
    ("session-fixation", "Session fixation / weak session", "session issuance, rotation and logout",
     ("session", "cookie", "logout"), "auth-session-manager"),
    ("path-traversal", "Path traversal", "file download, export and template parameters",
     ("download", "export", "file", "path"), "rce-hunting"),
    ("file-upload", "Unrestricted file upload", "avatar, attachment and import uploads",
     ("upload", "avatar", "attachment", "import"), "rce-hunting"),
    ("command-injection", "OS command injection", "ping, convert, archive and shell-backed features",
     ("ping", "convert", "archive", "shell", "exec"), "rce-hunting"),
    ("ssti", "Server-side template injection", "email templates, PDF render and preview features",
     ("template", "pdf", "preview", "render"), "rce-hunting"),
    ("xxe", "XML external entity", "XML, SVG, DOCX and SAML parsers",
     ("xml", "svg", "docx", "saml", "parser"), "rce-hunting"),
    ("ssrf", "SSRF", "URL fetch, webhook, import-from-URL and preview features",
     ("webhook", "fetch", "url", "preview", "import"), "ssrf-metadata-hunting"),
    ("open-redirect", "Open redirect", "redirect, return-url and SSO next parameters",
     ("redirect", "return", "next", "callback"), "auth-bypass-hunting"),
    ("clickjacking", "Clickjacking", "framed sensitive actions without frame controls",
     ("iframe", "frame", "embed"), "wstg-mapping"),
    ("cors-misconfig", "CORS misconfiguration", "credentialed APIs reflecting arbitrary origins",
     ("cors", "origin", "api", "credentials"), "auth-bypass-hunting"),
    ("directory-listing", "Directory listing / exposed files", "static trees, backups and .git exposure",
     ("backup", ".git", "static", "listing"), "secret-scanning"),
    ("info-disclosure", "Sensitive information disclosure", "error pages, debug endpoints and verbose APIs",
     ("debug", "error", "stack", "actuator"), "security-logging-audit"),
    ("weak-password-reset", "Weak password reset", "reset tokens, OTP and account recovery",
     ("reset", "otp", "recovery", "forgot"), "auth-bypass-hunting"),
    ("brute-force", "Missing rate limit / brute force", "login, OTP, coupon and enumeration endpoints",
     ("login", "otp", "coupon", "rate"), "auth-bypass-hunting"),
    ("privilege-escalation", "Privilege escalation", "role change, admin invite and permission APIs",
     ("role", "admin", "permission", "invite"), "idor-critical-chain"),
    ("race-condition", "Race condition", "balance, coupon, vote and one-time actions",
     ("balance", "coupon", "vote", "redeem"), "wooyun-business-logic"),
    ("business-logic", "Business logic flaw", "checkout, refund, referral and workflow state machines",
     ("checkout", "refund", "referral", "workflow"), "wooyun-business-logic"),
    ("price-manipulation", "Price / amount manipulation", "cart totals, currency and quantity fields",
     ("cart", "price", "amount", "quantity", "currency"), "wooyun-business-logic"),
    ("coupon-abuse", "Coupon / promo abuse", "promo codes, trials and referral rewards",
     ("coupon", "promo", "trial", "referral"), "wooyun-business-logic"),
    ("lfi", "Local file inclusion", "include, page and language parameters",
     ("include", "page", "lang", "template"), "rce-hunting"),
    ("rfi", "Remote file inclusion", "remote include and plugin loaders",
     ("include", "plugin", "remote", "loader"), "rce-hunting"),
    ("deserialization", "Insecure deserialization", "serialized cookies, cache and queue payloads",
     ("serialize", "cookie", "cache", "queue", "pickle"), "rce-hunting"),
    ("buffer-overflow", "Buffer overflow", "native parsers, codecs and protocol handlers",
     ("parser", "codec", "native", "protocol"), "browser-fuzzing-hunting"),
    ("format-string", "Format string", "native logging and printf-style sinks",
     ("printf", "logging", "native"), "browser-fuzzing-hunting"),
    ("integer-overflow", "Integer overflow / underflow", "amount, length and allocation arithmetic",
     ("amount", "length", "allocation", "arithmetic"), "sc-audit-orchestrator"),
    ("dos", "Denial of service", "expensive search, regex, decompression and export jobs",
     ("search", "regex", "zip", "export", "job"), "wstg-mapping"),
    ("tls-misconfig", "TLS misconfiguration", "expired, weak or misissued certificates and HSTS gaps",
     ("tls", "certificate", "https", "hsts"), "wstg-mapping"),
    ("default-credentials", "Default credentials", "admin panels, appliances and seeded accounts",
     ("admin", "appliance", "default", "panel"), "nas-appliance-hunting"),
    ("exposed-admin", "Exposed admin / management plane", "admin, actuator, metrics and console routes",
     ("admin", "actuator", "metrics", "console"), "nas-appliance-hunting"),
]

MODERN = [
    ("jwt-confusion", "JWT algorithm / key confusion", "JWT verification, kid and jku handling",
     ("jwt", "kid", "jku", "token"), "auth-bypass-hunting"),
    ("oauth-flow", "OAuth flow flaw", "redirect_uri, state, PKCE and account linking",
     ("oauth", "redirect_uri", "pkce", "linking"), "auth-bypass-hunting"),
    ("saml-signature", "SAML signature wrapping", "SAML assertion parsing and signature checks",
     ("saml", "assertion", "signature"), "auth-bypass-hunting"),
    ("graphql-authz", "GraphQL authorization gap", "GraphQL fields, batching and introspection",
     ("graphql", "introspection", "batch"), "graphql-deep-audit"),
    ("mass-assignment", "Mass assignment", "JSON profile, role and balance update bodies",
     ("json", "profile", "role", "update"), "idor-critical-chain"),
    ("bola", "BOLA (API object level)", "API object ids across tenants",
     ("api", "tenant", "object", "id"), "idor-critical-chain"),
    ("bfla", "BFLA (API function level)", "admin API functions reachable by low roles",
     ("api", "admin", "function", "role"), "idor-critical-chain"),
    ("prototype-pollution", "Prototype pollution", "JS merge, clone and query parsers",
     ("merge", "clone", "__proto__", "javascript"), "prototype-pollution-hunting"),
    ("request-smuggling", "HTTP request smuggling", "CDN to origin header parsing seams",
     ("cdn", "origin", "content-length", "transfer-encoding"), "request-smuggling-hunting"),
    ("cache-poisoning", "Web cache poisoning", "unkeyed headers, host and language inputs",
     ("cache", "cdn", "host header", "language"), "cache-poisoning-hunting"),
    ("host-header", "Host header attack", "password reset links and absolute URL generation",
     ("host", "reset", "absolute url"), "auth-bypass-hunting"),
    ("websocket-authz", "WebSocket authorization gap", "WS channels, rooms and subscription auth",
     ("websocket", "channel", "room", "subscription"), "auth-bypass-hunting"),
    ("grpc-authz", "gRPC authorization gap", "gRPC services, reflection and metadata auth",
     ("grpc", "protobuf", "reflection"), "reverse-api-hunting"),
    ("cloud-metadata-ssrf", "Cloud metadata SSRF", "URL fetchers on cloud instances",
     ("metadata", "169.254", "cloud", "fetch"), "ssrf-metadata-hunting"),
    ("public-bucket", "Public storage bucket", "S3/GCS buckets, presigned URLs and ACLs",
     ("bucket", "s3", "presigned", "storage"), "deployment-config-audit"),
    ("iam-privesc", "Cloud IAM privilege escalation", "IAM policies, assume-role and key creation",
     ("iam", "assume", "policy", "cloud"), "deployment-config-audit"),
    ("k8s-rbac", "Kubernetes RBAC / escape surface", "service accounts, RBAC and pod specs",
     ("kubernetes", "rbac", "pod", "serviceaccount"), "deployment-config-audit"),
    ("container-escape", "Container escape surface", "privileged pods, docker socket and host mounts",
     ("docker", "privileged", "mount", "container"), "deployment-config-audit"),
    ("cicd-poisoning", "CI/CD pipeline poisoning", "workflow triggers, artifacts and secret scope",
     ("workflow", "artifact", "ci", "actions"), "deployment-config-audit"),
    ("dependency-confusion", "Dependency confusion", "private package names on public registries",
     ("package", "registry", "dependency", "npm", "pip"), "secret-scanning"),
    ("prompt-injection", "Prompt injection", "LLM features reading user or tool content",
     ("llm", "prompt", "agent", "chat"), "ai-agent-security-testing"),
    ("agent-tool-abuse", "Agent tool abuse", "agent tools, MCP servers and approval gates",
     ("agent", "mcp", "tool", "approval"), "ai-agent-security-testing"),
    ("reentrancy", "Reentrancy", "withdraw, claim and callback-heavy contracts",
     ("withdraw", "claim", "callback", "vault"), "sc-audit-orchestrator"),
    ("oracle-manipulation", "Oracle / price manipulation", "spot price, TWAP and liquidation pricing",
     ("oracle", "price", "twap", "liquidation"), "lending-accounting-desync"),
    ("flash-loan", "Flash-loan state manipulation", "governance, collateral and snapshot reads",
     ("flash", "governance", "collateral", "snapshot"), "lending-accounting-desync"),
    ("signature-replay", "Signature replay / malleability", "permit, meta-tx and cross-chain signatures",
     ("permit", "signature", "nonce", "meta"), "sc-audit-orchestrator"),
    ("bridge-replay", "Bridge message replay", "cross-chain messaging, relayers and proofs",
     ("bridge", "relayer", "cross-chain", "message"), "offchain-keeper-relayer"),
    ("account-abstraction", "Account abstraction flaw", "ERC-4337 bundlers, paymasters and session keys",
     ("4337", "bundler", "paymaster", "session key"), "account-abstraction-intents"),
    ("zk-underconstrained", "ZK under-constrained circuit", "circuits, public inputs and verifier binding",
     ("circuit", "zk", "verifier", "proof"), "zk-circuit-audit"),
    ("quantum-downgrade", "Post-quantum downgrade", "hybrid handshakes and signature vaults",
     ("ml-dsa", "falcon", "hybrid", "quantum"), "quantum-security-hunting"),
    ("mobile-deeplink", "Mobile deeplink / IPC flaw", "deeplinks, exported components and WebViews",
     ("deeplink", "android", "webview", "intent"), "mobile-deep-audit"),
    ("electron-ipc", "Electron IPC / context isolation", "preload bridges and renderer IPC",
     ("electron", "preload", "ipc", "renderer"), "electron-desktop-audit"),
    ("firmware-update", "Firmware update flaw", "OTA update, signing and rollback on appliances",
     ("firmware", "ota", "update", "appliance"), "nas-appliance-hunting"),
    ("cloud-relay", "Cloud relay / device binding flaw", "device binding, relay and companion cloud APIs",
     ("device", "relay", "binding", "companion"), "cloud-companion-service-audit"),
    ("ad-relay-surface", "AD relay / signing surface", "SMB/LDAP signing, channel binding, Kerberos preauth",
     ("smb", "ldap", "kerberos", "ntlm"), "ad-windows-protocol-audit"),
]

CATALOG = (
    [{"id": i, "era": "classic", "title": t, "home": h,
      "signals": list(s), "lane": lane} for i, t, h, s, lane in CLASSIC]
    + [{"id": i, "era": "modern", "title": t, "home": h,
        "signals": list(s), "lane": lane} for i, t, h, s, lane in MODERN]
)


def catalog(era=None):
    rows = [dict(r) for r in CATALOG if not era or r["era"] == era]
    return {"classic": sum(1 for r in CATALOG if r["era"] == "classic"),
            "modern": sum(1 for r in CATALOG if r["era"] == "modern"),
            "total": len(CATALOG), "bugs": rows}


def _text(value):
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return " ".join(_text(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return " ".join(_text(v) for v in value)
    return str(value or "")


def _norm(text):
    return re.sub(r"[^a-z0-9]+", " ", str(text).lower()).strip()


def map_surface(surface, limit=20):
    """Rank bug homes against observed surface signals.

    A home with no signal is not absent, it is unobserved; the
    denominator says how many of the 70 homes had any signal.
    """
    text = " " + _norm(_text(surface)) + " "
    ranked = []
    for bug in CATALOG:
        hits = [s for s in bug["signals"]
                if _norm(s) and _norm(s) in text]
        if hits:
            ranked.append({**bug, "signal_hits": hits,
                           "score": len(hits)})
    ranked.sort(key=lambda b: (-b["score"], b["era"], b["id"]))
    return {"mapped": ranked[:limit],
            "homes_with_signal": len(ranked),
            "denominator": len(CATALOG),
            "not_observed": len(CATALOG) - len(ranked),
            "note": "no signal means unobserved home, not clean"}


def _resolve(planned):
    """Resolve a planned area string to catalog bugs it names."""
    norm = _norm(planned)
    out = []
    for bug in CATALOG:
        names = {_norm(bug["id"]), _norm(bug["title"]),
                 _norm(bug["home"]), _norm(bug["lane"])}
        if norm in names or any(n and (n in norm or norm in n)
                                for n in names):
            out.append(bug)
    return out


def _known_match(bugs, planned, records):
    """Best known-record match for one planned area, or None."""
    needles = set()
    for bug in bugs:
        needles.add(_norm(bug["id"]))
        needles.add(_norm(bug["title"]))
        needles.update(_norm(s) for s in bug["signals"])
    needles.add(_norm(planned))
    best = None
    for record in records:
        text = _norm(_text(record))
        hits = [n for n in needles if n and len(n) > 2 and n in text]
        # A class name or title hit is a known bug in this home.
        strong = [n for n in hits
                  if any(n in (_norm(b["id"]), _norm(b["title"]))
                         for b in bugs)]
        score = len(hits) + 3 * len(strong)
        if hits and (best is None or score > best["score"]):
            best = {"score": score, "hits": sorted(hits),
                    "strong": bool(strong),
                    "record": _text(record)[:240]}
    return best


def pre_hunt_check(planned_areas, known_records=None, surface=""):
    """Anti-duplicate pass one: before the hunter works.

    Each planned area is checked against known records. An area
    whose bug class is already known is skipped with the record as
    the reason. Empty corpus is incomplete, never clean.
    """
    planned = [str(a).strip() for a in (planned_areas or [])
               if str(a).strip()]
    records = list(known_records or [])
    if surface and not planned:
        planned = [b["id"] for b in map_surface(surface)["mapped"]]
    areas = []
    for area in planned:
        bugs = _resolve(area)
        match = _known_match(bugs, area, records) if records else None
        if not records:
            verdict = "not-run"
            reason = "no known-issue corpus supplied"
        elif match and match["strong"]:
            verdict = "skip-known"
            reason = ("bug already known in this home: "
                      + match["record"])
        elif match:
            verdict = "hunt-differentiate"
            reason = ("related known records exist; hunt only a "
                      "differentiated root cause")
        else:
            verdict = "hunt"
            reason = "no known record in this home"
        areas.append({"area": area,
                      "bugs": [b["id"] for b in bugs],
                      "homes": sorted({b["home"] for b in bugs}),
                      "lanes": sorted({b["lane"] for b in bugs}),
                      "verdict": verdict, "reason": reason,
                      "match": match})
    hunt_areas = [a["area"] for a in areas
                  if a["verdict"].startswith("hunt")]
    skipped = [a["area"] for a in areas if a["verdict"] == "skip-known"]
    if not planned:
        verdict = "incomplete"
    elif not records:
        verdict = "incomplete"
    elif planned and not hunt_areas:
        verdict = "skip-all"
    else:
        verdict = "hunt"
    return {"verdict": verdict, "areas": areas,
            "hunt_areas": hunt_areas, "skipped_areas": skipped,
            "corpus_size": len(records),
            "denominator": {"planned": len(planned),
                            "checked": len(areas) if records else 0,
                            "not_run": 0 if records else len(planned)},
            "gate": ("blocked" if verdict in ("skip-all", "incomplete")
                     else "open"),
            "note": ("pre-hunt pass; post-finding dupe check is "
                     "still mandatory (anti-duplicate twice)")}


def auto_pipeline(bundle=None):
    bundle = bundle or {}
    mapped = map_surface(bundle.get("surface", ""))
    planned = bundle.get("planned_areas") or [
        b["id"] for b in mapped["mapped"]]
    check = pre_hunt_check(planned, bundle.get("known_records"),
                           bundle.get("surface", ""))
    stages = {"map": "run",
              "pre_hunt_dupe": ("run" if check["corpus_size"]
                                else "not-run")}
    return {"verdict": check["verdict"], "map": mapped,
            "pre_hunt": check, "stages": stages,
            "denominator": {"stages_run": sum(
                1 for v in stages.values() if v == "run"),
                "stages_total": len(stages)}}


def _load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Bug home map (35 classic + 35 modern) and "
                    "pre-hunt duplicate gate.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    cat = sub.add_parser("catalog")
    cat.add_argument("--era", choices=("classic", "modern"))
    mp = sub.add_parser("map")
    mp.add_argument("--surface", default="")
    mp.add_argument("--surface-file", default="")
    pre = sub.add_parser("precheck")
    pre.add_argument("--areas", default="",
                     help="comma list of bug ids or areas")
    pre.add_argument("--known", default="",
                     help="JSON file of known records")
    pre.add_argument("--surface", default="")
    auto = sub.add_parser("auto")
    auto.add_argument("--bundle", default="")
    sub.add_parser("self-test")
    args = parser.parse_args(argv)
    if args.cmd == "catalog":
        print(json.dumps(catalog(args.era), indent=2))
        return 0
    if args.cmd == "map":
        surface = (_load(args.surface_file) if args.surface_file
                   else args.surface)
        print(json.dumps(map_surface(surface), indent=2))
        return 0
    if args.cmd == "precheck":
        known = _load(args.known) if args.known else []
        if isinstance(known, dict):
            known = known.get("records") or []
        result = pre_hunt_check(
            [a.strip() for a in args.areas.split(",") if a.strip()],
            known, args.surface)
        print(json.dumps(result, indent=2))
        return 0 if result["gate"] == "open" else 1
    if args.cmd == "auto":
        bundle = _load(args.bundle) if args.bundle else {}
        print(json.dumps(auto_pipeline(bundle), indent=2))
        return 0
    counts = catalog()
    known = [{"title": "Stored XSS in comments, duplicate of #12"}]
    check = pre_hunt_check(["xss-stored", "sql-injection"], known)
    cases = [
        ("35 classic", counts["classic"] == 35),
        ("35 modern", counts["modern"] == 35),
        ("known home skipped before hunt",
         check["skipped_areas"] == ["xss-stored"]),
        ("unknown home still hunted",
         check["hunt_areas"] == ["sql-injection"]),
        ("empty corpus incomplete",
         pre_hunt_check(["idor"], [])["verdict"] == "incomplete"),
        ("map finds home by signal",
         map_surface("invoice order api")["mapped"][0]["id"]
         in ("idor", "bola")),
    ]
    failures = 0
    for label, ok in cases:
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")
        failures += 0 if ok else 1
    print(f"self-test: {len(cases) - failures}/{len(cases)} PASS")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
