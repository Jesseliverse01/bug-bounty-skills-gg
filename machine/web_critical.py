#!/usr/bin/env python3
"""Web critical lanes: RCE, SSRF, cache, smuggling, auth, prototype.

Imported skills already teach these classes in depth
(cbh-hunt-rce, cbh-hunt-ssrf, cbh-hunt-cache-poison,
cbh-hunt-http-smuggling, cbh-hunt-jwt-crypto, cbh-hunt-oauth,
cbh-hunt-saml, anthropic-picks prototype pollution). What was
missing is the machine seam: one deterministic pass that scans
source for dangerous sinks and missing guards, audits a spec of
observed behaviour, chains lanes into impact, and emits a verdict
with an honest denominator. Detection here is potential, never
proven; each lane names the proof that upgrades it.

Patterns adapted own-written, no code or text copied, from the
shape of public research and tools compared 2026-12-29:
  - swisskyrepo/PayloadsAllTheThings (MIT): class taxonomy and
    chain shapes (SSRF to metadata, upload to shell)
  - frohoff/ysoserial (MIT) and ambionics/phpggc (Apache-2.0):
    deserialization gadget thinking, sink-first
  - defparam/smuggler (MIT) and PortSwigger research
    (NOASSERTION, ideas only): CL.TE / TE.CL desync taxonomy
  - ticarpi/jwt_tool (GPL-3.0, ideas only) and vladko312/SSTImap
    (GPL-3.0, ideas only): JWT confusion and SSTI check order
  - KTH-LangSec/server-side-prototype-pollution (MIT): merge
    sink plus gadget reachability, not just __proto__ presence
GPL and NOASSERTION material is never folded into this AGPL-3.0 repo;
only the check shapes above, rewritten.

Honesty rules: a lane with no source and no spec is NOT RUN, a
clean verdict covers only checks that ran, and potential never
upgrades to proven without executed proof plus a negative
control. Nothing here sends a request to a target.

Usage:
  web_critical.py scan <path> [--lanes rce,ssrf]
  web_critical.py audit spec.json
  web_critical.py auto <path> [--spec spec.json]
  web_critical.py self-test
"""
import argparse
import json
import re
import sys
from pathlib import Path

LANES = ("rce", "ssrf", "cache", "smuggling", "auth",
         "prototype")

# (check_id, regex, severity_hint, what_it_means)
SOURCE_CHECKS = {
    "rce": [
        ("command-sink", r"\b(os\.system|subprocess\.(?:call|Popen|run)"
         r"|child_process\.exec|Runtime\.getRuntime\(\)\.exec"
         r"|shell_exec|passthru)\s*\(", "high",
         "shell command sink; user input reaching it is RCE"),
        ("eval-sink", r"\b(eval|exec)\s*\(", "high",
         "dynamic code evaluation sink"),
        ("unsafe-deserialize", r"\b(pickle\.loads|yaml\.load\s*\("
         r"(?![^)]*SafeLoader)|unserialize\s*\(|ObjectInputStream"
         r"|readObject\s*\()", "high",
         "unsafe deserialization of untrusted bytes"),
        ("ssti-sink", r"\b(render_template_string|Template\s*\("
         r"[^)]*request|jinja2\.Template)", "high",
         "user input compiled as a template"),
        ("xxe-parser", r"\b(etree\.parse|DocumentBuilderFactory"
         r"|simplexml_load|XMLReader)\b", "medium",
         "XML parser; external entities must be off"),
        ("upload-no-allowlist", r"\b(save|move_uploaded_file"
         r"|writeFile)\s*\([^)]*(filename|originalname)",
         "medium",
         "upload stored under a user-chosen name; extension "
         "allowlist and non-webroot storage decide impact"),
    ],
    "ssrf": [
        ("server-fetch-user-url", r"\b(requests\.(?:get|post)"
         r"|urlopen|urllib\.request|fetch|axios\.get|http\.get)"
         r"\s*\([^)]*(request|req\.|params|args|url)",
         "high",
         "server fetches a user-influenced URL"),
        ("metadata-endpoint", r"169\.254\.169\.254|metadata\.google"
         r"|100\.100\.100\.200", "medium",
         "cloud metadata address referenced in code or config"),
        ("redirect-follow", r"allow_redirects\s*=\s*True"
         r"|followRedirects\s*:\s*true|maxRedirects",
         "medium",
         "redirects followed; allowlist checks on the first URL "
         "do not bind the final destination"),
        ("dns-rebind-risk", r"\b(gethostbyname|dns\.lookup|resolve)"
         r"\b[^)]*\)[^)]*(requests\.|fetch|urlopen)",
         "medium",
         "resolve-then-fetch split invites DNS rebinding "
         "between check and connect"),
    ],
    "cache": [
        ("public-cache-auth", r"Cache-Control[^\"\']*public",
         "medium",
         "public caching declared; authenticated or personalised "
         "responses behind it poison or leak"),
        ("unkeyed-host-reflect", r"X-Forwarded-Host|HTTP_X_FORWARDED_HOST",
         "medium",
         "forwarded host consumed; if reflected and unkeyed, "
         "cache poisoning follows"),
        ("vary-missing-hint", r"\b(setHeader|headers\[)[^)]*"
         r"Cache-Control(?![^)]*Vary)", "low",
         "cache headers set without an obvious Vary; unkeyed "
         "inputs decide whether that matters"),
        ("cache-key-query-ignore", r"cache[_-]?key[^=\n]*=\s*"
         r"[^;\n]*(path|pathname)(?![^;\n]*query)", "medium",
         "cache key built from path only; query-driven content "
         "collides across users"),
    ],
    "smuggling": [
        ("cl-te-both", r"Content-Length[^\n]*\n[^\n]*"
         r"Transfer-Encoding|Transfer-Encoding[^\n]*\n[^\n]*"
         r"Content-Length", "high",
         "both length signals present in one message shape; "
         "front/back disagreement is desync"),
        ("te-obfuscation", r"Transfer-Encoding\s*:\s*[^c\n]*"
         r"(chunked\s*;|xchunked|chunked\s+\w)", "medium",
         "obfuscated Transfer-Encoding value; one parser may "
         "ignore what the other honours"),
        ("duplicate-cl", r"(Content-Length[^\n]*\n[^\n]*){2}",
         "medium",
         "duplicate Content-Length; parsers pick differently"),
        ("h2-downgrade", r"http2[^;\n]*(downgrade|translate)"
         r"|h2c|pseudo-header", "low",
         "HTTP/2 to HTTP/1.1 translation surface; header "
         "injection through pseudo-headers lives here"),
    ],
    "auth": [
        ("jwt-verify-off", r"verify\s*=\s*False|verify_signature"
         r"[\"']?\s*[:=]\s*False|decode\([^)]*options[^)]*"
         r"verify", "critical",
         "JWT signature verification disabled"),
        ("jwt-alg-none", r"alg[\"']?\s*[:=]\s*[\"']none[\"']"
         r"|algorithms\s*=\s*\[[^\]]*[\"']none", "critical",
         "none algorithm accepted"),
        ("jwt-key-confusion", r"algorithms\s*=\s*\[[^\]]*"
         r"(HS256[^\]]*RS256|RS256[^\]]*HS256)", "high",
         "HS and RS both accepted; public key as HMAC secret "
         "is the classic confusion"),
        ("oauth-redirect-wildcard", r"redirect_uri[^;\n]*"
         r"(\*|startswith|includes|indexOf)", "high",
         "redirect URI matched loosely; code/token theft "
         "follows"),
        ("oauth-no-state", r"authorization_code(?![^;\n]*state)",
         "medium",
         "authorization code flow with no state in sight; "
         "login CSRF check needed"),
        ("saml-signature-off", r"wantAssertionsSigned\s*[:=]\s*"
         r"false|signature[^;\n]*(skip|ignore|optional)",
         "critical",
         "SAML assertion signature not required"),
        ("reset-host-poison", r"password[_-]?reset[^;\n]*"
         r"(Host|X-Forwarded-Host|request\.host)", "high",
         "reset link built from a request-controlled host"),
    ],
    "prototype": [
        ("deep-merge-sink", r"\b(merge|extend|assign|defaultsDeep"
         r"|mergeWith)\s*\(", "medium",
         "deep merge of objects; __proto__ keys decide impact"),
        ("proto-key-unfiltered", r"JSON\.parse\s*\([^)]*"
         r"(req|request|body)", "medium",
         "request JSON parsed toward a merge; prototype keys "
         "must be stripped before merging"),
        ("constructor-prototype-path", r"constructor\s*\[\s*"
         r"[\"']prototype[\"']\s*\]|__proto__", "medium",
         "prototype path referenced; check whether user keys "
         "can reach it"),
    ],
}

# Spec audit: observed behaviour booleans. True means the bad
# shape was observed. Missing key means NOT RUN, never clean.
SPEC_CHECKS = {
    "rce": [
        ("marker-command-executed", "critical",
         "inert marker command ran on the server"),
        ("upload-webroot-executable", "critical",
         "uploaded file executes from a web-reachable path"),
        ("deser-gadget-reached", "high",
         "deserialization reached a gadget chain"),
    ],
    "ssrf": [
        ("metadata-reachable", "critical",
         "server fetched cloud metadata"),
        ("internal-service-reachable", "high",
         "server fetched an internal-only service"),
        ("redirect-to-internal", "high",
         "allowlisted URL redirected to an internal target"),
    ],
    "cache": [
        ("poisoned-response-served", "high",
         "attacker content served to a second client from cache"),
        ("deception-private-cached", "high",
         "private response cached under a public-looking URL"),
    ],
    "smuggling": [
        ("desync-confirmed", "critical",
         "front/back length disagreement confirmed with a "
         "second-request effect"),
        ("cl-te-disagreement", "high",
         "CL.TE or TE.CL handling differs across the chain"),
    ],
    "auth": [
        ("jwt-none-accepted", "critical",
         "unsigned token accepted"),
        ("jwt-confusion-accepted", "critical",
         "token signed with the public key as HMAC accepted"),
        ("oauth-code-to-attacker", "critical",
         "authorization code delivered to an attacker URI"),
        ("saml-wrapping-accepted", "critical",
         "wrapped or unsigned assertion accepted as another "
         "user"),
        ("reset-link-attacker-host", "high",
         "reset email carried an attacker host"),
    ],
    "prototype": [
        ("proto-polluted", "high",
         "Object.prototype gained an attacker property"),
        ("gadget-reached", "critical",
         "polluted property reached a gadget with impact"),
    ],
}

PROOF_REQUIREMENTS = {
    "rce": "inert marker output (id/whoami class) or a file "
           "created in a lab path, plus the same input rejected "
           "by a patched or allowlisted control",
    "ssrf": "out-of-band callback or metadata-shaped response "
            "from the server side, plus an allowlisted control "
            "that refuses the same destination",
    "cache": "second clean client receiving the poisoned "
             "response, cache headers captured, then purge or "
             "expiry shown",
    "smuggling": "second-request effect on a victim-shaped "
                 "request in a lab or program-approved window; "
                 "never desync a shared production queue "
                 "without explicit program permission",
    "auth": "session as the victim or admin with two own "
            "accounts, token/assertion captured redacted, "
            "control token rejected",
    "prototype": "polluted property observed on a fresh object, "
                 "then the gadget effect; presence of __proto__ "
                 "alone is not proof",
}

CHAINS = [
    ({"ssrf", "auth"}, "SSRF to metadata to cloud credentials "
     "to account takeover"),
    ({"prototype", "rce"}, "prototype pollution gadget to RCE"),
    ({"smuggling", "cache"}, "desync to cache poisoning to "
     "mass stored XSS or auth bypass"),
    ({"cache", "auth"}, "cache deception of an authenticated "
     "response to session or data theft"),
    ({"rce", "auth"}, "auth bypass to admin surface to RCE "
     "sink"),
    ({"ssrf", "rce"}, "SSRF to internal admin or metadata to "
     "code execution"),
]

TEXT_SUFFIXES = {".py", ".js", ".ts", ".php", ".java", ".rb",
                 ".go", ".json", ".yml", ".yaml", ".conf",
                 ".txt", ".md", ".xml", ".jsp", ".aspx"}


def _iter_files(path):
    p = Path(path)
    if p.is_file():
        yield p
        return
    for f in sorted(p.rglob("*")):
        if f.is_file() and f.suffix.lower() in TEXT_SUFFIXES \
                and ".git" not in f.parts:
            yield f


def scan_source(path, lanes=None):
    """Pattern-scan source for dangerous sinks and missing
    guards. Findings are potential, with file and line."""
    lanes = tuple(lanes or LANES)
    findings = []
    files = 0
    for f in _iter_files(path):
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        files += 1
        for lane in lanes:
            for check_id, pattern, sev, meaning in \
                    SOURCE_CHECKS[lane]:
                for m in re.finditer(pattern, text, re.I | re.S):
                    line = text.count("\n", 0, m.start()) + 1
                    findings.append({
                        "lane": lane, "check": check_id,
                        "severity_hint": sev, "meaning": meaning,
                        "file": str(f), "line": line,
                        "level": "potential"})
    return {"files_scanned": files, "lanes": list(lanes),
            "findings": findings}


def audit_spec(spec):
    """Audit observed-behaviour booleans per lane. Missing keys
    are NOT RUN in the denominator."""
    spec = spec or {}
    lanes_out = {}
    run = not_run = 0
    for lane in LANES:
        observed = spec.get(lane) or {}
        checks = []
        for check_id, sev, meaning in SPEC_CHECKS[lane]:
            if check_id not in observed:
                checks.append({"check": check_id,
                               "status": "not_run",
                               "severity_hint": sev,
                               "meaning": meaning})
                not_run += 1
            else:
                bad = bool(observed[check_id])
                checks.append({"check": check_id,
                               "status": "fail" if bad else "pass",
                               "severity_hint": sev,
                               "meaning": meaning})
                run += 1
        lanes_out[lane] = checks
    return {"lanes": lanes_out, "checks_run": run,
            "checks_not_run": not_run}


def auto_pipeline(path=None, spec=None, lanes=None):
    """Full automation: detect, scan, spec-audit, chain, verdict,
    next plan. Gates: honesty denominator always present;
    potential never upgrades without proof."""
    lanes = tuple(lanes or LANES)
    stages = []
    scan = {"files_scanned": 0, "findings": []}
    if path:
        scan = scan_source(path, lanes)
        stages.append("scan")
    else:
        stages.append("scan:not_run")
    audit = audit_spec(spec)
    stages.append("spec-audit" if spec else "spec-audit:not_run")
    hit_lanes = {f["lane"] for f in scan["findings"]}
    for lane, checks in audit["lanes"].items():
        if any(c["status"] == "fail" for c in checks):
            hit_lanes.add(lane)
    chains = [text for needed, text in CHAINS
              if needed <= hit_lanes]
    stages.append("chain")
    failed = [c for checks in audit["lanes"].values()
              for c in checks if c["status"] == "fail"]
    if failed:
        verdict = "potential-high"
    elif scan["findings"]:
        verdict = "potential"
    elif audit["checks_run"]:
        verdict = "clean-on-run-checks"
    else:
        verdict = "incomplete"
    stages.append("verdict")
    next_plan = []
    for lane in sorted(hit_lanes):
        next_plan.append({"lane": lane,
                          "proof_required":
                              PROOF_REQUIREMENTS[lane]})
    for lane in lanes:
        if lane not in hit_lanes:
            next_plan.append({"lane": lane,
                              "proof_required":
                                  "no signal yet; widen surface "
                                  "or supply a spec"})
    stages.append("next-plan")
    return {
        "stages": stages,
        "files_scanned": scan["files_scanned"],
        "findings": scan["findings"],
        "spec_audit": audit,
        "hit_lanes": sorted(hit_lanes),
        "chains": chains,
        "verdict": verdict,
        "finding_level": "potential",
        "denominator": {
            "spec_checks_run": audit["checks_run"],
            "spec_checks_not_run": audit["checks_not_run"],
            "source_files_scanned": scan["files_scanned"]},
        "next_plan": next_plan,
        "gates": ["honesty-denominator", "potential-not-proven",
                  "no-target-requests"],
    }


def self_test():
    vuln = ("import os, pickle, requests\n"
            "os.system(request.args['c'])\n"
            "pickle.loads(data)\n"
            "requests.get(request.args['url'], "
            "allow_redirects=True)\n"
            "jwt.decode(t, options={'verify_signature': False})\n"
            "merge({}, JSON.parse(req.body))\n")
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "app.py"
        p.write_text(vuln)
        out = auto_pipeline(str(p),
                            spec={"auth": {"jwt-none-accepted":
                                           True}})
    assert out["verdict"] == "potential-high", out["verdict"]
    assert {"rce", "ssrf", "auth", "prototype"} <= \
        set(out["hit_lanes"]), out["hit_lanes"]
    assert out["denominator"]["spec_checks_not_run"] > 0
    clean = auto_pipeline(spec={lane: {c[0]: False for c in
                                       SPEC_CHECKS[lane]}
                                for lane in LANES})
    assert clean["verdict"] == "clean-on-run-checks"
    assert clean["denominator"]["spec_checks_not_run"] == 0
    empty = auto_pipeline()
    assert empty["verdict"] == "incomplete"
    return {"self_test": "pass", "lanes": list(LANES)}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="web_critical.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("path")
    s.add_argument("--lanes")
    a = sub.add_parser("audit")
    a.add_argument("spec")
    au = sub.add_parser("auto")
    au.add_argument("path", nargs="?")
    au.add_argument("--spec")
    au.add_argument("--lanes")
    sub.add_parser("self-test")
    args = ap.parse_args(argv)
    lanes = args.lanes.split(",") if getattr(args, "lanes",
                                             None) else None
    if lanes and any(x not in LANES for x in lanes):
        print(json.dumps({"error": "unknown lane",
                          "lanes": list(LANES)}))
        return 2
    if args.cmd == "scan":
        out = scan_source(args.path, lanes)
    elif args.cmd == "audit":
        out = audit_spec(json.loads(Path(args.spec).read_text()))
    elif args.cmd == "auto":
        spec = json.loads(Path(args.spec).read_text()) \
            if args.spec else None
        out = auto_pipeline(args.path, spec=spec, lanes=lanes)
    else:
        out = self_test()
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
