#!/usr/bin/env python3
"""Defender shield: fingerprint, decoys, detection rules.

Three lanes own-written from public defender-catalog patterns
(ThreatDefence agentic-attack-detections, MIT, attribution in
LICENSES.md; no rules or IOC data copied):

1. check_traffic grades your own exchange against the artifact
   classes defenders catalog: framework markers in UA, headers,
   cookies, paths, and bodies, tool-default user agents, probe
   path bursts, missing attribution.
2. scan_decoys flags likely honeytokens and decoys in recon
   material so an agent records them instead of touching them.
   Secret values are never echoed back.
3. detection_rules renders Sigma and Suricata rules for a
   finding spec, ready to attach to a report.

auto_pipeline runs fingerprint -> decoy -> detection -> verdict
with an honesty denominator. It fires no requests.

Usage:
  defender_shield.py traffic exchange.json
  defender_shield.py decoys recon.txt
  defender_shield.py rules finding.json
  defender_shield.py auto bundle.json
  defender_shield.py self-test
"""
import argparse
import json
import re
import sys

FRAMEWORK_MARKERS = [
    "artex", "antifox", "pentagi", "hexstrike", "decepticon",
    "cairn", "strix", "shannon", "openhack", "blitzstrike",
    "blitz-strike", "pentest-ai", "pentestai", "hermes-agent",
    "scopeweaver", "artifex", "bugtraceai", "airecon",
    "agentic-bug-hunter", "0security", "lolaofs",
]
TOOL_UAS = [
    "nuclei", "sqlmap", "ffuf", "dalfox", "katana", "httpx",
    "python-requests", "python-urllib", "go-http-client",
    "curl/", "wget/", "masscan", "nmap", "zgrab", "nikto",
    "wpscan", "gobuster", "feroxbuster", "dirsearch", "burp",
]
PROBE_PATHS = [
    "/.env", "/.git/", "/wp-admin", "/phpmyadmin", "/actuator",
    "/.aws/", "/config.php", "/admin", "/.svn/", "/backup",
]
ATTRIBUTION = ["x-researcher", "x-bug-bounty", "x-bugbounty",
               "x-security-researcher", "x-hackerone-research"]

DECOY_SIGNALS = [
    ("canary-token", r"canarytokens?|canary\.token|dns\.canary",
     "canary token marker; touching it alerts the owner"),
    ("honey-credential-label",
     r"honey[-_ ]?(user|pot|token|key|credential|account|admin)",
     "explicit honey label in recon material"),
    ("decoy-label", r"\bdecoy\b|\btrap\b.{0,20}(key|user|secret)",
     "decoy or trap label near a credential"),
    ("aws-key-shape", r"\b(AKIA|ASIA)[A-Z0-9]{16}\b",
     "AWS access key shape in exposed material; honey keys "
     "are planted exactly like this, do not use it"),
    ("exposed-env-secret",
     r"(?im)^\s*(AWS_SECRET|API_KEY|PRIVATE_KEY|PASSWORD|"
     r"SECRET)\s*=\s*\S+",
     "secret assignment in exposed env-style material; "
     "record location only, never the value"),
    ("too-easy-admin", r"(?i)\b(admin|root|test|demo|backup)"
     r"[:/ ]+(admin|password|123456|letmein)\b",
     "default-credential pair left in the open reads as bait "
     "or a honey account"),
    ("keyvault-decoy", r"(?i)(decoy|honey|canary)[-\w]*"
     r"(vault|keyvault|secret|storage)",
     "cloud vault or storage named as a decoy"),
]
_SECRET_RE = re.compile(
    r"(AKIA|ASIA)[A-Z0-9]{16}|(?<==)\S{8,}|"
    r"[A-Za-z0-9+/=_-]{32,}|[A-Z0-9]{10,}")


def _redact(text):
    return _SECRET_RE.sub("[redacted]", str(text))[:160]


def check_traffic(exchange):
    """Grade one own-traffic exchange dict against artifacts."""
    ex = exchange or {}
    headers = {str(k).lower(): str(v) for k, v in
               (ex.get("headers") or {}).items()}
    paths = [str(p) for p in ex.get("paths") or
             ([ex["path"]] if ex.get("path") else [])]
    body = str(ex.get("body") or "")
    findings = []
    ua = headers.get("user-agent", "").lower()
    blob = " ".join([ua, body.lower()] +
                    [v.lower() for v in headers.values()])
    for marker in FRAMEWORK_MARKERS:
        if marker in blob:
            findings.append({"level": "fail",
                             "code": "framework-marker",
                             "detail": f"traffic carries defender-"
                                       f"cataloged marker "
                                       f"{marker!r}"})
    for tool in TOOL_UAS:
        if tool in ua:
            findings.append({"level": "warn",
                             "code": "tool-default-ua",
                             "detail": f"default tool UA {tool!r} "
                                       f"reads as unattended "
                                       f"scanning"})
    cookie = headers.get("cookie", "").lower()
    for marker in FRAMEWORK_MARKERS:
        if marker in cookie:
            findings.append({"level": "fail",
                             "code": "marker-cookie",
                             "detail": f"cookie carries marker "
                                       f"{marker!r}"})
    probes = [p for p in paths
              if any(p.lower().startswith(x) for x in PROBE_PATHS)]
    if len(probes) >= 3:
        findings.append({"level": "warn", "code": "probe-burst",
                         "detail": f"{len(probes)} classic probe "
                                   f"paths in one exchange reads "
                                   f"as wordlist scanning"})
    if any(name in headers for name in ATTRIBUTION):
        findings.append({"level": "ok",
                         "code": "attribution-present",
                         "detail": "researcher attribution header "
                                   "present"})
    else:
        findings.append({"level": "warn",
                         "code": "no-attribution",
                         "detail": "no attribution header; add "
                                   "X-Researcher where the "
                                   "program allows it"})
    if not ua:
        findings.append({"level": "warn", "code": "no-user-agent",
                         "detail": "missing User-Agent reads as "
                                   "a broken bot"})
    levels = {f["level"] for f in findings}
    verdict = "fail" if "fail" in levels else (
        "warn" if "warn" in levels else "ok")
    return {"ok": verdict != "fail", "verdict": verdict,
            "findings": findings,
            "checks_run": 6, "checks_not_run": 0}


def scan_decoys(text):
    """Flag likely honeytokens/decoys; never echo secret values."""
    hits = []
    for code, pattern, detail in DECOY_SIGNALS:
        for match in re.finditer(pattern, str(text or "")):
            start = max(0, match.start() - 40)
            hits.append({"code": code, "detail": detail,
                         "context": _redact(
                             str(text)[start:match.end() + 40]),
                         "action": "record-only-do-not-touch"})
    return {"decoy_suspects": hits, "count": len(hits),
            "verdict": "decoy-suspected" if hits else "none-seen",
            "checks_run": len(DECOY_SIGNALS), "checks_not_run": 0,
            "note": "none-seen is not proof no decoy exists; "
                    "unlabeled honeytokens look real by design"}


def _yaml_escape(value):
    return str(value).replace("\\", "\\\\").replace(
        '"', '\\"').replace("\n", " ")[:200]


def _suricata_escape(value):
    return str(value).replace("\\", "\\\\").replace(
        '"', '\\"').replace(";", "\\;").replace("\n", " ")[:200]


def detection_rules(finding):
    """Render Sigma + Suricata rules from a finding spec."""
    f = finding or {}
    title = _yaml_escape(f.get("title") or "vulnexgg finding")
    path = str(f.get("path") or "")
    method = str(f.get("method") or "GET").upper()
    keywords = [str(k) for k in f.get("keywords") or []][:8]
    status = f.get("status")
    sigma_lines = [
        f'title: "{title}"',
        "status: experimental",
        "logsource:",
        "  category: webserver",
        "detection:",
        "  selection:",
        f'    cs-method: "{_yaml_escape(method)}"',
    ]
    if path:
        sigma_lines.append(
            f'    cs-uri-stem|contains: "{_yaml_escape(path)}"')
    if status:
        sigma_lines.append(f"    sc-status: {int(status)}")
    if keywords:
        sigma_lines.append("  keywords:")
        for kw in keywords:
            sigma_lines.append(f'    - "{_yaml_escape(kw)}"')
        sigma_lines.append("  condition: selection and keywords")
    else:
        sigma_lines.append("  condition: selection")
    sigma_lines += ["level: high",
                    "falsepositives:",
                    "  - authorized security research traffic"]
    contents = [f'content:"{_suricata_escape(method)}"; '
                f'http_method;']
    if path:
        contents.append(
            f'content:"{_suricata_escape(path)}"; http_uri;')
    for kw in keywords:
        contents.append(
            f'content:"{_suricata_escape(kw)}"; http_client_body;')
    suricata = (
        f'alert http any any -> any any (msg:"{title}"; '
        + " ".join(contents)
        + " sid:9900001; rev:1;)")
    missing = [name for name, val in
               (("path", path), ("keywords", keywords))
               if not val]
    return {"sigma": "\n".join(sigma_lines) + "\n",
            "suricata": suricata,
            "checks_run": 2, "checks_not_run": len(missing),
            "not_run": missing,
            "note": "tune sid and thresholds per deployment; "
                    "rule is a starting point, not proof"}


def auto_pipeline(bundle=None):
    """fingerprint -> decoy -> detection -> verdict, gated."""
    bundle = bundle or {}
    stages = []
    traffic = decoys = rules = None
    if bundle.get("exchange"):
        traffic = check_traffic(bundle["exchange"])
        stages.append("fingerprint:run")
    else:
        stages.append("fingerprint:not_run")
    if bundle.get("recon_text"):
        decoys = scan_decoys(bundle["recon_text"])
        stages.append("decoy:run")
    else:
        stages.append("decoy:not_run")
    if bundle.get("finding"):
        rules = detection_rules(bundle["finding"])
        stages.append("detection:run")
    else:
        stages.append("detection:not_run")
    run = sum(1 for s in stages if s.endswith(":run"))
    if run == 0:
        verdict = "incomplete"
    elif traffic and traffic["verdict"] == "fail":
        verdict = "fix-traffic-before-hunt"
    elif decoys and decoys["count"]:
        verdict = "decoy-suspected-record-only"
    elif run < 3:
        verdict = "partial"
    else:
        verdict = "shield-ready"
    stages.append("verdict:run")
    return {"verdict": verdict, "stages": stages,
            "traffic": traffic, "decoys": decoys, "rules": rules,
            "denominator": {"stages_run": run, "stages_total": 3,
                            "stages_not_run": 3 - run}}


def self_test():
    bad = check_traffic({"headers": {"User-Agent": "HexStrike/1"},
                         "paths": ["/.env", "/.git/x", "/admin"]})
    assert bad["verdict"] == "fail"
    good = check_traffic({"headers": {
        "User-Agent": "vulnexgg-probe/1",
        "X-Researcher": "handle"}, "path": "/api/me"})
    assert good["verdict"] == "ok"
    decoy = scan_decoys("found AKIAIOSFODNN7EXAMPLE in /.env")
    assert decoy["count"] >= 1
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(decoy)
    rules = detection_rules({"title": "IDOR", "path": "/api/users",
                             "keywords": ["user_id"]})
    assert "cs-uri-stem" in rules["sigma"]
    assert "http_uri" in rules["suricata"]
    assert auto_pipeline()["verdict"] == "incomplete"
    return {"ok": True}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("traffic", "decoys", "rules", "auto"):
        p = sub.add_parser(name)
        p.add_argument("file")
    sub.add_parser("self-test")
    args = parser.parse_args(argv)
    if args.cmd == "self-test":
        print(json.dumps(self_test()))
        return 0
    text = open(args.file).read()
    if args.cmd == "decoys":
        result = scan_decoys(text)
    else:
        data = json.loads(text)
        result = {"traffic": check_traffic,
                  "rules": detection_rules,
                  "auto": auto_pipeline}[args.cmd](data)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
