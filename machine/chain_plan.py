#!/usr/bin/env python3
"""Chain planning, tech fingerprint routing, and CVE enrichment.

What was taken, and what was not. Compared against
0x4m4/hexstrike-ai (MIT) on 2026-12-28: its decision engine is a
hardcoded tool-effectiveness table per target type, and
machine/hypothesis.py already ranks better, with value at risk,
auth boundary, freshness, payable class, dupe risk, effort, and
structural code analysis, every score carrying reasons. Its
attack chain is a fixed pattern list per target type with compound
success probability and time estimates; machine/attack-graph.py
already holds the graph of goals, facts, and findings. Its CVE
manager fetches NVD and derives an exploitability score from the
CVSS subscore.

The deltas that were actually missing here, written fresh:
  - technology fingerprint (headers, content, ports) routed to the
    test classes and tools this machine already runs, so recon
    facts pick the next test instead of a generic tool list
  - chain planning over real steps: dependency order, compound
    probability, critical-path time, kill-chain phase per step.
    Probabilities are planning priors from the validation tier,
    labelled as such, never measured success rates
  - CVSS 3.1 vector scoring offline, and CVE enrichment into
    structured impact and fix fields a report can carry. NVD fetch
    is opt-in (--nvd) and never runs by default

The 150-tool MCP framework, the server, and the pattern lists stay
upstream. Nothing here touches a target.

Usage:
  chain_plan.py fingerprint recon.json   # {headers, content, ports}
  chain_plan.py plan steps.json          # {steps: [...]} or a list
  chain_plan.py cve CVE-2024-0000 --vector CVSS:3.1/AV:N/AC:L/...
  chain_plan.py cve CVE-2024-0000 --nvd  # opt-in NVD fetch
  chain_plan.py cve CVE-2024-0000 --intel  # KEV/EPSS via cve_intel
  chain_plan.py self-test                # lab fixtures only

Exit 0 ok, 1 on a dependency cycle or bad chain, 2 bad input.
"""
import argparse
import json
import math
import re
import sys
import urllib.request
from pathlib import Path

# ------------------------------------------------------------ CVSS 3.1
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _round_up(value):
    int_input = int(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def cvss31(vector):
    """CVSS 3.1 base score and exploitability subscore from a
    vector string. Returns dict or raises ValueError."""
    parts = {}
    for chunk in str(vector).strip().split("/"):
        if ":" in chunk and not chunk.startswith("CVSS"):
            key, value = chunk.split(":", 1)
            parts[key.upper()] = value.upper()
    needed = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    if any(k not in parts for k in needed):
        raise ValueError(f"CVSS vector missing metrics: {vector!r}")
    scope_changed = parts["S"] == "C"
    pr = (_PR_C if scope_changed else _PR_U)[parts["PR"]]
    exploitability = (8.22 * _AV[parts["AV"]] * _AC[parts["AC"]]
                      * pr * _UI[parts["UI"]])
    iss = 1 - ((1 - _CIA[parts["C"]]) * (1 - _CIA[parts["I"]])
               * (1 - _CIA[parts["A"]]))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    if impact <= 0:
        base = 0.0
    elif scope_changed:
        base = _round_up(min(1.08 * (impact + exploitability), 10))
    else:
        base = _round_up(min(impact + exploitability, 10))
    severity = ("none" if base == 0 else "low" if base < 4 else
                "medium" if base < 7 else "high" if base < 9
                else "critical")
    return {"vector": str(vector), "base_score": base,
            "exploitability_subscore": round(exploitability, 2),
            "impact_subscore": round(max(impact, 0.0), 2),
            "severity": severity,
            "exploitability_norm": round(
                min(exploitability / 3.9, 1.0), 3)}


def cve_enrich(record):
    """Structured enrichment from an NVD-shaped CVE record (the
    dict under vulnerabilities[].cve, or a flat fixture). Impact
    and fix stay explicit fields; a missing fix is reported as
    missing, never invented."""
    metrics = record.get("metrics") or {}
    vector = record.get("cvss_vector") or record.get("vector")
    for key in ("cvssMetricV31", "cvssMetricV30"):
        entries = metrics.get(key) or []
        if entries:
            vector = entries[0].get("cvssData", {}).get(
                "vectorString", vector)
            break
    descriptions = record.get("descriptions") or []
    description = record.get("description") or next(
        (d.get("value", "") for d in descriptions
         if d.get("lang") == "en"), "")
    references = [r.get("url") for r in record.get("references", [])
                  if isinstance(r, dict) and r.get("url")]
    fix_refs = [u for u in references
                if re.search(r"patch|fix|advisory|release|commit",
                             u, re.I)]
    enriched = {
        "cve_id": record.get("id") or record.get("cve_id"),
        "description": description,
        "cvss": cvss31(vector) if vector else None,
        "impact": record.get("impact") or (
            "defer to program severity language; CVSS is a "
            "prioritisation input, not the claim"),
        "fix": record.get("fix") or (
            "see fix references" if fix_refs else
            "no fix reference in record; check vendor advisory"),
        "fix_references": fix_refs,
        "references": references,
        "kev": bool(record.get("kev")),
        "epss": record.get("epss"),
    }
    if enriched["cvss"]:
        # Planning priority only: exploitability, known-exploited
        # flag, and EPSS when a caller supplied them.
        priority = enriched["cvss"]["exploitability_norm"]
        if enriched["kev"]:
            priority = min(1.0, priority + 0.25)
        if isinstance(enriched["epss"], (int, float)):
            priority = round(0.7 * priority
                             + 0.3 * float(enriched["epss"]), 3)
        enriched["planning_priority"] = round(priority, 3)
    return enriched


def fetch_nvd(cve_id):
    url = ("https://services.nvd.nist.gov/rest/json/cves/2.0"
           f"?cveId={cve_id}")
    req = urllib.request.Request(
        url, headers={"User-Agent": "vulnexgg chain_plan"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    vulns = data.get("vulnerabilities") or []
    if not vulns:
        raise ValueError(f"NVD has no record for {cve_id}")
    return vulns[0]["cve"]


# ------------------------------------------------- tech fingerprint
# Signatures are small and own-written. Routing points at test
# classes and tools this repo already runs, not a 150-tool list.
SIGNATURES = [
    ("wordpress", ("wp-content", "wp-includes", "wordpress"),
     ["cbh-hunt-wordpress", "plugin and theme version census"],
     ["nuclei", "katana"]),
    ("php", ("x-powered-by: php", "phpsessid", ".php"),
     ["cbh-hunt-sqli", "cbh-hunt-lfi", "type juggling"],
     ["sqlmap", "ffuf"]),
    ("nodejs", ("x-powered-by: express", "connect.sid"),
     ["proto-pollution", "cbh-hunt-ssrf", "jwt confusion"],
     ["arjun", "dalfox"]),
    ("python", ("django", "flask", "werkzeug", "csrftoken"),
     ["ssti", "cbh-hunt-deserialization"],
     ["arjun", "ffuf"]),
    ("java", ("tomcat", "jboss", "jsessionid", ".jsp"),
     ["cbh-hunt-deserialization", "expression language injection"],
     ["nuclei", "ffuf"]),
    ("aspnet", ("asp.net", "x-aspnet-version", "aspxauth"),
     ["viewstate deserialization", "cbh-hunt-auth-bypass"],
     ["nuclei", "ffuf"]),
    ("react", ("__react", "react-dom", "_next/static"),
     ["cbh-hunt-xss", "client-side authz assumptions"],
     ["katana", "dalfox"]),
    ("angular", ("ng-version", "angular"),
     ["cbh-hunt-xss", "template injection"],
     ["katana", "dalfox"]),
    ("graphql", ("graphql", "__schema", "graphiql"),
     ["graphql-deep-audit", "field-level authz"],
     ["machine/apimap.py", "arjun"]),
    ("api", ("/api/", "application/json", "openapi", "swagger"),
     ["idor-critical-chain", "api-route-discovery",
      "mass assignment"],
     ["machine/apimap.py", "machine/idor.py", "arjun"]),
]
PORT_HINTS = {22: "ssh", 3306: "mysql", 5432: "postgres",
              6379: "redis", 27017: "mongodb", 9200: "elasticsearch",
              2375: "docker-api", 6443: "kubernetes-api"}


def fingerprint(headers=None, content="", ports=None):
    """Route recon facts to technologies and next tests. Headers
    is a dict or raw text; content is a page snippet; ports a list
    of ints. Every hit names the evidence that fired it."""
    header_text = " ".join(
        f"{k}: {v}" for k, v in (headers or {}).items()
    ) if isinstance(headers, dict) else str(headers or "")
    haystack = (header_text + " " + str(content or "")).lower()
    hits = []
    for tech, needles, classes, tools in SIGNATURES:
        evidence = [n for n in needles if n in haystack]
        if evidence:
            hits.append({"technology": tech, "evidence": evidence,
                         "test_classes": classes, "tools": tools})
    services = [{"port": p, "service": PORT_HINTS[p],
                 "note": "confirm scope covers this service before "
                         "any probe; route through machine/probe.py"}
                for p in (ports or []) if p in PORT_HINTS]
    return {"technologies": hits, "services": services}


# ------------------------------------------------------ chain plan
KILL_CHAIN_PHASES = [
    "recon", "weaponization", "delivery", "exploitation",
    "installation", "command-and-control", "actions-on-objective",
]
# Planning priors by validation tier. A replay-stable step is more
# likely to fire again than an untested hypothesis. These numbers
# order work; they are not measured success rates.
TIER_PRIORS = {"replay_stable": 0.95, "poc_verified": 0.85,
               "hypothesis": 0.4, "lead": 0.2}


def plan_chain(steps):
    """Order steps by dependency, compound the probability, and
    find the critical-path time. Each step: id, title, phase,
    depends_on (ids), minutes, and either success_probability or
    validation_label. Raises ValueError on a cycle or bad ref."""
    by_id = {}
    for step in steps:
        if not isinstance(step, dict) or not step.get("id"):
            raise ValueError("every step needs an id")
        by_id[step["id"]] = step
    for step in steps:
        for dep in step.get("depends_on") or []:
            if dep not in by_id:
                raise ValueError(
                    f"step {step['id']} depends on unknown {dep}")
        phase = step.get("phase", "exploitation")
        if phase not in KILL_CHAIN_PHASES:
            raise ValueError(f"step {step['id']} phase {phase!r} "
                             f"not in {KILL_CHAIN_PHASES}")
    ordered, done, visiting = [], set(), set()

    def visit(step_id):
        if step_id in done:
            return
        if step_id in visiting:
            raise ValueError(f"dependency cycle at {step_id}")
        visiting.add(step_id)
        for dep in by_id[step_id].get("depends_on") or []:
            visit(dep)
        visiting.discard(step_id)
        done.add(step_id)
        ordered.append(by_id[step_id])

    for step in steps:
        visit(step["id"])
    compound = 1.0
    rows = []
    finish = {}
    for step in ordered:
        prob = step.get("success_probability")
        if prob is None:
            prob = TIER_PRIORS.get(
                step.get("validation_label", "hypothesis"), 0.4)
        prob = max(0.0, min(1.0, float(prob)))
        compound *= prob
        minutes = float(step.get("minutes", 30))
        start = max([finish[d] for d in step.get("depends_on")
                     or []] or [0.0])
        finish[step["id"]] = start + minutes
        rows.append({
            "id": step["id"],
            "title": step.get("title", step["id"]),
            "phase": step.get("phase", "exploitation"),
            "depends_on": list(step.get("depends_on") or []),
            "success_probability": prob,
            "minutes": minutes,
            "earliest_finish_min": finish[step["id"]],
        })
    return {
        "steps": rows,
        "compound_probability": round(compound, 4),
        "critical_path_minutes": max(finish.values()) if finish else 0,
        "serial_minutes": sum(r["minutes"] for r in rows),
        "phases_covered": sorted(
            {r["phase"] for r in rows},
            key=KILL_CHAIN_PHASES.index),
        "note": "probabilities are planning priors by validation "
                "tier, not measured success rates",
    }


def cmd_self_test():
    checks = []
    scored = cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    checks.append(("cvss critical vector scores 9.8",
                   scored["base_score"] == 9.8
                   and scored["severity"] == "critical"))
    scored = cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
    checks.append(("cvss scope-changed vector scores 6.1",
                   scored["base_score"] == 6.1))
    enriched = cve_enrich({
        "id": "CVE-0000-0000",
        "description": "lab fixture",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "references": [{"url": "https://example.test/patch/1"}],
        "kev": True, "epss": 0.5})
    checks.append(("cve enrichment structured",
                   enriched["fix_references"]
                   and enriched["planning_priority"] > 0.8))
    fp = fingerprint({"X-Powered-By": "Express"},
                     "wp-content/themes/x /api/v1/users", [22, 6379])
    techs = {h["technology"] for h in fp["technologies"]}
    checks.append(("fingerprint routes tech to tests",
                   {"wordpress", "nodejs", "api"} <= techs
                   and len(fp["services"]) == 2))
    plan = plan_chain([
        {"id": "impact", "title": "read victim invoice",
         "phase": "actions-on-objective", "depends_on": ["idor"],
         "validation_label": "poc_verified", "minutes": 10},
        {"id": "recon", "title": "map invoice routes",
         "phase": "recon", "validation_label": "replay_stable",
         "minutes": 20},
        {"id": "idor", "title": "swap object id as attacker",
         "phase": "exploitation", "depends_on": ["recon"],
         "validation_label": "poc_verified", "minutes": 15},
    ])
    checks.append(("chain ordered by dependency",
                   [s["id"] for s in plan["steps"]]
                   == ["recon", "idor", "impact"]))
    checks.append(("compound probability and critical path",
                   abs(plan["compound_probability"]
                       - 0.95 * 0.85 * 0.85) < 0.001
                   and plan["critical_path_minutes"] == 45))
    try:
        plan_chain([{"id": "a", "depends_on": ["b"]},
                    {"id": "b", "depends_on": ["a"]}])
        checks.append(("cycle refused", False))
    except ValueError:
        checks.append(("cycle refused", True))
    failures = 0
    for label, ok in checks:
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")
        failures += 0 if ok else 1
    print(f"self-test: {len(checks) - failures}/{len(checks)} PASS")
    return 0 if failures == 0 else 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Chain planning, fingerprint routing, CVE "
                    "enrichment. Offline unless --nvd.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("fingerprint")
    p.add_argument("file")
    p = sub.add_parser("plan")
    p.add_argument("file")
    p = sub.add_parser("cve")
    p.add_argument("cve_id")
    p.add_argument("--vector")
    p.add_argument("--nvd", action="store_true",
                   help="opt-in live NVD fetch")
    p.add_argument("--intel", action="store_true",
                   help="opt-in KEV/EPSS urgency via "
                        "machine/cve_intel.py")
    sub.add_parser("self-test")
    args = parser.parse_args(argv)
    try:
        if args.cmd == "self-test":
            return cmd_self_test()
        if args.cmd == "fingerprint":
            data = json.loads(Path(args.file).read_text(
                encoding="utf-8"))
            print(json.dumps(fingerprint(
                data.get("headers"), data.get("content", ""),
                data.get("ports")), indent=2))
            return 0
        if args.cmd == "plan":
            data = json.loads(Path(args.file).read_text(
                encoding="utf-8"))
            steps = data.get("steps", data) \
                if isinstance(data, dict) else data
            print(json.dumps(plan_chain(steps), indent=2))
            return 0
        if args.cmd == "cve":
            if args.intel:
                # Lazy: cve_intel imports this module for CVSS.
                import cve_intel
                intel = cve_intel.lookup(args.cve_id, fetch=True)
                record = {"id": args.cve_id,
                          "cvss_vector": args.vector,
                          "kev": bool(intel.get("kev")),
                          "epss": intel.get("epss")}
                enriched = cve_enrich(record)
                enriched["intel"] = intel
                print(json.dumps(enriched, indent=2))
                return 0
            if args.nvd:
                record = fetch_nvd(args.cve_id)
            elif args.vector:
                record = {"id": args.cve_id,
                          "cvss_vector": args.vector}
            else:
                print("error: pass --vector, --nvd, or --intel",
                      file=sys.stderr)
                return 2
            print(json.dumps(cve_enrich(record), indent=2))
            return 0
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
