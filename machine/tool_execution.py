#!/usr/bin/env python3
"""Gated execution lane for external hunting tools.

Patterns taken own-written from the HexStrike AI comparison:
a wide tool catalog, a process lifecycle, a result cache, a
tool doctor, and visual evidence cards. The server shape was
left out on purpose. There is no HTTP listener, no arbitrary
command endpoint, no shell string anywhere, and no catalog
entry for credential harvesting, password cracking, payload
generation, or exploit generation.

What this module does instead:

- Catalog. Wave 1 tools from hunt_value plus a Wave 2 set
  (port and DNS recon, URL archives, code and supply-chain
  scanners) registered with official repo, license, binary,
  argv template, bug homes, and risk class. External tools
  stay optional subprocesses; GPL and AGPL tools are
  subprocess-only and their code is never copied or embedded.
- Doctor. Reports which binaries are present. A missing
  binary is NOT RUN, never clean, never silently skipped.
- Execution plan. Fail closed: named scope is required and
  an empty scope refuses (an empty scope must never mean
  every host), the target host must sit inside the scope,
  argv is a list whose first element is the catalog binary,
  shell metacharacters and secret-looking values in argv are
  refused, a validated sandbox plan is required, and
  intrusive tools need the recorded owner approval.
- Cache. Keyed by scope, tool, tool version, and argv hash,
  so a result from one target or version is never served
  for another. Expired entries are misses, counted.
- Process record. Timeout, cancel, exit code, duration, and
  output are recorded with an output cap and a sha256 of the
  full output, so truncation is visible and never silent.
  Normalized output enters as leads only, findings stay 0,
  proof stays NOT RUN until the evidence verifier or a fork
  proof record decides. Claimed severity stays verbatim.
- Evidence card. One lead rendered as a compact card for
  the attack-surface graph, with proof status on the card.
- Ranking. Tools ranked by bug home and surface signals.
  Ranking produces a lead source order, never a finding.

Stdlib only. Nothing here dials a target, starts a server,
or runs a tool; it catalogs, checks, plans, caches, records,
cards, and ranks. Execution stays with the operator under
the validated sandbox plan.

Usage:
  tool_execution.py catalog [--lane web2|web3|code]
  tool_execution.py doctor [bundle.json]
  tool_execution.py plan request.json
  tool_execution.py cache bundle.json
  tool_execution.py record bundle.json
  tool_execution.py card lead.json
  tool_execution.py rank surface.json
  tool_execution.py auto [bundle.json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hunt_value  # noqa: E402

# Wave 2 registry. Repo and license are the official ones
# checked 2026-12-31 in the tools arsenal review. Every
# entry is an optional subprocess; nothing is bundled.
WAVE2 = {
    "naabu": {
        "lane": "web2", "license": "MIT",
        "repo": "https://github.com/projectdiscovery/naabu",
        "binary": "naabu",
        "purpose": "fast port scan of in-scope hosts",
        "argv": ["naabu", "-host", "{host}", "-json", "-silent"],
        "output": "jsonl", "risk": "active",
        "bug_homes": ["exposed-service", "misconfiguration"],
    },
    "dnsx": {
        "lane": "web2", "license": "MIT",
        "repo": "https://github.com/projectdiscovery/dnsx",
        "binary": "dnsx",
        "purpose": "DNS resolution and record checks",
        "argv": ["dnsx", "-d", "{host}", "-json", "-silent"],
        "output": "jsonl", "risk": "passive",
        "bug_homes": ["subdomain-takeover", "misconfiguration"],
    },
    "gau": {
        "lane": "web2", "license": "MIT",
        "repo": "https://github.com/lc/gau",
        "binary": "gau",
        "purpose": "archived URL collection for endpoints",
        "argv": ["gau", "{host}", "--json"],
        "output": "jsonl", "risk": "passive",
        "bug_homes": ["endpoint-discovery", "idor", "ssrf"],
    },
    "semgrep": {
        "lane": "code", "license": "LGPL-2.1",
        "repo": "https://github.com/semgrep/semgrep",
        "binary": "semgrep",
        "purpose": "static analysis over owned source",
        "argv": ["semgrep", "scan", "--json", "{target}"],
        "output": "json", "risk": "passive",
        "bug_homes": ["injection", "authz", "code-exec"],
        "subprocess_only": True,
    },
    "trivy": {
        "lane": "code", "license": "Apache-2.0",
        "repo": "https://github.com/aquasecurity/trivy",
        "binary": "trivy",
        "purpose": "dependency and container vulnerability scan",
        "argv": ["trivy", "fs", "--format", "json", "{target}"],
        "output": "json", "risk": "passive",
        "bug_homes": ["known-cve", "supply-chain"],
    },
    "gitleaks": {
        "lane": "code", "license": "MIT",
        "repo": "https://github.com/gitleaks/gitleaks",
        "binary": "gitleaks",
        "purpose": "secret scanning over owned repos",
        "argv": ["gitleaks", "detect", "--source", "{target}",
                 "--report-format", "json"],
        "output": "json", "risk": "passive",
        "bug_homes": ["secret-exposure", "information-disclosure"],
    },
    "trufflehog": {
        "lane": "code", "license": "AGPL-3.0",
        "repo": "https://github.com/trufflesecurity/trufflehog",
        "binary": "trufflehog",
        "purpose": "verified secret scanning over owned repos",
        "argv": ["trufflehog", "filesystem", "{target}", "--json"],
        "output": "jsonl", "risk": "passive",
        "bug_homes": ["secret-exposure", "information-disclosure"],
        "subprocess_only": True,
    },
    "syft": {
        "lane": "code", "license": "Apache-2.0",
        "repo": "https://github.com/anchore/syft",
        "binary": "syft",
        "purpose": "SBOM generation for supply-chain review",
        "argv": ["syft", "{target}", "-o", "json"],
        "output": "json", "risk": "passive",
        "bug_homes": ["supply-chain", "known-cve"],
    },
    "grype": {
        "lane": "code", "license": "Apache-2.0",
        "repo": "https://github.com/anchore/grype",
        "binary": "grype",
        "purpose": "SBOM and image vulnerability matching",
        "argv": ["grype", "{target}", "-o", "json"],
        "output": "json", "risk": "passive",
        "bug_homes": ["known-cve", "supply-chain"],
    },
    "zap": {
        "lane": "web2", "license": "Apache-2.0",
        "repo": "https://github.com/zaproxy/zaproxy",
        "binary": "zap.sh",
        "purpose": "web application scanner, baseline mode",
        "argv": ["zap.sh", "-cmd", "-quickurl", "{target}",
                 "-quickprogress"],
        "output": "text", "risk": "active",
        "bug_homes": ["xss", "injection", "misconfiguration"],
    },
}

# Wave 1 risk classes and bug homes, layered over the
# hunt_value registry without editing its records.
WAVE1_META = {
    "nuclei": ("active", ["known-cve", "misconfiguration"]),
    "subfinder": ("passive", ["endpoint-discovery",
                              "subdomain-takeover"]),
    "httpx": ("passive", ["endpoint-discovery",
                           "misconfiguration"]),
    "katana": ("active", ["endpoint-discovery", "idor"]),
    "ffuf": ("intrusive", ["endpoint-discovery", "authz"]),
    "dalfox": ("intrusive", ["xss"]),
    "sqlmap": ("intrusive", ["sql-inject", "injection"]),
    "interactsh": ("passive", ["ssrf", "xxe"]),
    "foundry": ("passive", ["reentrancy", "oracle",
                             "accounting"]),
    "slither": ("passive", ["reentrancy", "authz",
                             "accounting"]),
    "echidna": ("passive", ["accounting", "invariant"]),
    "medusa": ("passive", ["accounting", "invariant"]),
    "heimdall": ("passive", ["bytecode", "authz"]),
}

SECRET_SHAPES = (
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\b0x[0-9a-fA-F]{64}\b"),
)
SHELL_META = (";", "&&", "||", "|", "`", "$(", "\n", "\r",
              ">", "<")
DEFAULT_TIMEOUT_S = 600
MAX_TIMEOUT_S = 3600
DEFAULT_OUTPUT_CAP = 262144
MAX_OUTPUT_CAP = 4194304


def _registry():
    rows = {}
    for name, spec in hunt_value.TOOLS.items():
        risk, homes = WAVE1_META.get(name, ("active", []))
        rows[name] = dict(spec, binary=spec["argv"][0],
                          risk=risk, bug_homes=list(homes),
                          wave=1)
    for name, spec in WAVE2.items():
        rows[name] = dict(spec, wave=2)
    return rows


REGISTRY = _registry()


def catalog(lane=None):
    """Registered execution tools, optionally one lane."""
    rows = []
    for name in sorted(REGISTRY):
        row = dict(REGISTRY[name])
        if lane and row["lane"] != lane:
            continue
        row["name"] = name
        row["status"] = "lead-source"
        row["finding_authority"] = ("evidence verifier or "
                                    "fork proof record")
        rows.append(row)
    return {"ok": True, "tools": rows, "count": len(rows),
            "rule": "argv only, named scope required, output "
                    "is a lead until a proof record decides; "
                    "no server, no arbitrary command"}


def doctor(bundle=None):
    """Binary presence per tool. Missing means NOT RUN."""
    data = bundle if isinstance(bundle, dict) else {}
    present_override = data.get("present")
    names = data.get("tools") or sorted(REGISTRY)
    rows, not_run = [], []
    for name in names:
        spec = REGISTRY.get(str(name).lower())
        if spec is None:
            rows.append({"tool": str(name), "status": "unknown",
                         "proof": "NOT RUN"})
            not_run.append(str(name))
            continue
        if isinstance(present_override, list):
            present = str(name).lower() in [
                str(p).lower() for p in present_override]
        else:
            present = shutil.which(spec["binary"]) is not None
        rows.append({
            "tool": str(name).lower(),
            "binary": spec["binary"],
            "present": present,
            "status": "ready" if present else "missing",
            "proof": "recorded" if present else "NOT RUN",
        })
        if not present:
            not_run.append(str(name).lower())
    return {"ok": True, "tools": rows, "count": len(rows),
            "ready": len(rows) - len(not_run),
            "not_run": not_run,
            "denominator": len(rows),
            "rule": "a missing binary is NOT RUN, never clean"}


def _host_of(target):
    text = str(target or "").strip()
    if "://" in text:
        return (urlparse(text).hostname or "").lower()
    return text.split("/")[0].split(":")[0].lower()


def _in_scope(host, scope):
    return any(host == item or host.endswith("." + item)
               for item in scope)


def _secret_shaped(value):
    return any(shape.search(value) for shape in SECRET_SHAPES)


def execution_plan(request):
    """Validate one execution request. Fail closed, always.

    The refusals are the point: empty scope, out-of-scope
    host, shell strings, argv that is not the catalog
    binary, shell metacharacters, secret values in argv,
    a missing or unvalidated sandbox plan, and intrusive
    tools without the recorded owner approval all refuse
    before anything runs.
    """
    req = request if isinstance(request, dict) else {}
    if req.get("command") or req.get("shell"):
        return {"ok": False,
                "reason": "shell strings are refused; "
                          "argv list only"}
    name = str(req.get("tool") or "").lower()
    spec = REGISTRY.get(name)
    if spec is None:
        return {"ok": False, "reason": f"unknown tool {name}",
                "known": sorted(REGISTRY)}
    target = req.get("target")
    if not target:
        return {"ok": False, "reason": "target is required"}
    scope = [str(h).strip().lower()
             for h in (req.get("scope_hosts") or [])
             if str(h).strip()]
    if not scope:
        return {"ok": False,
                "reason": "named scope is required; an empty "
                          "scope never means every host"}
    host = _host_of(target)
    host_like = bool(host) and ("." in host or
                                host == "localhost")
    if host_like and not _in_scope(host, scope):
        return {"ok": False,
                "reason": f"host {host} outside scope",
                "scope": scope}
    sandbox = req.get("sandbox")
    if not (isinstance(sandbox, dict)
            and sandbox.get("validated") is True
            and sandbox.get("plan_id")):
        return {"ok": False,
                "reason": "a validated sandbox plan with a "
                          "plan_id is required before exec"}
    if spec["risk"] == "intrusive" and not req.get(
            "owner_approved"):
        return {"ok": False,
                "reason": f"{name} is intrusive; recorded "
                          "owner approval is required"}
    argv = req.get("argv")
    if argv is None:
        argv = [part.replace("{target}", str(target))
                .replace("{host}", host)
                for part in spec["argv"]]
    if (not isinstance(argv, list) or not argv
            or not all(isinstance(p, str) and p for p in argv)):
        return {"ok": False,
                "reason": "argv must be a non-empty list of "
                          "strings"}
    if argv[0] != spec["binary"]:
        return {"ok": False,
                "reason": f"argv must start with the catalog "
                          f"binary {spec['binary']}"}
    for part in argv:
        if any(meta in part for meta in SHELL_META):
            return {"ok": False,
                    "reason": "shell metacharacter in argv "
                              "is refused"}
        if _secret_shaped(part):
            return {"ok": False,
                    "reason": "secret-shaped value in argv "
                              "is refused; env var names only"}
    timeout = req.get("timeout_s", DEFAULT_TIMEOUT_S)
    cap = req.get("output_cap_bytes", DEFAULT_OUTPUT_CAP)
    if not isinstance(timeout, int) or not (
            1 <= timeout <= MAX_TIMEOUT_S):
        return {"ok": False,
                "reason": f"timeout_s must be 1..{MAX_TIMEOUT_S}"}
    if not isinstance(cap, int) or not (
            1024 <= cap <= MAX_OUTPUT_CAP):
        return {"ok": False,
                "reason": "output_cap_bytes must be "
                          f"1024..{MAX_OUTPUT_CAP}"}
    return {"ok": True, "tool": name, "lane": spec["lane"],
            "risk": spec["risk"], "license": spec["license"],
            "repo": spec["repo"], "argv": argv, "shell": False,
            "target": str(target), "scope_hosts": scope,
            "sandbox_plan_id": sandbox["plan_id"],
            "timeout_s": timeout, "output_cap_bytes": cap,
            "cache_key": cache_key(scope, name,
                                   req.get("tool_version"),
                                   argv),
            "subprocess_only": bool(spec.get(
                "subprocess_only")),
            "verdict": "lead-source only; normalize output, "
                       "then evidence verifier or fork "
                       "proof decides"}


def cache_key(scope_hosts, tool, tool_version, argv):
    """Scope, tool, version, and argv bound into one key."""
    material = {
        "scope": sorted(str(h).strip().lower()
                        for h in (scope_hosts or [])),
        "tool": str(tool or "").lower(),
        "tool_version": str(tool_version or "unrecorded"),
        "argv_sha256": hashlib.sha256(json.dumps(
            list(argv or []), sort_keys=True).encode()
        ).hexdigest(),
    }
    return hashlib.sha256(json.dumps(
        material, sort_keys=True).encode()).hexdigest()


def cache_lookup(bundle):
    """Hit only on an exact, unexpired key. Misses counted."""
    data = bundle if isinstance(bundle, dict) else {}
    key = data.get("cache_key") or cache_key(
        data.get("scope_hosts"), data.get("tool"),
        data.get("tool_version"), data.get("argv"))
    now = data.get("now")
    now = float(now) if isinstance(now, (int, float)) \
        else time.time()
    ttl = data.get("ttl_s", 86400)
    entries = [e for e in (data.get("entries") or [])
               if isinstance(e, dict)]
    expired = 0
    for entry in entries:
        if entry.get("cache_key") != key:
            continue
        created = entry.get("created_at")
        if isinstance(created, (int, float)) and \
                now - float(created) > float(ttl):
            expired += 1
            continue
        return {"ok": True, "hit": True, "cache_key": key,
                "entry": entry, "expired": expired,
                "entries_checked": len(entries)}
    return {"ok": True, "hit": False, "cache_key": key,
            "expired": expired,
            "entries_checked": len(entries),
            "rule": "a different scope, tool version, or "
                    "argv is a different key, never a hit"}


def process_record(bundle):
    """Record one finished, timed-out, or cancelled run.

    Output is capped for the record and hashed in full, so
    truncation is visible. Normalized records enter as
    leads; findings stay 0 and proof stays NOT RUN.
    """
    data = bundle if isinstance(bundle, dict) else {}
    plan = data.get("plan") if isinstance(
        data.get("plan"), dict) else {}
    if not plan.get("ok"):
        return {"ok": False,
                "reason": "a validated execution plan is "
                          "required to record a run"}
    result = data.get("result") if isinstance(
        data.get("result"), dict) else {}
    status = str(result.get("status") or "").lower()
    if status not in ("completed", "timeout", "cancelled",
                      "failed"):
        return {"ok": False,
                "reason": "result status must be completed, "
                          "timeout, cancelled, or failed"}
    stdout = str(result.get("stdout") or "")
    stderr = str(result.get("stderr") or "")
    cap = int(plan.get("output_cap_bytes")
              or DEFAULT_OUTPUT_CAP)
    full = stdout + stderr
    record = {
        "ok": True, "tool": plan.get("tool"),
        "argv": plan.get("argv"), "shell": False,
        "scope_hosts": plan.get("scope_hosts"),
        "sandbox_plan_id": plan.get("sandbox_plan_id"),
        "cache_key": plan.get("cache_key"),
        "status": status,
        "exit_code": result.get("exit_code"),
        "duration_s": result.get("duration_s"),
        "timeout_s": plan.get("timeout_s"),
        "output_bytes": len(full.encode()),
        "output_truncated": len(full.encode()) > cap,
        "output_preview": full.encode()[:cap].decode(
            "utf-8", "replace"),
        "output_sha256": hashlib.sha256(
            full.encode()).hexdigest(),
        "findings": 0, "proof": "NOT RUN",
        "rule": "output is leads until the evidence "
                "verifier or a fork proof record decides",
    }
    records = data.get("records")
    if records is not None and plan.get("tool") in \
            hunt_value.TOOLS:
        record["leads"] = hunt_value.normalize_leads(
            plan["tool"], records)["leads"]
    else:
        record["leads"] = []
    record["lead_count"] = len(record["leads"])
    return record


def evidence_card(lead):
    """One lead as a compact card. Severity verbatim."""
    data = lead if isinstance(lead, dict) else {}
    title = str(data.get("title") or "untitled lead")
    severity = data.get("claimed_severity")
    proof = data.get("proof") or "NOT RUN"
    card = {
        "title": title,
        "tool": data.get("tool"),
        "target": data.get("target"),
        "claimed_severity": severity,
        "status": data.get("status") or "lead-unverified",
        "proof": proof,
        "next_gate": data.get("next_gate") or
        "evidence verifier canary",
        "findings": 0 if proof == "NOT RUN" else None,
    }
    lines = [
        f"[{severity or 'severity unrecorded'}] {title}",
        f"tool: {card['tool'] or 'unrecorded'}  "
        f"target: {card['target'] or 'unrecorded'}",
        f"status: {card['status']}  proof: {proof}  "
        f"next gate: {card['next_gate']}",
    ]
    card["markdown"] = "\n".join(lines)
    return {"ok": True, "card": card,
            "rule": "a card is a lead display, never a "
                    "finding; claimed severity verbatim"}


def rank_tools(surface):
    """Rank lead sources by bug home and surface signals."""
    data = surface if isinstance(surface, dict) else {}
    text = " ".join(str(data.get(k) or "") for k in
                    ("bug_home", "lane", "surface", "notes")
                    ).lower()
    homes = [str(h).lower() for h in (data.get("bug_homes")
                                      or [])]
    lane = str(data.get("lane") or "").lower()
    rows = []
    for name in sorted(REGISTRY):
        spec = REGISTRY[name]
        score, reasons = 0, []
        for home in spec["bug_homes"]:
            if home in homes or home in text:
                score += 3
                reasons.append(f"bug home {home}")
        if lane and spec["lane"] == lane:
            score += 2
            reasons.append(f"lane {lane}")
        if spec["risk"] == "passive":
            score += 1
            reasons.append("passive first")
        if score:
            rows.append({"tool": name, "lane": spec["lane"],
                         "risk": spec["risk"], "score": score,
                         "reasons": reasons,
                         "status": "lead-source"})
    rows.sort(key=lambda r: (-r["score"], r["tool"]))
    return {"ok": True, "ranked": rows, "count": len(rows),
            "rule": "ranking orders lead sources; it never "
                    "creates a finding"}


def auto_pipeline(bundle):
    """Catalog, doctor, plan, record, and card in one pass.

    Stages without input are NOT RUN and stay in the
    denominator, never read as clean.
    """
    data = bundle if isinstance(bundle, dict) else {}
    stages, not_run = {}, []
    stages["catalog"] = catalog(data.get("lane"))
    stages["doctor"] = doctor(data)
    if isinstance(data.get("request"), dict):
        stages["plan"] = execution_plan(data["request"])
    else:
        stages["plan"] = {"ok": False, "proof": "NOT RUN"}
        not_run.append("plan")
    if isinstance(data.get("result"), dict) and \
            stages["plan"].get("ok"):
        stages["record"] = process_record({
            "plan": stages["plan"], "result": data["result"],
            "records": data.get("records")})
    else:
        stages["record"] = {"ok": False, "proof": "NOT RUN"}
        not_run.append("record")
    if isinstance(data.get("lead"), dict):
        stages["card"] = evidence_card(data["lead"])
    else:
        stages["card"] = {"ok": False, "proof": "NOT RUN"}
        not_run.append("card")
    return {"ok": True, "stages": stages,
            "denominator": 5, "not_run": not_run,
            "findings": 0,
            "rule": "NOT RUN stages stay counted; leads are "
                    "not findings"}


def _load(path):
    if not path:
        return {}
    return json.loads(Path(path).read_text())


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Gated external tool execution lane")
    sub = parser.add_subparsers(dest="cmd", required=True)
    cat = sub.add_parser("catalog")
    cat.add_argument("--lane")
    for name in ("doctor", "plan", "cache", "record",
                 "card", "rank", "auto"):
        item = sub.add_parser(name)
        item.add_argument("bundle", nargs="?")
    args = parser.parse_args(argv)
    if args.cmd == "catalog":
        out = catalog(args.lane)
    elif args.cmd == "doctor":
        out = doctor(_load(args.bundle))
    elif args.cmd == "plan":
        out = execution_plan(_load(args.bundle))
    elif args.cmd == "cache":
        out = cache_lookup(_load(args.bundle))
    elif args.cmd == "record":
        out = process_record(_load(args.bundle))
    elif args.cmd == "card":
        out = evidence_card(_load(args.bundle))
    elif args.cmd == "rank":
        out = rank_tools(_load(args.bundle))
    else:
        out = auto_pipeline(_load(args.bundle))
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if out.get("ok") else 2


if __name__ == "__main__":
    sys.exit(main())
