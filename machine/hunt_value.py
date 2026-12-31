#!/usr/bin/env python3
"""Value wave lanes that connect the machine to real surfaces.

The gates were strong and the hands were thin. This module adds
the connective tissue without weakening any gate:

- External tool lane. Wave 1 Web2 and Web3 tools (nuclei,
  subfinder, httpx, katana, ffuf, dalfox, sqlmap, interactsh,
  foundry, slither, echidna, medusa, heimdall) are registered
  as optional subprocess tools with their official repo and
  license. A plan is argv only, never a shell string, the
  target host must sit inside the named scope, and running
  still needs the sandbox plan from evidence_verifier. Tool
  output normalizes into leads. A lead is never a finding;
  the evidence verifier or a fork proof record decides.
- Semantic root-cause dupe. Findings are fingerprinted by bug
  class, sink, and precondition after synonym canonicalization,
  so the same root cause written in different words still
  matches. The verdict is duplicate-likely, differentiate, or
  distinct. It never auto-skips a hunt; related records mean
  hunt to differentiate, which is the existing rule.
- Context compaction. Long hunts compact deterministically:
  scope, decisions, gaps, NOT RUN markers, and claimed
  severity stay pinned verbatim, the rest is ranked extractive
  summary, and dropped material is counted, never silent.
- Attack surface graph. One page of hosts, endpoints, lanes
  tried and not tried, leads, and proof status, plus the
  decision trace that produced it.
- Recorded hunt pipeline. One ordered stage list from
  precheck to draft. A stage with no record is NOT RUN and
  stays in the denominator. Stage records append to a
  hash-chained ledger outside the repo. There is no submit
  stage and naming one is refused; submit stays the owner
  decision and the pipeline stops at draft.
- Model routing. Lane defaults (DeepSeek brain, Qwen swarm
  volume, HY frontend and long documents) written down, and
  replaced by measured benchmark scores when a recorded run
  supplies them. Without scores the basis is labelled
  default-unmeasured, never presented as measured.

Stdlib only. Nothing here dials a target or runs a tool; it
plans, normalizes, fingerprints, compacts, graphs, records,
and routes. Execution stays with the operator under the
sandbox plan.

Usage:
  hunt_value.py tools [--lane web2|web3]
  hunt_value.py plan TOOL TARGET --scope host,host
  hunt_value.py normalize TOOL records.json
  hunt_value.py dupe candidate.json corpus.json
  hunt_value.py compact events.json [--budget 4000]
  hunt_value.py graph surface.json
  hunt_value.py pipeline bundle.json
  hunt_value.py route LANE [--scores scores.json]
  hunt_value.py auto [bundle.json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parents[1]

# Wave 1 registry. Repo and license are the official ones
# checked 2026-12-31. GPL and AGPL tools run as separate
# subprocesses only; their code is never copied or embedded.
TOOLS = {
    "nuclei": {
        "lane": "web2", "license": "MIT",
        "repo": "https://github.com/projectdiscovery/nuclei",
        "templates": "https://github.com/projectdiscovery/"
                     "nuclei-templates",
        "purpose": "template scanner for known CVE and "
                   "misconfiguration classes",
        "argv": ["nuclei", "-u", "{target}", "-jsonl",
                 "-silent", "-rate-limit", "50"],
        "output": "jsonl",
    },
    "subfinder": {
        "lane": "web2", "license": "MIT",
        "repo": "https://github.com/projectdiscovery/subfinder",
        "purpose": "passive subdomain enumeration",
        "argv": ["subfinder", "-d", "{host}", "-silent"],
        "output": "lines",
    },
    "httpx": {
        "lane": "web2", "license": "MIT",
        "repo": "https://github.com/projectdiscovery/httpx",
        "purpose": "HTTP probe: live hosts, status, title, "
                   "technology",
        "argv": ["httpx", "-u", "{target}", "-json", "-silent",
                 "-title", "-tech-detect", "-status-code"],
        "output": "jsonl",
    },
    "katana": {
        "lane": "web2", "license": "MIT",
        "repo": "https://github.com/projectdiscovery/katana",
        "purpose": "JS-aware crawler for endpoints and forms",
        "argv": ["katana", "-u", "{target}", "-jsonl",
                 "-silent", "-depth", "3"],
        "output": "jsonl",
    },
    "ffuf": {
        "lane": "web2", "license": "MIT",
        "repo": "https://github.com/ffuf/ffuf",
        "purpose": "directory, parameter, and vhost fuzzing",
        "argv": ["ffuf", "-u", "{target}/FUZZ", "-of", "json",
                 "-s"],
        "output": "json",
    },
    "dalfox": {
        "lane": "web2", "license": "MIT",
        "repo": "https://github.com/hahwul/dalfox",
        "purpose": "XSS scanning with parameter analysis",
        "argv": ["dalfox", "url", "{target}", "--format",
                 "json", "--silence"],
        "output": "json",
    },
    "sqlmap": {
        "lane": "web2", "license": "GPL-2.0",
        "repo": "https://github.com/sqlmapproject/sqlmap",
        "purpose": "SQL injection detection and proof",
        "argv": ["sqlmap", "-u", "{target}", "--batch",
                 "--level", "2", "--risk", "1"],
        "output": "text",
        "subprocess_only": True,
    },
    "interactsh": {
        "lane": "web2", "license": "MIT",
        "repo": "https://github.com/projectdiscovery/"
                "interactsh",
        "purpose": "out-of-band callback for blind SSRF, XXE, "
                   "and injection canaries",
        "argv": ["interactsh-client", "-json"],
        "output": "jsonl",
    },
    "foundry": {
        "lane": "web3", "license": "MIT/Apache-2.0",
        "repo": "https://github.com/foundry-rs/foundry",
        "purpose": "fork tests, invariant fuzzing, PoC harness",
        "argv": ["forge", "test", "--fork-url", "{target}",
                 "-vvv"],
        "output": "text",
    },
    "slither": {
        "lane": "web3", "license": "AGPL-3.0",
        "repo": "https://github.com/crytic/slither",
        "purpose": "Solidity and Vyper static analysis",
        "argv": ["slither", "{target}", "--json", "-"],
        "output": "json",
        "subprocess_only": True,
    },
    "echidna": {
        "lane": "web3", "license": "AGPL-3.0",
        "repo": "https://github.com/crytic/echidna",
        "purpose": "property-based contract fuzzing",
        "argv": ["echidna", "{target}", "--format", "json"],
        "output": "json",
        "subprocess_only": True,
    },
    "medusa": {
        "lane": "web3", "license": "AGPL-3.0",
        "repo": "https://github.com/crytic/medusa",
        "purpose": "parallel coverage-guided contract fuzzing",
        "argv": ["medusa", "fuzz", "--target", "{target}"],
        "output": "text",
        "subprocess_only": True,
    },
    "heimdall": {
        "lane": "web3", "license": "MIT",
        "repo": "https://github.com/Jon-Becker/heimdall-rs",
        "purpose": "decompile unverified contract bytecode",
        "argv": ["heimdall", "decompile", "{target}"],
        "output": "text",
    },
}


def tool_catalog(lane=None):
    """Registered external tools, optionally one lane."""
    rows = []
    for name in sorted(TOOLS):
        row = dict(TOOLS[name])
        if lane and row["lane"] != lane:
            continue
        row["name"] = name
        row["status"] = "lead-source"
        row["finding_authority"] = "evidence verifier or " \
                                   "fork proof record"
        rows.append(row)
    return {"ok": True, "tools": rows, "count": len(rows),
            "rule": "external tools are optional subprocesses; "
                    "output is a lead until a proof record "
                    "decides"}


def _host_of(target):
    text = str(target or "").strip()
    if "://" in text:
        return (urlparse(text).hostname or "").lower()
    return text.split("/")[0].split(":")[0].lower()


def tool_plan(tool, target, scope_hosts=None):
    """Argv plan for one tool against an in-scope target.

    Fail closed: unknown tool, missing target, or a target
    host outside the named scope all refuse. Web3 path and
    address targets carry no host, so scope is recorded as
    the named target itself and the operator confirms it
    against the program scope before running.
    """
    spec = TOOLS.get(str(tool or "").lower())
    if spec is None:
        return {"ok": False, "reason": f"unknown tool {tool}",
                "known": sorted(TOOLS)}
    if not target:
        return {"ok": False, "reason": "target is required"}
    scope = [str(h).strip().lower() for h in (scope_hosts or [])
             if str(h).strip()]
    host = _host_of(target)
    host_like = bool(host) and ("." in host or
                                host == "localhost")
    if host_like:
        if not scope:
            return {"ok": False,
                    "reason": "scope hosts are required for "
                              "a host target; no scope, no plan"}
        if host not in scope:
            return {"ok": False,
                    "reason": f"host {host} outside scope",
                    "scope": scope}
    argv = [part.replace("{target}", str(target))
            .replace("{host}", host) for part in spec["argv"]]
    return {"ok": True, "tool": str(tool).lower(),
            "lane": spec["lane"], "license": spec["license"],
            "repo": spec["repo"], "argv": argv,
            "shell": False, "output": spec["output"],
            "sandbox_required": True,
            "scope_hosts": scope,
            "verdict": "lead-source only; normalize output, "
                       "then evidence verifier or fork proof "
                       "decides",
            "subprocess_only": bool(spec.get(
                "subprocess_only"))}


def _records_of(payload):
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in ("results", "findings", "records",
                    "matches"):
            if isinstance(payload.get(key), list):
                return payload[key]
        return [payload]
    if isinstance(payload, str):
        rows = []
        for line in payload.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                rows.append({"title": line})
        return rows
    return []


def normalize_leads(tool, payload):
    """Tool output into leads. Severity claim stays verbatim."""
    name = str(tool or "").lower()
    if name not in TOOLS:
        return {"ok": False, "reason": f"unknown tool {tool}"}
    leads = []
    for rec in _records_of(payload):
        if isinstance(rec, str):
            rec = {"title": rec}
        if not isinstance(rec, dict):
            continue
        info = rec.get("info") if isinstance(
            rec.get("info"), dict) else {}
        title = (rec.get("title") or rec.get("name") or
                 info.get("name") or rec.get("template-id") or
                 rec.get("check") or rec.get("url") or
                 rec.get("host") or "untitled lead")
        severity = (rec.get("severity") or
                    info.get("severity") or
                    rec.get("impact"))
        leads.append({
            "tool": name, "lane": TOOLS[name]["lane"],
            "title": str(title),
            "target": rec.get("matched-at") or rec.get("url")
                      or rec.get("host") or rec.get("input"),
            "claimed_severity": severity,
            "status": "lead-unverified",
            "next_gate": "evidence verifier canary"
                         if TOOLS[name]["lane"] == "web2"
                         else "fork proof record",
        })
    return {"ok": True, "tool": name, "leads": leads,
            "count": len(leads),
            "findings": 0,
            "rule": "leads are not findings until a proof "
                    "record decides"}


# Semantic root-cause dupe. Synonyms collapse to one canonical
# token so wording differences stop hiding the same bug.
SYNONYMS = {
    "unauthenticated": "auth", "unauthorized": "auth",
    "authentication": "auth", "authorization": "authz",
    "permission": "authz", "permissions": "authz",
    "access-control": "authz", "idor": "authz",
    "bola": "authz", "broken-access": "authz",
    "injection": "inject", "sqli": "sql-inject",
    "sql": "sql-inject", "xss": "xss",
    "cross-site-scripting": "xss", "ssrf": "ssrf",
    "server-side-request": "ssrf", "rce": "code-exec",
    "command-injection": "code-exec",
    "remote-code": "code-exec", "reentrancy": "reentrancy",
    "re-enter": "reentrancy", "oracle": "oracle",
    "price-feed": "oracle", "manipulation": "manipulate",
    "manipulated": "manipulate", "drain": "drain",
    "drained": "drain", "withdraw": "withdraw",
    "withdrawal": "withdraw", "mint": "mint",
    "minting": "mint", "overflow": "overflow",
    "underflow": "overflow", "signature": "signature",
    "sig": "signature", "replay": "replay",
    "flash-loan": "flashloan", "flashloan": "flashloan",
    "bypass": "bypass", "bypassed": "bypass",
    "missing-check": "missing-check",
    "unchecked": "missing-check",
    "no-check": "missing-check",
    "anyone": "anyone", "attacker": "attacker",
    "victim": "victim", "pool": "pool", "vault": "vault",
    "bridge": "bridge", "proxy": "proxy",
    "upgrade": "upgrade", "owner": "owner",
    "admin": "admin", "account": "account",
    "user": "account", "wallet": "account",
    "balance": "balance", "funds": "balance",
    "token": "token", "endpoint": "endpoint",
    "api": "endpoint", "parameter": "parameter",
    "param": "parameter",
}
STOP = {"the", "a", "an", "of", "to", "in", "on", "is",
        "are", "was", "were", "can", "could", "via", "with",
        "without", "and", "or", "for", "from", "that",
        "this", "it", "be", "by", "at", "as", "into",
        "allows", "allow", "enables", "enable", "lets",
        "let", "when", "if", "then", "than", "more"}
CLASSES = ("authz", "auth", "sql-inject", "xss", "ssrf",
           "code-exec", "reentrancy", "oracle", "flashloan",
           "signature", "replay", "overflow", "bypass")


def _tokens(text):
    raw = re.findall(r"[a-z0-9][a-z0-9\-]*",
                     str(text or "").lower())
    out = []
    for tok in raw:
        tok = SYNONYMS.get(tok, tok)
        if tok in STOP or len(tok) < 3:
            continue
        out.append(tok)
    return out


def _record_text(record):
    if isinstance(record, str):
        return record
    if not isinstance(record, dict):
        return ""
    parts = [record.get(k) for k in
             ("title", "bug_class", "class", "root_cause",
              "impact", "description", "component",
              "endpoint", "sink", "precondition")]
    return " ".join(str(p) for p in parts if p)


def root_cause_fingerprint(record):
    """Class, sink-ish tokens, and a stable signature hash."""
    tokens = _tokens(_record_text(record))
    token_set = sorted(set(tokens))
    classes = [c for c in CLASSES if c in token_set]
    signature = hashlib.sha256(
        json.dumps({"classes": classes,
                    "tokens": token_set},
                   sort_keys=True).encode()).hexdigest()[:16]
    return {"classes": classes, "tokens": token_set,
            "signature": signature}


def semantic_dupe(candidate, corpus):
    """Rank corpus records by root-cause similarity.

    Verdict bands: duplicate-likely at 0.65, differentiate at
    0.35, distinct below. Nothing auto-skips; the hunter
    reads the matched signals and differentiates on purpose.
    """
    cand = root_cause_fingerprint(candidate)
    cand_set = set(cand["tokens"])
    rows = []
    for rec in corpus or []:
        other = root_cause_fingerprint(rec)
        other_set = set(other["tokens"])
        union = cand_set | other_set
        jaccard = (len(cand_set & other_set) / len(union)
                   if union else 0.0)
        class_match = bool(set(cand["classes"]) &
                           set(other["classes"]))
        score = jaccard + (0.25 if class_match else 0.0)
        score = min(1.0, round(score, 4))
        title = (rec.get("title") if isinstance(rec, dict)
                 else str(rec))
        rows.append({"title": title, "score": score,
                     "class_match": class_match,
                     "matched_tokens": sorted(
                         cand_set & other_set),
                     "signature": other["signature"]})
    rows.sort(key=lambda r: r["score"], reverse=True)
    top = rows[0]["score"] if rows else 0.0
    if not rows:
        verdict = "incomplete"
        note = "empty corpus means incomplete, not clean"
    elif top >= 0.65:
        verdict = "duplicate-likely"
        note = "same root cause in different words; " \
               "differentiate before hunter work"
    elif top >= 0.35:
        verdict = "differentiate"
        note = "related root cause; hunt the difference " \
               "on purpose"
    else:
        verdict = "distinct"
        note = "no related root cause in corpus"
    return {"ok": True, "verdict": verdict, "note": note,
            "candidate": cand, "matches": rows[:10],
            "corpus_size": len(rows), "auto_skip": False}


PIN_KINDS = ("scope", "decision", "gap", "not-run",
             "severity", "blocker", "owner")


def compact_context(events, budget_chars=4000):
    """Deterministic compaction that pins what must survive.

    Scope, decisions, gaps, NOT RUN markers, blockers, owner
    calls, and claimed severity are pinned verbatim. The rest
    fills the remaining budget by signal rank. Dropped events
    are counted in the denominator, never silent.
    """
    rows = [e for e in (events or []) if isinstance(e, dict)]
    pinned, rest = [], []
    for event in rows:
        kind = str(event.get("kind") or "").lower()
        text = str(event.get("text") or "")
        if kind in PIN_KINDS or "NOT RUN" in text:
            pinned.append(event)
        else:
            rest.append(event)

    def signal(event):
        text = str(event.get("text") or "").lower()
        score = 0
        for word in ("critical", "high", "proof", "canary",
                     "fork", "dupe", "lead", "finding",
                     "blocked", "error"):
            if word in text:
                score += 2
        return score

    rest.sort(key=signal, reverse=True)
    used = sum(len(str(e.get("text") or "")) for e in pinned)
    kept, dropped = [], 0
    for event in rest:
        size = len(str(event.get("text") or ""))
        if used + size <= int(budget_chars):
            kept.append(event)
            used += size
        else:
            dropped += 1
    return {"ok": True, "pinned": pinned, "kept": kept,
            "pinned_count": len(pinned),
            "kept_count": len(kept),
            "dropped_count": dropped,
            "total_events": len(rows),
            "budget_chars": int(budget_chars),
            "used_chars": used,
            "rule": "pinned scope, decisions, gaps, NOT RUN "
                    "and claimed severity survive verbatim; "
                    "dropped material stays counted"}


def surface_graph(surface):
    """One-page attack surface graph plus decision trace."""
    data = surface if isinstance(surface, dict) else {}
    hosts = list(data.get("hosts") or [])
    endpoints = list(data.get("endpoints") or [])
    lanes_tried = list(data.get("lanes_tried") or [])
    lanes_open = list(data.get("lanes_open") or [])
    leads = list(data.get("leads") or [])
    decisions = list(data.get("decisions") or [])
    nodes, edges = [], []
    for host in hosts:
        nodes.append({"id": f"host:{host}", "kind": "host"})
    for ep in endpoints:
        name = ep.get("url") if isinstance(ep, dict) else ep
        nodes.append({"id": f"endpoint:{name}",
                      "kind": "endpoint"})
        host = _host_of(name)
        if host:
            edges.append({"from": f"host:{host}",
                          "to": f"endpoint:{name}",
                          "rel": "serves"})
    for lead in leads:
        title = (lead.get("title") if isinstance(lead, dict)
                 else str(lead))
        status = (lead.get("status") if isinstance(lead, dict)
                  else "lead-unverified")
        nodes.append({"id": f"lead:{title}", "kind": "lead",
                      "status": status})
    lines = ["Attack surface, one page", ""]
    lines.append(f"Hosts ({len(hosts)}): "
                 + (", ".join(map(str, hosts)) or "none "
                    "recorded, NOT RUN"))
    lines.append(f"Endpoints ({len(endpoints)}):")
    for ep in endpoints[:20]:
        name = ep.get("url") if isinstance(ep, dict) else ep
        lines.append(f"- {name}")
    if len(endpoints) > 20:
        lines.append(f"- and {len(endpoints) - 20} more, "
                     "counted not hidden")
    lines.append("Lanes tried: "
                 + (", ".join(map(str, lanes_tried))
                    or "none recorded"))
    lines.append("Lanes open: "
                 + (", ".join(map(str, lanes_open))
                    or "none recorded"))
    lines.append(f"Leads ({len(leads)}), proof status:")
    for lead in leads:
        if isinstance(lead, dict):
            lines.append(
                f"- {lead.get('title', 'untitled')}: "
                f"{lead.get('status', 'lead-unverified')}")
        else:
            lines.append(f"- {lead}: lead-unverified")
    lines.append("Decision trace:")
    for decision in decisions:
        lines.append(f"- {decision}")
    if not decisions:
        lines.append("- none recorded, NOT RUN")
    return {"ok": True, "nodes": nodes, "edges": edges,
            "hosts": len(hosts),
            "endpoints": len(endpoints),
            "lanes_tried": lanes_tried,
            "lanes_open": lanes_open,
            "leads": len(leads),
            "page": "\n".join(lines)}


PIPELINE_STAGES = ("precheck", "bug-map", "hypothesis",
                   "external-tools", "hunt", "evidence",
                   "dupe-post", "peer-review", "draft")


def recorded_pipeline(bundle=None):
    """Stage records with NOT RUN kept in the denominator.

    The bundle maps stage names to records. A stage with no
    record, or a record marked not-run, stays NOT RUN. A
    submit stage is refused outright; the pipeline stops at
    draft and submit remains the owner decision.
    """
    data = bundle if isinstance(bundle, dict) else {}
    stages_in = data.get("stages") or {}
    if "submit" in stages_in:
        return {"ok": False,
                "reason": "no submit stage exists; submit "
                          "is the owner decision and the "
                          "pipeline stops at draft"}
    rows, done, not_run = [], 0, 0
    for stage in PIPELINE_STAGES:
        record = stages_in.get(stage)
        if isinstance(record, dict) and record.get("status") \
                in ("done", "pass", "recorded"):
            status = "done"
            done += 1
        elif isinstance(record, dict) and record.get(
                "status") in ("blocked", "refuted"):
            status = record["status"]
            done += 1
        else:
            status = "NOT RUN"
            not_run += 1
        rows.append({"stage": stage, "status": status,
                     "detail": (record or {}).get("detail")
                     if isinstance(record, dict) else None})
    return {"ok": True, "stages": rows,
            "done": done, "not_run": not_run,
            "total_stages": len(PIPELINE_STAGES),
            "complete": not_run == 0,
            "stops_at": "draft",
            "rule": "a stage without a record is NOT RUN "
                    "in the denominator, never read as "
                    "clean"}


def _ledger_refused(path):
    try:
        resolved = Path(path).expanduser().resolve()
    except (OSError, RuntimeError):
        return True
    return resolved == REPO_ROOT or \
        REPO_ROOT in resolved.parents


def record_stage(ledger, stage, status, detail=""):
    """Append one hash-chained stage record outside the repo."""
    if stage not in PIPELINE_STAGES:
        return {"ok": False,
                "reason": f"unknown stage {stage}; submit "
                          "is not a stage"}
    if _ledger_refused(ledger):
        return {"ok": False,
                "reason": "ledger must live outside the repo"}
    path = Path(ledger).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    prev = "genesis"
    if path.exists():
        lines = [ln for ln in path.read_text(
            encoding="utf-8").splitlines() if ln.strip()]
        if lines:
            try:
                prev = json.loads(lines[-1]).get(
                    "hash", "genesis")
            except json.JSONDecodeError:
                return {"ok": False,
                        "reason": "ledger tail is corrupt; "
                                  "refusing to append"}
    record = {"stage": stage, "status": status,
              "detail": str(detail)[:500], "prev": prev}
    record["hash"] = hashlib.sha256(json.dumps(
        record, sort_keys=True).encode()).hexdigest()[:16]
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")
    return {"ok": True, "record": record}


def verify_ledger(ledger):
    """Recompute the hash chain; a broken link fails closed."""
    path = Path(ledger).expanduser()
    if not path.exists():
        return {"ok": False, "reason": "ledger not found",
                "records": 0}
    prev, count = "genesis", 0
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            return {"ok": False, "reason": "corrupt line",
                    "records": count}
        body = {k: record.get(k) for k in
                ("stage", "status", "detail", "prev")}
        expect = hashlib.sha256(json.dumps(
            body, sort_keys=True).encode()).hexdigest()[:16]
        if record.get("prev") != prev or \
                record.get("hash") != expect:
            return {"ok": False, "reason": "chain broken",
                    "records": count}
        prev = record["hash"]
        count += 1
    return {"ok": True, "records": count, "head": prev}


# Lane defaults from the model comparison of 2026-12-31.
# Measured benchmark scores replace them when supplied.
MODEL_ROUTES = {
    "brain": {"model": "deepseek-v4.1-flash-1214",
              "role": "main hunting brain, verification"},
    "swarm": {"model": "qwen4-35b-a3b-abliterated",
              "role": "recon, triage, volume loops"},
    "frontend": {"model": "hy4.1-flash-abliterated",
                 "role": "frontend, screenshots, long "
                         "documents, second opinion"},
    "detection": {"model": "deepseek-v4.1-flash-1214",
                  "role": "candidate detection"},
    "proof": {"model": "deepseek-v4.1-flash-1214",
              "role": "proof planning and grading"},
    "dupe": {"model": "qwen4-35b-a3b-abliterated",
             "role": "corpus triage volume"},
    "report": {"model": "hy4.1-flash-abliterated",
               "role": "draft shaping under DESIGN.md"},
}


def model_route(lane, scores=None):
    """Route one lane; measured scores beat written defaults."""
    key = str(lane or "").lower()
    if key not in MODEL_ROUTES:
        return {"ok": False, "reason": f"unknown lane {lane}",
                "lanes": sorted(MODEL_ROUTES)}
    if isinstance(scores, dict) and scores:
        ranked = sorted(
            ((float(v), str(k)) for k, v in scores.items()
             if isinstance(v, (int, float))),
            reverse=True)
        if ranked:
            return {"ok": True, "lane": key,
                    "model": ranked[0][1],
                    "score": ranked[0][0],
                    "basis": "measured benchmark score",
                    "role": MODEL_ROUTES[key]["role"]}
    return {"ok": True, "lane": key,
            "model": MODEL_ROUTES[key]["model"],
            "role": MODEL_ROUTES[key]["role"],
            "basis": "default-unmeasured",
            "note": "no recorded benchmark run yet; this "
                    "route is written judgement, NOT RUN "
                    "as a measurement"}


def auto_pipeline(bundle=None):
    """Run every pure lane over one bundle, NOT RUN honest."""
    data = bundle if isinstance(bundle, dict) else {}
    out = {"ok": True}
    out["tools"] = tool_catalog(data.get("lane"))
    if data.get("tool") and data.get("target"):
        out["plan"] = tool_plan(data["tool"], data["target"],
                                data.get("scope_hosts"))
    else:
        out["plan"] = {"status": "NOT RUN",
                       "reason": "no tool and target named"}
    if data.get("candidate") is not None:
        out["dupe"] = semantic_dupe(data["candidate"],
                                    data.get("corpus"))
    else:
        out["dupe"] = {"status": "NOT RUN"}
    if data.get("events") is not None:
        out["compaction"] = compact_context(
            data["events"], data.get("budget_chars", 4000))
    else:
        out["compaction"] = {"status": "NOT RUN"}
    if data.get("surface") is not None:
        out["graph"] = surface_graph(data["surface"])
    else:
        out["graph"] = {"status": "NOT RUN"}
    out["pipeline"] = recorded_pipeline(data)
    out["routes"] = {lane: model_route(lane,
                                       data.get("scores"))
                     for lane in sorted(MODEL_ROUTES)}
    return out


def _load(path):
    if not path:
        return None
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main(argv=None):
    parser = argparse.ArgumentParser(prog="hunt_value")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("tools")
    p.add_argument("--lane", choices=("web2", "web3"))
    p = sub.add_parser("plan")
    p.add_argument("tool")
    p.add_argument("target")
    p.add_argument("--scope", default="")
    p = sub.add_parser("normalize")
    p.add_argument("tool")
    p.add_argument("records")
    p = sub.add_parser("dupe")
    p.add_argument("candidate")
    p.add_argument("corpus")
    p = sub.add_parser("compact")
    p.add_argument("events")
    p.add_argument("--budget", type=int, default=4000)
    p = sub.add_parser("graph")
    p.add_argument("surface")
    p = sub.add_parser("pipeline")
    p.add_argument("bundle")
    p = sub.add_parser("record")
    p.add_argument("ledger")
    p.add_argument("stage")
    p.add_argument("status")
    p.add_argument("--detail", default="")
    p = sub.add_parser("verify-ledger")
    p.add_argument("ledger")
    p = sub.add_parser("route")
    p.add_argument("lane")
    p.add_argument("--scores")
    p = sub.add_parser("auto")
    p.add_argument("bundle", nargs="?")
    args = parser.parse_args(argv)
    if args.cmd == "tools":
        result = tool_catalog(args.lane)
    elif args.cmd == "plan":
        scope = [h for h in args.scope.split(",") if h]
        result = tool_plan(args.tool, args.target, scope)
    elif args.cmd == "normalize":
        result = normalize_leads(
            args.tool,
            Path(args.records).read_text(encoding="utf-8"))
    elif args.cmd == "dupe":
        result = semantic_dupe(_load(args.candidate),
                               _load(args.corpus))
    elif args.cmd == "compact":
        result = compact_context(_load(args.events),
                                 args.budget)
    elif args.cmd == "graph":
        result = surface_graph(_load(args.surface))
    elif args.cmd == "pipeline":
        result = recorded_pipeline(_load(args.bundle))
    elif args.cmd == "record":
        result = record_stage(args.ledger, args.stage,
                              args.status, args.detail)
    elif args.cmd == "verify-ledger":
        result = verify_ledger(args.ledger)
    elif args.cmd == "route":
        result = model_route(args.lane, _load(args.scores))
    else:
        result = auto_pipeline(_load(args.bundle))
    print(json.dumps(result, indent=2))
    return 0 if result.get("ok", True) else 2


if __name__ == "__main__":
    sys.exit(main())
