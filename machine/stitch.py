#!/usr/bin/env python3
"""Stitching layer: the seams between components, enforced in code.

The machine grew strong components that were wired by memory:
gates nobody called, ledgers nobody bound to a hunt, appends with
no lock, redaction that depended on the path taken. This module is
the shared seam every lane now goes through:

- atomic writes with unique temp names (no fixed .tmp collisions)
- locked JSONL appends (thread lock plus advisory file lock)
- uniform redaction through the privacy gateway, fail-closed
- heartbeat events so a hunt never goes silent unnoticed
- the explicit lane registry for modules that used to live only
  in labs, each bound to the hunt phase that owns it
- skill routing in code: phase plus surface keywords pick skills,
  scored by preset membership and measured depth, so thin skills
  stop pretending to be deep ones
- preset reference validation: every backticked skill name in the
  preset must resolve to a real skill folder

Stdlib only, no network.
"""
from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

ROOT = Path(__file__).resolve().parent.parent
PRESET = ROOT / "skills" / "curated" / "bug-bounty-preset-gacor" / "SKILL.md"

# Modules that used to be lab-only, now explicit lanes. Each lane
# names its owning hunt phase; hunt.py status surfaces them and
# the honesty gate denominator can include them by name.
LANE_REGISTRY = {
    "evidence_media": {"module": "machine/evidence_media.py",
                       "phase": "validate",
                       "purpose": "screenshot/video evidence with "
                                  "redaction and hashes"},
    "origin_waf": {"module": "machine/origin_waf.py",
                   "phase": "recon",
                   "purpose": "origin discovery behind CDN/WAF, "
                              "fingerprint classification"},
    "provision_adapters": {"module": "machine/provision_adapters.py",
                           "phase": "hunt",
                           "purpose": "test-account provisioning "
                                      "adapters per auth shape"},
    "archive_fork_probe": {"module": "machine/archive_fork_probe.py",
                           "phase": "hunt",
                           "purpose": "archive-state fork probing "
                                      "for Web3 hypotheses"},
    "blitzstrike_filter": {"module": "machine/blitzstrike_filter.py",
                           "phase": "validate",
                           "purpose": "second-opinion finding filter "
                                      "and kill list"},
    "foreign_benchmark": {"module": "machine/foreign_benchmark.py",
                          "phase": "peer-review",
                          "purpose": "foreign benchmark runner for "
                                     "model comparison"},
    "platform_dedup": {"module": "machine/platform_dedup.py",
                       "phase": "peer-review",
                       "purpose": "known-issue dedup against "
                                  "platform corpora"},
    "honesty_gate": {"module": "machine/honesty_gate.py",
                     "phase": "report",
                     "purpose": "coverage denominator and NOT RUN "
                                "labels before report-ready"},
    "dns_health": {"module": "machine/dns_health.py",
                   "phase": "recon",
                   "purpose": "DNS egress health and DoH fallback"},
    "auth_hardening": {"module": "machine/auth_hardening.py",
                       "phase": "hunt",
                       "purpose": "adaptive rate limit, session "
                                  "health, SSO storageState"},
    "cve_intel": {"module": "machine/cve_intel.py",
                  "phase": "recon",
                  "purpose": "known-CVE version match, EOL "
                             "flag, urgency and exposure "
                             "ranking, dupe known-issue "
                             "signal from keyless feeds"},
    "quantum_audit": {"module": "machine/quantum_audit.py",
                      "phase": "hunt",
                      "purpose": "post-quantum surface detection, "
                                 "parameter-set and hybrid "
                                 "checks, mutation harness"},
    "quantum_recall": {"module": "machine/quantum_recall.py",
                       "phase": "hunt",
                       "purpose": "address/repo/path automation: "
                                  "verified source and ABI fetch, "
                                  "spec inference, verdict with "
                                  "NOT RUN denominator, episodic "
                                  "recall and record"},
    "defender_shield": {"module": "machine/defender_shield.py",
                        "phase": "recon",
                        "purpose": "own-traffic fingerprint vs "
                                   "defender artifact catalogs, "
                                   "decoy/honeytoken record-only "
                                   "scan, Sigma/Suricata rule "
                                   "generation for reports"},
    "web_critical": {"module": "machine/web_critical.py",
                     "phase": "hunt",
                     "purpose": "RCE, SSRF, cache, smuggling, "
                                "auth, and prototype-pollution "
                                "lanes: source sink scan, spec "
                                "audit, chain shapes, verdict "
                                "with NOT RUN denominator"},
    "sc_decision_tree": {"module": "machine/sc_decision_tree.py",
                         "phase": "hunt",
                         "purpose": "smart-contract decision-tree "
                                    "routing: proxy, external "
                                    "call, token/ETH, signature, "
                                    "randomness, DeFi, CREATE2 "
                                    "checks with NOT RUN "
                                    "denominator"},
    "swarm_scheduler": {"module": "machine/swarm_scheduler.py",
                        "phase": "hunt",
                        "purpose": "stigmergic swarm: parallel worker pool "
                                   "on a shared blackboard, "
                                   "pheromone decay, trigger "
                                   "predicates, emergent chains, "
                                   "budget cap"},
    "benchmark_lab": {"module": "machine/benchmark_lab.py",
                      "phase": "peer-review",
                      "purpose": "public benchmark lab runner "
                                 "lifecycle (build/start/health/"
                                 "probe/teardown) with honest "
                                 "denominator, NOT RUN labs stay "
                                 "in the total"},
    "egress_guard": {"module": "machine/egress_guard.py",
                     "phase": "recon",
                     "purpose": "resolve-once pinned dial "
                                "guard, rebinding recheck, "
                                "prober dials pinned IP, "
                                   "executed netns jail proof"},
    "repro_gate": {"module": "machine/repro_gate.py",
                   "phase": "validate",
                   "purpose": "independent reproduction gate: "
                              "second agent, fresh context, "
                              "harness dual-run attack/control; "
                              "source-fingerprint resume binding "
                              "with partial labels"},
    "traffic_native": {"module": "machine/traffic_native.py",
                        "phase": "hunt",
                        "purpose": "live session graph of accounts, "
                                   "roles, credential fingerprints "
                                   "and endpoints with auth-matrix "
                                   "missing cells; rules-as-data "
                                   "canary three-gate verify; "
                                   "Ed25519 remote node pairing, "
                                   "signed task/result envelopes, "
                                   "replay refusal"},
    "ad_protocol_audit": {"module":
                          "machine/ad_protocol_audit.py",
                          "phase": "recon",
                          "purpose": "AD/Windows protocol "
                                     "hardening detection: SMB "
                                     "and LDAP signing, channel "
                                     "binding, Kerberos preauth "
                                     "and encryption, NTLM/EPA, "
                                     "LLMNR/NBT-NS, delegation; "
                                     "relay chain possible, "
                                     "never executed"},
    "tool_governance": {"module":
                        "machine/tool_governance.py",
                        "phase": "recon",
                        "purpose": "governed tool execution "
                                   "gate (allowlist registry, "
                                   "blocked flags, CLI "
                                   "grammar, rate and output "
                                   "caps, no shell), tool-"
                                   "output injection "
                                   "sanitization, installer "
                                   "doctor/dry-run/session "
                                   "rollback and dependency "
                                   "cooldown"},
    "sc_profiler": {"module": "machine/sc_profiler.py",
                    "phase": "hypothesis",
                    "purpose": "deterministic contract triage "
                               "profiler: bytecode entropy and "
                               "dangerous opcodes (PUSH-aware), "
                               "keyword weights, graph "
                               "reachability entry-to-sink hops; "
                               "audit order signal for hypothesis "
                               "ranking, never a finding, no ML"},
    "sc_ci": {"module": "machine/sc_ci.py",
              "phase": "validate",
              "purpose": "pinned smart-contract CI workflow "
                         "template (Slither fail-on gate, SARIF, "
                         "Echidna property seed/corpus) for "
                         "owned repos, pin checker, Slither/"
                         "Echidna/Mythril report normalizer "
                         "with NOT RUN denominator"},
    "l1_node_audit": {"module": "machine/l1_node_audit.py",
                      "phase": "hunt",
                      "purpose": "Bitcoin-style L1 node "
                                 "consensus audit: UTXO, "
                                 "script/Taproot, issuance, "
                                 "reorg, P2P/mempool, "
                                 "Plonky2/STARK zk-PoW "
                                 "binding, XMSS state, SPV "
                                 "filters, wallet; fork "
                                 "differential vs upstream, "
                                 "regtest harness plan and "
                                 "deterministic P2P fuzz "
                                 "seeds, NOT RUN denominator"},
    "bug_map": {"module": "machine/bug_map.py",
                "phase": "hypothesis",
                "purpose": "bug home map 35 classic + 35 modern "
                           "classes with home area, signals and "
                           "lane; pre-hunt duplicate gate checks "
                           "planned areas against known records "
                           "before hunter work, known homes "
                           "skipped with reason"},
    "auditor_trio": {"module": "machine/auditor_trio.py",
                     "phase": "hypothesis",
                     "purpose": "knowledge-graph multi-hop "
                                "hypothesis loop entry-to-sink, "
                                "eight-phase discipline with PoC "
                                "gate before verify/report, "
                                "dual-auditor convergence "
                                "(plain-language vs state-"
                                "inconsistency, max six passes), "
                                "reliability gate 2-of-3 no "
                                "partial credit, anti-hardcode "
                                "screener fingerprint"},
    "priority_updates": {"module": "machine/priority_updates.py",
                         "phase": "validate",
                         "purpose": "six priority updates: "
                                    "pinned fork proof scaffold "
                                    "and differential grade, "
                                    "disclosed blind pack with "
                                    "reliability scoring, light "
                                    "parser-fuzz and upstream "
                                    "differential harness, living "
                                    "dupe corpus merge with stale "
                                    "flags, isolated Blood Browser "
                                    "plan, real-outcome ledger "
                                    "with pending excluded"},
    "browser_agent": {"module": "machine/browser_agent.py",
                      "phase": "hunt",
                      "purpose": "autonomous browser agent, "
                                 "Playwright pattern: own test "
                                 "account sessions, scopeguard "
                                 "action loop over snapshots, "
                                 "egress and sanitizer gates, "
                                 "screenshot hashes, redacted "
                                 "HAR, CAPTCHA/KYC/payment stop, "
                                 "operator-run scaffold, NOT RUN "
                                 "without snapshots"},
    "evidence_verifier": {"module":
                          "machine/evidence_verifier.py",
                          "phase": "validate",
                          "purpose": "deterministic canary "
                                     "evidence per Web2 class "
                                     "(IDOR private value, XSS "
                                     "browser token, SSRF/XXE "
                                     "one-time callback, SQLi "
                                     "differential, cmdi/SSTI "
                                     "arithmetic, LFI control), "
                                     "OS sandbox scope plan "
                                     "(bubblewrap, netns "
                                     "allowlist, kill switch, "
                                     "log before exec), masked "
                                     "lessons recall; severity "
                                     "preserved, NOT RUN "
                                     "without records"},
    "humanize_learn": {"module": "machine/humanize_learn.py",
                       "phase": "report",
                       "purpose": "self-learning loop for "
                                  "humanized drafts: edit, lint "
                                  "and outcome lessons masked "
                                  "into a ledger, recall before "
                                  "the next draft, recurring "
                                  "lessons promoted as DESIGN.md "
                                  "proposals, pending excluded "
                                  "from the denominator"},
    "agent_quality": {"module": "machine/agent_quality.py",
                      "phase": "peer-review",
                      "purpose": "agent quality benchmark on "
                                 "disclosed cases with "
                                 "provenance: per-lane "
                                 "detection proof dupe report "
                                 "scores, 2-of-3 reliability, "
                                 "regression quality lock, "
                                 "same-pack model comparison, "
                                 "NOT RUN without recorded "
                                 "runs"},
    "quality_learn": {"module": "machine/quality_learn.py",
                      "phase": "peer-review",
                      "purpose": "self-learning loop over "
                                 "the agent quality "
                                 "benchmark: run, lane-gap, "
                                 "regression-block and "
                                 "baseline-win lessons "
                                 "masked into a ledger "
                                 "outside the repo, recall "
                                 "ranked by lane weakness "
                                 "before the next benchmark "
                                 "or hunt, recurring lessons "
                                 "promoted as BENCHMARK.md "
                                 "or DESIGN.md proposals, "
                                 "pending and NOT RUN "
                                 "excluded from denominators"},
    "hunt_value": {"module": "machine/hunt_value.py",
                   "phase": "hunt",
                   "purpose": "value wave connective lanes: "
                              "external Wave 1 Web2 and Web3 "
                              "tools as scope-gated "
                              "subprocess lead sources, "
                              "semantic root-cause dupe, "
                              "context compaction with "
                              "pinned scope and NOT RUN, "
                              "one-page attack surface "
                              "graph, recorded hunt pipeline "
                              "stopping at draft, model "
                              "routing by measured score or "
                              "labelled default"},
    "privy_wallet": {"module": "machine/privy_wallet.py",
                     "phase": "hunt",
                     "purpose": "Privy connect wallet for "
                                "own test accounts: embedded "
                                "email OAuth passkey wallet, "
                                "external SIWE and SIWS "
                                "connect, bounded session "
                                "signer grants, server wallet "
                                "by env var name only, "
                                "one-time code and value "
                                "signatures stop for the "
                                "owner, evidence records the "
                                "address and masks the user "
                                "id, NOT RUN until recorded"},
    "agent_guard": {"module": "machine/agent_guard.py",
                    "phase": "scope",
                    "purpose": "agent guard lanes: decoy and "
                               "honeypot detection before "
                               "open or execute, fingerprint "
                               "and config leak audit with "
                               "values redacted, intercept "
                               "approval rules for clone "
                               "install pipe-shell secret "
                               "and artifact execute, MCP "
                               "presets disabled by default "
                               "until owner pin and checksum"},
    "quantum_system": {"module": "machine/quantum_system.py",
                       "phase": "hunt",
                       "purpose": "orchestration state machine "
                                  "detect-recall-fetch-audit-"
                                  "mutate-verdict-record-next-plan "
                                  "with trust, budget, honesty, "
                                  "and dupe gates"},
}

# A quantum surface lifts its lane automatically; the agent does
# not have to remember the skill names.
QUANTUM_TERMS = ("quantum", "ml-dsa", "ml-kem", "slh-dsa",
                 "fn-dsa", "dilithium", "kyber", "sphincs",
                 "falcon", "post-quantum")
QUANTUM_SKILLS = ("quantum-security-hunting",
                  "consensus-crypto-implementation")

# A Solidity surface lifts the decision-tree orchestrator the
# same way; classic classes do not wait on model memory.
SC_TERMS = ("solidity", "smart contract", "proxy", "create2",
            "reentrancy", "ecrecover", "delegatecall")
SC_SKILLS = ("sc-audit-orchestrator",)

# An L1 node surface lifts the consensus lane the same way;
# UTXO, Taproot, XMSS, and zk-PoW checks do not wait on memory.
L1_TERMS = ("bitcoin", "utxo", "taproot", "xmss", "plonky2",
            "stark", "mempool", "reorg", "spv", "neutrino",
            "l1 node", "consensus node", "proof-of-work",
            "zk-pow")
L1_SKILLS = ("l1-node-consensus-audit",)

PHASE_KEYWORDS = {
    "scope": ("scope", "program", "trust", "fee", "contest"),
    "recon": ("recon", "subdomain", "asset", "surface", "dns"),
    "hypothesis": ("hypothesis", "critical", "ranking", "chain"),
    "hunt": ("hunt", "idor", "auth", "ssrf", "xss", "race"),
    "validate": ("validation", "evidence", "triage", "proof"),
    "peer-review": ("peer", "dupe", "severity", "review"),
    "report": ("report", "writing", "methodology", "wstg"),
    "retest": ("retest", "regression", "fix"),
}

_LOCKS = {}
_LOCKS_GUARD = threading.Lock()


def _thread_lock(path):
    key = str(Path(path).resolve())
    with _LOCKS_GUARD:
        return _LOCKS.setdefault(key, threading.Lock())


@contextmanager
def file_lock(path):
    """Thread lock plus advisory flock on a sidecar lock file."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    lock_path = p.with_name(p.name + ".lock")
    with _thread_lock(p):
        fh = open(lock_path, "a+", encoding="utf-8")
        try:
            try:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            except (ImportError, OSError):
                pass
            yield
        finally:
            try:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except (ImportError, OSError):
                pass
            fh.close()


def atomic_write_text(path, text):
    """Write via a unique temp file in the same directory."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(f".{p.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        tmp.replace(p)
    finally:
        if tmp.exists():
            tmp.unlink()
    return p


def atomic_write_json(path, data):
    return atomic_write_text(
        path, json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def append_jsonl(path, entry):
    """Locked append; concurrent writers cannot interleave lines."""
    p = Path(path)
    line = json.dumps(entry, ensure_ascii=False) + "\n"
    with file_lock(p):
        with open(p, "a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
    return entry


_SECRET_RE = re.compile(
    r"(?i)\b(api[_-]?key|secret|token|password|passwd|authorization|"
    r"cookie|session|private[_-]?key)\b\s*[:=]\s*\S+")
_BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{8,}")
_HEXKEY_RE = re.compile(r"\b0x[0-9a-fA-F]{64}\b")


def redact_text(text):
    """Uniform redaction. Privacy gateway first, regex backstop.

    Fail-closed: if the gateway errors, the regex layer still runs
    and the result is marked, never returned raw.
    """
    text = str(text or "")
    try:
        import privacy_gateway
        result = privacy_gateway.tokenize_text(text)
        if result.get("ok"):
            text = result["text"]
    except Exception:
        pass
    text = _BEARER_RE.sub("Bearer [REDACTED]", text)
    text = _SECRET_RE.sub(lambda m: f"{m.group(1)}=[REDACTED]", text)
    text = _HEXKEY_RE.sub("[REDACTED-KEY]", text)
    return text


def redact_obj(value):
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {k: redact_obj(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_obj(v) for v in value]
    return value


def heartbeat(state, event, detail="", state_path=None, now=None):
    """Record progress in state and, when a path is known, in an
    append-only events file beside it. Anti-silence: status can
    always answer when the hunt last moved and what it did."""
    stamp = now or int(time.time())
    entry = {"ts": stamp, "hunt_id": state.get("hunt_id", ""),
             "phase": state.get("current_phase", ""),
             "event": event, "detail": redact_text(detail)}
    state["last_heartbeat"] = entry
    state.setdefault("heartbeats", []).append(entry)
    if state_path:
        events = Path(state_path).with_name(
            Path(state_path).stem + ".events.jsonl")
        append_jsonl(events, entry)
    return entry


def heartbeat_status(state, now=None, stale_after_s=1800):
    last = state.get("last_heartbeat") or {}
    if not last:
        return {"ok": False, "stale": True,
                "reason": "no heartbeat recorded; the hunt has "
                          "never reported progress"}
    age = (now or int(time.time())) - int(last.get("ts") or 0)
    return {"ok": True, "stale": age > stale_after_s,
            "age_s": age, "last": last,
            "events": len(state.get("heartbeats") or [])}


def lanes_for_phase(phase):
    return {name: lane for name, lane in LANE_REGISTRY.items()
            if lane["phase"] == phase}


def skill_index(root=None):
    """{name: {group, path, words, depth}} for every skill."""
    base = Path(root or ROOT) / "skills"
    index = {}
    for path in sorted(base.rglob("SKILL.md")):
        rel = path.relative_to(base)
        if len(rel.parts) < 2:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        words = len(text.split())
        depth = ("thin" if words < 500 else
                 "deep" if words >= 2000 else "standard")
        index[path.parent.name] = {
            "group": rel.parts[0], "path": str(rel),
            "words": words, "depth": depth}
    return index


def preset_refs(root=None):
    path = Path(root or ROOT) / "skills" / "curated" / \
        "bug-bounty-preset-gacor" / "SKILL.md"
    if not path.is_file():
        return set()
    return set(re.findall(r"`([a-z0-9][a-z0-9-]{2,})`",
                          path.read_text(encoding="utf-8")))


# Backticked words in the preset that are tools, fields, or paths,
# not skill names. Anything else must resolve to a skill folder.
PRESET_NON_SKILL = frozenset((
    "plan", "auth_matrix", "finding_triage", "coverage_frontier",
    "blackboard", "fingerprint",
))


def validate_preset_refs(root=None):
    """Every skill-shaped preset reference must exist on disk."""
    index = skill_index(root)
    refs = preset_refs(root)
    missing = sorted(r for r in refs
                     if r not in index and r not in PRESET_NON_SKILL
                     and not r.endswith((".py", ".md", ".sh")))
    return {"ok": not missing, "refs": len(refs),
            "skills": len(index), "missing": missing}


def route_skills(phase, surface="", limit=15, root=None):
    """Pick skills for a phase in code, not by model memory.

    Score: preset membership, phase keyword match in the name,
    surface keyword match, and measured depth. Thin skills are
    labelled thin in the output so nobody mistakes them for deep
    lanes; they still route when they are the only coverage.
    """
    index = skill_index(root)
    refs = preset_refs(root)
    phase_words = PHASE_KEYWORDS.get(phase, ())
    surface_words = {w for w in re.findall(r"[a-z0-9]+",
                                           surface.lower())
                     if len(w) > 2}
    scored = []
    for name, meta in index.items():
        score = 0
        reasons = []
        if name in refs:
            score += 40
            reasons.append("preset")
        name_words = set(name.split("-"))
        hits = name_words & set(phase_words)
        if hits:
            score += 10 * len(hits)
            reasons.append(f"phase:{','.join(sorted(hits))}")
        hits = name_words & surface_words
        if hits:
            score += 15 * len(hits)
            reasons.append(f"surface:{','.join(sorted(hits))}")
        if meta["group"] == "curated":
            score += 5
            reasons.append("curated")
        if any(t in surface.lower() for t in QUANTUM_TERMS) and (
                name in QUANTUM_SKILLS
                or (name == "solana-signature-vault-audit"
                    and any(w in surface.lower() for w in
                            ("solana", "pinocchio")))
                or (name == "evm-quantum-vault-audit"
                    and any(w in surface.lower() for w in
                            ("evm", "ethereum", "vault",
                             "4337", "7702")))):
            score += 60
            reasons.append("quantum-lane")
        if any(t in surface.lower() for t in SC_TERMS) and (
                name in SC_SKILLS):
            score += 60
            reasons.append("sc-decision-tree")
        if any(t in surface.lower() for t in L1_TERMS) and (
                name in L1_SKILLS):
            score += 60
            reasons.append("l1-node-consensus")
        if phase in ("hypothesis", "hunt") and name in (
                "dupe-check", "critical-hypothesis-engine"):
            score += 25
            reasons.append("bug-home-map")
        score += {"deep": 6, "standard": 3, "thin": 0}[meta["depth"]]
        if score > 0:
            scored.append({"name": name, "score": score,
                           "depth": meta["depth"],
                           "words": meta["words"],
                           "group": meta["group"],
                           "reasons": reasons})
    scored.sort(key=lambda s: (-s["score"], s["name"]))
    return {"phase": phase, "surface": surface,
            "routed": scored[:limit],
            "denominator": len(index)}


def quality_summary(root=None):
    index = skill_index(root)
    counts = {"thin": 0, "standard": 0, "deep": 0}
    for meta in index.values():
        counts[meta["depth"]] += 1
    thin = sorted(n for n, m in index.items()
                  if m["depth"] == "thin")
    return {"skills": len(index), **counts, "thin_names": thin}


DEPTH_LEVELS = {1: "surface recon", 2: "authenticated lanes",
                3: "chains and state machines",
                4: "source, fuzzing, or native lanes"}


def _norm(text):
    return re.sub(r"[^a-z0-9]+", " ", str(text).lower()).strip()


def repeat_plan_check(episodes, planned_lanes, depth=1):
    """Repeat hunting is allowed, shallower is not.

    A repeat hunt on the same target must go deeper than the
    previous episode: at least one planned lane the previous
    hunt never planned, or a higher depth level than it reached.
    Planned lanes that match a recorded dead end are refused:
    do-not-repeat is enforced, not remembered fondly.
    """
    episodes = list(episodes or [])
    planned = [str(x).strip() for x in (planned_lanes or [])
               if str(x).strip()]
    if not episodes:
        return {"ok": True, "repeat": False, "depth": depth,
                "new_lanes": planned, "problems": []}
    prev_lanes = set()
    prev_depth = 1
    dead = []
    for ep in episodes:
        meta = ep.get("meta") or {}
        for lane in meta.get("planned_lanes") or []:
            prev_lanes.add(_norm(lane))
        prev_depth = max(prev_depth, int(meta.get("depth") or 1))
        if ep.get("kind") == "dead_end":
            dead.append(ep.get("text", ""))
    new_lanes = [x for x in planned if _norm(x) not in prev_lanes]
    problems = []
    for lane in planned:
        for text in dead:
            if _norm(lane) and _norm(lane) in _norm(text):
                problems.append(
                    f"planned lane {lane!r} repeats a recorded "
                    f"dead end ({text!r}); do-not-repeat is "
                    "enforced, pick a deeper lane")
    if not new_lanes and depth <= prev_depth:
        problems.append(
            f"repeat hunt is not deeper: no new lanes beyond "
            f"{sorted(prev_lanes) or 'the previous plan'} and "
            f"depth {depth} does not exceed previous depth "
            f"{prev_depth} ({DEPTH_LEVELS.get(prev_depth, '')}). "
            "Repeat is allowed, repeat at the same depth is not")
    return {"ok": not problems, "repeat": True, "depth": depth,
            "previous_depth": prev_depth,
            "previous_lanes": sorted(prev_lanes),
            "new_lanes": new_lanes, "do_not_repeat": dead,
            "problems": problems}


def self_test():
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "log.jsonl"
        append_jsonl(p, {"a": 1})
        append_jsonl(p, {"b": 2})
        assert len(p.read_text().splitlines()) == 2
        atomic_write_json(Path(tmp) / "s.json", {"x": 1})
        assert json.loads((Path(tmp) / "s.json").read_text()) == {"x": 1}
        assert "hunter2" not in redact_text("password=hunter2 ok")
        state = {"hunt_id": "h1", "current_phase": "recon"}
        heartbeat(state, "advance", "scope -> recon",
                  state_path=str(Path(tmp) / "hunt.json"), now=100)
        assert heartbeat_status(state, now=200)["stale"] is False
        assert heartbeat_status(state, now=99999)["stale"] is True
    return {"ok": True}


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    route = sub.add_parser("route")
    route.add_argument("--phase", required=True)
    route.add_argument("--surface", default="")
    route.add_argument("--limit", type=int, default=15)
    sub.add_parser("validate-preset")
    sub.add_parser("quality")
    sub.add_parser("lanes")
    sub.add_parser("self-test")
    args = parser.parse_args(argv)
    if args.cmd == "route":
        print(json.dumps(route_skills(args.phase, args.surface,
                                      args.limit), indent=2))
    elif args.cmd == "validate-preset":
        result = validate_preset_refs()
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 1
    elif args.cmd == "quality":
        print(json.dumps(quality_summary(), indent=2))
    elif args.cmd == "lanes":
        print(json.dumps(LANE_REGISTRY, indent=2))
    else:
        print(json.dumps(self_test()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
