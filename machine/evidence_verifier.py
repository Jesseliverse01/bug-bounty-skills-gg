#!/usr/bin/env python3
"""Evidence verifier, OS sandbox scope, masked lessons.

Own-written lane taking three patterns as ideas only: a model
never decides a bug, deterministic canary evidence does; scope
is enforced by the operating system, not by agent intent; wins
become masked lessons loaded on the next matching hunt.

Stdlib only, offline, nothing here dials a target:

1. Canary evidence. ``canary_plan`` mints a per-class challenge
   whose expected value stays with the verifier as a hash.
   ``verify_evidence`` grades a recorded observation per class:
   IDOR private value taken by another own test account, XSS
   executed in a real browser with the verifier's token, SSRF
   and XXE one-time callback, SQLi boolean/time differential,
   command injection and SSTI arithmetic canary, LFI marker
   with an inert nonexistent-name control. Missing records are
   NOT RUN, mismatches are refuted, other classes stay leads.
   Claimed severity is preserved verbatim; this gate never
   overwrites it.
2. Sandbox scope plan. ``sandbox_plan`` validates an OS-level
   containment spec fail-closed (scope hosts named, home and
   secrets hidden, only the hunt directory writable, network
   default-deny with a scope allowlist, kill switch, log before
   exec, resource limits) and emits a bubblewrap argv plus a
   netns/nftables plan for the operator to run. Generating the
   plan runs nothing; status is NOT RUN until the operator
   records a contained run. ``command_check`` grades one argv
   against the plan before it may execute.
3. Masked lessons. ``lesson_record`` masks hosts, emails, IPs,
   tokens, cookies, and keys out of a win before it is stored,
   fingerprints it for dedupe, and ``recall_lessons`` ranks
   stored lessons against an observed surface. A lesson that
   still carries a secret pattern is refused, never stored.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))

CANARY_CLASSES = ("idor", "xss", "ssrf", "xxe", "sqli",
                  "cmdi", "ssti", "lfi")
ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]*$")
HOST_OK = re.compile(r"^(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)+$")

MASK_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?"
                r"-----END [A-Z ]*PRIVATE KEY-----", re.S),
     "[private-key]"),
    (re.compile(r"\b(?:sk|pk|ghp|gho|xox[baprs])[-_]"
                r"[A-Za-z0-9_-]{8,}\b"), "[token]"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"),
     "Bearer [token]"),
    (re.compile(r"(?i)\b(cookie|set-cookie|authorization|"
                r"x-api-key)\s*[:=]\s*\S+"), r"\1=[redacted]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+"
                r"\.[A-Za-z]{2,}\b"), "[email]"),
    (re.compile(r"https?://[^\s/\"']+"), "[host]"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[ip]"),
    (re.compile(r"\b0x[0-9a-fA-F]{40,}\b"), "[hex]"),
    (re.compile(r"\b[A-Za-z0-9+/=_-]{40,}\b"), "[secret]"),
]
SECRET_LEFT = re.compile(
    r"(?i)(bearer\s+(?!\[token\])\S{8,}|"
    r"cookie\s*[:=]\s*(?!\[redacted\])\S+|"
    r"-----BEGIN|sk-[A-Za-z0-9]{8,})")


def _hash(obj):
    raw = json.dumps(obj, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()


def _value_hash(value):
    return hashlib.sha256(str(value).encode()).hexdigest()


# --- 1. Canary evidence -------------------------------------------

def canary_plan(bug_class, seed):
    """Mint a challenge; expected value stays a verifier hash."""
    cls = str(bug_class or "").lower()
    if cls not in CANARY_CLASSES:
        return {"verdict": "lead-only", "class": cls,
                "reason": "no canary checker for this class; "
                          "report as lead, not finding"}
    if not seed:
        return {"verdict": "rejected", "class": cls,
                "reason": "seed required; canary must be unique "
                          "per hunt and known only to verifier"}
    token = _hash({"class": cls, "seed": str(seed)})[:24]
    plan = {"verdict": "canary", "class": cls,
            "canary_id": _hash(token)[:16],
            "expected_hash": _value_hash(token)}
    if cls in ("cmdi", "ssti"):
        a = int(token[:6], 16) % 900 + 100
        b = int(token[6:12], 16) % 900 + 100
        plan["operands"] = [a, b]
        plan["expected_hash"] = _value_hash(a * b)
        plan["challenge"] = f"server computes {a}*{b}; only "
        plan["challenge"] += "the verifier holds the result"
    elif cls == "idor":
        plan["challenge"] = ("plant the canary as a private "
                             "value on own account A; account B "
                             "must read it back")
    elif cls == "xss":
        plan["challenge"] = ("script executes in a real browser "
                             "and reports the canary token")
    elif cls in ("ssrf", "xxe"):
        plan["challenge"] = ("server calls the one-time canary "
                             "address exactly once")
    elif cls == "sqli":
        plan["challenge"] = ("boolean true/false differential "
                             "plus time delay over threshold, "
                             "control inert")
    elif cls == "lfi":
        plan["challenge"] = ("passwd marker read back; a "
                             "nonexistent name stays inert")
    # The plaintext token is the verifier's secret; the hunter
    # receives the challenge, never the expected value.
    plan["token_for_verifier_only"] = token
    return plan


def _check(name, ok, detail=""):
    return {"check": name, "ok": bool(ok), "detail": detail}


def verify_evidence(record):
    """Grade one recorded observation deterministically."""
    record = record or {}
    cls = str(record.get("class") or "").lower()
    base = {"class": cls,
            "severity": record.get("severity"),
            "claimed_severity": record.get("severity"),
            "severity_preserved": True}
    if cls not in CANARY_CLASSES:
        return {**base, "verdict": "lead",
                "reason": "no canary checker; lead, not finding"}
    obs = record.get("observed") or {}
    ctrl = record.get("negative_control") or {}
    expected = record.get("expected_hash") or ""
    if not obs:
        return {**base, "verdict": "incomplete",
                "status": "NOT RUN",
                "reason": "no observation recorded"}
    checks = []
    if cls == "idor":
        checks.append(_check(
            "different own accounts",
            obs.get("owner_account") and
            obs.get("attacker_account") and
            obs["owner_account"] != obs["attacker_account"]))
        checks.append(_check(
            "private value hash matches canary",
            expected and
            obs.get("private_value_hash") == expected))
        checks.append(_check(
            "negative control denied",
            ctrl.get("denied") is True))
        if obs.get("mutated"):
            checks.append(_check(
                "mutated field restored",
                obs.get("restored") is True))
    elif cls == "xss":
        checks.append(_check("executed in browser",
                             obs.get("executed") is True))
        checks.append(_check(
            "reported token hash matches canary",
            expected and obs.get("token_hash") == expected))
        checks.append(_check(
            "browser evidence hashed",
            len(str(obs.get("evidence_hash") or "")) == 64))
        checks.append(_check(
            "inert control did not execute",
            ctrl.get("executed") is False))
    elif cls in ("ssrf", "xxe"):
        checks.append(_check(
            "callback token hash matches canary",
            expected and obs.get("token_hash") == expected))
        checks.append(_check(
            "one-time callback fired exactly once",
            obs.get("callback_count") == 1))
        checks.append(_check(
            "negative control silent",
            ctrl.get("callback_count", 0) == 0))
    elif cls == "sqli":
        if obs.get("value_hash") is not None:
            checks.append(_check(
                "extracted value hash matches canary",
                expected and obs["value_hash"] == expected))
        else:
            checks.append(_check(
                "boolean differential",
                obs.get("true_response") is True and
                obs.get("false_response") is False))
            threshold = float(obs.get("threshold_s") or 2.0)
            checks.append(_check(
                "time delay over threshold",
                float(obs.get("delay_s") or 0) >= threshold))
            checks.append(_check(
                "control delay inert",
                float(ctrl.get("delay_s") or 0) < threshold))
    elif cls in ("cmdi", "ssti"):
        result = obs.get("result")
        checks.append(_check(
            "arithmetic result hash matches canary",
            expected and result is not None and
            _value_hash(result) == expected))
        checks.append(_check(
            "control did not compute",
            ctrl.get("result") is None or
            _value_hash(ctrl.get("result")) != expected))
    elif cls == "lfi":
        checks.append(_check(
            "passwd marker present",
            obs.get("root_entry") is True and
            obs.get("uid_zero") is True))
        checks.append(_check(
            "nonexistent-name control inert",
            ctrl.get("root_entry") is False))
    failed = [c["check"] for c in checks if not c["ok"]]
    verdict = "proven" if not failed else "refuted"
    return {**base, "verdict": verdict, "checks": checks,
            "failed": failed,
            "evidence_hash": _hash({"class": cls, "obs": obs,
                                    "ctrl": ctrl}),
            "note": "proven means canary evidence matched; "
                    "severity stays the hunter's claim"}


# --- 2. Sandbox scope plan ----------------------------------------

def sandbox_plan(spec):
    spec = spec or {}
    hosts = [str(h).strip().lower()
             for h in spec.get("scope_hosts") or []]
    plan = {
        "scope_hosts": hosts,
        "workdir": spec.get("workdir") or "/tmp/hunt",
        "hide_home": spec.get("hide_home", True),
        "hide_secrets": spec.get("hide_secrets", True),
        "writable": spec.get("writable") or ["workdir"],
        "network": spec.get("network") or "deny-except-scope",
        "kill_switch": spec.get("kill_switch", True),
        "log_before_exec": spec.get("log_before_exec", True),
        "env_allowlist": spec.get("env_allowlist") or [],
        "limits": {"cpu_s": int(spec.get("cpu_s") or 300),
                   "mem_mb": int(spec.get("mem_mb") or 1024),
                   "wall_s": int(spec.get("wall_s") or 1800)},
        "ports": spec.get("ports") or [443],
    }
    plan["validation"] = validate_sandbox(plan)
    if plan["validation"]["verdict"] == "valid":
        plan["bubblewrap_argv"] = _bwrap_argv(plan)
        plan["network_plan"] = _network_plan(plan)
        plan["status"] = ("NOT RUN until the operator runs a "
                          "contained command and records it")
    return plan


def validate_sandbox(plan):
    plan = plan or {}
    problems = []
    hosts = plan.get("scope_hosts") or []
    if not hosts:
        problems.append("scope hosts required; network stays "
                        "off until scope is named")
    for host in hosts:
        if not HOST_OK.fullmatch(host):
            problems.append(f"scope host not a hostname: {host}")
    if not plan.get("hide_home"):
        problems.append("home must be hidden from the sandbox")
    if not plan.get("hide_secrets"):
        problems.append("API keys and secrets must be hidden")
    writable = plan.get("writable") or []
    if writable != ["workdir"]:
        problems.append("only the hunt workdir may be writable")
    if plan.get("network") != "deny-except-scope":
        problems.append("network must default-deny with a "
                        "scope allowlist")
    if not plan.get("kill_switch"):
        problems.append("kill switch required")
    if not plan.get("log_before_exec"):
        problems.append("every command logged before it runs")
    for name in plan.get("env_allowlist") or []:
        if not ENV_NAME.fullmatch(str(name)):
            problems.append(f"env allowlist takes names only: "
                            f"{name}")
    limits = plan.get("limits") or {}
    for key in ("cpu_s", "mem_mb", "wall_s"):
        if int(limits.get(key) or 0) <= 0:
            problems.append(f"limit {key} must be positive")
    return {"verdict": "valid" if not problems else "rejected",
            "problems": problems}


def _bwrap_argv(plan):
    return [
        "bwrap",
        "--unshare-user", "--unshare-pid", "--unshare-ipc",
        "--unshare-uts", "--unshare-cgroup",
        "--die-with-parent", "--new-session",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/lib", "/lib",
        "--ro-bind", "/lib64", "/lib64",
        "--ro-bind", "/bin", "/bin",
        "--ro-bind", "/etc/ssl", "/etc/ssl",
        "--tmpfs", "/home",
        "--tmpfs", "/root",
        "--proc", "/proc",
        "--dev", "/dev",
        "--bind", plan["workdir"], "/hunt",
        "--chdir", "/hunt",
        "--clearenv",
        "--setenv", "HOME", "/hunt",
        "--setenv", "PATH", "/usr/bin:/bin",
        "--",
    ]


def _network_plan(plan):
    rules = ["policy drop on output",
             "allow loopback",
             "allow established/related"]
    for host in plan["scope_hosts"]:
        for port in plan["ports"]:
            rules.append(
                f"allow tcp dport {port} to pinned IPs of "
                f"{host} (resolve and pin before the run; "
                "DNS rebinding cannot widen scope)")
    return {"mechanism": "separate netns plus nftables",
            "rules": rules,
            "note": "bubblewrap alone does not filter network; "
                    "the netns allowlist is the enforcement"}


def command_check(plan, argv):
    """Grade one argv against a validated sandbox plan."""
    plan = plan or {}
    if (plan.get("validation") or {}).get("verdict") != "valid":
        plan = sandbox_plan(plan)
        if plan["validation"]["verdict"] != "valid":
            return {"verdict": "rejected", "plan": plan}
    argv = [str(a) for a in argv or []]
    if not argv:
        return {"verdict": "rejected",
                "reason": "empty command"}
    problems = []
    for arg in argv:
        host = urlsplit(arg).hostname if "://" in arg else None
        if host:
            ok = any(host == h.lstrip("*.") or
                     host.endswith("." + h.lstrip("*."))
                     for h in plan["scope_hosts"])
            if not ok:
                problems.append(f"host out of scope: {host}")
        if arg.startswith(("~", "/home/", "/root/")):
            problems.append(f"path escapes sandbox: {arg}")
    record = {"argv": argv, "plan_hosts": plan["scope_hosts"]}
    return {"verdict": "allowed" if not problems else "blocked",
            "problems": problems,
            "log_record": {**record,
                           "hash": _hash(record)},
            "note": "log this record before exec; kill switch "
                    "stays armed"}


# --- 3. Masked lessons --------------------------------------------

def mask_text(text, extra_secrets=None):
    masked = str(text or "")
    for secret in extra_secrets or []:
        if secret:
            masked = masked.replace(str(secret), "[secret]")
    for pattern, repl in MASK_PATTERNS:
        masked = pattern.sub(repl, masked)
    return masked


def lesson_record(win):
    win = win or {}
    text = mask_text(win.get("text") or "",
                     win.get("secrets"))
    if SECRET_LEFT.search(text):
        return {"verdict": "refused",
                "reason": "secret pattern survived masking; "
                          "lesson not stored"}
    if not win.get("class") or not text.strip():
        return {"verdict": "refused",
                "reason": "class and lesson text required"}
    lesson = {
        "class": str(win["class"]).lower(),
        "technique": mask_text(win.get("technique") or ""),
        "text": text,
        "signals": [str(s).lower()
                    for s in win.get("signals") or []],
        "evidence_verdict": win.get("evidence_verdict",
                                    "unrecorded"),
    }
    lesson["fingerprint"] = _hash(
        {"class": lesson["class"], "text": text})[:16]
    return {"verdict": "stored", "lesson": lesson}


def recall_lessons(lessons, surface, limit=5):
    surface_low = str(surface or "").lower()
    ranked, refused = [], 0
    seen = set()
    for entry in lessons or []:
        lesson = entry.get("lesson") or entry
        text = str(lesson.get("text") or "")
        if SECRET_LEFT.search(text):
            refused += 1
            continue
        fp = lesson.get("fingerprint") or _hash(text)[:16]
        if fp in seen:
            continue
        seen.add(fp)
        hits = [s for s in lesson.get("signals") or []
                if s and s in surface_low]
        cls_hit = str(lesson.get("class") or "") in surface_low
        score = len(hits) * 2 + (1 if cls_hit else 0)
        if score:
            ranked.append({"lesson": lesson, "score": score,
                           "matched_signals": hits})
    ranked.sort(key=lambda r: (-r["score"],
                               r["lesson"]["fingerprint"]))
    return {"verdict": "recalled" if ranked else "none",
            "lessons": ranked[:limit],
            "denominator": len(lessons or []),
            "refused_unmasked": refused,
            "note": "masked lessons only; a matching sign "
                    "loads the lesson, never a secret"}


def auto_pipeline(bundle):
    bundle = bundle or {}
    plan = sandbox_plan(bundle.get("sandbox"))
    return {
        "canary": canary_plan(bundle.get("class"),
                              bundle.get("seed")),
        "evidence": verify_evidence(bundle.get("record")),
        "sandbox": plan,
        "command": command_check(plan, bundle.get("argv")),
        "lesson": lesson_record(bundle.get("win")),
        "recall": recall_lessons(bundle.get("lessons"),
                                 bundle.get("surface", "")),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("canary", "verify", "sandbox", "command",
                 "lesson", "recall", "auto"):
        p = sub.add_parser(name)
        p.add_argument("input", nargs="?", default="-")
    args = parser.parse_args(argv)
    raw = sys.stdin.read() if args.input == "-" else \
        Path(args.input).read_text()
    data = json.loads(raw) if raw.strip() else {}
    fn = {"canary": lambda d: canary_plan(d.get("class"),
                                          d.get("seed")),
          "verify": verify_evidence,
          "sandbox": sandbox_plan,
          "command": lambda d: command_check(
              d.get("sandbox"), d.get("argv")),
          "lesson": lesson_record,
          "recall": lambda d: recall_lessons(
              d.get("lessons"), d.get("surface", "")),
          "auto": auto_pipeline}[args.cmd]
    print(json.dumps(fn(data), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
