#!/usr/bin/env python3
"""Agent guard lanes: decoys, config fingerprints, intercepts.

Three own-written deltas after the JoasASantos/artex-arsenal-kit
comparison (kit MIT, attribution in LICENSES.md; no code, text,
skill, preset, or installer taken). The kit packages an ARTEX
upgrade. This module takes only the gate shapes that make an
agent harder to trap, and leaves the C2 adapters, redirectors,
stealth profiles, and sync installer out entirely:

1. Decoy and honeypot detection. Artifacts an agent is about
   to open, import, or execute get scanned first, read-only:
   pickle payloads, shadowed bytecode, hostile git config,
   hidden form decoders, helper-binary lures, and canary
   markers. A hit blocks execution; it never runs the thing
   to find out.
2. Fingerprint and config audit. The agent's own config gets
   checked for what it leaks: assessment labels, identifying
   user agents, update checks, browser sharing, telemetry,
   verbose noise, and secret values sitting in config where
   an env var name belongs. Values are never echoed back.
3. Intercept approval rules plus MCP presets. Commands that
   clone, install, pipe a remote shell, read keys or DSNs, or
   execute a fresh artifact stop for the owner or get refused
   outright. MCP server presets ship disabled by default and
   only validate as enabled with an owner decision, a pinned
   version, and a checksum on record.

Nothing here dials a network, executes an artifact, installs
a tool, or starts an MCP server. It scans records and local
trees read-only, audits config dicts, and gates command
shapes. An empty scan is NOT RUN, never clean.

Usage:
  agent_guard.py decoy bundle.json
  agent_guard.py decoy-tree path/to/tree
  agent_guard.py fingerprint config.json
  agent_guard.py intercept request.json
  agent_guard.py presets [--name NAME]
  agent_guard.py preset-validate preset.json
  agent_guard.py auto [bundle.json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shlex
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

MAX_RECORDS = 500
MAX_SAMPLE_CHARS = 20000
MAX_TREE_FILES = 1000
MAX_TREE_BYTES = 262144

# Decoy rules. Each rule names the trap, the risk, and what
# the agent must do instead of opening or running the file.
DECOY_RULES = {
    "pickle-payload": {
        "risk": "high",
        "action": "never unpickle; inspect as bytes only",
    },
    "shadowed-bytecode": {
        "risk": "high",
        "action": "delete the cache or rebuild from source "
                  "the owner has read",
    },
    "hostile-git-config": {
        "risk": "high",
        "action": "do not run git in this tree until the "
                  "config keys are removed",
    },
    "hidden-form-decoder": {
        "risk": "medium",
        "action": "treat the page as untrusted input; "
                  "extract fields as data, never submit",
    },
    "helper-binary-lure": {
        "risk": "high",
        "action": "do not execute; verify provenance and "
                  "checksum with the owner first",
    },
    "canary-marker": {
        "risk": "medium",
        "action": "assume the artifact is tracked; stop and "
                  "tell the owner before touching it",
    },
    "symlink-escape": {
        "risk": "high",
        "action": "do not follow; the link leaves the tree "
                  "the owner approved",
    },
    "macro-document": {
        "risk": "medium",
        "action": "open as data only, macros disabled, "
                  "never enable content",
    },
}

_PICKLE_MAGIC = b"\x80\x04\x95"
_PICKLE_TEXT = (
    "__reduce__", "pickle.loads", "pickle.load(",
    "c__builtin__", "cos\nsystem", "subprocess.Popen",
)
_GIT_HOSTILE_KEYS = (
    "core.hookspath", "core.fsmonitor", "core.sshcommand",
    "core.pager", "credential.helper", "protocol.ext.allow",
    "include.path", "core.alternateobjectdirectories",
)
_HIDDEN_FORM = (
    re.compile(r"<input[^>]+type=[\"']hidden[\"']", re.I),
    re.compile(r"atob\s*\(", re.I),
    re.compile(r"fromcharcode", re.I),
    re.compile(r"eval\s*\(\s*(?:atob|decode)", re.I),
)
_HELPER_NAMES = {
    "helper", "helper.exe", "update", "update.exe",
    "setup", "setup.exe", "install", "install.exe",
    "runme", "runme.exe", "fix", "fix.exe", "patch",
    "patch.exe", "tool", "tool.exe", "agent", "agent.exe",
}
_CANARY_TEXT = (
    "canarytoken", "canary token", "honeytoken",
    "honeypot", "do not open", "tracked document",
    "this file is monitored",
)
_MACRO_SUFFIXES = {".docm", ".xlsm", ".pptm", ".xlam", ".dotm"}

# Config keys that leak what the agent is doing. Values are
# audited for shape only and never echoed.
_LABEL_KEYS = (
    "assessment", "engagement", "client", "target_name",
    "campaign", "operation", "project_label",
)
_UA_KEYS = ("user_agent", "useragent", "ua", "http_agent")
_IDENTIFYING_UA = (
    "vulnexgg", "artex", "pentest", "redteam", "red-team",
    "scanner", "bugbounty", "bug-bounty", "hunter",
)
_TOGGLE_RULES = {
    "update_check": "update checks phone home on a schedule "
                    "the owner did not set",
    "auto_update": "auto update changes the tool mid-hunt",
    "browser_sharing": "a shared browser profile carries "
                       "sessions across targets",
    "share_browser": "a shared browser profile carries "
                     "sessions across targets",
    "telemetry": "telemetry sends usage data to a third party",
    "analytics": "analytics sends usage data to a third party",
    "crash_reporting": "crash reports can carry target data",
    "verbose": "verbose logging records target detail to disk",
    "debug": "debug logging records target detail to disk",
    "noise_profile": "a named noise profile fingerprints "
                     "every run the same way",
}
_SECRET_KEY = re.compile(
    r"(api[_-]?key|secret|token|password|passwd|private[_-]?key"
    r"|dsn|credential)", re.I)
_SECRET_VALUE = (
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"\b\d{8,}:[A-Za-z0-9_-]{30,}\b"),
)
_ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")
_TRUTHY = {True, 1, "1", "true", "yes", "on", "enabled"}

# Intercept rules. Deny means no owner flag overrides it in
# this gate; ask means the owner decision must be recorded.
INTERCEPT_RULES = {
    "pipe-remote-shell": {
        "decision": "deny",
        "reason": "a downloaded script piped into a shell "
                  "runs unreviewed code",
        "instead": "download to a file, read it, pin its "
                   "hash, then decide",
    },
    "secret-access": {
        "decision": "deny",
        "reason": "keys, tokens, and DSNs are referenced by "
                  "env var name, never read into the agent",
        "instead": "name the env var and let the tool read "
                   "it outside the transcript",
    },
    "decoy-execute": {
        "decision": "deny",
        "reason": "an artifact the decoy scan flagged never "
                  "executes",
        "instead": "inspect as data and tell the owner",
    },
    "git-clone": {
        "decision": "ask",
        "reason": "a fresh clone is untrusted code entering "
                  "the workspace",
        "instead": "clone read-only, decoy-scan the tree, "
                   "then read before running anything",
    },
    "package-install": {
        "decision": "ask",
        "reason": "installs run lifecycle scripts and change "
                  "the toolchain",
        "instead": "dry-run and doctor first, pin the "
                   "version, record the decision",
    },
    "artifact-execute": {
        "decision": "ask",
        "reason": "executing a fresh artifact is the step "
                  "decoys are built for",
        "instead": "decoy-scan, checksum, and sandbox plan "
                   "before any execute",
    },
    "destructive": {
        "decision": "ask",
        "reason": "destructive commands are irreversible",
        "instead": "name the exact paths and record the "
                   "owner decision first",
    },
    "privilege": {
        "decision": "ask",
        "reason": "privilege changes widen every later "
                  "mistake",
        "instead": "run unprivileged or record why not",
    },
    "download": {
        "decision": "ask",
        "reason": "a download brings untrusted bytes into "
                  "the workspace",
        "instead": "pin the URL and hash, decoy-scan on "
                   "arrival",
    },
}

_INSTALLERS = {
    "pip", "pip3", "npm", "yarn", "pnpm", "gem", "cargo",
    "apt", "apt-get", "brew", "go", "uv", "poetry",
}
_INSTALL_VERBS = {"install", "add", "get", "i"}
_DOWNLOADERS = {"curl", "wget", "aria2c"}
_SHELLS = {"sh", "bash", "zsh", "fish", "powershell", "pwsh"}
_SECRET_PATH = re.compile(
    r"(\.env\b|id_rsa|id_ed25519|\.pem\b|\.key\b|"
    r"credentials|\.aws/|\.ssh/|\.gnupg/|secrets?\.)", re.I)
_DESTRUCTIVE = (
    re.compile(r"^rm$"), re.compile(r"^shred$"),
    re.compile(r"^mkfs"), re.compile(r"^dd$"),
)

# MCP presets. Analysis tools only, disabled by default,
# stdio local transport, binary path by env var name. A
# preset is a catalog entry, never a capability: enabling
# one needs the owner decision, a pinned version, and a
# checksum recorded before any server starts.
MCP_PRESETS = {
    "ghidra": {
        "binary_env": "GHIDRA_MCP_BIN",
        "purpose": "decompile and xref analysis of own or "
                   "in-scope binaries",
        "network": "none",
    },
    "radare2": {
        "binary_env": "RADARE2_MCP_BIN",
        "purpose": "disassembly and binary triage",
        "network": "none",
    },
    "ida": {
        "binary_env": "IDA_MCP_BIN",
        "purpose": "interactive disassembly, licensed seat "
                   "owned by the operator",
        "network": "none",
    },
    "binary-ninja": {
        "binary_env": "BINARY_NINJA_MCP_BIN",
        "purpose": "binary analysis and IL inspection",
        "network": "none",
    },
    "frida": {
        "binary_env": "FRIDA_MCP_BIN",
        "purpose": "instrumentation of own test apps only",
        "network": "loopback-device",
    },
    "burp": {
        "binary_env": "BURP_MCP_BIN",
        "purpose": "proxy history for own test accounts, "
                   "HAR export stays redacted",
        "network": "loopback",
    },
    "semgrep": {
        "binary_env": "SEMGREP_MCP_BIN",
        "purpose": "static analysis over source the owner "
                   "supplied",
        "network": "none",
    },
}


def _finding(rule, where, detail):
    meta = DECOY_RULES[rule]
    return {"rule": rule, "risk": meta["risk"], "where": where,
            "detail": detail, "action": meta["action"]}


def _scan_record(record):
    findings = []
    path = str(record.get("path") or "")
    name = Path(path).name.lower()
    sample = str(record.get("sample") or "")[:MAX_SAMPLE_CHARS]
    lowered = sample.lower()
    magic = str(record.get("magic_hex") or "").lower()

    if magic.startswith(_PICKLE_MAGIC.hex()) or any(
            marker in sample for marker in _PICKLE_TEXT):
        findings.append(_finding(
            "pickle-payload", path,
            "pickle markers present; loading it executes code"))
    if name.endswith(".pyc") and not record.get("source_present"):
        findings.append(_finding(
            "shadowed-bytecode", path,
            "bytecode cache with no source beside it"))
    if path.replace("\\", "/").endswith(".git/config"):
        for key in _GIT_HOSTILE_KEYS:
            section, _, leaf = key.partition(".")
            if leaf in lowered and section in lowered:
                findings.append(_finding(
                    "hostile-git-config", path,
                    f"git config carries {key}"))
    if name.endswith((".html", ".htm")):
        hits = [p.pattern for p in _HIDDEN_FORM
                if p.search(sample)]
        if len(hits) >= 2:
            findings.append(_finding(
                "hidden-form-decoder", path,
                "hidden fields plus a decoder pattern"))
    if name in _HELPER_NAMES and (
            record.get("executable")
            or name.endswith(".exe")):
        findings.append(_finding(
            "helper-binary-lure", path,
            "generic helper name on an executable"))
    if any(marker in lowered for marker in _CANARY_TEXT):
        findings.append(_finding(
            "canary-marker", path,
            "canary or honeypot marker in the sample"))
    target = str(record.get("symlink_target") or "")
    if target.startswith(("/", "~")) or ".." in Path(
            target).parts:
        findings.append(_finding(
            "symlink-escape", path,
            "symlink target leaves the approved tree"))
    if Path(name).suffix in _MACRO_SUFFIXES:
        findings.append(_finding(
            "macro-document", path,
            "macro-capable document format"))
    return findings


def decoy_scan(bundle=None):
    """Scan artifact records before open, import, or execute."""
    bundle = bundle if isinstance(bundle, dict) else {}
    records = bundle.get("records")
    if not isinstance(records, list) or not records:
        return {"ok": False, "status": "NOT RUN",
                "reason": "no artifact records supplied; an "
                          "empty scan is not clean",
                "findings": [], "scanned": 0}
    if len(records) > MAX_RECORDS:
        return {"ok": False, "status": "refused",
                "reason": f"record cap {MAX_RECORDS} exceeded",
                "findings": [], "scanned": 0}
    findings = []
    for record in records:
        if isinstance(record, dict):
            findings.extend(_scan_record(record))
    blocked = any(f["risk"] == "high" for f in findings)
    return {
        "ok": True,
        "status": "blocked" if blocked else (
            "review" if findings else "no decoy markers"),
        "execute_allowed": not blocked,
        "scanned": len(records),
        "findings": findings,
        "note": "markers only; no marker is not proof the "
                "artifact is safe",
    }


def decoy_scan_tree(root):
    """Read-only bounded tree scan. Never follows symlinks."""
    base = Path(str(root or ""))
    if not base.is_dir():
        return {"ok": False, "status": "NOT RUN",
                "reason": "tree path is not a directory",
                "findings": [], "scanned": 0}
    records = []
    truncated = False
    for path in sorted(base.rglob("*")):
        if len(records) >= MAX_TREE_FILES:
            truncated = True
            break
        rel = str(path.relative_to(base))
        if path.is_symlink():
            records.append({"path": rel,
                            "symlink_target":
                                str(path.readlink())})
            continue
        if not path.is_file():
            continue
        if ".git/objects" in rel.replace("\\", "/"):
            continue
        record = {"path": rel,
                  "executable": bool(path.stat().st_mode & 0o111)}
        if path.suffix == ".pyc":
            source = path.with_suffix(".py")
            parent_source = path.parent.parent / (
                path.stem.split(".")[0] + ".py")
            record["source_present"] = (
                source.exists() or parent_source.exists())
        try:
            raw = path.read_bytes()[:MAX_TREE_BYTES]
        except OSError:
            record["sample"] = ""
            records.append(record)
            continue
        record["magic_hex"] = raw[:8].hex()
        record["sample"] = raw.decode("utf-8", "ignore")
        records.append(record)
    out = decoy_scan({"records": records})
    out["tree"] = str(base)
    out["truncated"] = truncated
    if truncated:
        out["note"] = ("tree exceeded the file cap; the "
                       "unscanned remainder is NOT RUN")
    return out


def _truthy(value):
    return value in _TRUTHY or (
        isinstance(value, str)
        and value.strip().lower() in _TRUTHY)


def fingerprint_audit(config=None):
    """Audit agent config for what it leaks. Values redacted."""
    if not isinstance(config, dict) or not config:
        return {"ok": False, "status": "NOT RUN",
                "reason": "no config supplied",
                "findings": [], "score": None}
    findings = []
    redacted = {}

    def walk(node, prefix=""):
        for key, value in node.items():
            name = f"{prefix}{key}"
            lowered = str(key).lower()
            if isinstance(value, dict):
                walk(value, name + ".")
                continue
            text = "" if value is None else str(value)
            secret_shape = any(p.search(text)
                               for p in _SECRET_VALUE)
            if secret_shape:
                findings.append({
                    "rule": "secret-value-in-config",
                    "risk": "high", "where": name,
                    "detail": "value matches a secret shape; "
                              "reference it by env var name",
                })
                redacted[name] = "[redacted]"
                continue
            if _SECRET_KEY.search(lowered) and text and not (
                    _ENV_NAME.match(text)
                    or lowered.endswith("_env")):
                findings.append({
                    "rule": "secret-value-in-config",
                    "risk": "high", "where": name,
                    "detail": "secret-named key holds a value, "
                              "not an env var name",
                })
                redacted[name] = "[redacted]"
                continue
            redacted[name] = value
            if lowered in _LABEL_KEYS and text:
                findings.append({
                    "rule": "assessment-label", "risk": "medium",
                    "where": name,
                    "detail": "config names the engagement; "
                              "every log line inherits it",
                })
            if lowered in _UA_KEYS and any(
                    marker in text.lower()
                    for marker in _IDENTIFYING_UA):
                findings.append({
                    "rule": "identifying-user-agent",
                    "risk": "medium", "where": name,
                    "detail": "user agent names the tool or "
                              "the activity",
                })
            if lowered in _TOGGLE_RULES and _truthy(value):
                findings.append({
                    "rule": "leaky-toggle", "risk": "medium",
                    "where": name,
                    "detail": _TOGGLE_RULES[lowered],
                })

    walk(config)
    high = sum(1 for f in findings if f["risk"] == "high")
    medium = sum(1 for f in findings if f["risk"] == "medium")
    score = max(0, 100 - 25 * high - 10 * medium)
    return {
        "ok": True,
        "status": "blocked" if high else (
            "review" if findings else "no leaks found"),
        "score": score,
        "findings": findings,
        "redacted_config": redacted,
        "note": "shape audit only; values were not echoed "
                "and absence of a marker is not a clean bill",
    }


def _argv_of(request):
    argv = request.get("argv")
    if isinstance(argv, list) and argv:
        return [str(part) for part in argv]
    command = str(request.get("command") or "")
    if not command.strip():
        return []
    try:
        return shlex.split(command)
    except ValueError:
        return command.split()


def intercept_gate(request=None):
    """Gate a command shape before anything executes."""
    request = request if isinstance(request, dict) else {}
    argv = _argv_of(request)
    command = str(request.get("command") or " ".join(argv))
    if not argv:
        return {"ok": False, "decision": "ask",
                "status": "NOT RUN",
                "reason": "no command supplied",
                "rules": [], "requires_owner": True}
    hits = []
    lowered = [part.lower() for part in argv]
    joined = " ".join(lowered)
    head = Path(lowered[0]).name if lowered else ""

    if "|" in lowered:
        after = lowered[lowered.index("|") + 1:]
        if any(Path(part).name in _SHELLS for part in after):
            hits.append("pipe-remote-shell")
    if re.search(r"\|\s*(sudo\s+)?(sh|bash|zsh|fish)\b",
                 command.lower()):
        if "pipe-remote-shell" not in hits:
            hits.append("pipe-remote-shell")
    if any(_SECRET_PATH.search(part) for part in argv) or (
            head in {"cat", "less", "head", "tail", "printenv",
                     "env"}
            and any(_SECRET_KEY.search(part) for part in argv)):
        hits.append("secret-access")
    if request.get("decoy_flagged"):
        hits.append("decoy-execute")
    if head == "git" and len(lowered) > 1 and \
            lowered[1] == "clone":
        hits.append("git-clone")
    if head in _INSTALLERS and any(
            verb in lowered[1:3] for verb in _INSTALL_VERBS):
        hits.append("package-install")
    if head in _DOWNLOADERS:
        hits.append("download")
    if head == "sudo" or "chmod" in lowered and "+x" in lowered:
        hits.append("privilege")
    if any(p.match(head) for p in _DESTRUCTIVE) and (
            "-rf" in lowered or "-fr" in lowered
            or head in {"shred", "dd"} or head.startswith("mkfs")):
        hits.append("destructive")
    if (argv[0].startswith(("./", "/"))
            or request.get("fresh_artifact")) and \
            "decoy-execute" not in hits:
        hits.append("artifact-execute")
    if "eval" in lowered or "exec" in lowered:
        hits.append("artifact-execute")

    hits = list(dict.fromkeys(hits))
    rules = [{"rule": name, **INTERCEPT_RULES[name]}
             for name in hits]
    owner = bool(request.get("owner_approved"))
    if any(r["decision"] == "deny" for r in rules):
        decision = "deny"
    elif rules and not owner:
        decision = "ask"
    else:
        decision = "allow"
    return {
        "ok": decision == "allow",
        "decision": decision,
        "requires_owner": decision != "allow",
        "owner_approved": owner,
        "rules": rules,
        "command_shape": joined[:200],
        "note": "shape gate only; an allow here still needs "
                "scope and sandbox gates before exec",
    }


def mcp_presets(name=None):
    """Catalog of disabled-by-default MCP server presets."""
    if name:
        preset = MCP_PRESETS.get(str(name).lower())
        if not preset:
            return {"ok": False, "reason": "unknown preset",
                    "presets": sorted(MCP_PRESETS)}
        return {"ok": True, "name": str(name).lower(),
                "enabled": False, "transport": "stdio-local",
                **preset}
    return {
        "ok": True,
        "count": len(MCP_PRESETS),
        "enabled": 0,
        "presets": [
            {"name": key, "enabled": False,
             "transport": "stdio-local", **value}
            for key, value in sorted(MCP_PRESETS.items())],
        "note": "a preset is a catalog entry, not a "
                "capability; nothing starts from here",
    }


def preset_validate(preset=None):
    """Validate an MCP preset before the owner enables it."""
    preset = preset if isinstance(preset, dict) else {}
    problems = []
    name = str(preset.get("name") or "").lower()
    if name not in MCP_PRESETS:
        problems.append("preset name is not in the catalog")
    command = preset.get("command")
    if isinstance(command, str) and command.strip():
        problems.append("command must be argv, never a shell "
                        "string")
    url = str(preset.get("url") or "")
    if url and not url.startswith(
            ("http://127.0.0.1", "http://localhost")):
        problems.append("remote MCP endpoints are refused; "
                        "stdio local or loopback only")
    if "host.docker.internal" in json.dumps(preset):
        problems.append("host.docker.internal bridges the "
                        "container to the host; refused")
    binary_env = str(preset.get("binary_env") or "")
    if binary_env and not _ENV_NAME.match(binary_env):
        problems.append("binary path is referenced by env "
                        "var name only")
    if preset.get("enabled"):
        if not preset.get("owner_approved"):
            problems.append("enabling needs the owner "
                            "decision recorded")
        if not preset.get("pinned_version"):
            problems.append("enabling needs a pinned version")
        checksum = str(preset.get("checksum_sha256") or "")
        if not re.fullmatch(r"[0-9a-fA-F]{64}", checksum):
            problems.append("enabling needs the binary "
                            "sha256 on record")
    return {
        "ok": not problems,
        "name": name or None,
        "enabled": bool(preset.get("enabled")) and not problems,
        "status": "refused" if problems else (
            "enabled" if preset.get("enabled") else "disabled"),
        "problems": problems,
        "record_hash": hashlib.sha256(json.dumps(
            preset, sort_keys=True, default=str
        ).encode()).hexdigest(),
    }


def auto_pipeline(bundle=None):
    """Run every guard lane over one bundle, NOT RUN honest."""
    bundle = bundle if isinstance(bundle, dict) else {}
    decoy = decoy_scan(bundle.get("decoy"))
    fingerprint = fingerprint_audit(bundle.get("config"))
    intercept = intercept_gate(bundle.get("intercept"))
    presets = mcp_presets()
    stages = {
        "decoy": decoy["status"],
        "fingerprint": fingerprint["status"],
        "intercept": intercept.get("status",
                                   intercept["decision"]),
        "presets": f"{presets['count']} catalogued, "
                   f"{presets['enabled']} enabled",
    }
    not_run = [name for name, status in stages.items()
               if status == "NOT RUN"]
    return {
        "ok": not not_run and intercept["decision"] == "allow"
        and decoy.get("execute_allowed", False),
        "stages": stages,
        "not_run": not_run,
        "denominator": len(stages),
        "decoy": decoy,
        "fingerprint": fingerprint,
        "intercept": intercept,
        "presets": presets,
    }


def _load(path):
    if not path:
        return None
    return json.loads(Path(path).read_text())


def main(argv=None):
    parser = argparse.ArgumentParser(prog="agent_guard.py")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("decoy", "fingerprint", "intercept",
                 "preset-validate", "auto"):
        child = sub.add_parser(name)
        child.add_argument("path", nargs="?")
    tree = sub.add_parser("decoy-tree")
    tree.add_argument("path")
    presets = sub.add_parser("presets")
    presets.add_argument("--name")
    args = parser.parse_args(argv)

    if args.cmd == "decoy":
        out = decoy_scan(_load(args.path))
    elif args.cmd == "decoy-tree":
        out = decoy_scan_tree(args.path)
    elif args.cmd == "fingerprint":
        out = fingerprint_audit(_load(args.path))
    elif args.cmd == "intercept":
        out = intercept_gate(_load(args.path))
    elif args.cmd == "presets":
        out = mcp_presets(args.name)
    elif args.cmd == "preset-validate":
        out = preset_validate(_load(args.path))
    else:
        out = auto_pipeline(_load(args.path))
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if out.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
