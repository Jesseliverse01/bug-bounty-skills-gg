#!/usr/bin/env python3
"""Auto machine core: one orchestration layer over the hunt tools.

MCP (machine/mcp_server.py) and the daemon (machine/daemon.py) both
call into this module, so gates live in one place. Every entry point
is fail-closed on scope, there is no submit function anywhere, and
provisioning stops at CAPTCHA, phone, KYC, or payment for the owner.

Stdlib only. Existing tools are invoked as subprocesses so their own
gates (scopeguard, validation gate, peer review, dupe check) stay
the authority; this layer sequences them and records state.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(HERE))
from scopeguard import Scope, ScopeError  # noqa: E402

TESTER_BY_CLASS = {
    "broken-access-control": "idor",
    "race-condition": "race",
    "graphql": "graphql",
    "javascript": "jsast",
    "spa": "deep-crawl",
    "websocket": "deep-crawl",
    "smart-contract": "formal",
    "vault": "formal",
    "lending": "formal",
}
TESTER_COMMANDS = {
    "idor": ["machine/idor.py"],
    "race": ["machine/race.py"],
    "graphql": ["machine/apimap.py"],
    "jsast": ["machine/jsast.py"],
    "deep-crawl": ["machine/deep_crawl.py"],
    "formal": ["labs/multi-contract-formal/run.sh"],
}


def run_tool(args, timeout=120):
    proc = subprocess.run([sys.executable] + [str(a) for a in args],
                          capture_output=True, text=True, timeout=timeout,
                          cwd=str(REPO))
    return {"exit_code": proc.returncode,
            "stdout": proc.stdout[-8000:], "stderr": proc.stderr[-4000:]}


def scope_check(target, scope_file):
    if not scope_file or not Path(scope_file).exists():
        return {"in_scope": False, "reason": "scope file missing; fail closed"}
    try:
        scope = Scope.from_file(scope_file)
    except (ScopeError, OSError) as exc:
        return {"in_scope": False, "reason": f"scope invalid: {exc}"}
    verdict = scope.check(target)
    ok, reason = verdict.allowed, verdict.line()
    return {"in_scope": bool(ok), "reason": reason, "target": target}


def hunt_init(state, target, scope_file, **kw):
    gate = scope_check(target, scope_file)
    if not gate["in_scope"]:
        return {"ok": False, "gate": gate}
    args = [HERE / "hunt.py", "init", "--state", state, "--target", target,
            "--scope-file", scope_file]
    for key in ("platform", "fee_status", "fee_decision",
                "trust_signals", "trust_decision",
                "cve_inventory"):
        if kw.get(key):
            args += ["--" + key.replace("_", "-"), str(kw[key])]
    if kw.get("cve_fetch"):
        args.append("--cve-fetch")
    result = run_tool(args)
    return {"ok": result["exit_code"] == 0, "gate": gate, "result": result}


def hunt_status(state):
    return run_tool([HERE / "hunt.py", "status", "--state", state, "--json"])


def hunt_advance(state, artifact=None, note=None, override_reason=None):
    args = [HERE / "hunt.py", "advance", "--state", state]
    if artifact:
        args += ["--artifact", artifact]
    if note:
        args += ["--note", note]
    if override_reason:
        args += ["--override-reason", override_reason]
    return run_tool(args)


def hypothesis_rank(surface, top=10):
    result = run_tool([HERE / "hypothesis.py", "rank", surface,
                       "--json", "--top", str(top)])
    ranked = []
    if result["exit_code"] == 0:
        try:
            data = json.loads(result["stdout"])
            ranked = data.get("hypotheses", data) if isinstance(data, dict) else data
        except json.JSONDecodeError:
            ranked = []
    return {"ok": result["exit_code"] == 0, "hypotheses": ranked,
            "raw": result}


def dupe_predict(query, top=5):
    result = run_tool([HERE / "dupe_predict.py", query, "--json",
                       "--top", str(top)], timeout=180)
    parsed = None
    if result["exit_code"] == 0:
        try:
            parsed = json.loads(result["stdout"])
        except json.JSONDecodeError:
            parsed = None
    return {"ok": result["exit_code"] == 0, "dupe": parsed, "raw": result}


def validation_gate(findings, scope_file):
    return run_tool([HERE / "validation_gate.py", "check", findings,
                     "--scope", scope_file, "--json"])


def peer_review(findings, scope_file):
    return run_tool([HERE / "peer_review.py", "check", findings,
                     "--scope", scope_file, "--json"])


def probe(method, url, scope_file, allow_mutating=False):
    args = [HERE / "probe.py", method, url, "--scope", scope_file]
    if allow_mutating:
        args.append("--allow-mutating")
    return run_tool(args)


def self_learn_review():
    cards = REPO / "eval" / "self-learn" / "cards.json"
    if not cards.exists():
        return {"ok": True, "cards": [], "note": "no cards yet"}
    data = json.loads(cards.read_text())
    items = data.get("cards", data) if isinstance(data, dict) else data
    return {"ok": True, "cards": items[:50], "count": len(items)}


def dispatch_hypotheses(hypotheses, workdir, lab=False):
    """Map top lanes to testers; record coverage. Lab runs jsast for real."""
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    dispatched = []
    for hyp in hypotheses[:10]:
        cls = str(hyp.get("class") or hyp.get("id") or "").lower()
        tools = " ".join(hyp.get("tools") or []).lower()
        tester = None
        for key, name in TESTER_BY_CLASS.items():
            if key in cls or key in tools:
                tester = name
                break
        if tester is None:
            for name in TESTER_COMMANDS:
                if name in tools:
                    tester = name
                    break
        tester = tester or "idor"
        entry = {"hypothesis": hyp.get("title") or hyp.get("id") or cls,
                 "class": cls, "tester": tester,
                 "command": TESTER_COMMANDS[tester],
                 "status": "dispatched", "lab": lab}
        if lab and tester == "jsast":
            bundle = REPO / "labs" / "js-ast" / "obfuscated.js"
            if bundle.exists():
                entry["result"] = run_tool([HERE / "jsast.py", str(bundle)])
                entry["status"] = "ran"
        dispatched.append(entry)
    out = workdir / "dispatch.json"
    out.write_text(json.dumps({"dispatched": dispatched}, indent=2))
    coverage = [{"area": d["hypothesis"], "tester": d["tester"],
                 "status": "covered" if d["status"] == "ran" else "partial"}
                for d in dispatched]
    (workdir / "coverage.json").write_text(json.dumps(coverage, indent=2))
    return {"ok": True, "dispatched": dispatched, "coverage": coverage,
            "dispatch_file": str(out)}


def notify(message, workdir=None):
    """File hook always; webhook only from env, never a stored token."""
    record = {"message": message, "at": int(time.time())}
    if workdir:
        path = Path(workdir) / "notifications.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a") as fh:
            fh.write(json.dumps(record) + "\n")
    webhook = os.environ.get("VULNEXGG_NOTIFY_WEBHOOK", "")
    sent = False
    if webhook.startswith("https://"):
        req = urllib.request.Request(
            webhook, data=json.dumps(record).encode(),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            sent = resp.status < 300
    return {"ok": True, "file": bool(workdir), "webhook_sent": sent}


def report_draft(findings_file, workdir):
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    data = json.loads(Path(findings_file).read_text())
    findings = data.get("findings", data) if isinstance(data, dict) else data
    lines = ["# Report draft", "",
             "Draft only. Submit is the owner's decision.", ""]
    for f in findings:
        lines += [f"## {f.get('title', 'Untitled')}", "",
                  f"Target: {f.get('target', '')}", "",
                  f"Impact: {f.get('impact', '')}", "",
                  "Negative control: "
                  f"{f.get('negative_control', '')}", "",
                  "Severity: defer to triage unless the program "
                  "clause in severity_basis says otherwise.", ""]
    out = workdir / "REPORT-DRAFT.md"
    out.write_text("\n".join(lines))
    return {"ok": True, "report": str(out),
            "sha256": hashlib.sha256(out.read_bytes()).hexdigest()}


def auto_validate(findings_file, scope_file, workdir):
    """Dupe check, validation gate, peer review, draft, notify."""
    data = json.loads(Path(findings_file).read_text())
    findings = data.get("findings", data) if isinstance(data, dict) else data
    dupes = [dupe_predict(f"{f.get('title','')} {f.get('impact','')}")
             for f in findings]
    gate = validation_gate(findings_file, scope_file)
    review = peer_review(findings_file, scope_file)
    passed = gate["exit_code"] == 0 and review["exit_code"] == 0
    draft = report_draft(findings_file, workdir) if passed else None
    note = notify(f"auto-validate {'PASS' if passed else 'BLOCKED'}: "
                  f"{len(findings)} finding(s)", workdir)
    return {"ok": passed, "dupe_checks": dupes, "validation_gate": gate,
            "peer_review": review, "report_draft": draft, "notify": note,
            "submit": "owner decision; not automated"}


def auto_provision(config_file, scope_file, target):
    """Invoke the provisioner only behind explicit owner config.

    Stops are the provisioner's own: CAPTCHA, phone, KYC, payment
    return a blocker for the owner. No solver is ever invoked.
    """
    gate = scope_check(target, scope_file)
    if not gate["in_scope"]:
        return {"ok": False, "stage": "scope", "gate": gate}
    if not config_file or not Path(config_file).exists():
        return {"ok": False, "stage": "config",
                "reason": "owner provision config missing; stopped"}
    config = json.loads(Path(config_file).read_text())
    if not config.get("program_allows_test_accounts"):
        return {"ok": False, "stage": "program",
                "reason": "program does not allow test accounts; stopped"}
    result = run_tool([HERE / "provision_accounts.py", "provision",
                       "--config", config_file,
                       "--i-confirm-scope-and-test-accounts"], timeout=600)
    stopped = result["exit_code"] != 0
    return {"ok": not stopped,
            "stage": "owner-action" if stopped else "provisioned",
            "result": result,
            "note": "CAPTCHA/phone/KYC/payment stop for the owner; "
                    "secrets stay mode 600 outside the repo"}


def resource_guard(workdir, min_free_mb=256):
    Path(workdir).mkdir(parents=True, exist_ok=True)
    free = shutil.disk_usage(workdir).free // (1024 * 1024)
    mem = None
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemAvailable:"):
                mem = int(line.split()[1]) // 1024
    except OSError:
        pass
    ok = free >= min_free_mb and (mem is None or mem >= 128)
    return {"ok": ok, "free_disk_mb": free, "free_mem_mb": mem}
