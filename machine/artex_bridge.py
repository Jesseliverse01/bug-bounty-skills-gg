#!/usr/bin/env python3
"""ARTEX bridge: talk to a self-hosted ARTEX instance over its REST API.

ARTEX (BaaRai/ARTEX, AGPL-3.0) is a Go panel with a PostgreSQL store.
This module does NOT vendor it. It is a thin client that lets a vulnexgg
hunt reuse an ARTEX deployment when the operator has one: read companies,
tasks, findings, coverage, frontier, egress and the report, export a
finding's PoC bundle, and drive a finding retest or triage status change.

Paths mirror cmd/artex-mcp-server/main.go in the ARTEX repo:
  GET    /api/health
  GET    /api/companies
  GET    /api/tasks
  POST   /api/tasks
  GET    /api/tasks/{id}
  GET    /api/tasks/{id}/coverage
  GET    /api/tasks/{id}/coverage/frontier
  GET    /api/tasks/{id}/egress
  GET    /api/report?task={id}
  GET    /api/exploration/findings
  GET    /api/exploration/findings/{id}
  GET    /api/exploration/findings/{id}/poc-bundle?format=json|python|shell
  GET    /api/exploration/findings/{id}/retests
  GET    /api/exploration/findings/retests/active
  POST   /api/exploration/findings/{id}/retests
  PATCH  /api/exploration/findings/{id}

Configuration is by environment variable name only, never by value:
  ARTEX_URL    base URL, e.g. http://127.0.0.1:8787
  ARTEX_TOKEN  operator Bearer JWT

No token, no URL: every function answers {"ok": false,
"reason": "artex not configured"} instead of guessing.

CLI:
  python3 machine/artex_bridge.py status
  python3 machine/artex_bridge.py companies
  python3 machine/artex_bridge.py tasks
  python3 machine/artex_bridge.py task <id>
  python3 machine/artex_bridge.py findings [--task <id>]
  python3 machine/artex_bridge.py finding <id>
  python3 machine/artex_bridge.py poc <id> [--format json|python|shell]
  python3 machine/artex_bridge.py coverage <task_id>
  python3 machine/artex_bridge.py frontier <task_id>
  python3 machine/artex_bridge.py egress <task_id>
  python3 machine/artex_bridge.py report <task_id>
  python3 machine/artex_bridge.py retests <finding_id>
  python3 machine/artex_bridge.py active-retests
  python3 machine/artex_bridge.py retest <finding_id>
  python3 machine/artex_bridge.py set-status <finding_id> <status>
  python3 machine/artex_bridge.py import <task_id> --out findings.json

Stdlib only.
"""
import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "machine") not in sys.path:
    sys.path.insert(0, str(REPO / "machine"))

TIMEOUT = 20
TRIAGE_STATUSES = ("valid", "false_positive", "duplicate", "ignored",
                   "fixed", "risk_accepted")

# Where a refreshed token is cached (never the repo, never printed).
TOKEN_CACHE = Path(os.environ.get("ARTEX_TOKEN_CACHE",
                                  str(Path.home() / ".hermes" / "cache" / "artex_token.json")))


def _cfg():
    url = os.environ.get("ARTEX_URL", "").rstrip("/")
    tok = os.environ.get("ARTEX_TOKEN", "")
    if not tok and TOKEN_CACHE.exists():
        try:
            tok = json.loads(TOKEN_CACHE.read_text()).get("token", "")
        except Exception:
            tok = ""
    return url, tok


def _save_token(tok):
    try:
        TOKEN_CACHE.parent.mkdir(parents=True, exist_ok=True)
        TOKEN_CACHE.write_text(json.dumps({"token": tok}))
        os.chmod(TOKEN_CACHE, 0o600)
    except Exception:
        pass


def login():
    """POST /api/auth/login with ARTEX_USER + ARTEX_PASSWORD.

    The panel JWT lives about a week. When ARTEX_TOKEN is empty, expired,
    or rejected, _call retries once through here instead of failing the
    whole hunt. Credentials come from env var names only.
    """
    url = os.environ.get("ARTEX_URL", "").rstrip("/")
    user = os.environ.get("ARTEX_USER", "")
    pwd = os.environ.get("ARTEX_PASSWORD", "")
    if not url or not user or not pwd:
        return {"ok": False, "reason": "login needs ARTEX_URL, ARTEX_USER, ARTEX_PASSWORD"}
    body = json.dumps({"username": user, "password": pwd}).encode()
    req = urllib.request.Request(url + "/api/auth/login", data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            data = json.loads(resp.read(4096) or b"{}")
        tok = data.get("token", "")
        if not tok:
            return {"ok": False, "reason": "login returned no token"}
        os.environ["ARTEX_TOKEN"] = tok
        _save_token(tok)
        return {"ok": True, "token": tok}
    except urllib.error.HTTPError as exc:
        return {"ok": False, "status": exc.code,
                "reason": exc.read(1024).decode("utf-8", "replace")[:200]}
    except Exception as exc:
        return {"ok": False, "reason": f"transport: {exc}"}


def configured():
    url, tok = _cfg()
    return bool(url and tok)


def _call(method, path, body=None, timeout=TIMEOUT, retried=False):
    url, tok = _cfg()
    if not url or not tok:
        return {"ok": False, "reason": "artex not configured (set ARTEX_URL and ARTEX_TOKEN)"}
    if not path.startswith("/"):
        path = "/" + path
    req = urllib.request.Request(url + path, method=method)
    req.add_header("Authorization", "Bearer " + tok)
    req.add_header("Accept", "application/json")
    if body is not None:
        req.add_header("Content-Type", "application/json")
        req.data = json.dumps(body).encode()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(512 * 1024)
            try:
                payload = json.loads(raw)
            except ValueError:
                payload = {"raw": raw.decode("utf-8", "replace")}
            return {"ok": True, "status": resp.status, "data": payload}
    except urllib.error.HTTPError as exc:
        if exc.code == 401 and not retried:
            # Expired or missing token: sign in once, then retry the call.
            res = login()
            if res.get("ok"):
                return _call(method, path, body=body, timeout=timeout, retried=True)
        text = exc.read(4096).decode("utf-8", "replace")
        return {"ok": False, "status": exc.code, "reason": text[:400]}
    except Exception as exc:  # transport failure
        return {"ok": False, "reason": f"transport: {exc}"}


# --- reads -----------------------------------------------------------------
def health():
    return _call("GET", "/api/health")


def companies():
    return _call("GET", "/api/companies")


def tasks():
    return _call("GET", "/api/tasks")


def task(task_id):
    return _call("GET", f"/api/tasks/{int(task_id)}")


def findings(task_id=None):
    if task_id is None:
        return _call("GET", "/api/exploration/findings")
    q = urllib.parse.urlencode({"task": int(task_id)})
    return _call("GET", f"/api/exploration/findings?{q}")


def finding(finding_id, context_task=None):
    path = f"/api/exploration/findings/{int(finding_id)}"
    if context_task is not None:
        path += "?" + urllib.parse.urlencode({"context_task": int(context_task)})
    return _call("GET", path)


def poc_bundle(finding_id, fmt="json", context_task=None):
    q = {"format": fmt if fmt in ("json", "python", "shell") else "json"}
    if context_task is not None:
        q["context_task"] = int(context_task)
    return _call("GET",
                 f"/api/exploration/findings/{int(finding_id)}/poc-bundle?"
                 + urllib.parse.urlencode(q))


def coverage(task_id):
    return _call("GET", f"/api/tasks/{int(task_id)}/coverage")


def frontier(task_id, limit=50):
    q = urllib.parse.urlencode({"limit": max(1, min(int(limit), 200))})
    return _call("GET", f"/api/tasks/{int(task_id)}/coverage/frontier?{q}")


def egress(task_id):
    return _call("GET", f"/api/tasks/{int(task_id)}/egress")


def report(task_id):
    return _call("GET", "/api/report?" + urllib.parse.urlencode({"task": int(task_id)}))


def retests(finding_id):
    return _call("GET", f"/api/exploration/findings/{int(finding_id)}/retests")


def active_retests():
    return _call("GET", "/api/exploration/findings/retests/active")


# --- writes ----------------------------------------------------------------
def create_task(description, goal, company_ids=None, turbo=False,
                task_mode="goal", coverage_profile=None):
    body = {"description": description, "goal": goal, "turbo": bool(turbo),
            "task_mode": task_mode}
    if company_ids:
        body["company_ids"] = [int(c) for c in company_ids]
    if coverage_profile:
        body["coverage_profile"] = coverage_profile
    return _call("POST", "/api/tasks", body)


def start_retest(finding_id, note=""):
    return _call("POST", f"/api/exploration/findings/{int(finding_id)}/retests",
                 {"note": note} if note else {})


def set_status(finding_id, status):
    if status not in TRIAGE_STATUSES:
        return {"ok": False,
                "reason": f"status must be one of {TRIAGE_STATUSES}"}
    return _call("PATCH", f"/api/exploration/findings/{int(finding_id)}",
                 {"status": status})


def import_findings(task_id, out_path=""):
    """Pull ARTEX findings into the vulnexgg finding list shape.

    ARTEX findings are a lead source, never a finding on their own: the
    caller still has to pass validation_gate and peer_review.
    """
    res = findings(task_id)
    if not res.get("ok"):
        return res
    data = res.get("data")
    items = data if isinstance(data, list) else (data or {}).get("findings", [])
    out = []
    for i, f in enumerate(items, 1):
        out.append({
            "id": f.get("id", f"artex-{i}"),
            "title": f.get("title", ""),
            "class": f.get("class", f.get("vuln_class", "")),
            "status": "Possible",
            "severity": f.get("severity", "unknown"),
            "target": f.get("target", ""),
            "url": f.get("url", f.get("endpoint", "")),
            "impact": f.get("impact", ""),
            "source": "artex",
            "artex_task_id": task_id,
        })
    if out_path:
        Path(out_path).write_text(json.dumps({"findings": out}, indent=1))
    return {"ok": True, "count": len(out), "out": out_path or None,
            "note": "leads only; validation_gate still decides"}


def main(argv=None):
    ap = argparse.ArgumentParser(description="ARTEX bridge (REST client, stdlib only)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("status", "companies", "tasks", "active-retests"):
        sub.add_parser(name)
    p = sub.add_parser("task"); p.add_argument("id", type=int)
    p = sub.add_parser("finding"); p.add_argument("id", type=int)
    p = sub.add_parser("findings"); p.add_argument("--task", type=int, default=None)
    p = sub.add_parser("poc"); p.add_argument("id", type=int)
    p.add_argument("--format", default="json", choices=("json", "python", "shell"))
    for name in ("coverage", "frontier", "egress", "report"):
        p = sub.add_parser(name); p.add_argument("id", type=int)
    p = sub.add_parser("retests"); p.add_argument("id", type=int)
    p = sub.add_parser("retest"); p.add_argument("id", type=int)
    p.add_argument("--note", default="")
    p = sub.add_parser("set-status"); p.add_argument("id", type=int)
    p.add_argument("status", choices=TRIAGE_STATUSES)
    p = sub.add_parser("import"); p.add_argument("id", type=int)
    p.add_argument("--out", default="")
    a = ap.parse_args(argv)

    if a.cmd == "status":
        out = health()
    elif a.cmd == "companies":
        out = companies()
    elif a.cmd == "tasks":
        out = tasks()
    elif a.cmd == "task":
        out = task(a.id)
    elif a.cmd == "finding":
        out = finding(a.id)
    elif a.cmd == "findings":
        out = findings(a.task)
    elif a.cmd == "poc":
        out = poc_bundle(a.id, a.format)
    elif a.cmd == "coverage":
        out = coverage(a.id)
    elif a.cmd == "frontier":
        out = frontier(a.id)
    elif a.cmd == "egress":
        out = egress(a.id)
    elif a.cmd == "report":
        out = report(a.id)
    elif a.cmd == "retests":
        out = retests(a.id)
    elif a.cmd == "active-retests":
        out = active_retests()
    elif a.cmd == "retest":
        out = start_retest(a.id, a.note)
    elif a.cmd == "set-status":
        out = set_status(a.id, a.status)
    elif a.cmd == "import":
        out = import_findings(a.id, a.out)
    else:
        out = {"ok": False, "reason": "unknown command"}
    print(json.dumps(out, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
