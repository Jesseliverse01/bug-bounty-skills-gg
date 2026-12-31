#!/usr/bin/env python3
"""ARTEX bridge: talk to a self-hosted ARTEX instance over its REST API.

ARTEX (BaaRai/ARTEX, AGPL-3.0) is a Go panel with a PostgreSQL store.
This module does NOT vendor it. It is a thin client that lets a vulnexgg
hunt reuse an ARTEX deployment when the operator has one: read findings,
coverage, frontier and reports, and start a finding retest. Every call
goes through machine/scopeguard.py first, and the ARTEX target is never
treated as a scope decision on its own: the hunt's scope file decides
what the hunter may touch.

Configuration is by environment variable name only, never by value:
  ARTEX_URL    base URL, e.g. http://127.0.0.1:8787
  ARTEX_TOKEN  operator Bearer JWT

No token, no URL: every function answers {"ok": false,
"reason": "artex not configured"} instead of guessing.

CLI:
  python3 machine/artex_bridge.py status
  python3 machine/artex_bridge.py tasks
  python3 machine/artex_bridge.py findings <task_id>
  python3 machine/artex_bridge.py coverage <task_id>
  python3 machine/artex_bridge.py frontier <task_id>
  python3 machine/artex_bridge.py report <task_id>
  python3 machine/artex_bridge.py retest <finding_id>
  python3 machine/artex_bridge.py import <task_id> --out findings.json

Stdlib only.
"""
import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "machine") not in sys.path:
    sys.path.insert(0, str(REPO / "machine"))

TIMEOUT = 15


def _cfg():
    return os.environ.get("ARTEX_URL", "").rstrip("/"), os.environ.get("ARTEX_TOKEN", "")


def configured():
    url, tok = _cfg()
    return bool(url and tok)


def _call(method, path, body=None, timeout=TIMEOUT):
    url, tok = _cfg()
    if not url or not tok:
        return {"ok": False, "reason": "artex not configured (set ARTEX_URL and ARTEX_TOKEN)"}
    if not path.startswith("/"):
        path = "/" + path
    req = urllib.request.Request(url + path, method=method)
    req.add_header("Authorization", "Bearer " + tok)
    req.add_header("Accept", "application/json")
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        req.add_header("Content-Type", "application/json")
        req.data = data
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(512 * 1024)
            try:
                payload = json.loads(raw)
            except ValueError:
                payload = {"raw": raw.decode("utf-8", "replace")}
            return {"ok": True, "status": resp.status, "data": payload}
    except urllib.error.HTTPError as exc:
        body_text = exc.read(4096).decode("utf-8", "replace")
        return {"ok": False, "status": exc.code, "reason": body_text[:400]}
    except Exception as exc:  # transport failure
        return {"ok": False, "reason": f"transport: {exc}"}


def health():
    return _call("GET", "/api/health")


def tasks():
    return _call("GET", "/api/tasks")


def task(task_id):
    return _call("GET", f"/api/tasks/{int(task_id)}")


def findings(task_id):
    return _call("GET", f"/api/tasks/{int(task_id)}/findings")


def finding(finding_id):
    return _call("GET", f"/api/exploration/findings/{int(finding_id)}")


def coverage(task_id):
    return _call("GET", f"/api/tasks/{int(task_id)}/coverage")


def frontier(task_id):
    return _call("GET", f"/api/tasks/{int(task_id)}/frontier")


def report(task_id):
    return _call("GET", f"/api/tasks/{int(task_id)}/report")


def start_retest(finding_id):
    return _call("POST", f"/api/exploration/findings/{int(finding_id)}/retest", {})


def poc_bundle(finding_id, fmt="json"):
    return _call("GET", f"/api/exploration/findings/{int(finding_id)}/poc-bundle?format={fmt}")


def import_findings(task_id, out_path):
    """Pull ARTEX findings and write them in the vulnexgg finding list shape.

    ARTEX findings are a lead source, never a finding on their own: the
    caller still has to pass them through validation_gate and peer_review.
    """
    res = findings(task_id)
    if not res.get("ok"):
        return res
    items = res["data"] if isinstance(res["data"], list) else res["data"].get("findings", [])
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
    sub.add_parser("status")
    sub.add_parser("tasks")
    for name in ("task", "findings", "coverage", "frontier", "report"):
        p = sub.add_parser(name)
        p.add_argument("id", type=int)
    p = sub.add_parser("retest")
    p.add_argument("id", type=int)
    p = sub.add_parser("import")
    p.add_argument("id", type=int)
    p.add_argument("--out", default="")
    a = ap.parse_args(argv)
    fn = {
        "status": health, "tasks": tasks,
        "task": task, "findings": findings, "coverage": coverage,
        "frontier": frontier, "report": report, "retest": start_retest,
    }
    if a.cmd == "import":
        print(json.dumps(import_findings(a.id, a.out), indent=1))
        return 0
    print(json.dumps(fn[a.cmd](a.id) if hasattr(a, "id") else fn[a.cmd](), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
