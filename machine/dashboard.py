#!/usr/bin/env python3
"""One-page local dashboard. Stdlib only, no build step.

Reads hunt state, daemon queue, findings, and evidence folders and
renders one static HTML page. Optional localhost server refreshes
the same page. Nothing leaves the machine.

Usage:
  dashboard.py --state hunt-state.json --queue queue.json \
      --findings findings.json --evidence evidence/ --out dash.html
  dashboard.py --serve 8788 (same inputs)
"""
import argparse
import html
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


def load_json(path, default):
    if path and Path(path).exists():
        try:
            return json.loads(Path(path).read_text())
        except ValueError:
            return default
    return default


def collect(state=None, queue=None, findings=None, evidence=None):
    st = load_json(state, {})
    q = load_json(queue, {"jobs": []})
    f = load_json(findings, [])
    if isinstance(f, dict):
        f = f.get("findings", [])
    ev = []
    if evidence and Path(evidence).is_dir():
        ev = sorted(str(p) for p in Path(evidence).rglob("*") if p.is_file())[:100]
    return {"target": st.get("target", ""), "phase": st.get("phase", ""),
            "coverage": st.get("coverage", []),
            "jobs": q.get("jobs", []), "findings": f, "evidence": ev}


def render(data):
    def rows(items, cols):
        out = []
        for it in items:
            cells = "".join(f"<td>{html.escape(str(it.get(c, '')))}</td>"
                            for c in cols)
            out.append(f"<tr>{cells}</tr>")
        return "\n".join(out) or "<tr><td colspan=9>none yet</td></tr>"

    cov = data["coverage"]
    if isinstance(cov, dict):
        cov = [{"area": k, "status": v} for k, v in cov.items()]
    ev = "\n".join(f"<li>{html.escape(e)}</li>" for e in data["evidence"]) \
        or "<li>none yet</li>"
    return f"""<!doctype html><html><head><meta charset=utf-8>
<title>vulnexgg dashboard</title><style>
body{{font-family:system-ui,sans-serif;margin:2rem;background:#111;color:#eee}}
table{{border-collapse:collapse;margin:.5rem 0 1.5rem}}td,th{{border:1px solid #444;padding:.3rem .6rem;text-align:left}}
h1{{font-size:1.4rem}}h2{{font-size:1.05rem;color:#9cf}}</style></head><body>
<h1>vulnexgg</h1>
<p>Target: {html.escape(str(data['target']))} &middot; Phase: {html.escape(str(data['phase']))}</p>
<h2>Daemon queue</h2><table><tr><th>id</th><th>target</th><th>status</th><th>stages</th></tr>
{rows([{**j, 'stages': ','.join(j.get('stages_done', []))} for j in data['jobs']], ['id','target','status','stages'])}</table>
<h2>Coverage</h2><table><tr><th>area</th><th>status</th></tr>
{rows(cov, ['area','status'])}</table>
<h2>Findings</h2><table><tr><th>title</th><th>status</th><th>severity</th></tr>
{rows(data['findings'], ['title','status','severity'])}</table>
<h2>Evidence</h2><ul>{ev}</ul>
</body></html>"""


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--state")
    p.add_argument("--queue")
    p.add_argument("--findings")
    p.add_argument("--evidence")
    p.add_argument("--out", default="dashboard.html")
    p.add_argument("--serve", type=int)
    a = p.parse_args(argv)
    if a.serve:
        class H(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                body = render(collect(a.state, a.queue, a.findings,
                                      a.evidence)).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        print(f"dashboard on http://127.0.0.1:{a.serve}", file=sys.stderr)
        HTTPServer(("127.0.0.1", a.serve), H).serve_forever()
        return 0
    page = render(collect(a.state, a.queue, a.findings, a.evidence))
    Path(a.out).write_text(page)
    print(json.dumps({"ok": True, "out": a.out, "bytes": len(page)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
