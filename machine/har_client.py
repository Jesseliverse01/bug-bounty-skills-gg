#!/usr/bin/env python3
"""HAR traffic to a typed API client, plus IDOR/auth test plans.

Idea adapted from kalil0321/reverse-api-engineer (MIT, idea only,
writing original): recorded browser traffic already knows the real
API surface, so generate a typed client from it instead of guessing
endpoints. The client makes IDOR swaps and auth-matrix runs
scriptable: one method per endpoint, identities as header sets,
object ids as arguments.

Secrets never land in generated code. Authorization and cookie
headers are recorded as names only; values come from the caller.

Usage:
    har_client.py plan capture.har
    har_client.py generate capture.har --out client.py
    har_client.py self-test
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlparse

SECRET_HEADERS = {"authorization", "cookie", "x-api-key", "x-auth-token"}
ID_SEGMENT = re.compile(r"^(?:\d+|[0-9a-f]{8}-[0-9a-f-]{27,}|[0-9a-f]{24})$", re.I)


def infer_type(value):
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, list):
        return "list"
    if isinstance(value, dict):
        return "dict"
    return "str"


def template_path(path):
    """Replace object-id segments with {id}, {id2}, ..."""
    parts, ids = [], []
    for seg in path.split("/"):
        if seg and ID_SEGMENT.match(seg):
            name = "id" if not ids else f"id{len(ids) + 1}"
            ids.append(name)
            parts.append("{" + name + "}")
        else:
            parts.append(seg)
    return "/".join(parts) or "/", ids


def parse_har(har):
    entries = har.get("log", {}).get("entries", [])
    endpoints = {}
    for entry in entries:
        req = entry.get("request", {})
        method = str(req.get("method", "GET")).upper()
        url = urlparse(req.get("url", ""))
        if not url.netloc:
            continue
        template, ids = template_path(url.path)
        key = (method, template)
        ep = endpoints.setdefault(key, {
            "method": method, "path": template, "ids": ids,
            "host": url.netloc, "query": {}, "body": {},
            "header_names": set(), "statuses": set(), "count": 0})
        ep["count"] += 1
        for name, value in parse_qsl(url.query):
            ep["query"][name] = infer_type(_coerce(value))
        for header in req.get("headers", []):
            name = header.get("name", "").lower()
            if name:
                ep["header_names"].add(name)
        post = req.get("postData", {})
        text = post.get("text", "")
        if text:
            try:
                body = json.loads(text)
            except ValueError:
                body = dict(parse_qsl(text))
            if isinstance(body, dict):
                for name, value in body.items():
                    ep["body"][name] = infer_type(value)
        status = entry.get("response", {}).get("status")
        if status:
            ep["statuses"].add(int(status))
    out = []
    for ep in endpoints.values():
        ep["header_names"] = sorted(ep["header_names"])
        ep["statuses"] = sorted(ep["statuses"])
        ep["auth"] = sorted(set(ep["header_names"]) & SECRET_HEADERS)
        out.append(ep)
    return sorted(out, key=lambda e: (e["path"], e["method"]))


def _coerce(value):
    if value.isdigit():
        return int(value)
    try:
        return float(value)
    except ValueError:
        return value


def method_name(ep):
    words = [w for w in re.split(r"[^a-z0-9]+", ep["path"].lower()) if w]
    words = [w for w in words if not w.startswith("id")]
    base = "_".join(words) or "root"
    return f"{ep['method'].lower()}_{base}"


def generate_client(endpoints, class_name="ApiClient"):
    lines = [
        '"""Generated from HAR capture. Auth values are caller-supplied."""',
        "import json",
        "import urllib.request",
        "",
        "",
        f"class {class_name}:",
        "    def __init__(self, base_url, headers=None):",
        "        self.base_url = base_url.rstrip('/')",
        "        self.headers = dict(headers or {})",
        "",
        "    def _call(self, method, path, query=None, body=None, headers=None):",
        "        url = self.base_url + path",
        "        if query:",
        "            from urllib.parse import urlencode",
        "            url += '?' + urlencode(query)",
        "        data = json.dumps(body).encode() if body is not None else None",
        "        req = urllib.request.Request(url, data=data, method=method)",
        "        for k, v in {**self.headers, **(headers or {})}.items():",
        "            req.add_header(k, v)",
        "        if data:",
        "            req.add_header('Content-Type', 'application/json')",
        "        try:",
        "            with urllib.request.urlopen(req) as resp:",
        "                return resp.status, resp.read().decode('utf-8', 'replace')",
        "        except urllib.error.HTTPError as err:",
        "            return err.code, err.read().decode('utf-8', 'replace')",
    ]
    seen = {}
    for ep in endpoints:
        name = method_name(ep)
        seen[name] = seen.get(name, 0) + 1
        if seen[name] > 1:
            name = f"{name}_{seen[name]}"
        args = ["self"] + list(ep["ids"])
        args += [f"{q}: {t} = None" for q, t in ep["query"].items()]
        args += [f"{b}: {t} = None" for b, t in ep["body"].items()
                 if b not in ep["query"]]
        args.append("headers=None")
        path_expr = repr(ep["path"])
        if ep["ids"]:
            path_expr += ".format(" + ", ".join(
                f"{i}={i}" for i in ep["ids"]) + ")"
        query = "{" + ", ".join(
            f"{q!r}: {q}" for q in ep["query"]) + "}"
        body = "{" + ", ".join(
            f"{b!r}: {b}" for b in ep["body"] if b not in ep["query"]) + "}"
        lines += [
            "",
            f"    def {name}({', '.join(args)}):",
            f"        # {ep['method']} {ep['path']} seen {ep['count']}x, "
            f"statuses {ep['statuses']}",
            f"        query = {{k: v for k, v in {query}.items() "
            "if v is not None}",
            f"        body = {{k: v for k, v in {body}.items() "
            "if v is not None} or None",
            f"        return self._call({ep['method']!r}, {path_expr}, "
            "query, body, headers)",
        ]
    return "\n".join(lines) + "\n"


def test_plan(endpoints):
    """IDOR swaps and auth-matrix rows derived from the surface."""
    idor, matrix = [], []
    for ep in endpoints:
        if ep["ids"]:
            idor.append({
                "method": ep["method"], "path": ep["path"],
                "swap": ep["ids"],
                "check": "victim id with attacker identity must not "
                         "return victim data; no-auth must not either"})
        matrix.append({
            "method": ep["method"], "path": ep["path"],
            "identities": ["attacker", "victim", "none"],
            "auth_headers": ep["auth"],
            "expected": "only the owning identity succeeds on "
                        "object endpoints"})
    return {"idor": idor, "auth_matrix": matrix,
            "endpoints": len(endpoints)}


def plan(har):
    endpoints = parse_har(har)
    return {"endpoints": endpoints, "plan": test_plan(endpoints)}


SAMPLE_HAR = {"log": {"entries": [
    {"request": {"method": "GET",
                 "url": "https://api.example.com/users/42/orders?limit=10",
                 "headers": [{"name": "Authorization", "value": "Bearer x"}]},
     "response": {"status": 200}},
    {"request": {"method": "POST",
                 "url": "https://api.example.com/users/42/orders",
                 "headers": [{"name": "Cookie", "value": "s=1"}],
                 "postData": {"text": '{"item": "book", "qty": 2}'}},
     "response": {"status": 201}},
    {"request": {"method": "GET", "url": "https://api.example.com/health",
                 "headers": []},
     "response": {"status": 200}},
]}}


def self_test():
    result = plan(SAMPLE_HAR)
    assert result["plan"]["endpoints"] == 3
    assert len(result["plan"]["idor"]) == 2
    code = generate_client(result["endpoints"])
    assert "Bearer x" not in code and "s=1" not in code
    compile(code, "client.py", "exec")
    assert "def get_users_orders(self, id, limit: int = None" in code
    return {"ok": True, "endpoints": 3, "idor_rows": 2}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("plan", "generate"):
        p = sub.add_parser(name)
        p.add_argument("har")
        if name == "generate":
            p.add_argument("--out")
    sub.add_parser("self-test")
    args = parser.parse_args(argv)
    if args.cmd == "self-test":
        print(json.dumps(self_test()))
        return 0
    har = json.loads(Path(args.har).read_text())
    if args.cmd == "plan":
        print(json.dumps(plan(har), indent=2))
        return 0
    code = generate_client(parse_har(har))
    if args.out:
        Path(args.out).write_text(code)
        print(json.dumps({"ok": True, "out": args.out}))
    else:
        print(code)
    return 0


if __name__ == "__main__":
    sys.exit(main())
