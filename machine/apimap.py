#!/usr/bin/env python3
"""apimap.py - endpoint x method x parameter matrix from an API spec.

Input (exactly one, given explicitly by the operator; nothing is fetched
unless a URL is passed on the command line):
    * OpenAPI 3 / Swagger 2 spec, JSON or YAML, local file or http(s) URL
    * GraphQL introspection result JSON ({"data": {"__schema": ...}},
      {"__schema": ...}, or a bare schema object with "types")

Output:
    * matrix rows: endpoint, method, parameter, in, required, type
      (endpoints without parameters still get one row, parameter empty)
    * IDOR candidates: parameters named id / *_id / *Id / uuid / *_uuid /
      guid / *_guid (path, query, body, or GraphQL argument), one per line
      as "METHOD endpoint param (in)"

YAML uses PyYAML when importable. Without it (--no-yaml forces this path,
mainly for testing) a small built-in parser handles the common OpenAPI
subset: block mappings/sequences, plain/quoted scalars, flow {} / [].
Anchors, tags and multi-line block scalars are NOT supported by the
fallback; it raises a clear error instead of guessing.

Examples:
    apimap.py spec.json                      # markdown to stdout
    apimap.py spec.yaml --csv matrix.csv --idor idor.txt
    apimap.py https://example.com/openapi.json --md matrix.md
    apimap.py introspection.json --csv matrix.csv

Exit codes: 0 ok, 2 usage / unreadable / unrecognised input.
Standard library only, plus optional PyYAML.
"""

import argparse
import csv
import io
import json
import sys
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import auth_hardening  # noqa: E402

LIMITER = auth_hardening.AdaptiveRateLimiter(rate_per_sec=2.0, burst=1)

METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
# Guard the common false friends that merely end in "id":
IDOR_EXCLUDE = {"valid", "invalid", "grid", "hybrid", "android", "pyramid"}


def is_idor_param(name):
    if not name or name.lower() in IDOR_EXCLUDE:
        return False
    # camelCase *Id (userId) but not words merely ending in "id" (valid)
    if re.search(r"[a-z0-9]Id$", name):
        return True
    return bool(re.match(r"(?i)^(id|uuid|guid)$", name)
                or re.search(r"(?i)(_id|_uuid|_guid)$", name)
                or re.search(r"(Uuid|UUID|Guid|GUID)$", name))


# --------------------------------------------------------------------- input

def load_input(source):
    """Return parsed spec dict from a local file or an explicit URL."""
    if re.match(r"^https?://", source):
        def send():
            req = urllib.request.Request(
                source, headers={"User-Agent": "apimap/1.0"})
            try:
                with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310
                    return resp.status, dict(resp.headers), \
                        resp.read(10 * 1024 * 1024)
            except urllib.error.HTTPError as exc:
                return exc.code, dict(exc.headers or {}), \
                    exc.read(10 * 1024 * 1024)
        status, _h, raw, _e = auth_hardening.request_with_limiter(
            LIMITER, send)
        if status == 429:
            raise ValueError(
                "spec fetch rate-limited (429) after retries; "
                "back off and retry later, do not hammer")
        if status >= 400:
            raise urllib.error.HTTPError(
                source, status, f"spec fetch failed: {status}",
                _h, None)
        name = source.split("?", 1)[0]
    else:
        with open(source, "rb") as fh:
            raw = fh.read(10 * 1024 * 1024)
        name = source
    text = raw.decode("utf-8", errors="replace").lstrip("\ufeff")
    stripped = text.lstrip()
    if stripped.startswith("{") or name.endswith(".json"):
        return json.loads(text)
    return parse_yaml(text)


def parse_yaml(text, force_fallback=False):
    if not force_fallback and not os.environ.get("APIMAP_NO_YAML"):
        try:
            import yaml  # PyYAML, optional
        except ImportError:
            pass
        else:
            data = yaml.safe_load(text)
            if not isinstance(data, dict):
                raise ValueError("YAML top level is not a mapping")
            return data
    return _mini_yaml(text)


# ------------------------------------------------- mini YAML (fallback only)
# Block mappings/sequences by indentation, plain + quoted scalars, flow
# collections via a JSON-ish rewrite. Enough for typical OpenAPI YAML;
# anything outside that subset raises ValueError with the line number.

def _yaml_scalar(token, lineno):
    token = token.strip()
    if token in ("", "~", "null", "Null", "NULL"):
        return None
    if token in ("true", "True", "TRUE"):
        return True
    if token in ("false", "False", "FALSE"):
        return False
    if token[0] in "[{":
        try:
            return json.loads(re.sub(r"'([^']*)'", r'"\1"', token))
        except json.JSONDecodeError as exc:
            raise ValueError(f"line {lineno}: unsupported flow value {token!r}") from exc
    if token[0] == token[-1] and token[0] in "\"'" and len(token) >= 2:
        return token[1:-1]
    if token[0] in "|>&*!":
        raise ValueError(
            f"line {lineno}: anchors/tags/block scalars need PyYAML (pip install pyyaml)")
    try:
        return int(token)
    except ValueError:
        pass
    try:
        return float(token)
    except ValueError:
        return token


def _mini_yaml(text):
    lines = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise ValueError(f"line {lineno}: tab indentation needs PyYAML")
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        lines.append((indent, stripped, lineno))
    if not lines:
        raise ValueError("empty YAML document")
    pos = 0

    def parse_block(indent):
        nonlocal pos
        if pos >= len(lines):
            return None
        if lines[pos][1].startswith("- ") or lines[pos][1] == "-":
            seq = []
            while pos < len(lines) and lines[pos][0] == indent \
                    and (lines[pos][1].startswith("- ") or lines[pos][1] == "-"):
                _, content, lineno = lines[pos]
                rest = content[1:].strip()
                pos += 1
                if not rest:
                    seq.append(parse_block(lines[pos][0]) if pos < len(lines) else None)
                elif re.match(r"^[^:\[\]{},]+:(\s|$)", rest):
                    # "- key: value" opens a mapping whose keys sit at indent+2
                    item_indent = indent + 2
                    lines.insert(pos, (item_indent, rest, lineno))
                    seq.append(parse_block(item_indent))
                else:
                    seq.append(_yaml_scalar(rest, lineno))
            return seq
        mapping = {}
        while pos < len(lines) and lines[pos][0] == indent \
                and not lines[pos][1].startswith("- "):
            _, content, lineno = lines[pos]
            m = re.match(r"^([^:]+):(?:\s+(.*))?$", content)
            if not m:
                raise ValueError(f"line {lineno}: cannot parse {content!r} "
                                 "(fallback parser; install PyYAML for full YAML)")
            key = _yaml_scalar(m.group(1), lineno)
            value = m.group(2)
            pos += 1
            if value is None or value.strip() == "":
                if pos < len(lines) and lines[pos][0] > indent:
                    mapping[key] = parse_block(lines[pos][0])
                elif pos < len(lines) and lines[pos][0] == indent \
                        and lines[pos][1].startswith("- "):
                    mapping[key] = parse_block(indent)  # sequence at key level
                else:
                    mapping[key] = None
            else:
                mapping[key] = _yaml_scalar(value, lineno)
        return mapping

    result = parse_block(lines[0][0])
    if pos != len(lines):
        raise ValueError(f"line {lines[pos][2]}: inconsistent indentation "
                         "(fallback parser; install PyYAML for full YAML)")
    if not isinstance(result, dict):
        raise ValueError("YAML top level is not a mapping")
    return result


# ------------------------------------------------------------------- OpenAPI

def _resolve_ref(spec, node, depth=0):
    while isinstance(node, dict) and "$ref" in node and depth < 10:
        ref = node["$ref"]
        if not isinstance(ref, str) or not ref.startswith("#/"):
            return node
        target = spec
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if not isinstance(target, dict) or part not in target:
                return node
            target = target[part]
        node, depth = target, depth + 1
    return node


def _schema_type(schema):
    if not isinstance(schema, dict):
        return ""
    t = schema.get("type", "")
    if isinstance(t, list):  # OpenAPI 3.1 nullable type lists
        t = "|".join(str(x) for x in t)
    fmt = schema.get("format")
    if t == "array":
        inner = _schema_type(schema.get("items", {}))
        t = f"array<{inner}>" if inner else "array"
    return f"{t}({fmt})" if t and fmt else str(t)


def _body_params(spec, operation, depth=0, prefix=""):
    """Flatten requestBody (OpenAPI 3) / body parameter (Swagger 2) fields."""
    rows = []
    schemas = []
    body = _resolve_ref(spec, operation.get("requestBody") or {})
    if isinstance(body, dict):
        for media in (body.get("content") or {}).values():
            if isinstance(media, dict) and isinstance(media.get("schema"), dict):
                schemas.append(media["schema"])
                break
    for schema in schemas:
        rows.extend(_schema_fields(spec, schema, prefix, depth))
    return rows


def _schema_fields(spec, schema, prefix="", depth=0):
    schema = _resolve_ref(spec, schema)
    if not isinstance(schema, dict) or depth > 3:
        return []
    rows = []
    props = schema.get("properties") or {}
    required = set(schema.get("required") or [])
    for name, sub in props.items():
        sub = _resolve_ref(spec, sub)
        full = f"{prefix}{name}"
        rows.append((full, "body", name in required, _schema_type(sub)))
        if isinstance(sub, dict) and sub.get("properties"):
            rows.extend(_schema_fields(spec, sub, full + ".", depth + 1))
    if not props and schema.get("type") and depth == 0:
        rows.append(("(body)", "body", True, _schema_type(schema)))
    return rows


def openapi_rows(spec):
    rows = []  # (endpoint, method, parameter, in, required, type)
    paths = spec.get("paths") or {}
    for path in sorted(paths):
        item = _resolve_ref(spec, paths[path])
        if not isinstance(item, dict):
            continue
        shared = item.get("parameters") or []
        for method in METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            params = {}
            for raw in list(shared) + list(op.get("parameters") or []):
                p = _resolve_ref(spec, raw)
                if not isinstance(p, dict) or "name" not in p:
                    continue
                if p.get("in") == "body":  # Swagger 2 body parameter
                    for name, where, req, typ in _schema_fields(
                            spec, p.get("schema") or {}):
                        params[(name, where)] = (name, where,
                                                 bool(p.get("required")) or req, typ)
                    continue
                typ = _schema_type(p.get("schema") or p)
                params[(p["name"], p.get("in", ""))] = (
                    p["name"], p.get("in", ""), bool(p.get("required")), typ)
            for name, where, req, typ in _body_params(spec, op):
                params[(name, where)] = (name, where, req, typ)
            # path template vars the spec forgot to declare still matter
            for var in re.findall(r"\{([^}/]+)\}", path):
                params.setdefault((var, "path"), (var, "path", True, ""))
            if not params:
                rows.append((path, method.upper(), "", "", "", ""))
            for name, where, req, typ in params.values():
                rows.append((path, method.upper(), name, where,
                             "yes" if req else "no", typ))
    return rows


# ------------------------------------------------------------------- GraphQL

def _gql_type(t):
    if not isinstance(t, dict):
        return ""
    kind, name = t.get("kind"), t.get("name")
    if kind == "NON_NULL":
        return _gql_type(t.get("ofType")) + "!"
    if kind == "LIST":
        return "[" + _gql_type(t.get("ofType")) + "]"
    return name or ""


def graphql_rows(spec):
    schema = spec
    if isinstance(spec.get("data"), dict):
        schema = spec["data"].get("__schema") or spec["data"]
    elif "__schema" in spec:
        schema = spec["__schema"]
    types = {t.get("name"): t for t in schema.get("types") or []
             if isinstance(t, dict)}
    roots = []
    for key, label in (("queryType", "QUERY"), ("mutationType", "MUTATION"),
                       ("subscriptionType", "SUBSCRIPTION")):
        root = schema.get(key)
        if isinstance(root, dict) and root.get("name") in types:
            roots.append((label, types[root["name"]]))
    if not roots:  # fall back to conventionally named root types
        for name, label in (("Query", "QUERY"), ("Mutation", "MUTATION")):
            if name in types:
                roots.append((label, types[name]))
    rows = []
    for label, root in roots:
        for field in root.get("fields") or []:
            endpoint = f"{root['name']}.{field.get('name', '')}"
            args = field.get("args") or []
            if not args:
                rows.append((endpoint, label, "", "", "", ""))
            for arg in args:
                typ = _gql_type(arg.get("type"))
                rows.append((endpoint, label, arg.get("name", ""), "argument",
                             "yes" if typ.endswith("!") else "no", typ))
    return rows


# -------------------------------------------------------------------- output

def idor_candidates(rows):
    seen, out = set(), []
    for endpoint, method, param, where, _req, _typ in rows:
        leaf = param.rsplit(".", 1)[-1]
        if param and is_idor_param(leaf):
            line = f"{method} {endpoint} {param} ({where})"
            if line not in seen:
                seen.add(line)
                out.append(line)
    return out


def render_csv(rows):
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["endpoint", "method", "parameter", "in", "required", "type"])
    writer.writerows(rows)
    return buf.getvalue()


def render_md(rows, idor):
    lines = ["| endpoint | method | parameter | in | required | type |",
             "|---|---|---|---|---|---|"]
    for row in rows:
        lines.append("| " + " | ".join(str(c).replace("|", "\\|") for c in row) + " |")
    lines += ["", "## IDOR candidates", ""]
    lines += [f"- `{c}`" for c in idor] or ["- (none)"]
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="apimap.py",
        description="Endpoint x method x parameter matrix + IDOR candidates "
                    "from an OpenAPI/Swagger spec (JSON/YAML) or a GraphQL "
                    "introspection JSON. A URL is fetched only if you pass one.")
    ap.add_argument("input", help="local spec file, or explicit http(s) URL")
    ap.add_argument("--csv", metavar="FILE", help="write matrix CSV here")
    ap.add_argument("--md", metavar="FILE", help="write matrix + IDOR markdown here")
    ap.add_argument("--idor", metavar="FILE", help="write IDOR candidates here")
    ap.add_argument("--no-yaml", action="store_true",
                    help="force the built-in YAML fallback parser (testing)")
    args = ap.parse_args(argv)

    try:
        if args.no_yaml and not re.match(r"^https?://", args.input) \
                and not args.input.endswith(".json"):
            with open(args.input, encoding="utf-8") as fh:
                spec = parse_yaml(fh.read(), force_fallback=True)
        else:
            spec = load_input(args.input)
    except (OSError, ValueError) as exc:
        print(f"apimap: cannot load {args.input}: {exc}", file=sys.stderr)
        return 2
    if not isinstance(spec, dict):
        print("apimap: top level is not an object", file=sys.stderr)
        return 2

    if isinstance(spec.get("paths"), dict):
        rows = openapi_rows(spec)
    elif "__schema" in spec or isinstance((spec.get("data") or {}).get("__schema"), dict) \
            or isinstance(spec.get("types"), list):
        rows = graphql_rows(spec)
    else:
        print("apimap: unrecognised input (no OpenAPI 'paths', no GraphQL "
              "introspection '__schema'/'types')", file=sys.stderr)
        return 2
    idor = idor_candidates(rows)

    wrote = False
    for path, content in ((args.csv, render_csv(rows)),
                          (args.md, render_md(rows, idor)),
                          (args.idor, "\n".join(idor) + ("\n" if idor else ""))):
        if path:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(content)
            wrote = True
    if not wrote:
        sys.stdout.write(render_md(rows, idor))
    else:
        endpoints = len({(r[0], r[1]) for r in rows})
        print(f"apimap: {endpoints} endpoint+method, {len(rows)} matrix rows, "
              f"{len(idor)} IDOR candidates", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
