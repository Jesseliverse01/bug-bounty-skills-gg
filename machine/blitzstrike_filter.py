#!/usr/bin/env python3
"""Post-filter for BlitzStrike output: fewer require() false positives,
plus the JavaScript SQLi string-concatenation cases it misses.

Why this exists, measured on a local fixture (2026-12-27, BlitzStrike
2.4.198): `blitz_scan` / `review_harness` flag every `require(` sink as
"Local file inclusion", including plain static imports such as
`require('express')` and `require('./config')`. At the same time the
SQLi detector misses JavaScript queries built by concatenation, e.g.
`const q = "SELECT ..." + id; db.query(q)`, `q += req.body.id`, and
inline `db.query("SELECT ..." + req.query.name)`.

This tool takes BlitzStrike JSON (a findings list, a `blitz_scan`
`sinks` list, a `review_harness` report, or the raw MCP envelope whose
text content holds one of those), drops the static-require LFI noise,
and optionally scans a local source tree to add the missed JS SQLi
findings. It never runs BlitzStrike itself and never touches a network.

A require/include finding is suppressed only when the source line at
that file:line is a static string literal with no variable, request
token, or concatenation: `require('express')`, `require('./db')`,
`require('header.php')`, `require_once __DIR__ . '/lib.php'`.
Dynamic forms stay: `require(req.query.plugin)`, `require($_GET['p'])`,
`include($page)`, `require('./' + name)`. If the source file cannot be
read, the finding is kept (fail open, never silently drop).

Added SQLi findings need a SQL keyword inside the concatenated string
and a real sink (`.query(`, `.execute(`, `.raw(`, `sequelize.query(`,
`knex.raw(`, ...). Parameterized queries (`" ... ?" , [id]`) and
concatenation of a variable assigned from `parseInt`/`Number` are not
flagged. Findings already present at the same file:line are not
duplicated.

Examples:
  python3 blitzstrike_filter.py blitz-scan.json --source-root ./src
  python3 blitzstrike_filter.py review.json --source-root ./src --out filtered.json
  cat blitz.json | python3 blitzstrike_filter.py - --source-root ./src --json

Exit codes: 0 = ran, 2 = bad input.
"""

import argparse
import json
import re
import sys
from pathlib import Path

MAX_FILES = 5000
MAX_FILE_BYTES = 1_000_000
JS_EXTS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}
SKIP_DIRS = {"node_modules", ".git", "vendor", "dist", "build"}

SQL_KEYWORD = re.compile(
    r"\b(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|REPLACE\s+INTO|"
    r"DROP\s+TABLE|UNION\s+SELECT|WHERE|FROM)\b", re.IGNORECASE)
SINK_RE = re.compile(
    r"\b(?:sequelize|knex|pool|client|connection|db|pg|mysql|conn|database)"
    r"\s*\.\s*(?:query|execute|raw)\s*\(|"
    r"\.\s*(?:query|execute|raw)\s*\(")
STATIC_REQUIRE = re.compile(
    r"\b(?:require|include)(?:_once)?\s*\(?\s*"
    r"(?:__DIR__\s*\.\s*)?['\"][^'\"]*['\"]\s*\)?\s*;?\s*$")
DYNAMIC_TOKEN = re.compile(
    r"\$|req\.|request\.|params|query\.|body\.|\+|\$\{")
SANITIZED_ASSIGN = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"
    r"(?:parseInt|parseFloat|Number|escape|escapeId|mysql\.escape)\s*\(")
CONCAT_ASSIGN = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(.+?);?\s*$")
APPEND_ASSIGN = re.compile(r"^\s*([A-Za-z_$][\w$]*)\s*\+=\s*(.+?);?\s*$")
PLAIN_ASSIGN = re.compile(r"^\s*([A-Za-z_$][\w$]*)\s*=\s*(.+?);?\s*$")
STRING_LITERAL = re.compile(r"""['"`]([^'"`]*)['"`]""")
IDENT = re.compile(r"[A-Za-z_$][\w$]*")


def is_lfi(finding):
    text = " ".join(str(finding.get(k, "")) for k in
                    ("type", "category", "class", "sink")).lower()
    return ("local file inclusion" in text or "path_confusion" in text
            or text.strip() == "lfi" or " lfi" in text)


def source_line(finding, cache):
    path = finding.get("file") or finding.get("path")
    line = finding.get("line")
    if not path or not isinstance(line, int):
        return None
    if path not in cache:
        try:
            cache[path] = Path(path).read_text(
                encoding="utf-8", errors="replace").splitlines()
        except OSError:
            cache[path] = None
    lines = cache[path]
    if lines is None or not 1 <= line <= len(lines):
        return None
    return lines[line - 1]


def is_static_require(line):
    """True only for require/include of a plain literal path."""
    if line is None:
        return False
    stripped = line.strip()
    # Assignment form: const x = require('express');
    m = re.search(r"\b(?:require|include)(?:_once)?\b.*$", stripped)
    if not m:
        return False
    tail = m.group(0)
    if not STATIC_REQUIRE.search(tail):
        return False
    # The literal itself may contain $ or + as path characters; check
    # only what sits outside the quoted literal.
    outside = STRING_LITERAL.sub("''", tail)
    return not DYNAMIC_TOKEN.search(outside.replace("__DIR__", ""))


def extract_findings(data):
    """Normalize the shapes BlitzStrike actually emits to a list.

    Returns (findings, shape) where shape names what was recognized.
    MCP envelope: {"result": {"content": [{"type": "text",
    "text": "<json>"}]}}. blitz_scan: {"sinks": [...]}.
    review_harness: {"per_file": [{"file":..., "findings":[...]}]}.
    Plain: a list, or {"findings": [...]} / {"results": [...]}.
    """
    if isinstance(data, dict) and isinstance(data.get("result"), dict):
        for item in data["result"].get("content", []):
            if isinstance(item, dict) and item.get("type") == "text":
                try:
                    return extract_findings(json.loads(item["text"]))
                except (ValueError, KeyError):
                    continue
    if isinstance(data, list):
        return [f for f in data if isinstance(f, dict)], "list"
    if isinstance(data, dict):
        if isinstance(data.get("sinks"), list):
            return data["sinks"], "blitz_scan.sinks"
        if isinstance(data.get("per_file"), list):
            out = []
            for entry in data["per_file"]:
                for f in entry.get("findings", []):
                    f = dict(f)
                    f.setdefault("file", entry.get("file"))
                    out.append(f)
            return out, "review_harness.per_file"
        for key in ("findings", "results"):
            if isinstance(data.get(key), list):
                return data[key], key
    raise ValueError("unrecognized BlitzStrike JSON shape: expected a "
                     "findings list, blitz_scan sinks, review_harness "
                     "per_file, or an MCP envelope around one of those")


def concat_is_sql(expr, sanitized):
    """True when expr builds a SQL string by concatenation/interpolation
    with at least one unsanitized variable."""
    strings = STRING_LITERAL.findall(expr)
    if not any(SQL_KEYWORD.search(s) for s in strings):
        return False
    if "${" in expr:  # template literal interpolation
        inner = re.findall(r"\$\{([^}]+)\}", expr)
        return any(not _expr_sanitized(e, sanitized) for e in inner)
    if "+" not in expr:
        return False
    # Drop any sink/assignment prefix before the first string literal,
    # so `db.query("SELECT ..." + safeId)` judges only safeId.
    first_quote = min(i for i, c in enumerate(expr) if c in "'\"`")
    parts = [p.strip() for p in expr[first_quote:].split("+")]
    vars_ = [p for p in parts
             if not (p.startswith(("'", '"', "`")) and p.endswith(("'", '"', "`")))]
    return any(not _expr_sanitized(v, sanitized) for v in vars_)


def _expr_sanitized(expr, sanitized):
    expr = expr.strip()
    if re.match(r"(?:parseInt|parseFloat|Number|escape|escapeId)\s*\(", expr):
        return True
    m = IDENT.match(expr)
    return bool(m) and m.group(0) in sanitized \
        and expr[m.end():].strip() in ("", ")", ");", ",")


def scan_js_sqli(root):
    """Find JS SQLi-by-concatenation that BlitzStrike misses.

    Tracks, per file: variables assigned a SQL string built by
    concatenation or template interpolation, variables appended to
    with `+=`, and inline concatenation at the sink. A finding is
    emitted at the sink line.
    """
    root = Path(root)
    files = [root] if root.is_file() else sorted(
        p for p in root.rglob("*")
        if p.is_file() and p.suffix.lower() in JS_EXTS
        and not (set(p.parts) & SKIP_DIRS))
    findings = []
    for path in files[:MAX_FILES]:
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            lines = path.read_text(encoding="utf-8",
                                   errors="replace").splitlines()
        except OSError:
            continue
        sanitized = set()
        tainted = {}  # var -> (assign_line, evidence)
        for i, line in enumerate(lines, 1):
            m = SANITIZED_ASSIGN.search(line)
            if m:
                sanitized.add(m.group(1))
            m = CONCAT_ASSIGN.search(line) or PLAIN_ASSIGN.match(line)
            if m and concat_is_sql(m.group(2), sanitized):
                tainted[m.group(1)] = (i, line.strip())
            m = APPEND_ASSIGN.match(line)
            if m:
                var, expr = m.group(1), m.group(2)
                # q += <var> after q was assigned a SQL literal, or
                # q += " ... WHERE ..." + <var> outright.
                prev_sql = var in tainted or bool(re.search(
                    rf"\b{re.escape(var)}\b\s*=\s*['\"`][^'\"`]*"
                    rf"(?:SELECT|INSERT|UPDATE|DELETE|WHERE)",
                    "\n".join(lines[:i - 1]), re.IGNORECASE))
                if prev_sql and not _expr_sanitized(expr, sanitized) \
                        and not STRING_LITERAL.fullmatch(expr.strip()):
                    tainted[var] = (i, line.strip())
            if SINK_RE.search(line):
                hit = None
                if concat_is_sql(line, sanitized):
                    hit = (i, line.strip())
                else:
                    for var, (aline, aev) in tainted.items():
                        if re.search(rf"\(\s*{re.escape(var)}\b", line):
                            hit = (aline, aev)
                            break
                if hit:
                    findings.append({
                        "file": str(path), "line": i,
                        "type": "sql_injection",
                        "category": "SQL injection (JS string concatenation)",
                        "severity": "medium",
                        "evidence": line.strip(),
                        "detail": "Query built by string concatenation "
                                  f"(line {hit[0]}: {hit[1]}) reaches a "
                                  "SQL sink without parameterization. "
                                  "Added by blitzstrike_filter.py; "
                                  "BlitzStrike missed this pattern.",
                        "added_by": "blitzstrike_filter",
                    })
    return findings


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="blitzstrike_filter.py",
        description="Drop static require() LFI false positives from "
                    "BlitzStrike output and add missed JS SQLi "
                    "string-concatenation findings from a local tree.")
    p.add_argument("input", help="BlitzStrike JSON file, or - for stdin")
    p.add_argument("--source-root", default=None,
                   help="local JS source file/dir to scan for missed "
                        "SQLi concatenation (never fetched, local only)")
    p.add_argument("--out", default=None,
                   help="write filtered JSON here instead of stdout")
    p.add_argument("--json", action="store_true",
                   help="print the full filtered JSON (default when "
                        "--out is not given); summary goes to stderr")
    args = p.parse_args(argv)

    try:
        raw = sys.stdin.read() if args.input == "-" else \
            Path(args.input).read_text(encoding="utf-8", errors="replace")
        data = json.loads(raw)
        findings, shape = extract_findings(data)
    except (OSError, ValueError) as exc:
        print(f"error: cannot read BlitzStrike JSON: {exc}", file=sys.stderr)
        return 2

    cache = {}
    kept, suppressed = [], []
    for f in findings:
        if is_lfi(f) and is_static_require(source_line(f, cache)):
            suppressed.append(f)
        else:
            kept.append(f)

    added = []
    if args.source_root:
        if not Path(args.source_root).exists():
            print(f"error: --source-root not found: {args.source_root}",
                  file=sys.stderr)
            return 2
        seen = {(str(f.get("file")), f.get("line")) for f in kept
                if "sql" in str(f.get("type", "")).lower()
                or "sql" in str(f.get("category", "")).lower()
                or "sql" in str(f.get("class", "")).lower()}
        for f in scan_js_sqli(args.source_root):
            if (f["file"], f["line"]) not in seen:
                added.append(f)

    payload = {
        "tool": "blitzstrike_filter.py",
        "input_shape": shape,
        "summary": {
            "input_findings": len(findings),
            "suppressed_static_require_lfi": len(suppressed),
            "kept_findings": len(kept),
            "added_js_sqli": len(added),
            "output_findings": len(kept) + len(added),
        },
        "suppressed": suppressed,
        "findings": kept + added,
    }
    text = json.dumps(payload, indent=2) + "\n"
    if args.out:
        try:
            Path(args.out).write_text(text, encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write {args.out}: {exc}", file=sys.stderr)
            return 2
        print(f"wrote {args.out}")
    else:
        sys.stdout.write(text)
    s = payload["summary"]
    print(f"input={s['input_findings']} "
          f"suppressed_static_require_lfi={s['suppressed_static_require_lfi']} "
          f"kept={s['kept_findings']} added_js_sqli={s['added_js_sqli']} "
          f"output={s['output_findings']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
