#!/usr/bin/env python3
"""Pull hidden endpoints out of an obfuscated JS bundle.

Plain string mining (jsmine.py) misses the usual obfuscator shapes:
a string array plus a decoder function, endpoints glued together with
+, and template literals whose pieces come from decoder calls. This
tool resolves those shapes:

  * string arrays and decoder functions, including an index offset
    (``function d(i) { return arr[i - 0x10]; }``) and decoder aliases
  * constant folding of ``a + b + c`` where each piece is a literal, a
    decoder call, or an identifier bound to a foldable value
  * template literals, with unknown expressions kept as ``{name}``
  * fetch / axios / XMLHttpRequest call sites, with the method when
    the call names one

When node and the acorn package are available, the bundle also goes
through a real AST walk and the results merge. When they are not, the
built-in parser runs alone and the report says so. Either way the
output names the engine that actually ran.

Source maps: --map FILE, or a sourceMappingURL comment (file or
data: URI) in the bundle. Mappings are VLQ-decoded, and sources,
names, segment counts, and endpoints hiding in sourcesContent are
reported. Original source text is never dumped wholesale.

This is static analysis of a file you already have. Nothing is
fetched and nothing in the bundle is executed.

Examples:
    python3 jsast.py bundle.js
    python3 jsast.py bundle.js --map bundle.js.map

Exit codes: 0 = report printed, 2 = bad input.
"""

import argparse
import base64
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

MAX_BYTES = 8 * 1024 * 1024

_STRING_RE = re.compile(
    r"""'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"|`(?:\\.|[^`\\])*`""", re.S)
_IDENT = r"[A-Za-z_$][\w$]*"
_ENDPOINT_RE = re.compile(
    r"(?:https?://[A-Za-z0-9.\-]+(?::\d+)?)?"
    r"/(?:api|v\d+|graphql|rest|internal|admin|auth|oauth)"
    r"(?:/[A-Za-z0-9_\-./~%{}:]*)?")
_STATIC_EXT_RE = re.compile(
    r"\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|html?)$", re.I)


def decode_js_string(raw):
    """Decode one quoted JS string literal (quotes included)."""
    if len(raw) < 2:
        return raw
    body = raw[1:-1]

    def sub(match):
        esc = match.group(1)
        simple = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f",
                  "v": "\v", "0": "\0", "\\": "\\", "'": "'", '"': '"',
                  "`": "`", "/": "/", "$": "$"}
        if esc in simple:
            return simple[esc]
        if esc.startswith("x") and len(esc) == 3:
            try:
                return chr(int(esc[1:], 16))
            except ValueError:
                return esc
        if esc.startswith("u{") and esc.endswith("}"):
            try:
                return chr(int(esc[2:-1], 16))
            except ValueError:
                return esc
        if esc.startswith("u") and len(esc) == 5:
            try:
                return chr(int(esc[1:], 16))
            except ValueError:
                return esc
        return esc

    return re.sub(r"\\(x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|.)",
                  sub, body, flags=re.S)


def _matching(source, start, open_ch, close_ch):
    depth = 0
    index = start
    while index < len(source):
        char = source[index]
        if char in "'\"`":
            match = _STRING_RE.match(source, index)
            if match:
                index = match.end()
                continue
        if char == open_ch:
            depth += 1
        elif char == close_ch:
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return -1


def find_string_arrays(source):
    arrays = {}
    pattern = re.compile(
        r"(?:\bvar\b|\blet\b|\bconst\b)?\s*(" + _IDENT + r")\s*=\s*\[")
    for match in pattern.finditer(source):
        end = _matching(source, match.end() - 1, "[", "]")
        if end < 0:
            continue
        inner = source[match.end():end]
        values = [decode_js_string(m.group(0))
                  for m in _STRING_RE.finditer(inner)
                  if not m.group(0).startswith("`")]
        # Only keep arrays that are mostly strings; a mixed array is
        # data, not an obfuscator string table.
        residue = _STRING_RE.sub("", inner)
        if values and not re.search(r"[A-Za-z_$]", residue.replace("true", "")
                                    .replace("false", "").replace("null", "")):
            arrays[match.group(1)] = values
    return arrays


def find_decoders(source, arrays):
    """Map decoder name -> (array name, offset)."""
    decoders = {}
    pattern = re.compile(
        r"function\s+(" + _IDENT + r")\s*\(\s*(" + _IDENT + r")\s*\)\s*\{")
    for match in pattern.finditer(source):
        end = _matching(source, match.end() - 1, "{", "}")
        if end < 0:
            continue
        body = source[match.end():end]
        ret = re.search(
            r"return\s+(" + _IDENT + r")\s*\[\s*" + re.escape(match.group(2)) +
            r"\s*(?:-\s*(0x[0-9a-fA-F]+|\d+))?\s*\]", body)
        if ret and ret.group(1) in arrays:
            offset = int(ret.group(2), 0) if ret.group(2) else 0
            decoders[match.group(1)] = (ret.group(1), offset)
            continue
        # p = p - 0x10; return arr[p];
        shift = re.search(re.escape(match.group(2)) + r"\s*=\s*" +
                          re.escape(match.group(2)) +
                          r"\s*-\s*(0x[0-9a-fA-F]+|\d+)", body)
        ret2 = re.search(r"return\s+(" + _IDENT + r")\s*\[\s*" +
                         re.escape(match.group(2)) + r"\s*\]", body)
        if shift and ret2 and ret2.group(1) in arrays:
            decoders[match.group(1)] = (ret2.group(1), int(shift.group(1), 0))
    # Aliases: var alias = decoder;
    for match in re.finditer(r"(?:\bvar\b|\blet\b|\bconst\b)\s+(" + _IDENT +
                             r")\s*=\s*(" + _IDENT + r")\s*;", source):
        if match.group(2) in decoders:
            decoders[match.group(1)] = decoders[match.group(2)]
    return decoders


class Folder:
    """Constant-folds literals, decoder calls, bindings, templates."""

    def __init__(self, arrays, decoders):
        self.arrays = arrays
        self.decoders = decoders
        self.bindings = {}

    def decoder_value(self, name, index):
        array_name, offset = self.decoders[name]
        values = self.arrays[array_name]
        pos = index - offset
        return values[pos] if 0 <= pos < len(values) else None

    def atom(self, expr):
        expr = expr.strip().strip(",")
        if not expr:
            return None
        match = _STRING_RE.fullmatch(expr)
        if match:
            raw = match.group(0)
            return self.template(raw) if raw.startswith("`") else decode_js_string(raw)
        match = re.fullmatch(r"(" + _IDENT + r")\(\s*(0x[0-9a-fA-F]+|\d+)\s*\)", expr)
        if match and match.group(1) in self.decoders:
            return self.decoder_value(match.group(1), int(match.group(2), 0))
        if re.fullmatch(_IDENT, expr):
            return self.bindings.get(expr)
        # Parenthesised foldable expression.
        if expr.startswith("(") and expr.endswith(")"):
            return self.fold(expr[1:-1])
        return None

    def template(self, raw):
        body = raw[1:-1]
        parts = []
        pos = 0
        for match in re.finditer(r"\$\{([^{}]*)\}", body):
            parts.append(decode_js_string("`" + body[pos:match.start()] + "`"))
            inner = match.group(1).strip()
            value = self.fold(inner)
            if value is None:
                name = inner if re.fullmatch(_IDENT, inner) else "param"
                value = "{" + name + "}"
            parts.append(value)
            pos = match.end()
        parts.append(decode_js_string("`" + body[pos:] + "`"))
        return "".join(parts)

    def fold(self, expr):
        """Fold a + chain. Returns None when any piece is unknown,
        except inside templates where unknowns become {name}."""
        pieces = self._split_plus(expr)
        if pieces is None:
            return self.atom(expr)
        values = []
        for piece in pieces:
            value = self.atom(piece)
            if value is None:
                return None
            values.append(value)
        return "".join(values)

    @staticmethod
    def _split_plus(expr):
        pieces, depth, start, index = [], 0, 0, 0
        while index < len(expr):
            char = expr[index]
            if char in "'\"`":
                match = _STRING_RE.match(expr, index)
                if match:
                    index = match.end()
                    continue
            elif char in "([{":
                depth += 1
            elif char in ")]}":
                depth -= 1
            elif char == "+" and depth == 0:
                pieces.append(expr[start:index])
                start = index + 1
            index += 1
        if not pieces:
            return None
        pieces.append(expr[start:])
        return pieces

    def learn_bindings(self, source, passes=4):
        pattern = re.compile(
            r"(?:\bconst\b|\blet\b|\bvar\b)\s+(" + _IDENT + r")\s*=\s*([^;\n]+);")
        for _ in range(passes):
            changed = False
            for match in pattern.finditer(source):
                name, expr = match.group(1), match.group(2)
                if name in self.bindings or name in self.arrays:
                    continue
                value = self.fold(expr)
                if value is not None and len(value) <= 4096:
                    self.bindings[name] = value
                    changed = True
            if not changed:
                break


def normalize_endpoint(raw):
    value = raw.strip()
    value = re.sub(r"\$\{[^}]*\}", "{param}", value)
    if value.startswith(("http://", "https://")):
        value = re.sub(r"^https?://[^/]+", "", value) or "/"
    value = value.split("?", 1)[0].split("#", 1)[0]
    value = re.sub(r"/{2,}", "/", value)
    if len(value) > 1:
        value = value.rstrip("/.")
    if len(value) < 2 or _STATIC_EXT_RE.search(value):
        return None
    if not any(c.isalpha() for c in value):
        return None
    return value


def endpoints_from_text(text):
    # Template holes become path params first, so a template endpoint
    # is recovered whole instead of as its literal prefix.
    text = re.sub(r"\$\{[^}]*\}", "{param}", text)
    found = set()
    for match in _ENDPOINT_RE.finditer(text):
        endpoint = normalize_endpoint(match.group(0))
        if endpoint:
            found.add(endpoint)
    return found


def analyze_own(source):
    arrays = find_string_arrays(source)
    decoders = find_decoders(source, arrays)
    folder = Folder(arrays, decoders)
    folder.learn_bindings(source)

    folded = {}  # value -> how it was recovered
    # Every + chain and template in the file, longest first so a full
    # endpoint wins over its pieces.
    chain_re = re.compile(
        r"(?:'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\"|`(?:\\.|[^`\\])*`"
        r"|" + _IDENT + r"\(\s*(?:0x[0-9a-fA-F]+|\d+)\s*\)"
        r"|" + _IDENT + r")(?:\s*\+\s*"
        r"(?:'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\"|`(?:\\.|[^`\\])*`"
        r"|" + _IDENT + r"\(\s*(?:0x[0-9a-fA-F]+|\d+)\s*\)"
        r"|" + _IDENT + r"))+")
    for match in chain_re.finditer(source):
        value = folder.fold(match.group(0))
        if value and "/" in value:
            folded.setdefault(value, "concat-fold")
    for match in _STRING_RE.finditer(source):
        raw = match.group(0)
        value = folder.template(raw) if raw.startswith("`") else decode_js_string(raw)
        if "/" in value:
            folded.setdefault(value, "template" if raw.startswith("`") else "literal")
    for name, value in folder.bindings.items():
        if "/" in value:
            folded.setdefault(value, f"binding:{name}")
    # Decoder calls standing alone.
    for name in decoders:
        for match in re.finditer(re.escape(name) + r"\(\s*(0x[0-9a-fA-F]+|\d+)\s*\)",
                                 source):
            value = folder.decoder_value(name, int(match.group(1), 0))
            if value and "/" in value:
                folded[value] = f"decoder:{name}" if folded.get(value) in (None, "literal") else folded[value]

    # String-array members are fragments of glued endpoints, not
    # endpoints on their own; the folded forms above carry the truth.
    fragments = {value for values in arrays.values() for value in values}
    endpoints = {}
    for value, how in folded.items():
        if how == "literal" and value in fragments:
            continue
        for endpoint in endpoints_from_text(value):
            endpoints.setdefault(endpoint, how)

    call_sites = []
    call_re = re.compile(
        r"(?:\b(fetch|axios(?:\.(get|post|put|patch|delete))?)|(\$\.(?:get|post|ajax)))"
        r"\s*\(")
    for match in call_re.finditer(source):
        end = _matching(source, match.end() - 1, "(", ")")
        if end < 0:
            continue
        args = source[match.end():end]
        first = _first_arg(args)
        value = folder.fold(first) if first else None
        if value:
            for endpoint in endpoints_from_text(value):
                method = (match.group(2) or ("POST" if match.group(3) and match.group(3).endswith("post") else "GET")).upper()
                call_sites.append({"method": method, "endpoint": endpoint,
                                   "via": match.group(1) or match.group(3)})
                endpoints.setdefault(endpoint, "call-site")
    return {
        "string_arrays": {k: len(v) for k, v in arrays.items()},
        "decoders": {k: {"array": v[0], "offset": v[1]}
                     for k, v in decoders.items()},
        "bindings": sorted(folder.bindings),
        "endpoints": endpoints,
        "call_sites": call_sites,
    }


def _first_arg(args):
    depth, index = 0, 0
    while index < len(args):
        char = args[index]
        if char in "'\"`":
            match = _STRING_RE.match(args, index)
            if match:
                index = match.end()
                continue
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and depth == 0:
            return args[:index]
        index += 1
    return args


_ACORN_SCRIPT = r"""
let src = '';
process.stdin.on('data', d => src += d);
process.stdin.on('end', () => {
  const acorn = require('acorn');
  const ast = acorn.parse(src, {ecmaVersion: 'latest', sourceType: 'module'});
  const strings = [];
  function fold(node) {
    if (!node) return null;
    if (node.type === 'Literal' && typeof node.value === 'string') return node.value;
    if (node.type === 'TemplateLiteral') {
      let out = '';
      node.quasis.forEach((q, i) => {
        out += q.value.cooked || '';
        if (i < node.expressions.length) {
          const v = fold(node.expressions[i]);
          out += v === null ? '{param}' : v;
        }
      });
      return out;
    }
    if (node.type === 'BinaryExpression' && node.operator === '+') {
      const l = fold(node.left), r = fold(node.right);
      return (l === null || r === null) ? null : l + r;
    }
    return null;
  }
  (function walk(node) {
    if (!node || typeof node !== 'object') return;
    const v = fold(node);
    if (typeof v === 'string' && v.includes('/')) strings.push(v);
    for (const key of Object.keys(node)) {
      const child = node[key];
      if (Array.isArray(child)) child.forEach(walk);
      else if (child && typeof child === 'object' && child.type) walk(child);
    }
  })(ast);
  process.stdout.write(JSON.stringify(strings));
});
"""


def analyze_acorn(source):
    """Returns (strings, note). strings is None when acorn is absent."""
    node = shutil.which("node")
    if not node:
        return None, "node not found"
    probe = subprocess.run([node, "-e", "require.resolve('acorn')"],
                           capture_output=True, text=True, timeout=15)
    if probe.returncode != 0:
        return None, "acorn package not resolvable from the working directory"
    proc = subprocess.run([node, "-e", _ACORN_SCRIPT], input=source,
                          capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        tail = (proc.stderr or "").strip().splitlines()
        return None, "acorn parse failed: " + (tail[-1] if tail else "?")
    return json.loads(proc.stdout or "[]"), ""


_B64 = {c: i for i, c in enumerate(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")}


def _vlq_decode(segment):
    values, shift, current = [], 0, 0
    for char in segment:
        digit = _B64.get(char)
        if digit is None:
            raise ValueError(f"bad base64 VLQ character {char!r}")
        current |= (digit & 31) << shift
        if digit & 32:
            shift += 5
            continue
        negative = current & 1
        value = current >> 1
        values.append(-value if negative else value)
        shift, current = 0, 0
    if shift:
        raise ValueError("truncated VLQ value")
    return values


def decode_source_map(map_data):
    sources = map_data.get("sources") or []
    root = map_data.get("sourceRoot") or ""
    names = map_data.get("names") or []
    mappings = map_data.get("mappings") or ""
    segments = 0
    mapped_lines = 0
    source_index = orig_line = orig_col = name_index = 0
    per_source = {}
    for line in mappings.split(";"):
        gen_col = 0
        line_segments = 0
        if line:
            for segment in line.split(","):
                if not segment:
                    continue
                fields = _vlq_decode(segment)
                gen_col += fields[0]
                segments += 1
                line_segments += 1
                if len(fields) >= 4:
                    source_index += fields[1]
                    orig_line += fields[2]
                    orig_col += fields[3]
                    if 0 <= source_index < len(sources):
                        per_source[sources[source_index]] = \
                            per_source.get(sources[source_index], 0) + 1
                    if len(fields) >= 5:
                        name_index += fields[4]
        if line_segments:
            mapped_lines += 1
    endpoints = {}
    for source_name, content in zip(sources, map_data.get("sourcesContent") or [], strict=False):
        if content:
            for endpoint in endpoints_from_text(content):
                endpoints.setdefault(endpoint, f"sourcesContent:{source_name}")
    return {
        "file": map_data.get("file", ""),
        "sources": [(root + s) if root and not s.startswith(("http", "/")) else s
                    for s in sources],
        "names": names,
        "segments": segments,
        "mapped_lines": mapped_lines,
        "segments_per_source": per_source,
        "endpoints_from_sources_content": endpoints,
    }


def load_source_map(source, js_path, map_path=None):
    if map_path:
        return json.loads(Path(map_path).read_text(encoding="utf-8"))
    match = re.search(r"sourceMappingURL=(\S+)", source)
    if not match:
        return None
    ref = match.group(1).strip()
    if ref.startswith("data:"):
        payload = ref.split(",", 1)[1] if "," in ref else ""
        if ";base64" in ref.split(",", 1)[0]:
            payload = base64.b64decode(payload).decode("utf-8", "replace")
        return json.loads(payload)
    candidate = Path(js_path).parent / ref
    if candidate.is_file():
        return json.loads(candidate.read_text(encoding="utf-8"))
    return None


def analyze(source, js_path="bundle.js", map_path=None):
    own = analyze_own(source)
    endpoints = dict(own.pop("endpoints"))
    acorn_strings, acorn_note = analyze_acorn(source)
    engine = "own-parser"
    if acorn_strings is not None:
        engine = "acorn+own-parser"
        for value in acorn_strings:
            for endpoint in endpoints_from_text(value):
                endpoints.setdefault(endpoint, "acorn-ast")
    report = {
        "engine": engine,
        "acorn_note": acorn_note,
        **own,
        "endpoints": [{"endpoint": e, "recovered_via": endpoints[e]}
                      for e in sorted(endpoints)],
    }
    map_data = load_source_map(source, js_path, map_path)
    if map_data is not None:
        decoded = decode_source_map(map_data)
        report["source_map"] = decoded
        known = {item["endpoint"] for item in report["endpoints"]}
        for endpoint, how in decoded["endpoints_from_sources_content"].items():
            if endpoint not in known:
                report["endpoints"].append(
                    {"endpoint": endpoint, "recovered_via": how})
        report["endpoints"].sort(key=lambda item: item["endpoint"])
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("js")
    parser.add_argument("--map", dest="map_path")
    args = parser.parse_args(argv)
    path = Path(args.js)
    if not path.is_file():
        print(f"no such file: {path}", file=sys.stderr)
        return 2
    if path.stat().st_size > MAX_BYTES:
        print(f"file over {MAX_BYTES} bytes; refusing", file=sys.stderr)
        return 2
    source = path.read_text(encoding="utf-8", errors="replace")
    try:
        report = analyze(source, str(path), args.map_path)
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"bad source map: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
