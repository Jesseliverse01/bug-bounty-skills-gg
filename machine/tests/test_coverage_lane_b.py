"""Coverage lane B: jsast, jsmine, skill_scan, fetch_bitsec_corpus,
interactsh-poll.

All fixtures are inline JS / skill dirs / corpus files built in tmp
dirs. Network entry points (urllib.request.urlopen, subprocess for
the external scanners/clients) are mocked with canned payloads and
the parsed output is asserted. No real network, no real scanner.
"""

import base64
import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def load(name, filename=None):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "machine" / (filename or f"{name}.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


jsast = load("jsast")
jsmine = load("jsmine")
skill_scan = load("skill_scan")
fetch_mod = load("fetch_bitsec_corpus")
interactsh = load("interactsh_poll", "interactsh-poll.py")


def capture(fn, *args, **kwargs):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        result = fn(*args, **kwargs)
    return result, out.getvalue(), err.getvalue()


class FakeResponse:
    """urlopen stand-in: context manager handing out canned chunks."""

    def __init__(self, data=b"", chunks=None):
        self._chunks = list(chunks) if chunks is not None else [data, b""]
        self.read_sizes = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, size=-1):
        self.read_sizes.append(size)
        return self._chunks.pop(0) if self._chunks else b""


# ------------------------------------------------------------------ jsast

BUNDLE = """
var _arr = ['/api/v1', '/users', 'https://api.example.com',
            '/internal/health', 'plain'];
function dec(i) { return _arr[i - 0x10]; }
var alias = dec;
const base = dec(0x10);
const users = base + dec(0x11);
const glued = '/api' + '/v3' + '/things';
const tpl = `/rest/orders/${orderId}/detail`;
fetch(users);
axios.post(`/api/v2/items/${itemId}`, {});
$.ajax('/auth/login');
fetch('https://api.example.com/graphql?x=1');
alias(0x13);
const health = alias(0x13) + '';
"""


class JsastDecodeTest(unittest.TestCase):
    def test_escapes(self):
        self.assertEqual(jsast.decode_js_string(r"'a\nb\tc'"), "a\nb\tc")
        self.assertEqual(jsast.decode_js_string(r'"q\"w\\e"'), 'q"w\\e')
        self.assertEqual(jsast.decode_js_string(r"'it\'s \/ ok \$'"),
                         "it's / ok $")
        self.assertEqual(jsast.decode_js_string(r"`tick\`tock`"), "tick`tock")
        self.assertEqual(jsast.decode_js_string(r"'\r\b\f\v\0'"),
                         "\r\b\f\v\0")
        self.assertEqual(jsast.decode_js_string(r"'\x41B'"), "AB")
        self.assertEqual(jsast.decode_js_string(r"'\u0042'"), "B")
        self.assertEqual(jsast.decode_js_string(r"'\u{1F600}'"), "\U0001F600")
        # Unknown escape keeps the escaped character itself.
        self.assertEqual(jsast.decode_js_string(r"'\q\a'"), "qa")
        self.assertEqual(jsast.decode_js_string("''"), "")
        self.assertEqual(jsast.decode_js_string("x"), "x")  # too short

    def test_matching_skips_strings_and_nesting(self):
        src = "f(')(', g(1), [2])"
        self.assertEqual(jsast._matching(src, 1, "(", ")"), len(src) - 1)
        self.assertEqual(jsast._matching("f(1", 1, "(", ")"), -1)
        self.assertEqual(jsast._matching('["]"]', 0, "[", "]"), 4)


class JsastArraysDecodersTest(unittest.TestCase):
    def test_string_arrays(self):
        src = """
        var a = ['/api', 'x]y', "z"];
        let b = ['one', 42, true, false, null];
        plain = ['no', 'keyword'];
        var mixed = ['/api', someVariable];
        var nums = [1, 2, 3];
        var tplOnly = [`/api/v1`];
        var broken = ['/api'
        """
        arrays = jsast.find_string_arrays(src)
        self.assertEqual(arrays["a"], ["/api", "x]y", "z"])
        self.assertEqual(arrays["b"], ["one"])
        self.assertEqual(arrays["plain"], ["no", "keyword"])
        self.assertNotIn("mixed", arrays)   # identifier residue: data
        self.assertNotIn("nums", arrays)    # no strings at all
        self.assertNotIn("tplOnly", arrays)  # templates are not table rows
        self.assertNotIn("broken", arrays)  # unmatched bracket

    def test_decoders_offsets_and_aliases(self):
        src = """
        var arr = ['/api/a', '/api/b'];
        function hex(i) { return arr[i - 0x10]; }
        function dec(i) { return arr[i - 16]; }
        function plain(i) { return arr[i]; }
        function other(i) { return missing[i]; }
        var a1 = hex;
        var a2 = a1;
        const notAlias = plain2;
        function broken(i) { return arr[i];
        """
        decoders = jsast.find_decoders(src, {"arr": ["/api/a", "/api/b"]})
        self.assertEqual(decoders["hex"], ("arr", 16))
        self.assertEqual(decoders["dec"], ("arr", 16))
        self.assertEqual(decoders["plain"], ("arr", 0))
        self.assertEqual(decoders["a1"], ("arr", 16))
        self.assertEqual(decoders["a2"], ("arr", 16))  # alias of an alias
        self.assertNotIn("other", decoders)
        self.assertNotIn("notAlias", decoders)
        self.assertNotIn("broken", decoders)


class JsastFolderTest(unittest.TestCase):
    def setUp(self):
        self.folder = jsast.Folder(
            {"arr": ["/api/v1", "/users"]}, {"dec": ("arr", 0x10)})

    def test_decoder_value_bounds(self):
        self.assertEqual(self.folder.decoder_value("dec", 0x10), "/api/v1")
        self.assertEqual(self.folder.decoder_value("dec", 0x11), "/users")
        self.assertIsNone(self.folder.decoder_value("dec", 0x0F))
        self.assertIsNone(self.folder.decoder_value("dec", 0x99))

    def test_atom_shapes(self):
        f = self.folder
        f.bindings["base"] = "/api"
        self.assertEqual(f.atom(" '/api/v1', "), "/api/v1")
        self.assertEqual(f.atom("dec(0x10)"), "/api/v1")
        self.assertEqual(f.atom("base"), "/api")
        self.assertEqual(f.atom("(`/api/${base}`)"), "/api//api")
        self.assertEqual(f.atom("('/api' + '/v1')"), "/api/v1")
        self.assertIsNone(f.atom(""))
        self.assertIsNone(f.atom(","))
        self.assertIsNone(f.atom("unknownIdent"))
        self.assertIsNone(f.atom("unknownCall(1)"))
        self.assertIsNone(f.atom("42"))
        self.assertIsNone(f.atom("dec(0x99)"))  # decoder out of range

    def test_template_holes(self):
        f = self.folder
        self.assertEqual(f.template("`/api/${id}/x`"), "/api/{id}/x")
        self.assertEqual(f.template("`/api/${dec(0x10)}`"), "/api//api/v1")
        # Non-identifier expressions become {param}, not the raw code.
        self.assertEqual(f.template("`/api/${a + b}`"), "/api/{param}")
        self.assertEqual(f.template("`/api/plain`"), "/api/plain")

    def test_fold_chains(self):
        f = self.folder
        f.bindings["base"] = "/api"
        self.assertEqual(f.fold("base + '/v1' + dec(0x11)"),
                         "/api/v1/users")
        self.assertEqual(f.fold("'a+b' + '/api'"), "a+b/api")  # + in string
        self.assertEqual(f.fold("'/api'"), "/api")  # single atom, no chain
        self.assertIsNone(f.fold("'/api' + mystery"))
        self.assertIsNone(f.fold("mystery + '/api'"))
        self.assertIsNone(jsast.Folder._split_plus("'/api'"))
        self.assertEqual(jsast.Folder._split_plus("f(1+2) + '/api'"),
                         ["f(1+2) ", " '/api'"])

    def test_learn_bindings_multi_pass_and_guards(self):
        folder = jsast.Folder({"arr": ["/api"]}, {"dec": ("arr", 0)})
        big = "x" * 5000
        src = (
            "const c = b + '/deep';\n"      # needs a later pass
            "const b = a + '/v1';\n"
            "const a = '/api';\n"
            "const fromDecoder = dec(0);\n"
            "const arr = '/api/shadow';\n"  # array name: never a binding
            f"const big = '{big}';\n"       # over the size cap
            "const unknown = mystery + '/x';\n"
        )
        folder.learn_bindings(src)
        self.assertEqual(folder.bindings["a"], "/api")
        self.assertEqual(folder.bindings["b"], "/api/v1")
        self.assertEqual(folder.bindings["c"], "/api/v1/deep")
        self.assertEqual(folder.bindings["fromDecoder"], "/api")
        self.assertNotIn("arr", folder.bindings)
        self.assertNotIn("big", folder.bindings)
        self.assertNotIn("unknown", folder.bindings)
        # An existing binding is not overwritten by a later declaration.
        folder.learn_bindings("const a = '/other';")
        self.assertEqual(folder.bindings["a"], "/api")


class JsastEndpointTest(unittest.TestCase):
    def test_normalize(self):
        n = jsast.normalize_endpoint
        self.assertEqual(n("https://api.example.com/api/v1/users?x=1#f"),
                         "/api/v1/users")
        self.assertEqual(n("  /api//v1///users/  "), "/api/v1/users")
        self.assertEqual(n("/api/users."), "/api/users")
        self.assertEqual(n("/api/${id}/posts"), "/api/{param}/posts")
        self.assertIsNone(n("https://api.example.com"))  # host only
        self.assertIsNone(n("/api/app.js"))               # static asset
        self.assertIsNone(n("/123/456"))                  # no letters
        self.assertIsNone(n("/"))
        self.assertIsNone(n(""))

    def test_endpoints_from_text(self):
        text = ("fetch('/api/v1/users/${id}'); "
                "axios.get('https://h.example.com/oauth/token'); "
                "img='/api/logo.png'; health='/healthz'; "
                "gql='/graphql'; adm='/admin/panel'")
        self.assertEqual(
            jsast.endpoints_from_text(text),
            {"/api/v1/users/{param}", "/oauth/token", "/graphql",
             "/admin/panel"})

    def test_first_arg(self):
        self.assertEqual(jsast._first_arg("'/api', {a: f(1, 2)}"), "'/api'")
        self.assertEqual(jsast._first_arg("'a,b', 2"), "'a,b'")
        self.assertEqual(jsast._first_arg("[1, 2], x"), "[1, 2]")
        self.assertEqual(jsast._first_arg("'/only'"), "'/only'")
        self.assertEqual(jsast._first_arg(""), "")


class JsastAnalyzeOwnTest(unittest.TestCase):
    def test_obfuscated_bundle(self):
        report = jsast.analyze_own(BUNDLE)
        self.assertEqual(report["string_arrays"], {"_arr": 5})
        self.assertEqual(report["decoders"]["dec"],
                         {"array": "_arr", "offset": 16})
        self.assertEqual(report["decoders"]["alias"],
                         {"array": "_arr", "offset": 16})
        self.assertIn("users", report["bindings"])
        endpoints = report["endpoints"]
        # Glued through decoder + binding, template, concat, call sites.
        self.assertIn("/api/v1/users", endpoints)
        self.assertIn("/api/v3/things", endpoints)
        self.assertIn("/rest/orders/{orderId}/detail", endpoints)
        self.assertIn("/api/v2/items/{itemId}", endpoints)
        self.assertIn("/auth/login", endpoints)
        self.assertIn("/graphql", endpoints)
        # The array literal alone is skipped as a fragment; the folded
        # decoder-alias chain is what recovers the endpoint.
        self.assertEqual(endpoints["/internal/health"], "concat-fold")
        sites = {(s["method"], s["endpoint"], s["via"])
                 for s in report["call_sites"]}
        self.assertIn(("GET", "/api/v1/users", "fetch"), sites)
        self.assertIn(("POST", "/api/v2/items/{itemId}", "axios.post"),
                      sites)
        self.assertIn(("GET", "/graphql", "fetch"), sites)

    def test_call_site_variants_and_dead_ends(self):
        src = """
        axios.get('/api/list');
        axios('/api/plain');
        $.get('/api/jquery-get');
        $.post('/api/jquery-post', {});
        fetch('/api/con' + 'cat', {method: 'POST',
              body: JSON.stringify({x: 1})});
        fetch(unknownVariable);
        fetch();
        fetch(makeUrl('/api/wrapped'));
        fetch('/api/unclosed'
        """
        report = jsast.analyze_own(src)
        sites = {(s["method"], s["endpoint"], s["via"])
                 for s in report["call_sites"]}
        self.assertEqual(sites, {
            ("GET", "/api/list", "axios.get"),
            ("GET", "/api/plain", "axios"),
            ("GET", "/api/concat", "fetch"),
        })
        # The wrapped literal is still mined as a plain literal, as are
        # the jQuery URLs (their call sites are not recorded: the
        # call-site regex anchors $ with a word boundary).
        self.assertIn("/api/wrapped", report["endpoints"])
        self.assertIn("/api/jquery-get", report["endpoints"])
        self.assertIn("/api/jquery-post", report["endpoints"])

    def test_empty_source(self):
        report = jsast.analyze_own("const x = 1 + 2;")
        self.assertEqual(report["endpoints"], {})
        self.assertEqual(report["call_sites"], [])
        self.assertEqual(report["string_arrays"], {})


class JsastAcornTest(unittest.TestCase):
    def test_no_node(self):
        with mock.patch.object(jsast.shutil, "which", return_value=None):
            strings, note = jsast.analyze_acorn("fetch('/api/x')")
        self.assertIsNone(strings)
        self.assertEqual(note, "node not found")

    def test_acorn_not_resolvable(self):
        probe = subprocess.CompletedProcess([], 1, "", "Cannot find module")
        with mock.patch.object(jsast.shutil, "which",
                               return_value="/usr/bin/node"), \
                mock.patch.object(jsast.subprocess, "run",
                                  return_value=probe) as run:
            strings, note = jsast.analyze_acorn("fetch('/api/x')")
        self.assertIsNone(strings)
        self.assertIn("not resolvable", note)
        run.assert_called_once()

    def test_acorn_parse_failure_reports_last_stderr_line(self):
        results = [
            subprocess.CompletedProcess([], 0, "/path/acorn.js", ""),
            subprocess.CompletedProcess(
                [], 1, "", "stack frame\nSyntaxError: Unexpected token"),
        ]
        with mock.patch.object(jsast.shutil, "which",
                               return_value="/usr/bin/node"), \
                mock.patch.object(jsast.subprocess, "run",
                                  side_effect=results):
            strings, note = jsast.analyze_acorn("fetch(('/api/x'")
        self.assertIsNone(strings)
        self.assertEqual(note,
                         "acorn parse failed: SyntaxError: Unexpected token")

    def test_acorn_success_parses_json_strings(self):
        results = [
            subprocess.CompletedProcess([], 0, "/path/acorn.js", ""),
            subprocess.CompletedProcess(
                [], 0, json.dumps(["/api/from-ast", "/v2/items"]), ""),
        ]
        with mock.patch.object(jsast.shutil, "which",
                               return_value="/usr/bin/node"), \
                mock.patch.object(jsast.subprocess, "run",
                                  side_effect=results) as run:
            strings, note = jsast.analyze_acorn("fetch('/api/from-ast')")
        self.assertEqual(strings, ["/api/from-ast", "/v2/items"])
        self.assertEqual(note, "")
        # The bundle goes to the AST script on stdin, never executed here.
        self.assertEqual(run.call_args_list[1].kwargs["input"],
                         "fetch('/api/from-ast')")


class JsastSourceMapTest(unittest.TestCase):
    def test_vlq_decode(self):
        self.assertEqual(jsast._vlq_decode("A"), [0])
        self.assertEqual(jsast._vlq_decode("C"), [1])
        self.assertEqual(jsast._vlq_decode("D"), [-1])
        self.assertEqual(jsast._vlq_decode("gB"), [16])    # continuation
        self.assertEqual(jsast._vlq_decode("hB"), [-16])
        self.assertEqual(jsast._vlq_decode("AAAAA"), [0, 0, 0, 0, 0])
        with self.assertRaises(ValueError):
            jsast._vlq_decode("!")
        with self.assertRaises(ValueError):
            jsast._vlq_decode("g")  # truncated continuation

    def test_decode_source_map(self):
        decoded = jsast.decode_source_map({
            "file": "bundle.js",
            "sourceRoot": "webpack:///",
            "sources": ["src/a.js", "https://cdn.example.com/b.js",
                        "/abs/c.js"],
            "names": ["fetchUsers"],
            "mappings": "AAAAA,ACAA;AACA;;AAAA",
            "sourcesContent": ["fetch('/api/from-source')", None,
                               "const u = '/admin/panel';"],
        })
        self.assertEqual(decoded["file"], "bundle.js")
        self.assertEqual(decoded["sources"],
                         ["webpack:///src/a.js",
                          "https://cdn.example.com/b.js", "/abs/c.js"])
        self.assertEqual(decoded["names"], ["fetchUsers"])
        self.assertEqual(decoded["segments"], 4)
        self.assertEqual(decoded["mapped_lines"], 3)
        self.assertEqual(decoded["segments_per_source"],
                         {"src/a.js": 1, "https://cdn.example.com/b.js": 3})
        self.assertEqual(
            decoded["endpoints_from_sources_content"],
            {"/api/from-source": "sourcesContent:src/a.js",
             "/admin/panel": "sourcesContent:/abs/c.js"})

    def test_decode_source_map_out_of_range_source_and_defaults(self):
        decoded = jsast.decode_source_map(
            {"sources": ["only.js"], "mappings": "ACAA"})
        self.assertEqual(decoded["segments"], 1)
        self.assertEqual(decoded["segments_per_source"], {})
        self.assertEqual(decoded["sources"], ["only.js"])
        self.assertEqual(decoded["endpoints_from_sources_content"], {})
        empty = jsast.decode_source_map({})
        self.assertEqual(empty["segments"], 0)
        self.assertEqual(empty["mapped_lines"], 0)
        # Empty segments between commas are skipped, not decoded.
        sparse = jsast.decode_source_map(
            {"sources": ["only.js"], "mappings": "AAAA,,AAAA"})
        self.assertEqual(sparse["segments"], 2)
        self.assertEqual(sparse["segments_per_source"], {"only.js": 2})

    def test_load_source_map_variants(self):
        payload = {"version": 3, "sources": ["a.js"], "mappings": "AAAA"}
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            explicit = tmp / "x.map"
            explicit.write_text(json.dumps(payload), encoding="utf-8")
            self.assertEqual(
                jsast.load_source_map("no comment", "b.js", str(explicit)),
                payload)
            # Sibling file named by the sourceMappingURL comment.
            (tmp / "bundle.js.map").write_text(json.dumps(payload),
                                               encoding="utf-8")
            src = "code();\n//# sourceMappingURL=bundle.js.map\n"
            self.assertEqual(
                jsast.load_source_map(src, str(tmp / "bundle.js")), payload)
            # Missing sibling and missing comment both mean no map.
            self.assertIsNone(jsast.load_source_map(
                "//# sourceMappingURL=gone.map", str(tmp / "bundle.js")))
            self.assertIsNone(jsast.load_source_map("code();", "b.js"))
        # data: URIs, plain and base64.
        plain = ("data:application/json,"
                 + json.dumps(payload, separators=(",", ":")))
        self.assertEqual(
            jsast.load_source_map(f"//# sourceMappingURL={plain}", "b.js"),
            payload)
        encoded = base64.b64encode(json.dumps(payload).encode()).decode()
        b64 = f"data:application/json;base64,{encoded}"
        self.assertEqual(
            jsast.load_source_map(f"//# sourceMappingURL={b64}", "b.js"),
            payload)
        with self.assertRaises(json.JSONDecodeError):
            jsast.load_source_map(
                "//# sourceMappingURL=data:application/json;base64", "b.js")


class JsastAnalyzeMainTest(unittest.TestCase):
    def test_analyze_merges_acorn_and_source_map(self):
        map_data = {
            "sources": ["src/a.js"], "mappings": "AAAA",
            "sourcesContent": ["fetch('/api/from-map');"
                               "fetch('/api/dup')"],
        }
        with tempfile.TemporaryDirectory() as tmp:
            map_path = Path(tmp) / "b.map"
            map_path.write_text(json.dumps(map_data), encoding="utf-8")
            with mock.patch.object(
                    jsast, "analyze_acorn",
                    return_value=(["/api/acorn-only",
                                   "https://x.example.com/api/dup"], "")):
                report = jsast.analyze("fetch('/api/dup')", "b.js",
                                       str(map_path))
        self.assertEqual(report["engine"], "acorn+own-parser")
        self.assertEqual(report["acorn_note"], "")
        by_endpoint = {e["endpoint"]: e["recovered_via"]
                       for e in report["endpoints"]}
        self.assertEqual(by_endpoint["/api/acorn-only"], "acorn-ast")
        self.assertEqual(by_endpoint["/api/from-map"],
                         "sourcesContent:src/a.js")
        self.assertIn("/api/dup", by_endpoint)  # first recovery wins
        self.assertEqual([e["endpoint"] for e in report["endpoints"]],
                         sorted(by_endpoint))
        self.assertEqual(report["source_map"]["segments"], 1)

    def test_analyze_own_parser_only_and_bad_map(self):
        with mock.patch.object(jsast, "analyze_acorn",
                               return_value=(None, "node not found")):
            report = jsast.analyze("fetch('/api/only')")
        self.assertEqual(report["engine"], "own-parser")
        self.assertEqual(report["acorn_note"], "node not found")
        self.assertNotIn("source_map", report)
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.map"
            bad.write_text(json.dumps(
                {"sources": ["a.js"], "mappings": "!"}), encoding="utf-8")
            with mock.patch.object(jsast, "analyze_acorn",
                                   return_value=(None, "x")):
                with self.assertRaises(ValueError):
                    jsast.analyze("fetch('/api/only')", "b.js", str(bad))

    def test_main_success_missing_oversize_bad_map(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "bundle.js"
            bundle.write_text(BUNDLE, encoding="utf-8")
            with mock.patch.object(jsast, "analyze_acorn",
                                   return_value=(None, "node not found")):
                rc, out, _ = capture(jsast.main, [str(bundle)])
            self.assertEqual(rc, 0)
            report = json.loads(out)
            self.assertEqual(report["engine"], "own-parser")
            self.assertIn("/api/v1/users",
                          {e["endpoint"] for e in report["endpoints"]})

            rc, _, err = capture(jsast.main, [str(Path(tmp) / "nope.js")])
            self.assertEqual(rc, 2)
            self.assertIn("no such file", err)

            with mock.patch.object(jsast, "MAX_BYTES", 4):
                rc, _, err = capture(jsast.main, [str(bundle)])
            self.assertEqual(rc, 2)
            self.assertIn("refusing", err)

            bad_map = Path(tmp) / "bad.map"
            bad_map.write_text("{not json", encoding="utf-8")
            rc, _, err = capture(
                jsast.main, [str(bundle), "--map", str(bad_map)])
            self.assertEqual(rc, 2)
            self.assertIn("bad source map", err)


# ----------------------------------------------------------------- jsmine

class JsmineEndpointTest(unittest.TestCase):
    def test_clean_endpoint(self):
        c = jsmine._clean_endpoint
        self.assertEqual(c("https://api.example.com/api/v1/users?x=1#f"),
                         "/api/v1/users")
        self.assertEqual(c("//cdn.example.com/api/widgets"), "/api/widgets")
        self.assertEqual(c("api/users"), "/api/users")     # relative api/
        self.assertEqual(c("v2/items"), "/v2/items")       # relative vN/
        self.assertEqual(c("/api//v1///users/"), "/api/v1/users")
        self.assertEqual(c("/api/users/${id}"), "/api/users/{param}")
        self.assertEqual(c("/a"), "/a")
        self.assertIsNone(c(""))
        self.assertIsNone(c("   "))
        self.assertIsNone(c("relative/path"))
        self.assertIsNone(c("/"))
        self.assertIsNone(c("/api/../etc/passwd"))
        self.assertIsNone(c("/123/456"))          # no letters
        self.assertIsNone(c("/api/app.js"))       # static asset
        self.assertIsNone(c("/api/logo.PNG"))
        self.assertIsNone(c("/api/has space"))    # not a path shape

    def test_extract_endpoints_quoted_and_bare(self):
        text = """
        const a = '/api/v1/users';
        const b = "https://api.example.com/v2/items?limit=5";
        const c = `/graphql/${operation}`;
        const d = 'api/relative';
        const e = '/static/app.js';
        const f = 'not-a-path';
        // bare mention: /api/bare/path here
        const g = "/rest/orders/";
        """
        self.assertEqual(jsmine.extract_endpoints(text), {
            "/api/v1/users", "/v2/items", "/graphql/{param}",
            "/api/relative", "/api/bare/path", "/rest/orders",
        })


class JsmineSecretTest(unittest.TestCase):
    def test_each_pattern_redacted(self):
        secrets = {
            "openai_sk": "sk-proj-" + "A1" * 12,
            "stripe_key": "rk_live_" + "Ab3dEf7hJk9mNp2q",
            "aws_access_key": "AKIA" + "1234567890ABCDEF",
            "github_token": "ghp_" + "aB3" * 12,
            "slack_token": "xoxb-1234567890ab",
            "google_api_key": "AIza" + "Ab1x_" * 7,
            "jwt": ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0"
                    ".signaturepart123456"),
        }
        text = "\n".join(f'const k{i} = "{value}";'
                         for i, value in enumerate(secrets.values()))
        text += '\nconst pat = "github_pat_' + "xY9_" * 6 + '";'
        text += '\nheaders = {Authorization: "Bearer abcdef1234567890XYZ"}'
        text += "\napi_key: 'abcd1234EFGH5678ijkl'"
        lines = jsmine.extract_secrets(text, "bundle.js")
        by_label = {}
        for line in lines:
            label, redacted, source = line.split("\t")
            by_label.setdefault(label, []).append(redacted)
            self.assertEqual(source, "bundle.js")
            self.assertIn("***", redacted)
        for label, value in secrets.items():
            self.assertIn(label, by_label)
            # Only first 4 / last 4 survive; the full value never does.
            self.assertIn(value[:4] + "***" + value[-4:], by_label[label])
            self.assertNotIn(value, "\n".join(lines))
        self.assertEqual(len(by_label["github_token"]), 2)  # ghp_ + pat
        self.assertEqual(by_label["bearer_token"], ["abcd***0XYZ"])
        self.assertEqual(by_label["generic_assignment:api_key"],
                         ["abcd***ijkl"])

    def test_placeholders_repeats_and_dedupe(self):
        text = """
        password = "xxxxxxxxxxxxxxxxxxxx"
        token = "aaaaaaaaaaaaaaaaaaaa"
        secret = "<your-secret-value-here>"
        api_key = "sk-proj-AAAAAAAAAAAAAAAAAAAAAAAA"
        other = "sk-proj-AAAAAAAAAAAAAAAAAAAAAAAA"
        short = "Bearer tooshort"
        """
        lines = jsmine.extract_secrets(text, "s.js")
        # The sk- value is claimed once, by the specific pattern, even
        # though it also sits in an api_key assignment and repeats.
        self.assertEqual(lines, {"openai_sk\tsk-p***AAAA\ts.js"})

    def test_redact_short_values(self):
        self.assertEqual(jsmine._redact("abcdefgh"), "ab***gh")
        self.assertEqual(jsmine._redact("abcdefghi"), "abcd***fghi")


class JsmineFetchTest(unittest.TestCase):
    def test_fetch_local_and_file_url(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a b.js"
            path.write_text("fetch('/api/local')", encoding="utf-8")
            self.assertEqual(jsmine.fetch(str(path)), "fetch('/api/local')")
            self.assertEqual(jsmine.fetch("file://" + str(path).replace(
                " ", "%20")), "fetch('/api/local')")
            with self.assertRaises(OSError):
                jsmine.fetch("file:///definitely/not/here.js")
            with mock.patch.object(jsmine, "MAX_BYTES", 5):
                self.assertEqual(jsmine.fetch(str(path)), "fetch")

    def test_fetch_unsupported_scheme(self):
        with self.assertRaises(ValueError):
            jsmine.fetch("ftp://example.com/app.js")
        with self.assertRaises(ValueError):
            jsmine.fetch("relative-missing.js")

    def test_fetch_http_mocked(self):
        seen = {}

        def fake_urlopen(request, timeout=None):
            seen["url"] = request.full_url
            seen["ua"] = request.get_header("User-agent")
            seen["timeout"] = timeout
            return FakeResponse(b"fetch('/api/remote')")

        with mock.patch.object(jsmine.urllib.request, "urlopen",
                               side_effect=fake_urlopen):
            text = jsmine.fetch("https://cdn.example.com/app.js?v=2")
        self.assertEqual(text, "fetch('/api/remote')")
        self.assertEqual(seen, {"url": "https://cdn.example.com/app.js?v=2",
                                "ua": "jsmine/1.0",
                                "timeout": jsmine.TIMEOUT})

    def test_source_label_strips_query_and_fragment(self):
        self.assertEqual(
            jsmine._source_label("https://h.example.com/app.js?token=x#f"),
            "https://h.example.com/app.js")
        self.assertEqual(jsmine._source_label("/tmp/app.js"), "/tmp/app.js")


class JsmineMainTest(unittest.TestCase):
    def test_main_mixed_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            local = tmp / "local.js"
            local.write_text(
                "fetch('/api/local'); api_key='abcd1234EFGH5678ijkl'",
                encoding="utf-8")
            listing = tmp / "js.txt"
            listing.write_text(
                "# comment line\n\n"
                f"{local}\n"
                "https://cdn.example.com/remote.js?token=secret\n"
                "ftp://example.com/skip.js\n",
                encoding="utf-8")
            outdir = tmp / "out" / "nested"
            with mock.patch.object(
                    jsmine.urllib.request, "urlopen",
                    return_value=FakeResponse(
                        b"fetch('/api/remote'); fetch('/api/local')")):
                rc, out, err = capture(
                    jsmine.main, ["jsmine.py", str(listing), str(outdir)])
            self.assertEqual(rc, 0)
            self.assertIn("files ok 2/3", out)
            self.assertIn("warning: skip ftp://example.com/skip.js", err)
            self.assertEqual(
                (outdir / "js-endpoints.txt").read_text(encoding="utf-8"),
                "/api/local\n/api/remote\n")
            secrets = (outdir / "js-secrets.txt").read_text(encoding="utf-8")
            self.assertEqual(
                secrets,
                f"generic_assignment:api_key\tabcd***ijkl\t{local}\n")

    def test_main_empty_list_still_creates_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            listing = Path(tmp) / "js.txt"
            listing.write_text("# nothing here\n\n", encoding="utf-8")
            outdir = Path(tmp) / "out"
            rc, out, _ = capture(jsmine.main,
                                 ["jsmine.py", str(listing), str(outdir)])
            self.assertEqual(rc, 0)
            self.assertIn("files ok 0/0, endpoints 0, secrets 0", out)
            self.assertEqual(
                (outdir / "js-endpoints.txt").read_text(encoding="utf-8"), "")
            self.assertEqual(
                (outdir / "js-secrets.txt").read_text(encoding="utf-8"), "")

    def test_main_caps_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            files = []
            for i in range(3):
                p = tmp / f"f{i}.js"
                p.write_text(f"fetch('/api/f{i}')", encoding="utf-8")
                files.append(str(p))
            listing = tmp / "js.txt"
            listing.write_text("\n".join(files), encoding="utf-8")
            with mock.patch.object(jsmine, "MAX_FILES", 2):
                rc, out, err = capture(
                    jsmine.main,
                    ["jsmine.py", str(listing), str(tmp / "out")])
            self.assertEqual(rc, 0)
            self.assertIn("only first 2 processed", err)
            self.assertIn("files ok 2/2", out)
            endpoints = (tmp / "out" / "js-endpoints.txt").read_text(
                encoding="utf-8")
            self.assertNotIn("/api/f2", endpoints)

    def test_main_usage_errors(self):
        for argv in ([], ["jsmine.py"], ["a", "b", "c", "d"]):
            rc, _, err = capture(jsmine.main, argv)
            self.assertEqual(rc, 2)
            self.assertIn("usage:", err)
        with tempfile.TemporaryDirectory() as tmp:
            rc, _, err = capture(
                jsmine.main,
                ["jsmine.py", str(Path(tmp) / "missing.txt"),
                 str(Path(tmp) / "out")])
            self.assertEqual(rc, 2)
            self.assertIn("js list not found", err)
            listing = Path(tmp) / "js.txt"
            listing.write_text("", encoding="utf-8")
            blocker = Path(tmp) / "blocker"
            blocker.write_text("a file, not a dir", encoding="utf-8")
            rc, _, err = capture(jsmine.main,
                                 ["jsmine.py", str(listing), str(blocker)])
            self.assertEqual(rc, 2)
            self.assertIn("cannot create outdir", err)


# ------------------------------------------------------------- skill_scan

BASELINE_YAML = """\
# reviewed false positives
version: 2
rules:
  - id: "EA3"
    path: "*account-abstraction-intake*"
    reason: "FP: describes the bug class: session-key abuse"
  - id: "RA2"
    path: "*mobile-deep-audit*"
"""


def make_skill(root, name):
    skill = Path(root) / name
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(f"# {name}\nAudit checklist.\n",
                                    encoding="utf-8")
    return skill


class SkillScanBinaryTest(unittest.TestCase):
    def test_env_binary_wins(self):
        with mock.patch.dict(os.environ,
                             {"SKILLSPECTOR_BIN": "/opt/custom/scanner"}):
            self.assertEqual(skill_scan.ensure_binary(),
                             "/opt/custom/scanner")

    def test_existing_venv_binary_reused(self):
        with tempfile.TemporaryDirectory() as tmp:
            venv = Path(tmp) / "venv"
            binary = venv / "bin" / "skillspector"
            binary.parent.mkdir(parents=True)
            binary.write_text("#!/bin/sh\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {}, clear=True), \
                    mock.patch.object(skill_scan, "VENV", venv):
                self.assertEqual(skill_scan.ensure_binary(), str(binary))

    def test_install_into_cache_venv(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache"
            venv = cache / "skillspector-venv"
            with mock.patch.dict(os.environ, {}, clear=True), \
                    mock.patch.object(skill_scan, "CACHE", cache), \
                    mock.patch.object(skill_scan, "VENV", venv), \
                    mock.patch.object(skill_scan.subprocess, "run") as run:
                binary, _, err = capture(skill_scan.ensure_binary)
            self.assertIn("installing SkillSpector", err)
            self.assertEqual(binary, str(venv / "bin" / "skillspector"))
            self.assertTrue(cache.is_dir())
            self.assertEqual(run.call_count, 2)
            venv_call, pip_call = run.call_args_list
            self.assertEqual(venv_call.args[0],
                             [sys.executable, "-m", "venv", str(venv)])
            self.assertTrue(venv_call.kwargs["check"])
            self.assertEqual(pip_call.args[0],
                             [str(venv / "bin" / "pip"), "install", "-q",
                              skill_scan.PINNED])
            self.assertIn("v2.14.0", skill_scan.PINNED)


class SkillScanBaselineTest(unittest.TestCase):
    def test_parse_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "baseline.yaml"
            path.write_text(
                'path: "*orphan-before-any-id*"\n' + BASELINE_YAML,
                encoding="utf-8")
            rules = skill_scan.parse_baseline(path)
        self.assertEqual(rules, [
            {"id": "EA3", "path": "*account-abstraction-intake*",
             "reason": "FP: describes the bug class: session-key abuse"},
            {"id": "RA2", "path": "*mobile-deep-audit*"},
        ])

    def test_parse_real_baseline(self):
        rules = skill_scan.parse_baseline()
        self.assertGreaterEqual(len(rules), 10)
        for rule in rules:
            self.assertIn("id", rule)
            self.assertIn("path", rule)
            self.assertIn("reason", rule)
        self.assertTrue(any(
            r["id"] == "EA3" and "account-abstraction" in r["path"]
            for r in rules))

    def test_baseline_for_scopes_to_skill(self):
        rules = [
            {"id": "EA3", "path": "*dupe-check*",
             "reason": 'says "reviewed" out loud'},
            {"id": "RA2", "path": "*mobile-deep-audit*"},
            {"id": "TM3", "path": "*dupe-check*"},  # no reason recorded
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = skill_scan.baseline_for("dupe-check", rules, tmp)
            self.assertEqual(path.name, "baseline-dupe-check.yaml")
            content = path.read_text(encoding="utf-8")
            self.assertIn('scanner_version: "2.14.0"', content)
            self.assertIn('  - id: "EA3"', content)
            self.assertIn('    path: "SKILL.md"', content)
            # Embedded quotes are neutralised so the YAML stays valid.
            self.assertIn("reason: \"says 'reviewed' out loud\"", content)
            self.assertIn('reason: "reviewed"', content)
            self.assertNotIn("RA2", content)
            self.assertIsNone(
                skill_scan.baseline_for("unrelated-skill", rules, tmp))
            self.assertIsNone(skill_scan.baseline_for("dupe-check", [], tmp))


class SkillScanRunTest(unittest.TestCase):
    def test_scan_skill_success_command_and_report(self):
        report_data = {"issues": [], "suppressed_count": 3}
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            skill = make_skill(tmp, "dupe-check")
            report = tmp / "report.json"
            baseline = tmp / "baseline.yaml"

            def fake_run(cmd, **kwargs):
                self.assertEqual(kwargs["timeout"], 600)
                report.write_text(json.dumps(report_data), encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            with mock.patch.object(skill_scan.subprocess, "run",
                                   side_effect=fake_run) as run:
                data = skill_scan.scan_skill("/bin/scanner", skill,
                                             baseline, report)
            self.assertEqual(data, report_data)
            self.assertEqual(run.call_args.args[0], [
                "/bin/scanner", "scan", str(skill), "--no-llm",
                "--format", "json", "--output", str(report),
                "--baseline", str(baseline)])
            # Without a baseline the flag is omitted entirely.
            with mock.patch.object(skill_scan.subprocess, "run",
                                   side_effect=fake_run) as run:
                skill_scan.scan_skill("/bin/scanner", skill, None, report)
            self.assertNotIn("--baseline", run.call_args.args[0])

    def test_scan_skill_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            skill = make_skill(tmp, "dupe-check")
            report = tmp / "report.json"
            failed = subprocess.CompletedProcess(
                [], 1, "", "scanner exploded")
            with mock.patch.object(skill_scan.subprocess, "run",
                                   return_value=failed):
                with self.assertRaisesRegex(RuntimeError,
                                            "scanner exploded"):
                    skill_scan.scan_skill("/bin/scanner", skill, None,
                                          report)
            # Exit 0 but no report file is still a failure.
            ok = subprocess.CompletedProcess([], 0, "", "")
            with mock.patch.object(skill_scan.subprocess, "run",
                                   return_value=ok):
                with self.assertRaises(RuntimeError):
                    skill_scan.scan_skill("/bin/scanner", skill, None,
                                          report)
            # A corrupt report surfaces as a JSON error for main() to map.
            def corrupt(cmd, **kwargs):
                report.write_text("{broken", encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            with mock.patch.object(skill_scan.subprocess, "run",
                                   side_effect=corrupt):
                with self.assertRaises(ValueError):
                    skill_scan.scan_skill("/bin/scanner", skill, None,
                                          report)


class SkillScanMainTest(unittest.TestCase):
    def run_main(self, argv, scan_side_effect=None, rules=()):
        tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(tmp, True))
        reports = Path(tmp) / "reports"
        with mock.patch.object(skill_scan, "REPORTS", reports), \
                mock.patch.object(skill_scan, "ensure_binary",
                                  return_value="/bin/scanner"), \
                mock.patch.object(skill_scan, "parse_baseline",
                                  return_value=list(rules)) as parse, \
                mock.patch.object(skill_scan, "scan_skill",
                                  side_effect=scan_side_effect) as scan:
            rc, out, err = capture(skill_scan.main, argv)
        return rc, out, err, parse, scan, reports

    def test_main_clean_single_skill(self):
        with tempfile.TemporaryDirectory() as tmp:
            skill = make_skill(tmp, "dupe-check")
            rc, out, _, parse, scan, reports = self.run_main(
                ["--path", str(skill)],
                scan_side_effect=lambda *a: {"issues": [],
                                             "suppressed_count": 2})
            self.assertEqual(rc, 0)
            self.assertIn("skills scanned: 1", out)
            self.assertIn("suppressed by reviewed baseline: 2", out)
            self.assertIn("active findings: 0", out)
            self.assertIn("skill scan: PASS", out)
            parse.assert_called_once_with()
            # No rules match, so no baseline file is handed over, and the
            # raw report lands under the (patched) reports cache.
            binary, skill_dir, baseline_path, report_path = scan.call_args.args
            self.assertEqual((binary, skill_dir), ("/bin/scanner", skill))
            self.assertIsNone(baseline_path)
            self.assertEqual(report_path, reports / "dupe-check.json")

    def test_main_active_findings_fail_with_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_skill(tmp, "alpha-skill")
            make_skill(tmp, "beta-skill")
            (Path(tmp) / "not-a-skill").mkdir()
            (Path(tmp) / "loose.txt").write_text("x", encoding="utf-8")
            findings = {
                "alpha-skill": {"suppressed_count": 1, "issues": [
                    {"id": "EA3", "severity": "HIGH", "category": "exec",
                     "location": {"start_line": 7}},
                    {"id": "ZZ1", "severity": "LOW", "category": "misc",
                     "location": None},
                ]},
                "beta-skill": {"issues": [{}]},
            }
            rules = [{"id": "EA3", "path": "*alpha-skill*",
                      "reason": "reviewed"}]
            rc, out, _, _, scan, _ = self.run_main(
                ["--path", tmp],
                scan_side_effect=lambda b, d, bl, r: findings[d.name],
                rules=rules)
            self.assertEqual(rc, 1)
            self.assertIn("skills scanned: 2", out)
            self.assertIn("suppressed by reviewed baseline: 1", out)
            self.assertIn("active findings: 3 HIGH=1 LOW=1", out)
            self.assertIn("ACTIVE alpha-skill EA3 HIGH exec line 7", out)
            self.assertIn("ACTIVE alpha-skill ZZ1 LOW misc line None", out)
            self.assertIn("ACTIVE beta-skill None None None line None", out)
            self.assertIn("baseline it with a reason", out)
            # Alpha got its scoped baseline file; beta got none.
            baselines = {call.args[1].name: call.args[2]
                         for call in scan.call_args_list}
            self.assertEqual(baselines["alpha-skill"].name,
                             "baseline-alpha-skill.yaml")
            self.assertIsNone(baselines["beta-skill"])

    def test_main_no_baseline_skips_parse(self):
        with tempfile.TemporaryDirectory() as tmp:
            skill = make_skill(tmp, "dupe-check")
            rc, out, _, parse, scan, _ = self.run_main(
                ["--path", str(skill), "--no-baseline"],
                scan_side_effect=lambda *a: {"issues": []},
                rules=[{"id": "EA3", "path": "*dupe-check*"}])
            self.assertEqual(rc, 0)
            parse.assert_not_called()
            self.assertIsNone(scan.call_args.args[2])

    def test_main_no_skills_and_install_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, _, err = capture(skill_scan.main, ["--path", tmp])
            self.assertEqual(rc, 2)
            self.assertIn("no skills under", err)
            skill = make_skill(tmp, "dupe-check")
            for exc in (OSError("no venv"),
                        subprocess.CalledProcessError(1, "pip")):
                with mock.patch.object(skill_scan, "ensure_binary",
                                       side_effect=exc):
                    rc, _, err = capture(skill_scan.main,
                                         ["--path", str(skill)])
                self.assertEqual(rc, 2)
                self.assertIn("install failed", err)

    def test_main_scan_errors_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            skill = make_skill(tmp, "dupe-check")
            for exc in (RuntimeError("scan dupe-check failed"),
                        ValueError("bad json"),
                        subprocess.TimeoutExpired("scanner", 600)):
                rc, _, err, _, _, _ = self.run_main(
                    ["--path", str(skill)],
                    scan_side_effect=exc)
                self.assertEqual(rc, 2)
                self.assertIn("error:", err)


# ------------------------------------------------------- fetch_bitsec_corpus

ASSET_BODIES = {
    "findings.csv.gz": None,  # filled by build_cache (gzip CSV)
    "engagements.csv": b"id,name\n1,Acme\n2,Beta\n",
    "reports.csv": b"id,title\n1,Report One\n",
    "firms.csv": b"id,name\nf1,Firm One\nf2,Firm Two\n",
    "release_summary.json": b'{"findings": 4, "version": "v1.3.0"}',
    "LICENSE-DATA.md": b"CC BY 4.0 with attribution.\n",
}

FINDINGS_CSV = (
    "id,firm_id,selected_for_stats,title\n"
    "1,f1,true,Reentrancy\n"
    "2,f1,1,Access control\n"
    "3,f2,yes,Oracle lag\n"
    "4,f2,no,Info note\n"
    "5,,t,Unattributed\n"
)


def build_cache(cache, manifest=None, skip=(), corrupt=(), unlisted=()):
    """Write a complete, self-consistent corpus cache in `cache`.

    Returns the checksum dict. `manifest` (dict) is written next to the
    cache and returned path is meant for patching fetch_mod.MANIFEST.
    """
    cache = Path(cache)
    cache.mkdir(parents=True, exist_ok=True)
    bodies = dict(ASSET_BODIES)
    bodies["findings.csv.gz"] = gzip.compress(FINDINGS_CSV.encode())
    sums = {}
    for name, body in bodies.items():
        if name in skip:
            continue
        data = body + b"tampered" if name in corrupt else body
        (cache / name).write_bytes(data)
        if name not in unlisted:
            # Checksum of the *original* body, so corrupt != listed.
            sums[name] = hashlib.sha256(body).hexdigest()
    lines = [f"{digest}  {name}" for name, digest in sorted(sums.items())]
    (cache / "CHECKSUMS.sha256").write_text("\n".join(lines) + "\n",
                                            encoding="utf-8")
    return sums


class FetchBitsecUnitTest(unittest.TestCase):
    def test_sha256_and_parse_checksums(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "x.bin"
            path.write_bytes(b"corpus-bytes")
            self.assertEqual(fetch_mod.sha256_of(path),
                             hashlib.sha256(b"corpus-bytes").hexdigest())
        digest = "AB" * 32
        sums = fetch_mod.parse_checksums(
            f"{digest}  findings.csv.gz\n"
            f"{'cd' * 32} *firms.csv\n"
            "short  reports.csv\n"
            "\n"
            "lonely\n")
        self.assertEqual(sums, {"findings.csv.gz": digest.lower(),
                                "firms.csv": "cd" * 32})

    def test_download_streams_to_part_then_replaces(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "findings.csv.gz"
            seen = {}

            def fake_urlopen(request, timeout=None):
                seen["url"] = request.full_url
                seen["ua"] = request.get_header("User-agent")
                seen["timeout"] = timeout
                return FakeResponse(chunks=[b"chunk-1-", b"chunk-2", b""])

            with mock.patch.object(fetch_mod.urllib.request, "urlopen",
                                   side_effect=fake_urlopen):
                fetch_mod.download("https://example.com/findings.csv.gz",
                                   dest)
            self.assertEqual(dest.read_bytes(), b"chunk-1-chunk-2")
            self.assertFalse((Path(tmp) / "findings.csv.gz.part").exists())
            self.assertEqual(seen["timeout"], 120)
            self.assertEqual(seen["ua"], "vulnexgg fetch")

    def test_load_manifest_real_and_missing(self):
        manifest = fetch_mod.load_manifest()
        self.assertEqual(manifest["version"], fetch_mod.VERSION)
        self.assertIn("findings.csv.gz", manifest["sha256"])
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(fetch_mod, "MANIFEST",
                                   Path(tmp) / "absent.json"):
                self.assertEqual(fetch_mod.load_manifest(), {})


class FetchBitsecVerifyTest(unittest.TestCase):
    def verify_with_manifest(self, cache, manifest):
        manifest_path = Path(cache).parent / "manifest.json"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        with mock.patch.object(fetch_mod, "MANIFEST", manifest_path):
            return fetch_mod.verify(Path(cache))

    def test_verify_missing_checksums_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            problems, sums = fetch_mod.verify(Path(tmp))
            self.assertEqual(sums, {})
            self.assertEqual(len(problems), 1)
            self.assertIn("missing", problems[0])
            self.assertIn("--verify", problems[0])

    def test_verify_clean_cache_with_matching_pins(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache"
            sums = build_cache(cache)
            problems, listed = self.verify_with_manifest(
                cache, {"version": fetch_mod.VERSION, "sha256": sums})
            self.assertEqual(problems, [])
            self.assertEqual(listed, sums)

    def test_verify_reports_each_problem_kind(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache"
            sums = build_cache(
                cache,
                skip=("reports.csv",),          # missing asset
                corrupt=("firms.csv",),         # vs CHECKSUMS
                unlisted=("LICENSE-DATA.md",))  # not in CHECKSUMS
            manifest = {"version": "v0.0.0",
                        "sha256": {"engagements.csv": "0" * 64}}
            problems, _ = self.verify_with_manifest(cache, manifest)
            joined = "\n".join(problems)
            self.assertIn("manifest version v0.0.0 !=", joined)
            self.assertIn("missing asset reports.csv", joined)
            self.assertIn("firms.csv sha256 mismatch vs CHECKSUMS", joined)
            self.assertIn("LICENSE-DATA.md not listed", joined)
            self.assertIn("engagements.csv sha256 mismatch vs manifest",
                          joined)
            self.assertEqual(len(problems), 5)
            self.assertIn("findings.csv.gz", sums)


class FetchBitsecCountsTest(unittest.TestCase):
    def test_counts_rows_firms_and_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache"
            build_cache(cache)
            result = fetch_mod.counts(cache)
            self.assertEqual(result["finding_columns"],
                             ["id", "firm_id", "selected_for_stats",
                              "title"])
            self.assertEqual(result["findings"], 5)
            # true / 1 / yes / t count; "no" does not.
            self.assertEqual(result["findings_selected_for_stats"], 4)
            self.assertEqual(result["firms_in_findings"], 2)  # f1, f2
            self.assertEqual(result["engagements"], 2)
            self.assertEqual(result["reports"], 1)
            self.assertEqual(result["firms"], 2)
            self.assertEqual(result["release_summary"],
                             {"findings": 4, "version": "v1.3.0"})

    def test_counts_without_release_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache"
            build_cache(cache, skip=("release_summary.json",))
            result = fetch_mod.counts(cache)
            self.assertNotIn("release_summary", result)
            self.assertEqual(result["findings"], 5)


class FetchBitsecMainTest(unittest.TestCase):
    def patched_manifest(self, tmp, manifest=None):
        path = Path(tmp) / "manifest.json"
        path.write_text(json.dumps(manifest or {}), encoding="utf-8")
        return mock.patch.object(fetch_mod, "MANIFEST", path)

    def test_main_verify_only_pass_and_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache"
            sums = build_cache(cache)
            with self.patched_manifest(tmp):
                rc, out, _ = capture(fetch_mod.main,
                                     ["--cache", str(cache), "--verify"])
            self.assertEqual(rc, 0)
            self.assertIn("verify: PASS", out)
            for name, digest in sums.items():
                self.assertIn(f"sha256  {name}  {digest}", out)
            (cache / "firms.csv").write_bytes(b"tampered")
            with self.patched_manifest(tmp):
                rc, _, err = capture(fetch_mod.main,
                                     ["--cache", str(cache), "--verify"])
            self.assertEqual(rc, 1)
            self.assertIn("FAIL firms.csv sha256 mismatch", err)

    def test_main_downloads_everything_then_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache"
            # Precompute the payload the fake release serves, checksums
            # included, so verification passes on the downloaded bytes.
            staging = Path(tmp) / "staging"
            build_cache(staging)
            payloads = {p.name: p.read_bytes() for p in staging.iterdir()}
            fetched = []

            def fake_urlopen(request, timeout=None):
                name = request.full_url.rsplit("/", 1)[-1]
                fetched.append(request.full_url)
                return FakeResponse(payloads[name])

            with self.patched_manifest(tmp), \
                    mock.patch.object(fetch_mod.urllib.request, "urlopen",
                                      side_effect=fake_urlopen):
                rc, out, _ = capture(
                    fetch_mod.main, ["--cache", str(cache), "--counts"])
            self.assertEqual(rc, 0)
            self.assertEqual(
                fetched,
                [f"{fetch_mod.BASE}/{name}" for name in fetch_mod.ASSETS])
            self.assertIn("verify: PASS", out)
            counts = json.loads(out[out.index("{"):])
            self.assertEqual(counts["findings"], 5)
            self.assertEqual(counts["engagements"], 2)
            for name in fetch_mod.ASSETS:
                self.assertTrue((cache / name).is_file())

    def test_main_cached_assets_skipped_checksums_refetched(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache"
            build_cache(cache)
            fetched = []
            payloads = {p.name: p.read_bytes() for p in cache.iterdir()}

            def fake_download(url, dest):
                name = url.rsplit("/", 1)[-1]
                fetched.append(name)
                dest.write_bytes(payloads[name])

            with self.patched_manifest(tmp), \
                    mock.patch.object(fetch_mod, "download",
                                      side_effect=fake_download):
                rc, out, _ = capture(fetch_mod.main,
                                     ["--cache", str(cache)])
            self.assertEqual(rc, 0)
            # Assets are cached; only the checksum file is re-fetched so
            # a swapped checksum file cannot hide behind the cache.
            self.assertEqual(fetched, ["CHECKSUMS.sha256"])
            self.assertIn("cached  findings.csv.gz", out)
            # --force re-downloads the lot.
            fetched.clear()
            with self.patched_manifest(tmp), \
                    mock.patch.object(fetch_mod, "download",
                                      side_effect=fake_download):
                rc, _, _ = capture(fetch_mod.main,
                                   ["--cache", str(cache), "--force"])
            self.assertEqual(rc, 0)
            self.assertEqual(fetched, fetch_mod.ASSETS)

    def test_main_download_failure_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache"
            with self.patched_manifest(tmp), \
                    mock.patch.object(fetch_mod, "download",
                                      side_effect=OSError("conn reset")):
                rc, out, err = capture(fetch_mod.main,
                                       ["--cache", str(cache)])
            self.assertEqual(rc, 2)
            self.assertIn("fetch   " + fetch_mod.BASE, out)
            self.assertIn("download CHECKSUMS.sha256 failed: conn reset",
                          err)


# ---------------------------------------------------------- interactsh-poll

def make_client(tmp, body):
    """Executable fake interactsh-client with the given python body."""
    path = Path(tmp) / "interactsh-client"
    path.write_text(f"#!{sys.executable}\n" + body, encoding="utf-8")
    path.chmod(0o755)
    return path


class InteractshUnitTest(unittest.TestCase):
    def test_find_binary_explicit(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = make_client(tmp, "pass\n")
            self.assertEqual(interactsh.find_binary(str(client)),
                             str(client))
            plain = Path(tmp) / "not-executable"
            plain.write_text("x", encoding="utf-8")
            plain.chmod(0o644)
            self.assertIsNone(interactsh.find_binary(str(plain)))
            self.assertIsNone(interactsh.find_binary("/no/such/client"))

    def test_find_binary_default_then_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = make_client(tmp, "pass\n")
            with mock.patch.object(interactsh, "DEFAULT_BIN", str(client)):
                self.assertEqual(interactsh.find_binary(None), str(client))
            with mock.patch.object(interactsh, "DEFAULT_BIN",
                                   "/no/such/default"), \
                    mock.patch.object(interactsh.shutil, "which",
                                      return_value="/usr/bin/interactsh-client") as which:
                self.assertEqual(interactsh.find_binary(None),
                                 "/usr/bin/interactsh-client")
                which.assert_called_once_with("interactsh-client")

    def test_pick_domain(self):
        pick = interactsh.pick_domain
        self.assertEqual(
            pick("[INF] Listing 1 payload for OAST interaction "
                 "c7f2a91b.oast.pro"),
            "c7f2a91b.oast.pro")
        self.assertEqual(pick("payload: ABC123.OAST.ONLINE ready"),
                         "abc123.oast.online")
        # Banner / project domains never win.
        self.assertIsNone(pick("interactsh-client by projectdiscovery.io"))
        self.assertIsNone(pick("see https://github.com/projectdiscovery"))
        self.assertIsNone(pick("connecting to oast.pro"))  # bare server
        self.assertIsNone(pick("writing interactions.json now"))
        self.assertIsNone(pick("no domain on this line"))
        # A skipped domain earlier in the line does not hide the payload.
        self.assertEqual(
            pick("docs at interactsh.example.com, payload xyz9.oast.fun"),
            "xyz9.oast.fun")


class InteractshMainTest(unittest.TestCase):
    def test_duration_must_be_positive(self):
        with self.assertRaises(SystemExit) as ctx:
            with contextlib.redirect_stderr(io.StringIO()):
                interactsh.main(["--duration", "0"])
        self.assertEqual(ctx.exception.code, 2)

    def test_binary_not_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, _, err = capture(
                interactsh.main,
                ["--duration", "1", "--bin", "/no/such/client",
                 "--out", str(Path(tmp) / "i.jsonl")])
            self.assertEqual(rc, 2)
            self.assertIn("interactsh-client not found", err)

    def test_full_duration_announces_domain_and_stops_child(self):
        body = (
            "import sys, time\n"
            "out = sys.argv[sys.argv.index('-o') + 1]\n"
            "print('[INF] c7f2a91b.oast.pro', flush=True)\n"
            "with open(out, 'a') as fh:\n"
            "    fh.write('{\"protocol\": \"dns\"}\\n')\n"
            "time.sleep(60)\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            client = make_client(tmp, body)
            out_file = Path(tmp) / "interactions.jsonl"
            rc, out, err = capture(
                interactsh.main,
                ["--duration", "0.4", "--bin", str(client),
                 "--out", str(out_file), "--server", "oast.pro",
                 "--poll-interval", "3"])
            self.assertEqual(rc, 0)
            self.assertIn("CALLBACK_DOMAIN=c7f2a91b.oast.pro", out)
            self.assertEqual(out_file.read_text(encoding="utf-8"),
                             '{"protocol": "dns"}\n')
            self.assertIn("-server oast.pro", err)
            self.assertIn("-pi 3", err)
            self.assertIn("domain=c7f2a91b.oast.pro", err)

    def test_no_domain_still_exits_zero_after_duration(self):
        body = "import time\nprint('starting up', flush=True)\ntime.sleep(60)\n"
        with tempfile.TemporaryDirectory() as tmp:
            client = make_client(tmp, body)
            out_file = Path(tmp) / "i.jsonl"
            rc, out, err = capture(
                interactsh.main,
                ["--duration", "0.4", "--bin", str(client),
                 "--out", str(out_file)])
            self.assertEqual(rc, 0)
            self.assertNotIn("CALLBACK_DOMAIN", out)
            self.assertIn("no callback domain seen", err)
            self.assertTrue(out_file.is_file())  # created even when empty
            self.assertEqual(out_file.read_text(encoding="utf-8"), "")

    def test_client_dying_early_surfaces_its_exit_code(self):
        body = "import sys\nprint('fatal: bad server', flush=True)\nsys.exit(3)\n"
        with tempfile.TemporaryDirectory() as tmp:
            client = make_client(tmp, body)
            rc, out, err = capture(
                interactsh.main,
                ["--duration", "30", "--bin", str(client),
                 "--out", str(Path(tmp) / "i.jsonl")])
            self.assertEqual(rc, 3)
            self.assertIn("fatal: bad server", out)

    def test_client_exiting_cleanly_early_is_zero(self):
        body = "print('[INF] abc123.oast.online', flush=True)\n"
        with tempfile.TemporaryDirectory() as tmp:
            client = make_client(tmp, body)
            rc, out, _ = capture(
                interactsh.main,
                ["--duration", "30", "--bin", str(client),
                 "--out", str(Path(tmp) / "i.jsonl")])
            self.assertEqual(rc, 0)
            self.assertIn("CALLBACK_DOMAIN=abc123.oast.online", out)

    def test_keyboard_interrupt_stops_child_and_returns_130(self):
        body = ("import time\n"
                "print('[INF] abc123.oast.online', flush=True)\n"
                "time.sleep(60)\n")
        real_sleep = interactsh.time.sleep
        calls = []

        def sleep_once_then_interrupt(seconds):
            # Only the poll loop's first sleep is interrupted; the
            # child-reaping wait afterwards must sleep for real.
            calls.append(seconds)
            if len(calls) == 1:
                real_sleep(0.5)  # let the reader see the banner first
                raise KeyboardInterrupt
            return real_sleep(seconds)

        with tempfile.TemporaryDirectory() as tmp:
            client = make_client(tmp, body)
            with mock.patch.object(interactsh.time, "sleep",
                                   side_effect=sleep_once_then_interrupt):
                rc, out, err = capture(
                    interactsh.main,
                    ["--duration", "30", "--bin", str(client),
                     "--out", str(Path(tmp) / "i.jsonl")])
            self.assertEqual(rc, 130)
            self.assertIn("domain=abc123.oast.online", err)

    def test_sigkill_fallback_when_sigterm_ignored(self):
        # Fake process: killpg fails (already gone), SIGTERM wait times
        # out, so the wrapper must escalate terminate -> kill.
        proc = mock.Mock()
        proc.pid = 424242
        proc.stdout = ["[INF] abc123.oast.online\n"]
        proc.poll.return_value = None
        proc.wait.side_effect = [
            subprocess.TimeoutExpired("client", 5), -signal.SIGKILL]
        proc.returncode = -signal.SIGKILL
        with tempfile.TemporaryDirectory() as tmp:
            client = make_client(tmp, "pass\n")
            with mock.patch.object(interactsh.subprocess, "Popen",
                                   return_value=proc) as popen, \
                    mock.patch.object(
                        interactsh.os, "killpg",
                        side_effect=ProcessLookupError) as killpg:
                rc, out, _ = capture(
                    interactsh.main,
                    ["--duration", "0.3", "--bin", str(client),
                     "--out", str(Path(tmp) / "i.jsonl")])
            self.assertEqual(rc, 0)
            self.assertIn("CALLBACK_DOMAIN=abc123.oast.online", out)
            cmd = popen.call_args.args[0]
            self.assertEqual(cmd[:4], [str(client), "-json", "-duc", "-pi"])
            self.assertEqual(
                [call.args[1] for call in killpg.call_args_list],
                [signal.SIGTERM, signal.SIGKILL])
            proc.terminate.assert_called_once_with()
            proc.kill.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
