"""Coverage tests: attack-graph store CLI and foreign_eval runner.

Real behaviour on local fixtures only: attack-graph runs against tmp
JSON stores; foreign_eval web2 checks run against an in-test loopback
HTTP server with vuln/safe/broken modes (plus the repo's own lab via
self-test), and the web3 detector runs on inline Solidity snippets and
tmp snippet folders. No external network: the only non-local URL used
is one the scope guard must refuse before any request is made.
"""

import base64
import contextlib
import hashlib
import html
import importlib.util
import io
import json
import re
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "machine"))


def load(name, filename=None):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "machine" / (filename or f"{name}.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


graph = load("attack_graph", "attack-graph.py")
feval = load("foreign_eval")


def run_main(mod, argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = mod.main(argv)
    return rc, out.getvalue(), err.getvalue()


# ------------------------------------------------------------- attack graph
class AttackGraphCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.store = self.dir / "hunt.json"

    def cli(self, *argv):
        return run_main(graph, list(argv))

    def init(self, *extra):
        return self.cli("init", "--store", str(self.store), *extra)

    def add(self, *argv):
        return self.cli(*argv, "--store", str(self.store))

    def stored(self):
        return json.loads(self.store.read_text(encoding="utf-8"))

    def build_chain(self):
        self.assertEqual(self.init()[0], 0)
        rc, out, _ = self.add("add-goal", "IDOR on invoice API",
                              "--detail", "prove cross-account read")
        self.assertEqual((rc, out.split()[0]), (0, "GOAL-1"))
        rc, out, _ = self.add("add-intent", "Replay invoice ids",
                              "--goal", "GOAL-1", "--detail", "second account")
        self.assertEqual((rc, out.split()[0]), (0, "INTENT-1"))
        rc, out, _ = self.add(
            "add-asset", "https://example.test/api/invoices/{id}",
            "--kind", "endpoint", "--detail", "invoice|detail\nline")
        self.assertEqual((rc, out.split()[0]), (0, "ASSET-1"))
        rc, out, _ = self.add("add-fact", "Invoice ids are sequential",
                              "--intent", "INTENT-1", "--asset", "ASSET-1",
                              "--detail", "ids 100, 101, 102",
                              "--source", "manual browse")
        self.assertEqual((rc, out.split()[0]), (0, "FACT-1"))
        rc, out, _ = self.add("add-finding", "Cross-account invoice read",
                              "--intent", "INTENT-1", "--asset", "ASSET-1",
                              "--detail", "200 with victim body",
                              "--evidence", "vault/invoice.txt")
        self.assertEqual((rc, out.split()[0]), (0, "FIND-1"))

    def test_init_refuses_overwrite_then_force(self):
        rc, out, _ = self.init()
        self.assertEqual(rc, 0)
        self.assertIn("created", out)
        data = self.stored()
        self.assertEqual(data["tool"], "attack-graph.py")
        self.assertEqual(data["counters"],
                         {k: 0 for k in graph.KINDS})
        for key, _ in graph.KINDS.values():
            self.assertEqual(data[key], [])
        rc, _, err = self.init()
        self.assertEqual(rc, 2)
        self.assertIn("already exists", err)
        self.assertEqual(self.init("--force")[0], 0)

    def test_init_nested_path_and_write_failure(self):
        nested = self.dir / "a" / "b" / "store.json"
        rc, _, _ = self.cli("init", "--store", str(nested))
        self.assertEqual(rc, 0)
        self.assertTrue(nested.is_file())
        # Target is an existing directory: save must fail cleanly with 2.
        rc, _, err = self.cli("init", "--store", str(self.dir), "--force")
        self.assertEqual(rc, 2)
        self.assertIn("cannot write store", err)

    def test_full_chain_list_and_report(self):
        self.build_chain()
        # Second goal proves counters persist across reloads.
        rc, out, _ = self.add("add-goal", "Second goal", "--status", "done")
        self.assertEqual(out.split()[0], "GOAL-2")
        data = self.stored()
        self.assertEqual(data["findings"][0]["severity"], "defer to triage")
        self.assertEqual(data["goals"][1]["status"], "done")
        self.assertIn("+07:00", data["goals"][0]["created_at_wib"])

        rc, out, _ = self.add("list")
        self.assertEqual(rc, 0)
        for needle in ("goals (2):", "GOAL-1", "INTENT-1  Replay invoice ids"
                       "  <- goal=GOAL-1", "ASSET-1 (endpoint)",
                       "FIND-1 [severity: defer to triage]",
                       "intent=INTENT-1", "asset=ASSET-1",
                       "Total: 6 node(s)"):
            self.assertIn(needle, out)

        rc, out, _ = self.add("list", "--type", "finding")
        self.assertIn("findings (1):", out)
        self.assertNotIn("goals (", out)

        rc, out, _ = self.add("list", "--type", "asset", "--json")
        parsed = json.loads(out)
        self.assertEqual(list(parsed), ["assets"])
        self.assertEqual(parsed["assets"][0]["kind"], "endpoint")

        rc, out, _ = self.add("report")
        self.assertEqual(rc, 0)
        for needle in ("# Attack graph report", "Asia/Jakarta",
                       "2 goal(s), 1 intent(s), 1 fact(s), 1 finding(s),"
                       " 1 asset(s)",
                       "### GOAL-1: IDOR on invoice API [open]",
                       "prove cross-account read",
                       "**INTENT-1** Replay invoice ids [open]",
                       "- second account", "  - facts:",
                       "**FACT-1** Invoice ids are sequential",
                       "@ `ASSET-1` https://example.test/api/invoices/{id}",
                       "ids 100, 101, 102", "source: manual browse",
                       "  - findings:",
                       "**FIND-1** Cross-account invoice read"
                       " [severity: defer to triage; status: open]",
                       "200 with victim body",
                       "evidence: vault/invoice.txt",
                       "No intents under this goal yet.",
                       "## Assets", "invoice\\|detail line",
                       "## Findings index",
                       "| FIND-1 | defer to triage | open |"
                       " Cross-account invoice read |"):
            self.assertIn(needle, out)

        report_path = self.dir / "nested" / "GRAPH.md"
        rc, out, _ = self.add("report", "--out", str(report_path))
        self.assertEqual(rc, 0)
        self.assertIn("Report written:", out)
        self.assertIn("# Attack graph report",
                      report_path.read_text(encoding="utf-8"))
        rc, out, _ = self.add("report", "--out", "-")
        self.assertEqual(rc, 0)
        self.assertIn("# Attack graph report", out)

    def test_empty_store_list_and_report(self):
        self.assertEqual(self.init()[0], 0)
        rc, out, _ = self.add("list")
        self.assertEqual(rc, 0)
        self.assertEqual(out.count("(none)"), 5)
        self.assertIn("Total: 0 node(s)", out)
        rc, out, _ = self.add("report")
        for needle in ("No goals recorded.", "No assets recorded.",
                       "No findings recorded."):
            self.assertIn(needle, out)
        self.assertNotIn("## Unlinked nodes", out)

    def test_explicit_severity_and_status(self):
        self.assertEqual(self.init()[0], 0)
        rc, _, _ = self.add("add-finding", "Program-rated issue",
                            "--severity", "High (program table)",
                            "--status", "reported")
        self.assertEqual(rc, 0)
        node = self.stored()["findings"][0]
        self.assertEqual(node["severity"], "High (program table)")
        self.assertEqual(node["status"], "reported")
        self.assertIsNone(node["intent_id"])

    def test_invalid_refs_rejected_without_burning_ids(self):
        self.assertEqual(self.init()[0], 0)
        cases = [
            (("add-intent", "x", "--goal", "GOAL-9"), "--goal GOAL-9"),
            (("add-fact", "x", "--intent", "INTENT-9"), "--intent INTENT-9"),
            (("add-fact", "x", "--asset", "ASSET-9"), "--asset ASSET-9"),
            (("add-finding", "x", "--intent", "INTENT-9"),
             "--intent INTENT-9"),
            (("add-finding", "x", "--asset", "ASSET-9"), "--asset ASSET-9"),
        ]
        for argv, needle in cases:
            rc, _, err = self.add(*argv)
            self.assertEqual(rc, 2, argv)
            self.assertIn(needle, err)
            self.assertIn("no such", err)
        # Nothing was appended and no counter advanced.
        data = self.stored()
        self.assertTrue(all(data[key] == [] for key, _ in graph.KINDS.values()))
        rc, out, _ = self.add("add-goal", "first real goal")
        self.assertEqual(out.split()[0], "GOAL-1")

    def test_missing_store_errors(self):
        for argv in (("add-goal", "x"), ("list",), ("report",)):
            rc, _, err = self.add(*argv)
            self.assertEqual(rc, 2, argv)
            self.assertIn("store not found", err)

    def test_unlinked_and_dangling_nodes_still_reported(self):
        self.assertEqual(self.init()[0], 0)
        # Fact/finding with no intent are legal via CLI.
        self.assertEqual(self.add("add-fact", "loose fact")[0], 0)
        self.assertEqual(self.add("add-finding", "loose finding")[0], 0)
        self.assertEqual(self.add("add-goal", "lonely goal")[0], 0)
        self.assertEqual(self.add("add-intent", "quiet intent",
                                  "--goal", "GOAL-1")[0], 0)
        # Hand-edit in dangling references the CLI would never accept.
        data = self.stored()
        data["intents"].append({"id": "INTENT-9", "goal_id": "GOAL-404",
                                "title": "dangling intent"})
        data["facts"].append({"id": "FACT-9", "intent_id": "INTENT-404",
                              "asset_id": "ASSET-404",
                              "title": "dangling fact"})
        data["findings"].append({"id": "FIND-9", "intent_id": None,
                                 "asset_id": "ASSET-404",
                                 "title": "dangling finding"})
        self.store.write_text(json.dumps(data), encoding="utf-8")
        rc, out, _ = self.add("report")
        self.assertEqual(rc, 0)
        for needle in ("(no facts or findings yet)", "## Unlinked nodes",
                       "**INTENT-9** (intent, no goal) dangling intent",
                       "**FACT-1** loose fact", "**FACT-9** dangling fact",
                       "@ `ASSET-404` ?", "**FIND-1** loose finding",
                       "**FIND-9** dangling finding"):
            self.assertIn(needle, out)

    def test_add_save_failure_and_report_write_failure(self):
        self.assertEqual(self.init()[0], 0)
        # A directory where the atomic-save temp file belongs.
        (self.dir / "hunt.json.tmp").mkdir()
        rc, _, err = self.add("add-goal", "cannot save")
        self.assertEqual(rc, 2)
        self.assertIn("cannot write store", err)
        rc, _, err = self.add("report", "--out", str(self.dir))
        self.assertEqual(rc, 2)
        self.assertIn("cannot write report", err)

    def test_bad_status_choice_exits_2(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                graph.main(["add-goal", "x", "--status", "bogus",
                            "--store", str(self.store)])
        self.assertEqual(ctx.exception.code, 2)

    def test_secrets_redacted_before_storage(self):
        self.assertEqual(self.init()[0], 0)
        secrets = ["hunter2secret", "abcdefghij123456"]
        self.add("add-goal", "creds password=hunter2secret",
                 "--detail", "Authorization: Bearer abcdefghij123456")
        raw = self.store.read_text(encoding="utf-8")
        for secret in secrets:
            self.assertNotIn(secret, raw)
        self.assertIn("[REDACTED]", raw)


class AttackGraphUnitTests(unittest.TestCase):
    def test_redact_shapes(self):
        cases = [
            ("-----BEGIN RSA PRIVATE KEY-----\nMIIsecret\n"
             "-----END RSA PRIVATE KEY-----", "MIIsecret"),
            ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("Authorization: token abc123def456", "abc123def456"),
            ("sent Bearer abcdefghij.klmnop here", "abcdefghij"),
            ("Cookie: session=abc123; theme=dark", "abc123"),
            ("Set-Cookie: id=xyz789; Path=/", "xyz789"),
            ("api_key=AKSECRET123456", "AKSECRET123456"),
            ("password: hunter2secret", "hunter2secret"),
            ('{"access_token": "toksecret123"}', "toksecret123"),
            ("jwt eyJabcdefgh.ijkl.mnop end", "eyJabcdefgh"),
            ("aws AKIA1234567890ABCDEF end", "AKIA1234567890ABCDEF"),
            ("gh ghp_" + "A" * 24, "ghp_" + "A" * 24),
            ("gh github_pat_" + "B" * 24, "github_pat_"),
            ("openai sk-" + "C" * 20, "sk-" + "C" * 20),
            ("slack xoxb-1234567890-abcd", "xoxb-1234567890"),
            ("google AIza" + "D" * 32, "AIza" + "D" * 32),
        ]
        for text, secret in cases:
            out = graph.redact(text)
            self.assertNotIn(secret, out, text)
            self.assertIn("[REDACTED]", out, text)
        self.assertEqual(graph.redact("plain note, ids sequential"),
                         "plain note, ids sequential")
        self.assertEqual(graph.redact(""), "")
        self.assertIsNone(graph.redact(None))
        # Cookie values do not survive (the key=value mask re-masks
        # the first pair after the cookie mask, names included).
        out = graph.redact("Cookie: session=abc123; theme=dark")
        self.assertNotIn("abc123", out)
        self.assertNotIn("dark", out)
        self.assertIn("theme=[REDACTED]", out)

    def test_clean_and_helpers(self):
        self.assertIsNone(graph.clean(None))
        self.assertEqual(graph.clean("  token=abc123secret  "),
                         "token=[REDACTED]")
        self.assertRegex(graph.now_wib_iso(),
                         r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+07:00$")
        self.assertEqual(graph._md_cell(None), "")
        self.assertEqual(graph._md_cell("a|b\nc"), "a\\|b c")
        self.assertEqual(
            graph._node_line("asset", {"id": "ASSET-1", "name": "h",
                                       "kind": "host"}),
            "ASSET-1 (host)  h")
        self.assertEqual(
            graph._node_line("finding", {"id": "FIND-1", "title": "t"}),
            "FIND-1 [severity: defer to triage]  t")

    def test_load_store_validation_and_counter_backfill(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "s.json"
            with self.assertRaisesRegex(ValueError, "store not found"):
                graph.load_store(p)
            p.write_text("{bad json", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "does not parse"):
                graph.load_store(p)
            p.write_text('["not", "an", "object"]', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "not a JSON object"):
                graph.load_store(p)
            p.write_text('{"goals": []}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "missing 'intents'"):
                graph.load_store(p)
            # No counters at all: backfilled from list lengths.
            data = {key: [] for key, _ in graph.KINDS.values()}
            data["goals"] = [{"id": "GOAL-1", "title": "g"}]
            p.write_text(json.dumps(data), encoding="utf-8")
            loaded = graph.load_store(p)
            self.assertEqual(loaded["counters"]["goal"], 1)
            self.assertEqual(loaded["counters"]["fact"], 0)
            node = graph.add_node(loaded, "goal", {"title": "next"})
            self.assertEqual(node["id"], "GOAL-2")
            self.assertIs(graph.find_node(loaded, "goal", "GOAL-2"), node)
            self.assertIsNone(graph.find_node(loaded, "goal", "GOAL-9"))
            graph.require_ref(loaded, "goal", None, "--goal")
            graph.require_ref(loaded, "goal", "GOAL-2", "--goal")
            with self.assertRaisesRegex(ValueError, "no such goal"):
                graph.require_ref(loaded, "goal", "GOAL-9", "--goal")

    def test_load_store_unreadable(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "s.json"
            p.write_text("{}", encoding="utf-8")
            with mock.patch.object(
                    graph.Path, "read_text",
                    side_effect=PermissionError(13, "Permission denied")):
                with self.assertRaisesRegex(ValueError, "cannot read store"):
                    graph.load_store(p)


# --------------------------------------------------------- loopback web2 lab
class _LabHandler(BaseHTTPRequestHandler):
    """Minimal Juice-Shop-shaped lab: vuln honors the planted bugs,
    safe rejects them, broken cannot register/login at all."""

    def log_message(self, *args):
        pass

    @property
    def state(self):
        return self.server.state

    def send_body(self, code, body, ctype="application/json"):
        raw = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def send_json(self, code, obj):
        self.send_body(code, json.dumps(obj))

    def body_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return {}

    def token_user(self):
        auth = self.headers.get("Authorization") or ""
        if auth.startswith("Bearer "):
            return self.state["tokens"].get(auth[7:])
        return None

    def do_POST(self):
        data = self.body_json()
        if self.path == "/echo":
            return self.send_json(200, {
                "method": "POST", "body": data,
                "authorization": self.headers.get("Authorization")})
        if self.path == "/rest/user/login":
            return self.login(data)
        if self.path == "/api/Users":
            return self.register(data)
        return self.send_json(404, {"error": "not found"})

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            return self.send_json(200, {"lab": "in-test", "mode":
                                        self.server.mode})
        if path == "/badjson":
            return self.send_body(200, "not json {")
        if path == "/case.sol":
            return self.send_body(200, VULN_REENTRANCY, "text/plain")
        if path == "/search":
            q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
            shown = q if self.server.mode == "vuln" else html.escape(q)
            return self.send_body(
                200, f"<html><body>Results for {shown}</body></html>",
                "text/html; charset=utf-8")
        if path == "/api/me":
            user = self.token_user()
            if not user:
                return self.send_json(401, {"error": "unauthorized"})
            return self.send_json(200, public(user))
        if path == "/api/admin":
            return self.admin()
        m = re.fullmatch(r"/api/(Users|Baskets)/(\d+)", path)
        if m:
            return self.read_object(m.group(1), int(m.group(2)))
        return self.send_json(404, {"error": "not found"})

    def login(self, data):
        email = str(data.get("email", ""))
        password = str(data.get("password", ""))
        if self.server.mode == "broken":
            return self.send_json(401, {"error": "invalid credentials"})
        if self.server.mode == "vuln" and (
                "OR 1=1" in email or email.endswith("'--")):
            user = self.state["users"][1]
        else:
            user = next((u for u in self.state["users"].values()
                         if u["email"] == email
                         and u["password"] == password), None)
        if not user:
            return self.send_json(401, {"error": "invalid credentials"})
        token = f"tok-{user['id']}-{len(self.state['tokens'])}"
        self.state["tokens"][token] = user
        return self.send_json(200, {"token": token, "email": user["email"],
                                    "role": user["role"]})

    def register(self, data):
        if self.server.mode == "broken":
            return self.send_json(500, {"error": "registration down"})
        email = str(data.get("email", ""))
        if not email or not data.get("password"):
            return self.send_json(400, {"error": "email/password required"})
        uid = self.state["next_id"]
        self.state["next_id"] += 1
        if self.server.mode == "vuln":
            role = str(data.get("role", "user"))
            balance = int(data.get("balance", 100) or 100)
        else:
            role, balance = "user", 100
        user = {"id": uid, "email": email,
                "password": str(data["password"]),
                "role": role, "balance": balance}
        self.state["users"][uid] = user
        return self.send_json(201, public(user))

    def read_object(self, kind, obj_id):
        user = self.token_user()
        if not user:
            return self.send_json(401, {"error": "unauthorized"})
        if kind == "Baskets":
            if obj_id != 1:
                return self.send_json(404, {"error": "not found"})
            if self.server.mode == "safe" and user["role"] != "admin":
                return self.send_json(403, {"error": "not your object"})
            return self.send_json(
                200, {"id": 1, "owner_id": 1,
                      "items": "admin basket: internal notes"})
        target = self.state["users"].get(obj_id)
        if not target:
            return self.send_json(404, {"error": "not found"})
        if (self.server.mode == "safe" and user["id"] != obj_id
                and user["role"] != "admin"):
            return self.send_json(403, {"error": "not your object"})
        return self.send_json(200, public(target))

    def admin(self):
        user = self.token_user()
        if user:
            if user["role"] == "admin":
                return self.send_json(200, {"admin": True,
                                            "email": user["email"]})
            return self.send_json(403, {"error": "admin only"})
        auth = self.headers.get("Authorization") or ""
        token = auth[7:] if auth.startswith("Bearer ") else ""
        try:
            head_b = token.split(".")[0]
            head = json.loads(base64.urlsafe_b64decode(
                head_b + "=" * (-len(head_b) % 4)))
        except Exception:
            head = {}
        if self.server.mode == "vuln" and head.get("alg") == "none":
            return self.send_json(200, {"admin": True,
                                        "email": "admin@lab.local"})
        return self.send_json(401, {"error": "unauthorized"})


def public(user):
    return {k: user[k] for k in ("id", "email", "role", "balance")}


def start_lab(mode):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    server.mode = mode
    server.state = {
        "users": {
            1: {"id": 1, "email": "admin@lab.local",
                "password": "admin-pass", "role": "admin", "balance": 0},
            2: {"id": 2, "email": "alice@lab.local",
                "password": "alice-pass", "role": "user", "balance": 100},
        },
        "tokens": {},
        "next_id": 3,
    }
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


class ForeignWeb2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.servers = {}
        cls.bases = {}
        for mode in ("vuln", "safe", "broken"):
            cls.servers[mode], cls.bases[mode] = start_lab(mode)

    @classmethod
    def tearDownClass(cls):
        for server in cls.servers.values():
            server.shutdown()
            server.server_close()

    def test_http_helper(self):
        base = self.bases["vuln"]
        code, ctype, text = feval.http("GET", base + "/")
        self.assertEqual(code, 200)
        self.assertIn("application/json", ctype)
        self.assertEqual(json.loads(text)["mode"], "vuln")
        code, _, text = feval.http("POST", base + "/echo",
                                   {"a": 1}, token="tok-xyz")
        echo = json.loads(text)
        self.assertEqual(echo["body"], {"a": 1})
        self.assertEqual(echo["authorization"], "Bearer tok-xyz")
        code, _, _ = feval.http("GET", base + "/no-such-path")
        self.assertEqual(code, 404)
        code, _, text = feval.http("GET", base + "/badjson")
        self.assertEqual((code, feval.as_json(text)), (200, {}))
        # Closed loopback port: transport error surfaces as status 0.
        port = feval.free_port()
        code, ctype, text = feval.http("GET", f"http://127.0.0.1:{port}/")
        self.assertEqual((code, ctype), (0, ""))
        self.assertTrue(text)

    def test_as_json_and_b64u(self):
        self.assertEqual(feval.as_json('{"a": 1}'), {"a": 1})
        self.assertEqual(feval.as_json("nope"), {})
        encoded = feval.b64u(b'{"alg":"none"}')
        self.assertNotIn("=", encoded)
        padded = encoded + "=" * (-len(encoded) % 4)
        self.assertEqual(base64.urlsafe_b64decode(padded), b'{"alg":"none"}')

    def test_each_check_fires_on_vuln_only(self):
        for check in feval.WEB2_CHECKS:
            vuln = check(self.bases["vuln"])
            safe = check(self.bases["safe"])
            self.assertTrue(vuln["found"], vuln)
            self.assertFalse(safe["found"], safe)
            self.assertIn("evidence", vuln)

    def test_run_web2_scores_and_print(self):
        report = feval.run_web2(self.bases["vuln"] + "/")
        self.assertEqual((report["found"], report["total"],
                          report["detection_rate"]), (5, 5, 1.0))
        self.assertEqual(report["target"], self.bases["vuln"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            feval.print_web2(report)
        self.assertEqual(out.getvalue().count("[FOUND]"), 5)
        self.assertIn("score: 5/5", out.getvalue())

        report = feval.run_web2(self.bases["safe"])
        self.assertEqual((report["found"], report["detection_rate"]),
                         (0, 0.0))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            feval.print_web2(report)
        self.assertIn("[  -  ]", out.getvalue())
        self.assertIn("score: 0/5", out.getvalue())

    def test_run_web2_refuses_non_local_without_confirm(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            # Refused by the scope guard before any request is made.
            result = feval.run_web2("https://example.com")
        self.assertIsNone(result)
        self.assertIn("refusing non-local target", out.getvalue())
        self.assertIn("--i-confirm-scope", out.getvalue())

    def test_fresh_user_and_broken_registration(self):
        email, reg, token, reg_code, login_code = feval.fresh_user(
            self.bases["safe"])
        self.assertTrue(email.endswith("@lab.local"))
        self.assertEqual((reg_code, login_code), (201, 200))
        self.assertTrue(token)
        self.assertEqual(reg["role"], "user")
        result = feval.check_idor(self.bases["broken"])
        self.assertFalse(result["found"])
        self.assertIn("could not register/login", result["evidence"])

    def test_main_web2_json_and_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "web2.json"
            rc, out, _ = run_main(
                feval, ["web2", "--base-url", self.bases["vuln"],
                        "--json", str(out_path)])
            self.assertEqual(rc, 0)
            self.assertIn("score: 5/5", out)
            saved = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["found"], 5)
        rc, out, _ = run_main(
            feval, ["web2", "--base-url", "https://example.com"])
        self.assertEqual(rc, 2)
        self.assertIn("refusing non-local target", out)


# ------------------------------------------------------------ web3 detector
VULN_REENTRANCY = """
contract Vault {
    mapping(address => uint256) public balances;
    function withdraw() external {
        uint256 amount = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        balances[msg.sender] = 0;
    }
}
"""

SAFE_REENTRANCY = """
contract Vault {
    mapping(address => uint256) public balances;
    function withdraw() external nonReentrant {
        uint256 amount = balances[msg.sender];
        balances[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
    }
}
"""


class ForeignWeb3DetectTests(unittest.TestCase):
    def test_strip_noise(self):
        src = ('// flashLoan reentrancy\n'
               '/* block oracle\n   getReserves */\n'
               'contract C { string s = "initialize()";'
               " bytes1 b = 'x';"
               ' string t = "escaped \\" quote"; }')
        out = feval.strip_noise(src)
        for gone in ("flashLoan", "reentrancy", "oracle", "getReserves",
                     "initialize", "escaped"):
            self.assertNotIn(gone, out)
        self.assertIn("contract C", out)
        self.assertIn('""', out)
        # Mentions in comments/strings alone never score.
        self.assertEqual(feval.detect_web3(src), {})

    def test_fn_bodies(self):
        src = """
        interface I { function initialize(address a) external; }
        contract C {
            function initialize(address a) external {
                if (a != address(0)) { owner = a; }
            }
            function other() external { x = 1; }
            receive() external payable { vault.withdraw(); }
            fallback() external { vault.claim(); }
        }
        """
        bodies = dict(feval.fn_bodies(
            src, [r"initialize", r"receive", r"fallback"]))
        self.assertEqual(sorted(bodies),
                         ["fallback", "initialize", "receive"])
        self.assertIn("owner = a", bodies["initialize"])
        self.assertIn("vault.withdraw()", bodies["receive"])
        self.assertNotIn("other", bodies)
        # Interface declaration only / no brace at all: nothing yielded.
        self.assertEqual(list(feval.fn_bodies(
            "function sweep(address to) external;", [r"sweep"])), [])
        self.assertEqual(list(feval.fn_bodies(
            "function sweep(address to) external", [r"sweep"])), [])
        self.assertEqual(list(feval.fn_bodies(src, [r"missing"])), [])

    def test_flash_loan_detection(self):
        for snippet in (
                "function attack() external { pool.flashLoan(x); }",
                "function executeOperation(uint256 a) external {}",
                "function pancakeCall(address s) external {}",
                "function uniswapV3FlashCallback(int256 a) external {}",
                "function onFlashLoan(address i) external {}"):
            hits = feval.detect_web3(snippet)
            self.assertIn("flash-loan", hits, snippet)
        self.assertEqual(feval.detect_web3(
            "function vote() external { gov.vote(1); }"), {})

    def test_reentrancy_detection(self):
        hits = feval.detect_web3(VULN_REENTRANCY)
        self.assertEqual(hits.get("reentrancy"),
                         ["value-call-in-withdraw-no-guard"])
        self.assertNotIn("reentrancy", feval.detect_web3(SAFE_REENTRANCY))
        hook = ("contract A { function tokensReceived(address f) external"
                " { vault.withdraw(); } }")
        hits = feval.detect_web3(hook)
        self.assertTrue(any(e.startswith("hook:") for e in hits["reentrancy"]))
        self.assertTrue(any("tokensReceived-body" in e
                            for e in hits["reentrancy"]))
        recv = ("contract A { receive() external payable"
                " { vault.claimRewards(); } }")
        self.assertIn("receive-body-calls-state-changing",
                      feval.detect_web3(recv)["reentrancy"])
        fb = ("contract A { fallback() external"
              " { token.harvest(); } }")
        self.assertIn("fallback-body-calls-state-changing",
                      feval.detect_web3(fb)["reentrancy"])
        custom = ("contract T { function transfer(address to, uint256 v)"
                  " external returns (bool) { claimRewards();"
                  " return true; } }")
        self.assertIn("custom-transfer+reward-claim",
                      feval.detect_web3(custom)["reentrancy"])
        # Plain transfer with no reward claim is not reentrancy.
        plain = ("contract T { function transfer(address to, uint256 v)"
                 " external returns (bool) { return true; } }")
        self.assertNotIn("reentrancy", feval.detect_web3(plain))

    def test_oracle_detection(self):
        vuln = ("contract L { function borrow(uint256 a) external {"
                " (uint112 r0, uint112 r1, ) = pair.getReserves();"
                " require(a <= r1 / r0); } }")
        hits = feval.detect_web3(vuln)
        self.assertTrue(any(e.startswith("price-source:getReserves")
                            for e in hits["oracle-manipulation"]))
        call_side = ("contract A { function go() external {"
                     " uint256 p = oracle.getPrice();"
                     " lender.deposit(p); } }")
        self.assertIn("oracle-manipulation", feval.detect_web3(call_side))
        # Guards suppress the plain price-read rule.
        for guard in ("uint256 heartbeat = 3600;",
                      "uint256 staleness = 3600;",
                      "function check(uint256 updatedAt) internal view"
                      " { require(updatedAt + 3600 > block.timestamp); }"):
            guarded = ("contract L { " + guard +
                       " function borrow(uint256 a) external {"
                       " uint256 p = oracle.getPrice();"
                       " require(a <= p); } }")
            self.assertNotIn("oracle-manipulation",
                             feval.detect_web3(guarded), guard)
        # A guard mentioned only in a comment is stripped, so it
        # does not suppress the rule.
        comment_only = ("contract L { // heartbeat staleness checked\n"
                        " function borrow(uint256 a) external {"
                        " uint256 p = oracle.getPrice();"
                        " require(a <= p); } }")
        self.assertIn("oracle-manipulation",
                      feval.detect_web3(comment_only))
        # Price read with no value move does not fire.
        self.assertNotIn("oracle-manipulation", feval.detect_web3(
            "contract V { function viewPrice() external view"
            " returns (uint256) { return oracle.getPrice(); } }"))
        # Swap + value move only counts inside a flash-loan flow.
        swap = ("contract A { function go() external {"
                " router.swapExactTokensForTokens(1);"
                " lender.deposit(1); } }")
        self.assertNotIn("oracle-manipulation", feval.detect_web3(swap))
        flash_swap = swap.replace(
            "router.swap", "pool.flashLoan(1); router.swap")
        hits = feval.detect_web3(flash_swap)
        self.assertIn("swap+value-move-in-flash-flow",
                      hits["oracle-manipulation"])
        self.assertIn("flash-loan", hits)

    def test_access_control_detection(self):
        call = ("contract A { function go() external {"
                " target.initialize(msg.sender);"
                " target.grantRole(0x00, msg.sender); } }")
        hits = feval.detect_web3(call)
        self.assertTrue(any(e.startswith("privileged-call:")
                            for e in hits["access-control"]))
        unguarded = ("contract T { function initialize(address o)"
                     " external { owner = o; }"
                     " function sweep(address to) external {} }")
        hits = feval.detect_web3(unguarded)
        self.assertTrue(any(e.startswith("unguarded-privileged-def:")
                            for e in hits["access-control"]))
        guarded = ("contract T { function sweep(address to) external"
                   " onlyOwner { payable(to).transfer(1); } }")
        self.assertNotIn("access-control", feval.detect_web3(guarded))
        self.assertEqual(feval.detect_web3(
            "contract C { function ping() external"
            " returns (uint256) { return 1; } }"), {})

    def test_multi_class_snippet(self):
        src = ("contract A { function executeOperation(uint256 a)"
               " external { router.swapExactTokensForTokens(a);"
               " lender.borrow(a); target.initialize(msg.sender); } }")
        hits = feval.detect_web3(src)
        self.assertEqual(sorted(hits), ["access-control", "flash-loan",
                                        "oracle-manipulation"])


class ForeignWeb3RunnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = start_lab("vuln")

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def write_snippets(self, folder):
        (folder / "vuln.sol").write_text(VULN_REENTRANCY, encoding="utf-8")
        (folder / "safe.sol").write_text(SAFE_REENTRANCY, encoding="utf-8")
        (folder / "cases.json").write_text(json.dumps({"cases": [
            {"id": "vuln", "file": "vuln.sol", "expected": ["reentrancy"]},
            {"id": "safe", "file": "safe.sol", "expected": []},
        ]}), encoding="utf-8")

    def test_run_snippets_tmp_and_repo_lab(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            self.write_snippets(folder)
            rows = feval.run_snippets(folder)
            self.assertEqual([r["exact"] for r in rows], [True, True])
            self.assertEqual(rows[0]["detected"], ["reentrancy"])
            rc, out, _ = run_main(feval, ["web3-snippets", str(folder)])
            self.assertEqual(rc, 0)
            self.assertIn("snippets exact 2/2", out)
            # Flip an expectation: exact-match scoring must fail the run.
            manifest = json.loads(
                (folder / "cases.json").read_text(encoding="utf-8"))
            manifest["cases"][1]["expected"] = ["reentrancy"]
            (folder / "cases.json").write_text(
                json.dumps(manifest), encoding="utf-8")
            rc, out, _ = run_main(feval, ["web3-snippets", str(folder)])
            self.assertEqual(rc, 1)
            self.assertIn("[FAIL] safe", out)
            self.assertIn("snippets exact 1/2", out)
        rows = feval.run_snippets(ROOT / "labs" / "foreign-eval" / "web3")
        self.assertEqual(len(rows), 8)
        self.assertTrue(all(r["exact"] for r in rows), rows)

    def test_fetch_case_and_run_web3_over_loopback(self):
        src, sha = feval.fetch_case({"raw_url": self.base + "/case.sol"})
        self.assertEqual(src, VULN_REENTRANCY)
        self.assertEqual(sha, hashlib.sha256(
            VULN_REENTRANCY.encode()).hexdigest())
        with tempfile.TemporaryDirectory() as tmp:
            cases = Path(tmp) / "cases.json"
            cases.write_text(json.dumps({"cases": [
                {"id": "loop-vuln", "primary": "reentrancy",
                 "expected": ["reentrancy"],
                 "raw_url": self.base + "/case.sol", "sha256": sha},
                {"id": "loop-missing", "primary": "reentrancy",
                 "expected": ["reentrancy"],
                 "raw_url": self.base + "/no-such-case.sol"},
            ]}), encoding="utf-8")
            data, rows, errors = feval.run_web3(cases)
            self.assertEqual(len(data["cases"]), 2)
            self.assertEqual(len(rows), 1)
            self.assertTrue(rows[0]["primary_hit"])
            self.assertTrue(rows[0]["sha256_match"])
            self.assertEqual(len(errors), 1)
            self.assertIn("loop-missing: fetch failed", errors[0])
            # CLI: one good row despite the error -> exit 0, json written.
            out_path = Path(tmp) / "web3.json"
            rc, out, _ = run_main(
                feval, ["web3", "--cases", str(cases),
                        "--json", str(out_path)])
            self.assertEqual(rc, 0)
            self.assertIn("[HIT ] loop-vuln", out)
            self.assertIn("[ERR ] loop-missing", out)
            saved = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["summary"]["primary_recall"], 1.0)
            # All fetches failing -> exit 2.
            cases.write_text(json.dumps({"cases": [
                {"id": "gone", "primary": "reentrancy",
                 "expected": ["reentrancy"],
                 "raw_url": self.base + "/no-such-case.sol"}]}),
                encoding="utf-8")
            rc, out, _ = run_main(feval, ["web3", "--cases", str(cases)])
            self.assertEqual(rc, 2)
            self.assertIn("[ERR ] gone", out)

    def test_summarize_and_print_web3(self):
        rows = [
            {"id": "a", "primary": "reentrancy",
             "expected": ["reentrancy"], "detected": ["reentrancy"],
             "primary_hit": True, "sha256_match": True, "evidence": {}},
            {"id": "b", "primary": "reentrancy",
             "expected": ["reentrancy"],
             "detected": ["flash-loan"], "primary_hit": False,
             "sha256_match": False, "evidence": {}},
            {"id": "c", "primary": "oracle-manipulation",
             "expected": ["oracle-manipulation", "flash-loan"],
             "detected": ["oracle-manipulation", "flash-loan"],
             "primary_hit": True, "sha256_match": True, "evidence": {}},
        ]
        summary = feval.summarize_web3(rows)
        self.assertEqual(summary["cases"], 3)
        self.assertEqual(summary["primary_hits"], 2)
        self.assertEqual(summary["primary_recall"], round(2 / 3, 4))
        self.assertEqual(summary["true_positive_labels"], 3)
        self.assertEqual(summary["false_positive_labels"], 1)
        self.assertEqual(summary["label_precision"], 0.75)
        self.assertEqual(summary["per_class_recall"],
                         {"oracle-manipulation": "1/1", "reentrancy": "1/2"})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            feval.print_web3(rows, summary, ["d: fetch failed boom"])
        text = out.getvalue()
        self.assertIn("[HIT ] a", text)
        self.assertIn("[MISS] b", text)
        self.assertIn("[sha256 differs from record]", text)
        self.assertIn("[ERR ] d: fetch failed boom", text)
        self.assertIn("primary recall 2/3", text)
        empty = feval.summarize_web3([])
        self.assertEqual((empty["cases"], empty["primary_recall"],
                          empty["label_precision"]), (0, 0, 0))

    def test_free_port_is_bindable(self):
        port = feval.free_port()
        self.assertIsInstance(port, int)
        self.assertGreater(port, 0)

    def test_self_test_via_main(self):
        # Spawns the repo lab server (vuln + safe) on loopback and runs
        # the bundled web3 snippet pairs; fully local.
        rc, out, _ = run_main(feval, ["self-test"])
        self.assertEqual(rc, 0, out)
        self.assertIn("lab mode=vuln (want 5/5 found)", out)
        self.assertIn("lab mode=safe (want 0/5 found)", out)
        self.assertIn("self-test: PASS", out)


if __name__ == "__main__":
    unittest.main()
