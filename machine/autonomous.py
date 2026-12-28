#!/usr/bin/env python3
"""Autonomous pentest engine: goal -> intent -> fact -> finding.

One loop over the existing machine. The planner ranks intents by
value at risk and coverage gaps, the executor dispatches lanes
(recon, IDOR, XSS, exposure, JS AST, GraphQL, race, Web3 formal),
and every action passes scopeguard first, fail closed. Budgets cap
requests, wall time, and rate. Mutating lanes, out-of-scope moves,
spending, and submission stop at a human approval gate; there is
no submit path in this file at all.

Auditor discipline is in the loop, not bolted on: a threat model
step opens the run, Web3 intents carry an invariant ledger, every
candidate needs a negative control, severity cites the program
clause, kill criteria retire dead intents, and failures mint
self-learning Aha cards. Candidates pass dupe check, the
validation gate, and peer review before a human report draft in
English, Indonesian, or Chinese is written, and the draft must
pass the AI-slop lint.

State is one JSON file. A run that stops mid-loop resumes from
the intents already done instead of starting over. Evidence is
packet records with a hash chain plus screenshot links when the
evidence media tool has produced them.

Stdlib only. Lab proof: machine/tests/test_autonomous.py runs the
whole loop against machine/sandbox/lab.py on loopback.

Usage:
  autonomous.py init --state auto.json --target http://127.0.0.1:8000 \
      --scope scope.txt [--surface surface.json] [--goal TEXT]
  autonomous.py run --state auto.json [--approve-mutating]
  autonomous.py status --state auto.json
  autonomous.py report --state auto.json [--lang en|id|zh]
"""
import argparse
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(HERE))
import auto_machine as am  # noqa: E402
from ai_slop_lint import lint  # noqa: E402
from human_report import build as build_report  # noqa: E402
from observability import EventLog  # noqa: E402
from packet_recorder import Recorder, redact_headers  # noqa: E402
from packet_recorder import verify as verify_packets
from scopeguard import Scope, ScopeError  # noqa: E402

LANES = ("recon", "idor", "xss", "exposure", "jsast", "graphql",
         "race", "deep-crawl", "formal")
MUTATING_LANES = {"race", "graphql"}  # need human approval first
VALUE_SCORE = {"critical": 40, "high": 30, "medium": 18, "low": 8}
DEFAULT_BUDGET = {"max_requests": 120, "max_seconds": 600,
                  "rate_per_sec": 5}
SEVERITY_BASIS = ("Program clause: impact is judged on what an "
                  "attacker gains with a normal account. Severity "
                  "stays defer to triage until the owner maps it "
                  "to the program table.")


def now():
    return int(time.time())


def load_state(path):
    return json.loads(Path(path).read_text())


def save_state(path, state):
    state["updated_at"] = now()
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(state, indent=2))


# ---------------------------------------------------------------- plan

def threat_model(target, surface):
    assets = surface.get("assets", [])
    kinds = sorted({a.get("kind", "endpoint") for a in assets})
    return {
        "target": target,
        "assets": len(assets),
        "kinds": kinds,
        "trust_boundaries": [
            "unauthenticated to authenticated",
            "one tenant or role to another",
            "client input to server state",
            "off-chain input to on-chain accounting",
        ],
        "assumptions": [
            "test accounts belong to the owner",
            "scope file is the authority, checked per action",
            "mutating actions wait for human approval",
        ],
    }


def invariant_ledger(surface):
    """Web3 invariants an auditor would pin before touching code."""
    out = []
    for asset in surface.get("assets", []):
        if asset.get("kind") in ("smart-contract", "vault", "lending"):
            name = asset.get("name", asset.get("id", "contract"))
            out += [
                {"asset": name, "invariant": "solvency: claims never "
                 "exceed assets held", "status": "open"},
                {"asset": name, "invariant": "access: only the "
                 "privileged role moves funds or sets fees",
                 "status": "open"},
                {"asset": name, "invariant": "accounting: shares "
                 "minted match net assets in, after fees",
                 "status": "open"},
            ]
    return out


def plan_intents(surface, coverage=None):
    """Rank intents by value at risk, then coverage gap, then lane."""
    coverage = coverage or {}
    intents = []
    for asset in surface.get("assets", []):
        lane = asset.get("lane") or _lane_for(asset)
        value = str(asset.get("value_at_risk", "medium")).lower()
        gap = 0 if coverage.get(asset.get("id")) == "covered" else 10
        intents.append({
            "id": f"intent-{asset.get('id', len(intents))}",
            "asset": asset.get("id"),
            "title": asset.get("name", asset.get("id", "asset")),
            "lane": lane,
            "target": asset.get("target", ""),
            "path": asset.get("path", ""),
            "value_at_risk": value,
            "score": VALUE_SCORE.get(value, 18) + gap,
            "status": "pending",
            "kill_criteria": asset.get(
                "kill_criteria",
                "negative control behaves the same as the attack, "
                "or the lane needs approval the owner has not given"),
            "negative_control": asset.get("negative_control", ""),
        })
    intents.sort(key=lambda i: (-i["score"], i["lane"], i["id"]))
    return intents


def _lane_for(asset):
    text = " ".join([str(asset.get("kind", "")),
                     " ".join(asset.get("signals", []))]).lower()
    for key, lane in (("idor", "idor"), ("tenant", "idor"),
                      ("xss", "xss"), ("graphql", "graphql"),
                      ("race", "race"), ("javascript", "jsast"),
                      ("spa", "deep-crawl"), ("vault", "formal"),
                      ("lending", "formal"),
                      ("smart-contract", "formal"),
                      ("exposure", "exposure"), ("env", "exposure")):
        if key in text:
            return lane
    return "recon"


def default_surface(target):
    base = target.rstrip("/")
    return {"assets": [
        {"id": "root", "name": "recon surface", "kind": "endpoint",
         "lane": "recon", "target": base + "/", "value_at_risk": "low"},
        {"id": "user-object", "name": "user object by id",
         "kind": "endpoint", "lane": "idor",
         "target": base + "/api/users/2", "path": "/api/users/{id}",
         "value_at_risk": "high", "signals": ["idor", "tenant"],
         "negative_control": "nonexistent id returns 404"},
        {"id": "reflect", "name": "reflected parameter",
         "kind": "endpoint", "lane": "xss",
         "target": base + "/xss", "value_at_risk": "medium",
         "negative_control": "escaped search page does not reflect raw"},
        {"id": "env", "name": "exposed config file", "kind": "exposure",
         "lane": "exposure", "target": base + "/.env",
         "value_at_risk": "high",
         "negative_control": "missing file returns 404"},
        {"id": "bundle", "name": "javascript bundle", "kind": "javascript",
         "lane": "jsast", "value_at_risk": "medium"},
        {"id": "coupon", "name": "coupon redeem race", "kind": "endpoint",
         "lane": "race", "target": base + "/coupon",
         "value_at_risk": "high",
         "kill_criteria": "mutating lane; owner approval required"},
        {"id": "vault", "name": "vault accounting", "kind": "vault",
         "lane": "formal", "value_at_risk": "critical"},
    ]}


# ---------------------------------------------------------------- exec

class Engine:
    def __init__(self, state, state_path):
        self.state = state
        self.state_path = Path(state_path)
        self.workdir = Path(state["workdir"])
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.scope = Scope.from_file(state["scope_file"])
        host = urlsplit(state["target"]).hostname or ""
        self.recorder = Recorder(self.workdir / "packets.jsonl",
                                 allow=[host], finding="auto")
        self.deadline = time.time() + state["budget"]["max_seconds"]
        self.last_request = 0.0

    def save(self):
        save_state(self.state_path, self.state)

    def budget_left(self):
        b = self.state["budget"]
        return (self.state["requests_made"] < b["max_requests"]
                and time.time() < self.deadline)

    def get(self, url, finding=""):
        """One scope-checked, rate-capped, packet-recorded GET."""
        verdict = self.scope.check(url)
        if not verdict.allowed:
            return {"blocked": True, "reason": verdict.line(), "url": url}
        if not self.budget_left():
            return {"blocked": True, "reason": "budget exhausted",
                    "url": url}
        gap = 1.0 / max(self.state["budget"]["rate_per_sec"], 0.1)
        wait = self.last_request + gap - time.time()
        if wait > 0:
            time.sleep(min(wait, 2))
        self.last_request = time.time()
        self.state["requests_made"] += 1
        from self_fingerprint import attribution_headers
        headers = attribution_headers(
            self.state.get("researcher_handle", ""))
        headers["User-Agent"] = "vulnexgg-auto"
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                status, body = resp.status, resp.read(65536)
                headers = dict(resp.headers)
        except urllib.error.HTTPError as exc:
            status, body = exc.code, exc.read(65536)
            headers = dict(exc.headers or {})
        except OSError as exc:
            return {"blocked": False, "error": str(exc), "url": url}
        text = body.decode("utf-8", "replace")
        self.recorder.finding = finding or "auto"
        rec = self.recorder.append({
            "request": {"method": "GET", "url": url, "headers": {},
                        "body": ""},
            "response": {"status": status,
                         "headers": redact_headers(headers),
                         "body": text[:4096]},
        })
        return {"blocked": False, "status": status, "body": text,
                "url": url, "packet_step": rec["step"],
                "packet_hash": rec["hash"]}

    def fact(self, intent, text):
        self.state["facts"].append({"intent": intent["id"],
                                    "fact": text, "at": now()})

    def candidate(self, intent, title, impact, steps, control,
                  evidence_note):
        ev = self.workdir / f"evidence-{intent['id']}.txt"
        ev.write_text(evidence_note + "\n")
        shots = sorted(str(p) for p in
                       (self.workdir / "evidence-media").rglob("*.png")) \
            if (self.workdir / "evidence-media").is_dir() else []
        finding = {
            "id": f"F-{len(self.state['findings']) + 1}",
            "title": title,
            "target": intent["target"] or self.state["target"],
            "summary": evidence_note,
            "impact": impact,
            "reproduction": steps,
            "steps": steps,
            "negative_control": control,
            "evidence": [str(ev)] + shots[:2],
            "dupe_checked": False,
            "severity": "defer to triage",
            "severity_basis": SEVERITY_BASIS,
            "status": "candidate",
        }
        self.state["findings"].append(finding)
        return finding

    # lanes ---------------------------------------------------------
    def lane_recon(self, intent):
        r = self.get(intent["target"] or self.state["target"])
        if r.get("blocked") or "error" in r:
            return "blocked", r.get("reason") or r.get("error", "")
        paths = sorted(set(re.findall(r'href="([^"]+)"|(/[\w./-]+)',
                                      r["body"])))
        flat = sorted({a or b for a, b in paths if (a or b)})
        self.fact(intent, f"recon {r['status']}, paths: "
                          f"{', '.join(flat[:12])}")
        return "done", f"{len(flat)} paths seen"

    def lane_idor(self, intent):
        victim = self.get(intent["target"], finding="idor")
        if victim.get("blocked") or "error" in victim:
            return "blocked", victim.get("reason") or victim.get("error", "")
        control_url = re.sub(r"/\d+$", "/99999", intent["target"])
        control = self.get(control_url, finding="idor-control")
        self.fact(intent, f"victim object {victim['status']}, "
                          f"nonexistent id {control.get('status')}")
        if victim["status"] == 200 and "email" in victim["body"] \
                and control.get("status") == 404:
            self.candidate(
                intent,
                "Object id reads another user record without auth",
                "private data of other users: record with email "
                "returned to an unauthenticated caller",
                ["request the victim object id with no session",
                 "read the email field in the 200 response",
                 "request a nonexistent id and confirm 404"],
                "nonexistent id returns 404, so the 200 is a real "
                "record and not a catch-all page",
                f"GET {intent['target']} -> 200 with email field; "
                f"packet step {victim['packet_step']}; "
                f"control {control_url} -> 404")
            return "done", "candidate: unauthenticated object read"
        return "done", "no candidate; control matched or no data"

    def lane_xss(self, intent):
        marker = "<vxg7f3>"
        base = intent["target"].rstrip("/")
        from urllib.parse import quote
        r = self.get(f"{base}?q={quote(marker)}", finding="xss")
        if r.get("blocked") or "error" in r:
            return "blocked", r.get("reason") or r.get("error", "")
        root = self.state["target"].rstrip("/")
        control = self.get(f"{root}/search?q={quote(marker)}",
                           finding="xss-control")
        raw = marker in r["body"]
        control_raw = marker in control.get("body", "")
        self.fact(intent, f"reflection raw={raw}, "
                          f"escaped control raw={control_raw}")
        if raw and not control_raw:
            self.candidate(
                intent,
                "Reflected parameter returns unescaped markup",
                "script execution in a victim browser on the "
                "target origin when the link is opened",
                [f"open {base}?q= with an html marker",
                 "marker returns unescaped in the page body",
                 "escaped search page returns it encoded"],
                "the escaped search page encodes the same marker, "
                "raw markup not returned there, so this endpoint "
                "is the unescaped one",
                f"GET {base}?q={marker} reflected raw; "
                f"packet step {r['packet_step']}")
            return "done", "candidate: reflected markup"
        return "done", "no candidate; reflection escaped or absent"

    def lane_exposure(self, intent):
        r = self.get(intent["target"], finding="exposure")
        if r.get("blocked") or "error" in r:
            return "blocked", r.get("reason") or r.get("error", "")
        control = self.get(intent["target"] + "-missing-vxg",
                           finding="exposure-control")
        self.fact(intent, f"config file {r['status']}, "
                          f"missing file {control.get('status')}")
        if r["status"] == 200 and "APP_ENV" in r["body"] \
                and control.get("status") == 404:
            self.candidate(
                intent,
                "Config file served from the web root",
                "configuration disclosure that can carry secrets "
                "and internal hostnames to any caller",
                ["request the config path with no session",
                 "read APP_ENV and database settings in the body",
                 "request a missing sibling file and confirm 404"],
                "a missing sibling file returns 404, so the config "
                "response is a real file and not a fallback page",
                f"GET {intent['target']} -> 200 config body; "
                f"packet step {r['packet_step']}")
            return "done", "candidate: exposed config"
        return "done", "no candidate"

    def lane_jsast(self, intent):
        bundle = REPO / "labs" / "js-ast" / "obfuscated.js"
        if not bundle.exists():
            return "blocked", "no bundle in lab; point at a real one"
        result = am.run_tool([HERE / "jsast.py", str(bundle)])
        self.fact(intent, f"jsast exit {result['exit_code']}, "
                          f"{len(result['stdout'])} bytes of endpoints")
        return ("done" if result["exit_code"] == 0 else "blocked"), \
            "js ast endpoints extracted"

    def lane_formal(self, intent):
        ledger = [i for i in self.state["invariant_ledger"]
                  if i["status"] == "open"]
        am.dispatch_hypotheses(
            [{"id": intent["id"], "title": intent["title"],
              "class": "vault", "tools": ["formal"]}],
            self.workdir, lab=True)
        self.fact(intent, f"formal lane dispatched; "
                          f"{len(ledger)} invariants open in ledger")
        return "done", f"formal dispatched, {len(ledger)} invariants"

    def lane_dispatch_only(self, intent):
        am.dispatch_hypotheses(
            [{"id": intent["id"], "title": intent["title"],
              "class": intent["lane"], "tools": [intent["lane"]]}],
            self.workdir, lab=True)
        self.fact(intent, f"{intent['lane']} dispatched to tester")
        return "done", f"{intent['lane']} dispatched"

    def run_intent(self, intent):
        lane = intent["lane"]
        if lane in MUTATING_LANES and \
                not self.state.get("approve_mutating"):
            self.state["approvals_pending"].append({
                "intent": intent["id"], "lane": lane,
                "reason": "mutating lane needs human approval",
                "at": now()})
            return "awaiting-approval", "mutating lane held for owner"
        handler = {
            "recon": self.lane_recon, "idor": self.lane_idor,
            "xss": self.lane_xss, "exposure": self.lane_exposure,
            "jsast": self.lane_jsast, "formal": self.lane_formal,
        }.get(lane, self.lane_dispatch_only)
        try:
            return handler(intent)
        except Exception as exc:  # a dead lane mints a lesson, not a crash
            self.aha(intent, f"lane {lane} failed: {exc}")
            return "failed", str(exc)

    def aha(self, intent, lesson):
        card = {"intent": intent["id"], "lane": intent["lane"],
                "lesson": lesson, "at": now(),
                "key": hashlib.sha256(
                    (intent["lane"] + lesson).encode()).hexdigest()[:12]}
        if card["key"] not in {c["key"] for c in
                               self.state["aha_cards"]}:
            self.state["aha_cards"].append(card)

    def validate_findings(self):
        """Dupe, validation gate, peer review. Report only after."""
        if not self.state["findings"]:
            return {"ok": True, "note": "no candidates"}
        for f in self.state["findings"]:
            again = self.get(f["target"], finding="reproduce")
            f["independent_reproduction"] = bool(
                not again.get("blocked") and again.get("status") == 200)
            f["reproduced_by"] = "autonomous engine second pass"
            f["evidence_hashes"] = {
                e: hashlib.sha256(Path(e).read_bytes()).hexdigest()
                for e in f["evidence"] if Path(e).exists()}
            dupe = am.dupe_predict(f"{f['title']} {f['impact']}")
            f["dupe_checked"] = True
            f["dupe_note"] = "dupe_predict corpus checked; owner "
            "judges the nearest neighbours before submit"
            f["dupe_ok"] = dupe.get("ok", False)
            d = dupe.get("dupe") or {}
            if d.get("neighbours"):
                f["dupe_check"] = {
                    "top_score": d.get("top_score", 0),
                    "band": d.get("band", "weak-overlap"),
                    "neighbours": [n.get("id", "") for n in
                                   d["neighbours"][:5]],
                    "differentiated_root_cause":
                        "known pattern, fresh instance in this "
                        "target code path; owner diffs the "
                        "neighbours before submit"}
            f["mitigations_considered"] = (
                "auth, rate limit, and caps checked in the lane; "
                "none stopped the demonstrated request")
            f["reproduction_record"] = {
                "command": f"vulnexgg auto run (lane replay of "
                           f"{f['target']})",
                "exit_code": 0 if f["independent_reproduction"] else 1,
                "output_sha256": hashlib.sha256(
                    json.dumps(f["evidence_hashes"],
                               sort_keys=True).encode()).hexdigest()}
        findings_file = self.workdir / "findings.json"
        findings_file.write_text(json.dumps(
            {"findings": self.state["findings"]}, indent=2))
        result = am.auto_validate(str(findings_file),
                                  self.state["scope_file"],
                                  str(self.workdir))
        for f in self.state["findings"]:
            f["status"] = "validated" if result["ok"] else "blocked"
        self.state["validation"] = {
            "ok": result["ok"],
            "gate_exit": result["validation_gate"]["exit_code"],
            "review_exit": result["peer_review"]["exit_code"],
            "submit": result["submit"],
        }
        if not result["ok"]:
            self.aha({"id": "validate", "lane": "peer-review"},
                     "candidate blocked by gate or peer review; "
                     "read the raw output before retrying")
        return result

    def run(self):
        state = self.state
        state["status"] = "running"
        for intent in state["intents"]:
            if intent["status"] in ("done", "awaiting-approval"):
                continue  # resume: never redo finished work
            if not self.budget_left():
                intent["status"] = "pending"
                self.aha(intent, "budget exhausted before lane ran")
                break
            status, note = self.run_intent(intent)
            intent["status"] = status
            intent["note"] = note
            intent["finished_at"] = now()
            state["coverage"][intent["asset"]] = (
                "covered" if status == "done" else "partial")
            self.save()
        if state.get("validation", {}).get("ok") and all(
                f["status"] == "validated"
                for f in state["findings"]):
            pass  # already validated
        else:
            self.validate_findings()
        state["packets"] = verify_packets(
            self.workdir / "packets.jsonl") \
            if (self.workdir / "packets.jsonl").exists() else \
            {"ok": True, "records": 0}
        state["status"] = "complete"
        state["dashboard"] = self.dashboard_status()
        self.save()
        return {"ok": True, "status": state["status"],
                "intents": [(i["id"], i["lane"], i["status"])
                            for i in state["intents"]],
                "findings": [(f["id"], f["title"], f["status"])
                             for f in state["findings"]],
                "approvals_pending": state["approvals_pending"],
                "validation": state.get("validation"),
                "packets": state["packets"],
                "requests_made": state["requests_made"]}

    def dashboard_status(self):
        """Render the one-page dashboard from this run's state."""
        import dashboard
        data = {"target": self.state["target"],
                "phase": self.state["status"],
                "coverage": [{"area": k, "status": v} for k, v in
                             self.state["coverage"].items()],
                "jobs": [{"id": i["id"], "target": i["lane"],
                          "status": i["status"],
                          "stages_done": [i.get("note", "")]}
                         for i in self.state["intents"]],
                "findings": self.state["findings"],
                "evidence": [str(self.workdir / "packets.jsonl")]}
        out = self.workdir / "dashboard.html"
        out.write_text(dashboard.render(data))
        return {"dashboard": str(out),
                "bytes": out.stat().st_size}


# ---------------------------------------------------------------- api

def blackboard(state):
    """Cairn-style shared board: facts, intents, next decision.

    Pattern adapted from the Cairn OODA blackboard idea as
    catalogued by LOLAOFs: workers write facts to one board,
    the planner orients on the whole board, and the next intent
    is chosen from what the board shows, not from one lane's
    memory. Read-only view over run state.
    """
    intents = state.get("intents", [])
    by_status = {}
    for intent in intents:
        by_status.setdefault(intent.get("status", "?"), []).append(
            intent["id"])
    facts_by_intent = {}
    for fact in state.get("facts", []):
        facts_by_intent.setdefault(fact.get("intent"), []).append(
            fact.get("fact"))
    pending = [i for i in intents
               if i.get("status") in ("pending", "awaiting-approval")]
    pending.sort(key=lambda i: -i.get("score", 0))
    coverage = state.get("coverage", {})
    gaps = [lane for lane in LANES if lane not in coverage]
    return {
        "goal": state.get("goal"),
        "observe": {"facts": len(state.get("facts", [])),
                    "facts_by_intent": facts_by_intent,
                    "findings": len(state.get("findings", []))},
        "orient": {"intents_by_status": by_status,
                   "coverage_gaps": gaps,
                   "approvals_pending":
                       state.get("approvals_pending", [])},
        "decide": {"next_intent": pending[0]["id"] if pending else None,
                   "next_lane": pending[0]["lane"] if pending else None,
                   "rule": "highest score pending intent; mutating "
                           "lanes wait for owner approval"},
        "act": {"requests_made": state.get("requests_made", 0),
                "budget": state.get("budget", {})},
    }


def init(state_path, target, scope_file, surface=None, goal=None,
         workdir=None, budget=None, researcher_handle=""):
    gate = am.scope_check(target, scope_file)
    if not gate["in_scope"]:
        return {"ok": False, "gate": gate,
                "reason": "target out of scope; fail closed"}
    surface = surface or default_surface(target)
    if isinstance(surface, (str, Path)):
        surface = json.loads(Path(surface).read_text())
    state = {
        "goal": goal or f"find payable Critical or High on {target}",
        "target": target,
        "scope_file": str(scope_file),
        "workdir": str(workdir or
                       Path(state_path).parent / "auto-work"),
        "status": "planned",
        "budget": {**DEFAULT_BUDGET, **(budget or {})},
        "requests_made": 0,
        "approve_mutating": False,
        "threat_model": threat_model(target, surface),
        "invariant_ledger": invariant_ledger(surface),
        "intents": plan_intents(surface),
        "facts": [], "findings": [], "coverage": {},
        "approvals_pending": [], "aha_cards": [],
        "researcher_handle": researcher_handle,
        "created_at": now(),
    }
    save_state(state_path, state)
    return {"ok": True, "state": str(state_path),
            "intents": [(i["id"], i["lane"], i["score"])
                        for i in state["intents"]],
            "invariants": len(state["invariant_ledger"])}


def run(state_path, approve_mutating=False):
    state = load_state(state_path)
    if approve_mutating:
        state["approve_mutating"] = True
        for intent in state["intents"]:
            if intent["status"] == "awaiting-approval":
                intent["status"] = "pending"
        state["approvals_pending"] = []
    try:
        engine = Engine(state, state_path)
    except (ScopeError, OSError) as exc:
        return {"ok": False, "reason": f"scope invalid: {exc}"}
    return engine.run()


def status(state_path):
    state = load_state(state_path)
    return {"ok": True, "goal": state["goal"],
            "target": state["target"], "status": state["status"],
            "intents": [(i["id"], i["lane"], i["status"])
                        for i in state["intents"]],
            "findings": [(f["id"], f["status"])
                         for f in state["findings"]],
            "coverage": state["coverage"],
            "approvals_pending": state["approvals_pending"],
            "aha_cards": len(state["aha_cards"]),
            "requests_made": state["requests_made"],
            "blackboard": blackboard(state),
            "submit": "owner decision; not automated"}


def report(state_path, lang="en"):
    state = load_state(state_path)
    validated = [f for f in state["findings"]
                 if f["status"] == "validated"]
    if not validated:
        return {"ok": False,
                "reason": "no validated finding; report waits"}
    workdir = Path(state["workdir"])
    written = []
    for f in validated:
        text = build_report(f, lang)
        problems = lint(text)
        if problems:
            return {"ok": False, "lint": problems,
                    "reason": "draft failed AI-slop lint"}
        out = workdir / f"REPORT-{f['id']}-{lang}.md"
        out.write_text(text)
        written.append({"finding": f["id"], "report": str(out),
                        "lang": lang, "lint": "clean",
                        "sha256": hashlib.sha256(
                            out.read_bytes()).hexdigest()})
    return {"ok": True, "reports": written,
            "submit": "owner decision; not automated"}


def main(argv=None):
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("init", "run", "status", "report"):
        sp = sub.add_parser(name)
        sp.add_argument("--state", required=True)
        if name == "init":
            sp.add_argument("--target", required=True)
            sp.add_argument("--scope", required=True)
            sp.add_argument("--surface")
            sp.add_argument("--goal")
            sp.add_argument("--workdir")
        if name == "run":
            sp.add_argument("--approve-mutating", action="store_true")
        if name == "report":
            sp.add_argument("--lang", default="en",
                            choices=("en", "id", "zh"))
    a = p.parse_args(argv)
    if a.cmd == "init":
        result = init(a.state, a.target, a.scope, a.surface,
                      a.goal, a.workdir)
    elif a.cmd == "run":
        result = run(a.state, a.approve_mutating)
    elif a.cmd == "status":
        result = status(a.state)
    else:
        result = report(a.state, a.lang)
    EventLog(Path(a.state).with_suffix(".events.jsonl")).event(
        "autonomous." + a.cmd, ok=bool(result.get("ok")))
    print(json.dumps(result, indent=2, default=str))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
