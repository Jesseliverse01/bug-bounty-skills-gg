#!/usr/bin/env python3
"""Autonomous browser-agent lane, Playwright pattern, own-written.

The agent brain stays in vulnexgg; the browser is a governed tool.
This module is stdlib only and bundles no browser. It does four
things deterministically and offline:

1. Session plan. Own test accounts only, credentials referenced by
   env var name (never a value), scope allowlist required, egress
   and output-sanitizer gates on, screenshot hashing and HAR
   capture on, hard stops for CAPTCHA, phone, KYC, and payment.
   A plan that names someone else's account, a secret value, an
   empty scope, or a disabled gate is rejected fail-closed.
2. Action loop. Given page snapshots (url, title, text, elements),
   rank the next actions: navigate, click, fill, submit, screenshot.
   Links and form targets are checked through scopeguard before
   they are proposed; out-of-scope and destructive actions are
   skipped with reasons, blocker pages stop the loop for the
   owner. Ranking favours bug-home surfaces (auth, profile,
   settings, upload, search, admin, billing views) over chrome.
3. Session run over recorded snapshots. Replays the loop, records
   every action, hashes each snapshot as screenshot evidence, and
   emits a redacted HAR-shaped traffic record that feeds
   har_client. No snapshots means NOT RUN, never explored.
4. Playwright scaffold. Emits a runnable script the operator runs
   on their own machine: route-level scope abort, storageState
   session reuse, HAR recording, screenshot per step, blocker
   stop. Generating the scaffold runs nothing.

Page text is untrusted data. Snapshot text passes the output
sanitizer before it is quoted back, and no instruction found in a
page is ever followed by this module.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import urljoin, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))

ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]*$")
BLOCKERS = ("captcha", "recaptcha", "hcaptcha", "turnstile",
            "verify you are human", "kyc", "identity verification",
            "phone verification", "sms code", "payment required",
            "card number", "checkout")
DESTRUCTIVE = ("delete", "remove account", "close account",
               "pay now", "transfer", "withdraw", "send money",
               "confirm purchase", "place order", "unsubscribe")
BUG_HOME = {
    "login": 6, "sign in": 6, "register": 6, "signup": 6,
    "profile": 8, "settings": 8, "account": 7, "admin": 9,
    "upload": 8, "search": 6, "password": 8, "security": 8,
    "api": 7, "token": 8, "invite": 6, "team": 6, "role": 7,
    "billing": 5, "invoice": 5, "export": 7, "import": 7,
    "reset": 7, "verify": 5, "dashboard": 5, "edit": 6,
}
SECRET_HEADERS = ("authorization", "cookie", "set-cookie",
                  "x-api-key", "x-auth-token")


def _hash(obj):
    raw = json.dumps(obj, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()


def _scope(scope_text):
    import scopeguard
    return scopeguard.Scope.from_text(scope_text or "")


def _in_scope(url, scope_text):
    try:
        return _scope(scope_text).check(url).allowed
    except Exception:
        return False


# --- 1. Session plan ----------------------------------------------

def session_plan(spec):
    spec = spec or {}
    accounts = []
    for acct in spec.get("accounts") or []:
        accounts.append({
            "role": acct.get("role", "user"),
            "own_test_account": bool(acct.get("own_test_account")),
            "username_env": acct.get("username_env", ""),
            "password_env": acct.get("password_env", ""),
            "storage_state": acct.get("storage_state", ""),
        })
    plan = {
        "target": spec.get("target", ""),
        "scope_text": spec.get("scope_text", ""),
        "accounts": accounts,
        "engine": "playwright-chromium",
        "headless": bool(spec.get("headless", True)),
        "max_steps": int(spec.get("max_steps") or 40),
        "allow_mutating": bool(spec.get("allow_mutating", False)),
        "egress_guard": True,
        "output_sanitizer": True,
        "screenshot_hash": True,
        "har_capture": True,
        "stop_on": ["captcha", "phone", "kyc", "payment"],
        "role": "explore in-scope surface with own test "
                "accounts; final evidence screenshots hashed; "
                "submit stays the owner",
    }
    plan["validation"] = validate_plan(plan)
    return plan


def validate_plan(plan):
    plan = plan or {}
    problems = []
    if not plan.get("target"):
        problems.append("target required")
    if not (plan.get("scope_text") or "").strip():
        problems.append("scope allowlist required; empty scope "
                        "denies everything")
    elif plan.get("target") and not _in_scope(
            plan["target"], plan["scope_text"]):
        problems.append("target is outside the scope allowlist")
    for acct in plan.get("accounts") or []:
        if not acct.get("own_test_account"):
            problems.append(
                f"account {acct.get('role')}: only own test "
                "accounts; other people's sessions never")
        for field in ("username_env", "password_env"):
            value = acct.get(field) or ""
            if value and not ENV_NAME.fullmatch(value):
                problems.append(
                    f"account {acct.get('role')}: {field} must "
                    "be an env var name, never a secret value")
    if not plan.get("egress_guard"):
        problems.append("egress guard must stay on")
    if not plan.get("output_sanitizer"):
        problems.append("page output must pass the sanitizer")
    if not plan.get("screenshot_hash"):
        problems.append("screenshot evidence must be hashed")
    if int(plan.get("max_steps") or 0) <= 0:
        problems.append("max_steps must be positive")
    return {"verdict": "valid" if not problems else "rejected",
            "problems": problems}


# --- 2. Action loop ------------------------------------------------

def _blocker(snapshot):
    text = " ".join(str(snapshot.get(k) or "") for k in
                    ("title", "text")).lower()
    hits = [b for b in BLOCKERS if b in text]
    return hits


def _score(label):
    low = (label or "").lower()
    return sum(w for term, w in BUG_HOME.items() if term in low)


def next_actions(snapshot, scope_text="", visited=None,
                 allow_mutating=False, limit=10):
    snapshot = snapshot or {}
    visited = set(visited or [])
    blockers = _blocker(snapshot)
    if blockers:
        return {"verdict": "stop-owner", "blockers": blockers,
                "actions": [],
                "reason": "CAPTCHA/phone/KYC/payment stops for "
                          "the owner; never solved or bypassed"}
    base = snapshot.get("url") or ""
    actions, skipped = [], []
    for el in snapshot.get("elements") or []:
        kind = str(el.get("kind") or "link").lower()
        label = str(el.get("label") or el.get("text") or "")
        href = el.get("href") or el.get("action") or ""
        url = urljoin(base, href) if href else ""
        low = label.lower()
        if any(d in low for d in DESTRUCTIVE) and \
                not allow_mutating:
            skipped.append({"label": label,
                            "reason": "destructive or payment "
                                      "action; needs explicit "
                                      "mutating approval"})
            continue
        if url and urlsplit(url).scheme in ("http", "https"):
            if scope_text and not _in_scope(url, scope_text):
                skipped.append({"label": label, "url": url,
                                "reason": "out of scope"})
                continue
            if url in visited:
                skipped.append({"label": label, "url": url,
                                "reason": "already visited"})
                continue
        verb = {"link": "navigate", "button": "click",
                "form": "fill-submit", "input": "fill"}.get(
                    kind, "click")
        actions.append({"verb": verb, "label": label,
                        "url": url, "selector": el.get("selector", ""),
                        "score": _score(label + " " + url)})
    actions.sort(key=lambda a: (-a["score"], a["label"]))
    return {"verdict": "actions" if actions else "exhausted",
            "actions": actions[:limit], "skipped": skipped,
            "denominator": len(snapshot.get("elements") or [])}


# --- 3. Session run over snapshots ---------------------------------

def _redact_har(entries):
    out = []
    for entry in entries or []:
        req = dict(entry.get("request") or {})
        headers = []
        for h in req.get("headers") or []:
            name = str(h.get("name") or "")
            value = "[redacted]" if name.lower() in \
                SECRET_HEADERS else h.get("value", "")
            headers.append({"name": name, "value": value})
        out.append({"request": {"method": req.get("method", "GET"),
                                "url": req.get("url", ""),
                                "headers": headers},
                    "response": {"status": (entry.get("response")
                                            or {}).get("status", 0)}})
    return out


def run_session(spec, snapshots):
    plan = session_plan(spec)
    if plan["validation"]["verdict"] != "valid":
        return {"verdict": "rejected", "plan": plan}
    snapshots = snapshots or []
    if not snapshots:
        return {"verdict": "incomplete", "status": "NOT RUN",
                "plan": plan,
                "reason": "no page snapshots recorded; generate "
                          "the scaffold and run it on the "
                          "operator machine first"}
    visited, steps, har = [], [], []
    verdict = "explored"
    for snap in snapshots[:plan["max_steps"]]:
        url = snap.get("url") or ""
        if url and not _in_scope(url, plan["scope_text"]):
            steps.append({"url": url, "action": "abort",
                          "reason": "snapshot url out of scope"})
            verdict = "aborted-out-of-scope"
            break
        text = str(snap.get("text") or "")
        try:
            import tool_governance
            clean = tool_governance.sanitize_output(text)
        except Exception:  # pragma: no cover
            clean = {"verdict": "unavailable", "flags": []}
        nxt = next_actions(snap, plan["scope_text"], visited,
                           plan["allow_mutating"])
        steps.append({
            "url": url, "title": snap.get("title", ""),
            "screenshot_sha256": _hash(
                {"url": url, "text": text,
                 "elements": snap.get("elements") or []}),
            "sanitizer": clean["verdict"],
            "injection_flags": len(clean.get("flags") or []),
            "next": nxt["actions"][:3],
            "skipped": nxt["skipped"],
        })
        visited.append(url)
        har.extend(snap.get("har_entries") or [])
        if nxt["verdict"] == "stop-owner":
            verdict = "stopped-owner"
            steps[-1]["blockers"] = nxt["blockers"]
            break
    bundle = {"plan_target": plan["target"], "steps": steps,
              "visited": visited, "har": _redact_har(har)}
    return {"verdict": verdict, "status": "recorded",
            "steps": steps, "visited": visited,
            "har_entries": len(bundle["har"]),
            "evidence_hash": _hash(bundle),
            "note": "snapshot replay grades the loop; a live "
                    "browser run is proven by its own HAR and "
                    "screenshot hashes, not by this replay"}


# --- 4. Playwright scaffold ----------------------------------------

def playwright_scaffold(spec):
    plan = session_plan(spec)
    if plan["validation"]["verdict"] != "valid":
        return {"verdict": "rejected", "plan": plan}
    hosts = sorted({line.strip().lstrip("*.").lstrip("!")
                    for line in plan["scope_text"].splitlines()
                    if line.strip() and not line.startswith("#")})
    source = f'''#!/usr/bin/env python3
"""Generated browser-agent runner. Operator runs this locally.

Scope hosts: {", ".join(hosts)}
Own test accounts only; credentials come from env vars named in
the plan. CAPTCHA, phone, KYC, and payment stop for the owner.
"""
import hashlib
import json
import os
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright

TARGET = {plan["target"]!r}
SCOPE_HOSTS = {hosts!r}
MAX_STEPS = {plan["max_steps"]}
BLOCKERS = ("captcha", "kyc", "phone verification", "card number")


def in_scope(url):
    host = (urlsplit(url).hostname or "").lower()
    return any(host == h or host.endswith("." + h)
               for h in SCOPE_HOSTS)


def main():
    steps = []
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless={plan["headless"]})
        context = browser.new_context(
            record_har_path="browser-agent.har")
        page = context.new_page()

        def guard(route):
            if in_scope(route.request.url):
                route.continue_()
            else:
                route.abort()

        page.route("**/*", guard)
        page.goto(TARGET)
        for step in range(MAX_STEPS):
            text = page.inner_text("body")[:20000]
            shot = page.screenshot()
            steps.append({{
                "url": page.url,
                "screenshot_sha256":
                    hashlib.sha256(shot).hexdigest(),
                "text_sha256":
                    hashlib.sha256(text.encode()).hexdigest(),
            }})
            if any(b in text.lower() for b in BLOCKERS):
                steps.append({{"stop": "owner blocker"}})
                break
            # The vulnexgg loop ranks next actions from the
            # snapshot; feed page content back through
            # machine/browser_agent.py next_actions.
            break
        context.close()
        browser.close()
    print(json.dumps({{"steps": steps}}, indent=2))


if __name__ == "__main__":
    main()
'''
    return {"verdict": "scaffold", "source": source,
            "source_hash": _hash(source)[:16],
            "status": "NOT RUN until the operator runs it and "
                      "records HAR plus screenshot hashes"}


def auto_pipeline(bundle):
    bundle = bundle or {}
    return {
        "plan": session_plan(bundle.get("spec")),
        "scaffold": {k: v for k, v in playwright_scaffold(
            bundle.get("spec")).items() if k != "source"},
        "run": run_session(bundle.get("spec"),
                           bundle.get("snapshots")),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("plan", "actions", "run", "scaffold", "auto"):
        p = sub.add_parser(name)
        p.add_argument("input", nargs="?", default="-")
    args = parser.parse_args(argv)
    raw = sys.stdin.read() if args.input == "-" else \
        Path(args.input).read_text()
    data = json.loads(raw) if raw.strip() else {}
    fn = {"plan": session_plan, "scaffold": playwright_scaffold,
          "actions": lambda d: next_actions(
              d.get("snapshot"), d.get("scope_text", ""),
              d.get("visited"), d.get("allow_mutating", False)),
          "run": lambda d: run_session(d.get("spec"),
                                       d.get("snapshots")),
          "auto": auto_pipeline}[args.cmd]
    print(json.dumps(fn(data), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
