#!/usr/bin/env python3
"""Traffic-native session graph, rules-as-data, remote nodes.

Three seams own-written after CyberStrikeus/CyberStrike
(AGPL-3.0, pointer only); no code or text copied:

1. Live session graph. Exchanges from every account land in one
   thread-safe graph: accounts, roles, credential fingerprints
   (hashes, never raw secrets), normalized endpoints, and the
   auth matrix cell each exchange proves. Missing matrix cells
   become the swap test plan; a low role succeeding on an
   endpoint only a high role was seen on is a candidate, never
   a confirmed finding.
2. Rules as data. A traffic rule is a versioned JSON document:
   match conditions over method, path, status, headers, body.
   Canary verification is three gates: the rule fires on the
   attack exchange, stays silent on the baseline, and the two
   responses actually differ. Missing evidence is NOT RUN.
3. Remote node pairing. Ed25519 identity per node (pure-Python
   implementation reused from provision_accounts), signed
   pairing requests with fingerprint pinning, signed task and
   result envelopes with expiry and replay refusal. Transport
   is deliberately not built here: envelopes are verified
   locally and labelled, execution only for allowlisted local
   handlers. A vantage point is claimed only when a signed
   result comes back.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
import provision_accounts as prov  # noqa: E402

CREDENTIAL_HEADERS = ("authorization", "cookie", "x-api-key",
                      "x-auth-token", "x-session-token")
ROLE_RANK = {"anonymous": 0, "user": 1, "member": 1,
             "operator": 2, "admin": 3, "owner": 3, "root": 4}
_ID_SEGMENT = re.compile(
    r"^(\d+|[0-9a-f]{8}-[0-9a-f-]{27,}|[0-9a-f]{16,})$", re.I)


def _fingerprint(value):
    return hashlib.sha256(str(value).encode()).hexdigest()[:16]


def normalize_path(url):
    path = urlparse(url).path or "/"
    parts = ["{id}" if _ID_SEGMENT.match(p) else p
             for p in path.split("/")]
    return "/".join(parts) or "/"


def _headers(exchange, side):
    raw = exchange.get(side) or {}
    if isinstance(raw, list):  # HAR shape
        return {h.get("name", "").lower(): h.get("value", "")
                for h in raw}
    return {str(k).lower(): str(v) for k, v in raw.items()}


class SessionGraph:
    """Live map of accounts, roles, credentials, endpoints."""

    def __init__(self):
        self._lock = threading.RLock()
        self.version = 0
        self.accounts = {}
        self.endpoints = {}
        self.cells = {}
        self.credential_owners = {}

    def ingest(self, exchange):
        account = exchange.get("account") or "anonymous"
        role = (exchange.get("role") or
                ("anonymous" if account == "anonymous"
                 else "user")).lower()
        method = (exchange.get("method") or "GET").upper()
        url = exchange.get("url") or exchange.get("path") or "/"
        status = int(exchange.get("status") or 0)
        template = normalize_path(url)
        req = _headers(exchange, "request_headers")
        creds = []
        for name in CREDENTIAL_HEADERS:
            if req.get(name):
                kind = name
                if name == "cookie":
                    kind = "cookie:" + req[name].split("=")[0]
                creds.append({"kind": kind,
                              "fingerprint":
                                  _fingerprint(req[name])})
        with self._lock:
            self.version += 1
            acct = self.accounts.setdefault(
                account, {"role": role, "exchanges": 0,
                          "credentials": {}})
            acct["exchanges"] += 1
            if ROLE_RANK.get(role, 1) > ROLE_RANK.get(
                    acct["role"], 1):
                acct["role"] = role
            for cred in creds:
                acct["credentials"][cred["fingerprint"]] = \
                    cred["kind"]
                self.credential_owners.setdefault(
                    cred["fingerprint"], set()).add(account)
            ep = self.endpoints.setdefault(
                template, {"methods": set(), "accounts": set(),
                           "roles_seen": set(),
                           "success_roles": set()})
            ep["methods"].add(method)
            ep["accounts"].add(account)
            ep["roles_seen"].add(role)
            if 200 <= status < 300:
                ep["success_roles"].add(role)
            cell = self.cells.setdefault(
                (account, method, template),
                {"statuses": set(), "count": 0})
            cell["statuses"].add(status)
            cell["count"] += 1
            version = self.version
        return {"version": version, "account": account,
                "role": role, "endpoint": template,
                "credentials": creds}

    def ingest_many(self, exchanges):
        return [self.ingest(e) for e in exchanges or []]

    def ingest_har(self, har, account="anonymous", role=None):
        entries = ((har or {}).get("log") or {}).get("entries") \
            or []
        out = []
        for entry in entries:
            req = entry.get("request") or {}
            resp = entry.get("response") or {}
            out.append(self.ingest({
                "account": account, "role": role,
                "method": req.get("method"),
                "url": req.get("url"),
                "status": resp.get("status"),
                "request_headers": req.get("headers"),
                "response_headers": resp.get("headers")}))
        return out

    def auth_matrix(self):
        """Proven cells plus the missing-cell swap test plan."""
        with self._lock:
            accounts = sorted(self.accounts)
            endpoints = sorted(self.endpoints)
            cells = {k: {"statuses": sorted(v["statuses"]),
                         "count": v["count"]}
                     for k, v in self.cells.items()}
            roles = {a: self.accounts[a]["role"]
                     for a in accounts}
            success = {ep: sorted(self.endpoints[ep]
                                  ["success_roles"])
                       for ep in endpoints}
        proven, missing, candidates = [], [], []
        for ep in endpoints:
            for account in accounts:
                tried = [c for (a, _m, e), c in cells.items()
                         if a == account and e == ep]
                if tried:
                    proven.append({"account": account,
                                   "endpoint": ep,
                                   "statuses": sorted(
                                       {s for c in tried
                                        for s in c["statuses"]})})
                else:
                    missing.append({"account": account,
                                    "endpoint": ep,
                                    "test": "replay this endpoint "
                                            "as this account; "
                                            "compare status and "
                                            "body owner"})
            ranks = [ROLE_RANK.get(r, 1) for r in success[ep]]
            if ranks and min(ranks) <= 1 and \
                    any(ROLE_RANK.get(roles[a], 1) >= 3
                        for a in accounts):
                low = [r for r in success[ep]
                       if ROLE_RANK.get(r, 1) <= 1]
                if low and ("admin" in ep or "internal" in ep
                            or "manage" in ep):
                    candidates.append({
                        "endpoint": ep, "low_roles": low,
                        "level": "potential",
                        "note": "low role succeeded on a "
                                "privileged-looking endpoint; "
                                "confirm with the auth matrix "
                                "and a control account before "
                                "calling it a finding"})
        shared = []
        with self._lock:
            for fp, owners in self.credential_owners.items():
                if len(owners) > 1:
                    shared.append({"fingerprint": fp,
                                   "accounts": sorted(owners),
                                   "note": "same credential "
                                           "seen on multiple "
                                           "accounts; session "
                                           "fixation or shared "
                                           "token candidate"})
        return {"accounts": accounts, "roles": roles,
                "endpoints": endpoints, "proven_cells": proven,
                "missing_cells": missing,
                "denominator": {"cells_total":
                                len(accounts) * len(endpoints),
                                "cells_proven": len(proven),
                                "cells_missing": len(missing)},
                "candidates": candidates,
                "shared_credentials": shared}

    def snapshot(self):
        with self._lock:
            return {
                "version": self.version,
                "accounts": {a: {"role": v["role"],
                                 "exchanges": v["exchanges"],
                                 "credentials":
                                     sorted(v["credentials"])}
                             for a, v in self.accounts.items()},
                "endpoints": {ep: {
                    "methods": sorted(v["methods"]),
                    "accounts": sorted(v["accounts"]),
                    "success_roles":
                        sorted(v["success_roles"])}
                    for ep, v in self.endpoints.items()},
                "matrix": self.auth_matrix()}


def build_graph(exchanges=None, har=None, account="anonymous",
                role=None):
    graph = SessionGraph()
    if exchanges:
        graph.ingest_many(exchanges)
    if har:
        graph.ingest_har(har, account=account, role=role)
    snap = graph.snapshot()
    snap["verdict"] = ("graph-ready" if snap["endpoints"]
                       else "incomplete")
    snap["stages"] = {
        "ingest": "run" if snap["version"] else "NOT RUN",
        "auth-matrix": "run" if snap["endpoints"] else "NOT RUN"}
    return snap


# --- rules as data -------------------------------------------------

RULE_FIELDS = ("method", "path", "status", "body")
RULE_OPS = ("eq", "contains", "regex", "status_class")


def validate_rule(rule):
    errors = []
    if not isinstance(rule, dict):
        return {"ok": False, "errors": ["rule is not an object"]}
    for field in ("id", "version", "match"):
        if not rule.get(field):
            errors.append(f"missing {field}")
    match = rule.get("match") or {}
    conditions = match.get("conditions") or []
    if match.get("logic", "all") not in ("all", "any"):
        errors.append("logic must be all or any")
    if not conditions:
        errors.append("no conditions")
    for cond in conditions:
        field = cond.get("field", "")
        if field not in RULE_FIELDS and \
                not field.startswith("header:"):
            errors.append(f"unknown field {field}")
        if cond.get("op") not in RULE_OPS:
            errors.append(f"unknown op {cond.get('op')}")
        if cond.get("op") == "regex":
            try:
                re.compile(str(cond.get("value", "")))
            except re.error as exc:
                errors.append(f"bad regex: {exc}")
    canonical = json.dumps(rule, sort_keys=True)
    return {"ok": not errors, "errors": errors,
            "rule_hash": _fingerprint(canonical)}


def _field_value(field, exchange):
    if field == "method":
        return (exchange.get("method") or "").upper()
    if field == "path":
        return normalize_path(exchange.get("url")
                              or exchange.get("path") or "/")
    if field == "status":
        return str(exchange.get("status") or "")
    if field == "body":
        return str(exchange.get("body") or "")
    if field.startswith("header:"):
        name = field.split(":", 1)[1].lower()
        headers = _headers(exchange, "response_headers")
        headers.update(_headers(exchange, "request_headers"))
        return headers.get(name, "")
    return ""


def _condition_holds(cond, exchange):
    value = _field_value(cond["field"], exchange)
    target = str(cond.get("value", ""))
    op = cond["op"]
    if op == "eq":
        return value == target
    if op == "contains":
        return target in value
    if op == "regex":
        return re.search(target, value) is not None
    if op == "status_class":
        return value[:1] == target[:1] and value.isdigit()
    return False


def evaluate_rule(rule, exchange):
    check = validate_rule(rule)
    if not check["ok"]:
        return {"verdict": "invalid-rule", "errors":
                check["errors"]}
    conditions = rule["match"]["conditions"]
    results = [{"field": c["field"], "op": c["op"],
                "holds": _condition_holds(c, exchange)}
               for c in conditions]
    logic = rule["match"].get("logic", "all")
    matched = (all(r["holds"] for r in results)
               if logic == "all"
               else any(r["holds"] for r in results))
    return {"rule_id": rule["id"], "version": rule["version"],
            "rule_hash": check["rule_hash"],
            "matched": matched, "conditions": results}


def canary_verify(rule, baseline=None, attack=None):
    """Three gates: attack fires, baseline silent, diff real."""
    if baseline is None or attack is None:
        return {"verdict": "incomplete",
                "stages": {"attack": "run" if attack else
                           "NOT RUN",
                           "baseline": "run" if baseline else
                           "NOT RUN"},
                "note": "missing evidence is NOT RUN, never "
                        "a pass"}
    atk = evaluate_rule(rule, attack)
    base = evaluate_rule(rule, baseline)
    if atk.get("verdict") == "invalid-rule":
        return atk
    diff = (str(attack.get("status")) !=
            str(baseline.get("status"))
            or _fingerprint(attack.get("body") or "")
            != _fingerprint(baseline.get("body") or ""))
    gates = {"attack_fires": atk["matched"],
             "baseline_silent": not base["matched"],
             "response_differs": diff}
    verdict = ("confirmed" if all(gates.values())
               else "not-confirmed")
    return {"verdict": verdict, "gates": gates,
            "attack": atk, "baseline": base,
            "level": "proven" if verdict == "confirmed"
                     else "potential"}


def evaluate_pack(rules, exchanges):
    out = []
    for rule in rules or []:
        hits = [i for i, e in enumerate(exchanges or [])
                if evaluate_rule(rule, e).get("matched")]
        out.append({"rule_id": rule.get("id"),
                    "version": rule.get("version"),
                    "hits": hits})
    return {"rules": out,
            "denominator": {"rules": len(rules or []),
                            "exchanges": len(exchanges or [])}}


# --- remote node pairing -------------------------------------------
# Extended-coordinate Ed25519: the affine version in
# provision_accounts inverts per addition and takes minutes;
# this is the same curve math without per-step inversions.
_Q, _L, _D = prov.ED_Q, prov.ED_L, prov.ED_D
_BX, _BY = prov.ED_B
_BASE = (_BX, _BY, 1, _BX * _BY % _Q)
_IDENTITY = (0, 1, 1, 0)


def _ext_add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % _Q
    b = (y1 + x1) * (y2 + x2) % _Q
    c = 2 * _D * t1 * t2 % _Q
    d = 2 * z1 * z2 % _Q
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _Q, g * h % _Q, f * g % _Q, e * h % _Q)


def _ext_double(p):
    x1, y1, z1, _t = p
    a = x1 * x1 % _Q
    b = y1 * y1 % _Q
    c = 2 * z1 * z1 % _Q
    d = -a % _Q
    e = ((x1 + y1) ** 2 - a - b) % _Q
    g = (d + b) % _Q
    f = (g - c) % _Q
    h = (d - b) % _Q
    return (e * f % _Q, g * h % _Q, f * g % _Q, e * h % _Q)


def _ext_mul(scalar, point=_BASE):
    result = _IDENTITY
    addend = point
    while scalar:
        if scalar & 1:
            result = _ext_add(result, addend)
        addend = _ext_double(addend)
        scalar >>= 1
    return result


def _ext_encode(p):
    x, y, z, _t = p
    zi = pow(z, _Q - 2, _Q)
    return prov._ed_encode((x * zi % _Q, y * zi % _Q))


def _ext_decode(data):
    x, y = prov._ed_decode(data)
    return (x, y, 1, x * y % _Q)


def _ed_public(seed):
    scalar, _prefix = prov._ed_secret(seed)
    return _ext_encode(_ext_mul(scalar))


def _ed_sign(seed, message):
    scalar, prefix = prov._ed_secret(seed)
    public = _ext_encode(_ext_mul(scalar))
    r = int.from_bytes(
        hashlib.sha512(prefix + message).digest(),
        "little") % _L
    encoded_r = _ext_encode(_ext_mul(r))
    k = int.from_bytes(hashlib.sha512(
        encoded_r + public + message).digest(),
        "little") % _L
    s = (r + k * scalar) % _L
    return encoded_r + s.to_bytes(32, "little")


def _ed_verify(public, message, signature):
    if len(public) != 32 or len(signature) != 64:
        return False
    encoded_r = signature[:32]
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(
        encoded_r + public + message).digest(),
        "little") % _L
    left = _ext_encode(_ext_mul(s))
    right = _ext_encode(_ext_add(
        _ext_decode(encoded_r),
        _ext_mul(k, _ext_decode(public))))
    return left == right


def node_identity(seed_hex=None):
    seed = (bytes.fromhex(seed_hex) if seed_hex
            else secrets.token_bytes(32))
    public = _ed_public(seed)
    return {"seed_hex": seed.hex(),
            "public_key": base64.b64encode(public).decode(),
            "fingerprint": _fingerprint(public),
            "node_id": "node-" + _fingerprint(public)[:12]}


def _canonical(obj):
    return json.dumps(obj, sort_keys=True,
                      separators=(",", ":")).encode()


def _sign(seed_hex, obj):
    sig = _ed_sign(bytes.fromhex(seed_hex),
                            _canonical(obj))
    return base64.b64encode(sig).decode()


def _verify(public_b64, obj, signature_b64):
    try:
        return _ed_verify(
            base64.b64decode(public_b64), _canonical(obj),
            base64.b64decode(signature_b64))
    except Exception:
        return False


def pairing_request(identity, capabilities=None, vantage="",
                    ttl=3600, now=None):
    now = int(now or time.time())
    body = {"node_id": identity["node_id"],
            "public_key": identity["public_key"],
            "fingerprint": identity["fingerprint"],
            "capabilities": sorted(capabilities or []),
            "vantage": vantage,
            "nonce": secrets.token_hex(16),
            "issued_at": now, "expires_at": now + ttl}
    body["signature"] = _sign(identity["seed_hex"],
                              {k: v for k, v in body.items()})
    return body


def verify_pairing(request, expected_fingerprint=None,
                   now=None):
    now = int(now or time.time())
    body = {k: v for k, v in (request or {}).items()
            if k != "signature"}
    checks = {
        "signature": _verify(body.get("public_key", ""), body,
                             (request or {}).get("signature",
                                                 "")),
        "not_expired": body.get("expires_at", 0) > now,
        "fingerprint_matches_key":
            body.get("fingerprint") == _fingerprint(
                base64.b64decode(body["public_key"]))
            if body.get("public_key") else False,
    }
    if expected_fingerprint:
        checks["fingerprint_pinned"] = \
            body.get("fingerprint") == expected_fingerprint
    ok = all(checks.values())
    return {"verdict": "paired" if ok else "refused",
            "checks": checks,
            "node_id": body.get("node_id"),
            "capabilities": body.get("capabilities", []),
            "vantage": body.get("vantage", ""),
            "trust": ("pinned" if expected_fingerprint
                      else "tofu-unpinned"),
            "note": ("fingerprint pinned by the operator"
                     if expected_fingerprint else
                     "no expected fingerprint supplied: "
                     "trust on first use, pin it before "
                     "dispatching real work")}


def sign_task(controller, node_id, tool, args=None, ttl=900,
              now=None):
    now = int(now or time.time())
    body = {"task_id": "task-" + secrets.token_hex(8),
            "node_id": node_id, "tool": tool,
            "args": args or {},
            "args_hash": _fingerprint(
                _canonical(args or {}).decode()),
            "nonce": secrets.token_hex(16),
            "issued_at": now, "expires_at": now + ttl}
    body["signature"] = _sign(controller["seed_hex"], body)
    return body


LOCAL_HANDLERS = {
    "health": lambda args: {"ok": True, "tool": "health"},
    "echo": lambda args: {"echo": args.get("text", "")},
    "session_graph": lambda args: build_graph(
        args.get("exchanges")),
}


def execute_task(task, controller_public, seen_nonces=None,
                 now=None):
    """Node side: verify, refuse replay, allowlist only."""
    now = int(now or time.time())
    seen = seen_nonces if seen_nonces is not None else set()
    body = {k: v for k, v in (task or {}).items()
            if k != "signature"}
    if not _verify(controller_public, body,
                   (task or {}).get("signature", "")):
        return {"verdict": "refused", "reason": "bad signature"}
    if body.get("expires_at", 0) <= now:
        return {"verdict": "refused", "reason": "expired"}
    if body.get("nonce") in seen:
        return {"verdict": "refused", "reason": "replay"}
    handler = LOCAL_HANDLERS.get(body.get("tool"))
    if handler is None:
        return {"verdict": "refused",
                "reason": f"tool {body.get('tool')} not in "
                          "local allowlist; transport to a "
                          "real remote node is NOT RUN here"}
    seen.add(body["nonce"])
    result = handler(body.get("args") or {})
    return {"verdict": "executed", "task_id": body["task_id"],
            "tool": body["tool"], "result": result,
            "result_hash": _fingerprint(
                _canonical(result).decode()),
            "transport": "local-allowlist"}


def sign_result(node, executed):
    body = {"task_id": executed.get("task_id"),
            "node_id": node["node_id"],
            "result_hash": executed.get("result_hash"),
            "verdict": executed.get("verdict")}
    body["signature"] = _sign(node["seed_hex"], body)
    return body


def verify_result(node_public, signed):
    body = {k: v for k, v in (signed or {}).items()
            if k != "signature"}
    ok = _verify(node_public, body,
                 (signed or {}).get("signature", ""))
    return {"verdict": "verified" if ok else "refused",
            "task_id": body.get("task_id")}


def auto_pipeline(bundle=None):
    bundle = bundle or {}
    stages, out = {}, {}
    if bundle.get("exchanges") or bundle.get("har"):
        out["graph"] = build_graph(bundle.get("exchanges"),
                                   bundle.get("har"),
                                   bundle.get("account",
                                              "anonymous"))
        stages["session-graph"] = "run"
    else:
        stages["session-graph"] = "NOT RUN"
    if bundle.get("rule"):
        out["canary"] = canary_verify(bundle["rule"],
                                      bundle.get("baseline"),
                                      bundle.get("attack"))
        stages["canary"] = ("run" if bundle.get("baseline")
                            and bundle.get("attack")
                            else "NOT RUN")
    else:
        stages["canary"] = "NOT RUN"
    if bundle.get("pairing"):
        out["pairing"] = verify_pairing(
            bundle["pairing"],
            bundle.get("expected_fingerprint"))
        stages["node-pairing"] = "run"
    else:
        stages["node-pairing"] = "NOT RUN"
    out["stages"] = stages
    out["denominator"] = {
        "stages_total": len(stages),
        "stages_run": sum(1 for v in stages.values()
                          if v == "run")}
    out["verdict"] = ("traffic-native-ready"
                      if out["denominator"]["stages_run"]
                      == len(stages) else "incomplete")
    return out


def _load(path):
    return json.loads(Path(path).read_text())


def main(argv=None):
    parser = argparse.ArgumentParser(prog="traffic_native")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("graph"); p.add_argument("file")
    p = sub.add_parser("har"); p.add_argument("file")
    p.add_argument("--account", default="anonymous")
    p.add_argument("--role")
    p = sub.add_parser("rule-eval"); p.add_argument("rule")
    p.add_argument("exchange")
    p = sub.add_parser("canary"); p.add_argument("rule")
    p.add_argument("baseline"); p.add_argument("attack")
    p = sub.add_parser("node-keygen")
    p.add_argument("--out", required=True)
    p = sub.add_parser("pair-request")
    p.add_argument("identity"); p.add_argument("--vantage",
                                               default="")
    p = sub.add_parser("pair-verify"); p.add_argument("request")
    p.add_argument("--expect")
    p = sub.add_parser("auto"); p.add_argument("bundle")
    sub.add_parser("self-test")
    args = parser.parse_args(argv)
    if args.cmd == "graph":
        result = build_graph(_load(args.file))
    elif args.cmd == "har":
        result = build_graph(har=_load(args.file),
                             account=args.account,
                             role=args.role)
    elif args.cmd == "rule-eval":
        result = evaluate_rule(_load(args.rule),
                               _load(args.exchange))
    elif args.cmd == "canary":
        result = canary_verify(_load(args.rule),
                               _load(args.baseline),
                               _load(args.attack))
    elif args.cmd == "node-keygen":
        identity = node_identity()
        Path(args.out).write_text(json.dumps(identity))
        os.chmod(args.out, 0o600)
        result = {k: v for k, v in identity.items()
                  if k != "seed_hex"}
        result["identity_file"] = args.out
    elif args.cmd == "pair-request":
        result = pairing_request(_load(args.identity),
                                 vantage=args.vantage)
    elif args.cmd == "pair-verify":
        result = verify_pairing(_load(args.request),
                                args.expect)
    elif args.cmd == "auto":
        result = auto_pipeline(_load(args.bundle))
    else:
        graph = build_graph([
            {"account": "victim", "role": "user",
             "method": "GET", "url": "https://x.test/api/me",
             "status": 200}])
        result = {"ok": graph["verdict"] == "graph-ready"}
    print(json.dumps(result, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
