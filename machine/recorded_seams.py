#!/usr/bin/env python3
"""Recorded seams: HAR, tool execution, dupe fetch, coverage.

Four gaps used to stop at a plan. This module is the seam
where each one becomes a recorded run, without weakening a
gate to get there:

- Browser HAR. A HAR captured from the owner's own test
  account is ingested as evidence: scope hosts named, out of
  scope entries dropped and counted, credential headers and
  sensitive query values redacted before anything is stored,
  endpoint shapes inventoried with a session hash. No HAR, or
  no in-scope entry, is NOT RUN, never explored-and-clean.
- Tool lane execution. `tool_execution.execution_plan`
  validates scope, argv, sandbox plan, and approval first;
  only then does this module actually exec the catalog
  binary, argv-only, scrubbed env, timeout and output cap,
  recorded with exit code, duration, and output hash. A
  missing binary is NOT RUN. Output stays leads, findings 0.
- Dupe corpus auto-fetch. A fetch plan names the GitHub
  issue and PR endpoints per repo, pagination caps, and the
  token as an env var name only. Executing the fetch needs
  recorded owner approval; records land in the
  `github_dupe_corpus` shape with a fetched-at stamp, and an
  empty or stale corpus stays incomplete, never clean.
- Coverage margin. A recorded coverage report is graded
  against its floor with the margin in points and the files
  under threshold named, so a thin pass reads thin instead
  of green-and-forgotten.

Stdlib only. Nothing here dials a hunt target: the HAR is a
file the owner captured, the tool run is the owner's gated
subprocess, and the dupe fetch talks to the GitHub API only
on an approved execute flag. Submit stays the owner's call.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
import github_dupe_corpus  # noqa: E402
import tool_execution  # noqa: E402

SECRET = re.compile(
    r"(?i)(api[_-]?key|access[_-]?token|private[_-]?key|password)"
    r"\s*[:=]\s*\S+|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|gh[pousr]_[A-Za-z0-9]{20,}")
ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{2,63}$")
REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
SENSITIVE_HEADERS = {
    "authorization", "cookie", "set-cookie", "x-api-key",
    "x-auth-token", "proxy-authorization",
}
SENSITIVE_PARAMS = {
    "token", "access_token", "api_key", "apikey", "key",
    "password", "secret", "session", "auth", "code",
}
ID_SEGMENT = re.compile(
    r"^(\d+|[0-9a-f]{8}-[0-9a-f-]{27,}|[0-9a-f]{16,})$", re.I)
OUTPUT_CAP = 200_000
FETCH_CAP = 2_000_000


def _hash(obj):
    raw = json.dumps(obj, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()


def _secret(obj):
    return bool(SECRET.search(json.dumps(obj, default=str)))


def _reject(reason):
    return {"verdict": "rejected", "reason": reason,
            "findings": 0, "proof": "NOT RUN",
            "submit": "owner-decision-only"}


def _hosts(bundle):
    scope = bundle.get("scope_hosts") or bundle.get("scope") or []
    if isinstance(scope, str):
        scope = [scope]
    return [str(h).strip().lower() for h in scope if str(h).strip()]


def _in_scope(host, scope):
    return any(host == item or host.endswith("." + item)
               for item in scope)


def _shape(path):
    parts = []
    for segment in str(path or "/").split("/"):
        if not segment:
            continue
        parts.append("{id}" if ID_SEGMENT.match(segment)
                     else segment)
    return "/" + "/".join(parts)


def har_record(bundle):
    """Ingest a recorded HAR from the owner's own account.

    The capture is evidence, so it is graded like evidence:
    own-account attestation and named scope first, credential
    material redacted before storage, out-of-scope entries
    dropped and counted in the denominator, malformed entries
    counted instead of silently skipped.
    """
    bundle = bundle or {}
    scope = _hosts(bundle)
    if not scope:
        return _reject("empty scope refuses; name the hosts")
    if bundle.get("own_account") is not True:
        return _reject(
            "HAR must be from the owner's own test account")
    har = bundle.get("har") or {}
    entries = ((har.get("log") or {}).get("entries")
               if isinstance(har, dict) else None)
    if not isinstance(entries, list) or not entries:
        return {"verdict": "not-run",
                "reason": "no recorded HAR entries",
                "denominator": 0, "proof": "NOT RUN",
                "findings": 0,
                "submit": "owner-decision-only"}
    shot = bundle.get("screenshot_sha256")
    if shot and not HEX64.match(str(shot)):
        return _reject("screenshot_sha256 must be a sha256 hex")
    inventory = {}
    dropped = malformed = redacted = 0
    statuses = {}
    for entry in entries:
        request = (entry or {}).get("request") or {}
        url = str(request.get("url") or "")
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        method = str(request.get("method") or "").upper()
        if not host or not method:
            malformed += 1
            continue
        if not _in_scope(host, scope):
            dropped += 1
            continue
        headers = request.get("headers") or []
        auth_present = False
        for header in headers:
            name = str((header or {}).get("name") or "").lower()
            if name in SENSITIVE_HEADERS:
                redacted += 1
                auth_present = True
        params = []
        for key, _value in parse_qsl(parsed.query):
            if key.lower() in SENSITIVE_PARAMS:
                redacted += 1
            params.append(key)
        status = ((entry.get("response") or {}).get("status"))
        status = int(status) if isinstance(status, int) else 0
        statuses[str(status)] = statuses.get(str(status), 0) + 1
        key = f"{method} {host}{_shape(parsed.path)}"
        row = inventory.setdefault(key, {
            "endpoint": key, "count": 0, "statuses": {},
            "params": sorted(set(params)),
            "auth_present": False})
        row["count"] += 1
        row["statuses"][str(status)] = \
            row["statuses"].get(str(status), 0) + 1
        row["params"] = sorted(set(row["params"]) | set(params))
        row["auth_present"] = row["auth_present"] or auth_present
    endpoints = [inventory[k] for k in sorted(inventory)]
    if not endpoints:
        return {"verdict": "not-run",
                "reason": "HAR holds no in-scope entries",
                "denominator": len(entries),
                "dropped_out_of_scope": dropped,
                "malformed": malformed, "proof": "NOT RUN",
                "findings": 0,
                "submit": "owner-decision-only"}
    record = {
        "scope_hosts": scope,
        "captured_at": bundle.get("captured_at"),
        "entries": len(entries),
        "in_scope": sum(r["count"] for r in endpoints),
        "dropped_out_of_scope": dropped,
        "malformed": malformed,
        "redacted_values": redacted,
        "statuses": statuses,
        "endpoints": endpoints,
        "screenshot_sha256": shot,
    }
    return {"verdict": "recorded", "record": record,
            "session_hash": _hash(record),
            "denominator": len(entries),
            "proof": "har-recorded", "findings": 0,
            "submit": "owner-decision-only"}


def tool_plan(bundle):
    """The existing gated plan, surfaced beside the executor."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; names only")
    plan = tool_execution.execution_plan(bundle)
    if not plan.get("ok"):
        return _reject(plan.get("reason") or "plan refused")
    return {"verdict": "planned", "plan": plan,
            "proof": "NOT RUN", "findings": 0,
            "submit": "owner-decision-only"}


def tool_run(bundle):
    """Execute one gated catalog tool and record the run.

    The plan gate runs first and unchanged. Executing against
    a host-like target additionally needs the recorded owner
    approval, because that is the moment a packet leaves.
    Local code-lane runs over owned source need the plan only.
    """
    bundle = bundle or {}
    planned = tool_plan(bundle)
    if planned["verdict"] != "planned":
        return planned
    plan = planned["plan"]
    host = tool_execution._host_of(plan["target"])
    host_like = bool(host) and ("." in host
                                or host == "localhost")
    if host_like and not bundle.get("owner_approved"):
        return _reject(
            "executing against a host needs recorded owner "
            "approval")
    binary = plan["argv"][0]
    explicit = bundle.get("tool_path")
    if explicit:
        path = Path(str(explicit)).expanduser()
        resolved = str(path) if path.is_file() else None
        if resolved and Path(resolved).name != binary:
            return _reject(
                "tool_path basename must be the catalog binary")
    else:
        resolved = shutil.which(binary)
    if not resolved:
        return {"verdict": "not-run",
                "reason": f"{binary} binary missing",
                "plan": plan, "proof": "NOT RUN",
                "findings": 0,
                "submit": "owner-decision-only"}
    workdir = bundle.get("workdir")
    cwd = None
    if workdir:
        cwd_path = Path(str(workdir)).expanduser()
        if not cwd_path.is_dir():
            return _reject("workdir is not a directory")
        cwd = str(cwd_path)
    argv = [resolved] + plan["argv"][1:]
    env = {k: v for k, v in os.environ.items()
           if k in ("PATH", "HOME", "TMPDIR", "LANG", "TERM")}
    started = time.monotonic()
    try:
        proc = subprocess.run(
            argv, cwd=cwd, env=env, capture_output=True,
            text=True, timeout=plan["timeout_s"])
        output = proc.stdout + proc.stderr
        exit_code, timed_out = proc.returncode, False
    except subprocess.TimeoutExpired as exc:
        raw = exc.stdout or b""
        output = (raw.decode(errors="replace")
                  if isinstance(raw, bytes) else raw)
        exit_code, timed_out = None, True
    except OSError as exc:
        return {"verdict": "not-run",
                "reason": f"exec failed: {type(exc).__name__}",
                "plan": plan, "proof": "NOT RUN",
                "findings": 0,
                "submit": "owner-decision-only"}
    duration = round(time.monotonic() - started, 3)
    cap = min(plan["output_cap_bytes"], OUTPUT_CAP)
    truncated = len(output) > cap
    lines = [line for line in output.splitlines() if line.strip()]
    jsonl = 0
    for line in lines:
        try:
            json.loads(line)
            jsonl += 1
        except ValueError:
            pass
    record = {
        "tool": plan["tool"], "risk": plan["risk"],
        "target": plan["target"],
        "scope_hosts": plan["scope_hosts"],
        "argv": plan["argv"],
        "sandbox_plan_id": plan["sandbox_plan_id"],
        "cache_key": plan["cache_key"],
        "exit_code": exit_code, "timed_out": timed_out,
        "duration_s": duration,
        "output_lines": len(lines), "jsonl_lines": jsonl,
        "output_truncated": truncated,
        "output_sha256": hashlib.sha256(
            output.encode()).hexdigest(),
        "output_tail": output[-2000:],
    }
    return {"verdict": "ran", "record": record,
            "record_hash": _hash(record),
            "proof": "tool-run-recorded", "findings": 0,
            "leads_only": True,
            "submit": "owner-decision-only"}


def _fetch_plan(bundle):
    repos = bundle.get("repos") or []
    if isinstance(repos, str):
        repos = [repos]
    repos = [str(r).strip() for r in repos if str(r).strip()]
    if not repos:
        return None, "name at least one owner/repo"
    for repo in repos:
        if not REPO.match(repo):
            return None, f"repo must be owner/name: {repo}"
    token_env = bundle.get("token_env")
    if token_env and not ENV_NAME.match(str(token_env)):
        return None, "token_env must be an env var name only"
    pages = bundle.get("max_pages") or 3
    if not isinstance(pages, int) or not (1 <= pages <= 10):
        return None, "max_pages must be 1..10"
    urls = []
    for repo in repos:
        for page in range(1, pages + 1):
            urls.append(
                f"https://api.github.com/repos/{repo}/issues"
                f"?state=all&per_page=100&page={page}")
    plan = {"repos": repos, "urls": urls, "max_pages": pages,
            "token_env": token_env,
            "since": bundle.get("since")}
    return plan, None


def _live_transport(url, token_env):
    headers = {"Accept": "application/vnd.github+json",
               "User-Agent": "vulnexgg-dupe-corpus"}
    if token_env and os.environ.get(str(token_env)):
        headers["Authorization"] = \
            "Bearer " + os.environ[str(token_env)]
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=30) as resp:
        raw = resp.read(FETCH_CAP + 1)
    if len(raw) > FETCH_CAP:
        raise ValueError("fetch response over cap")
    return json.loads(raw.decode("utf-8", errors="replace"))


def dupe_fetch(bundle, transport=None):
    """Plan, or on approved execute fetch, the dupe corpus.

    Planning never dials. Executing needs the recorded owner
    approval and talks to the GitHub API only; the token is
    read from the named env var at fetch time and never
    enters the record. Tests inject a fixture transport, so
    the seam is exercised without a live call.
    """
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; names only")
    plan, problem = _fetch_plan(bundle)
    if problem:
        return _reject(problem)
    if not bundle.get("execute_fetch"):
        return {"verdict": "planned", "plan": plan,
                "proof": "NOT RUN", "findings": 0,
                "submit": "owner-decision-only"}
    if not bundle.get("owner_approved"):
        return _reject(
            "executing the fetch needs recorded owner approval")
    fetch = transport or _live_transport
    records = []
    fetched_pages = 0
    for repo in plan["repos"]:
        for page in range(1, plan["max_pages"] + 1):
            url = (f"https://api.github.com/repos/{repo}/issues"
                   f"?state=all&per_page=100&page={page}")
            try:
                items = fetch(url, plan["token_env"])
            except Exception as exc:  # transport boundary
                return {"verdict": "not-run",
                        "reason": "fetch failed: "
                                  f"{type(exc).__name__}",
                        "plan": plan, "proof": "NOT RUN",
                        "findings": 0,
                        "submit": "owner-decision-only"}
            fetched_pages += 1
            if not isinstance(items, list) or not items:
                break
            for item in items:
                item = item or {}
                records.append({
                    "repo": repo,
                    "number": item.get("number"),
                    "title": item.get("title"),
                    "body": item.get("body") or "",
                    "state": item.get("state") or "open",
                    "kind": "pr" if item.get("pull_request")
                            else "issue",
                    "url": item.get("html_url") or "",
                    "labels": [
                        str(label.get("name"))
                        for label in item.get("labels") or []
                        if isinstance(label, dict)
                        and label.get("name")],
                })
            if len(items) < 100:
                break
    ingested = github_dupe_corpus.ingest({"records": records})
    fetched_at = bundle.get("fetched_at") or datetime.now(
        timezone.utc).isoformat()
    corpus = ingested["corpus"]
    return {"verdict": "fetched" if corpus else "empty",
            "plan": plan, "fetched_pages": fetched_pages,
            "fetched_at": fetched_at,
            "corpus": corpus, "count": len(corpus),
            "malformed": ingested["malformed"],
            "corpus_hash": _hash(corpus),
            "proof": "corpus-recorded" if corpus else "NOT RUN",
            "findings": 0,
            "submit": "owner-decision-only"}


def dupe_status(bundle):
    """Freshness grade: stale or empty is incomplete."""
    bundle = bundle or {}
    corpus = bundle.get("corpus") or []
    fetched_at = bundle.get("fetched_at")
    max_age_h = bundle.get("max_age_h") or 168
    now = bundle.get("now")
    age_h = None
    if fetched_at:
        try:
            stamp = datetime.fromisoformat(
                str(fetched_at).replace("Z", "+00:00"))
            moment = (datetime.fromisoformat(
                str(now).replace("Z", "+00:00")) if now
                else datetime.now(timezone.utc))
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=timezone.utc)
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=timezone.utc)
            age_h = round(
                (moment - stamp).total_seconds() / 3600, 2)
        except ValueError:
            return _reject("fetched_at must be ISO 8601")
    stale = age_h is None or age_h > float(max_age_h)
    complete = bool(corpus) and not stale
    return {"verdict": "complete" if complete else "incomplete",
            "count": len(corpus), "fetched_at": fetched_at,
            "age_h": age_h, "max_age_h": max_age_h,
            "stale": stale, "draft_blocked": not complete,
            "reason": None if complete else
                      "empty or stale corpus is incomplete, "
                      "never clean",
            "proof": "corpus-recorded" if complete else "NOT RUN",
            "findings": 0,
            "submit": "owner-decision-only"}


def coverage_margin(bundle):
    """Grade a recorded coverage report against its floor."""
    bundle = bundle or {}
    if _secret(bundle):
        return _reject("secret value in bundle; names only")
    report = bundle.get("report") or {}
    total = bundle.get("total_percent", report.get("total"))
    if total is None and isinstance(report.get("totals"), dict):
        total = report["totals"].get("percent_covered")
    floor = bundle.get("floor", 90)
    try:
        total = float(total)
        floor = float(floor)
    except (TypeError, ValueError):
        return {"verdict": "not-run",
                "reason": "no recorded coverage total",
                "proof": "NOT RUN", "findings": 0,
                "submit": "owner-decision-only"}
    if not (0 <= total <= 100 and 0 <= floor <= 100):
        return _reject("coverage percents must be 0..100")
    threshold = float(bundle.get("file_threshold", floor))
    files = bundle.get("files") or report.get("files") or {}
    rows = []
    if isinstance(files, dict):
        items = files.items()
    else:
        items = [(row.get("path"), row) for row in files
                 if isinstance(row, dict)]
    for path, row in items:
        row = row or {}
        percent = row.get("percent", row.get("percent_covered"))
        summary = row.get("summary") or {}
        if percent is None:
            percent = summary.get("percent_covered")
        try:
            percent = float(percent)
        except (TypeError, ValueError):
            continue
        rows.append({"path": str(path),
                     "percent": round(percent, 2)})
    below = sorted([r for r in rows
                    if r["percent"] < threshold],
                   key=lambda r: r["percent"])
    margin = round(total - floor, 2)
    if margin < 0:
        verdict = "fail"
    elif margin < 2:
        verdict = "thin"
    else:
        verdict = "pass"
    return {"verdict": verdict, "total_percent": total,
            "floor": floor, "margin_points": margin,
            "files_checked": len(rows),
            "below_threshold": below,
            "below_count": len(below),
            "proof": "coverage-recorded", "findings": 0,
            "submit": "owner-decision-only"}


def auto_pipeline(bundle):
    bundle = bundle or {}
    parts = {}
    if bundle.get("har") or bundle.get("own_account"):
        parts["har"] = har_record(bundle)
    if bundle.get("tool"):
        parts["tool_plan"] = tool_plan(bundle)
    if bundle.get("repos"):
        parts["dupe_fetch"] = dupe_fetch(bundle)
    if bundle.get("corpus") is not None:
        parts["dupe_status"] = dupe_status(bundle)
    if bundle.get("total_percent") is not None \
            or bundle.get("report"):
        parts["coverage"] = coverage_margin(bundle)
    if not parts:
        parts = {
            "har": har_record(bundle),
            "dupe_fetch": dupe_fetch(bundle),
            "coverage": coverage_margin(bundle),
        }
    not_run = [name for name, part in parts.items()
               if part.get("proof") == "NOT RUN"]
    return {"verdict": "pipelined", **parts,
            "not_run": not_run,
            "denominator": len(parts),
            "record_hash": _hash(parts),
            "findings": 0,
            "proof": "NOT RUN" if not_run else "seams-recorded",
            "submit": "owner-decision-only"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=[
        "har", "tool-plan", "tool-run", "dupe-fetch",
        "dupe-status", "coverage", "auto"])
    parser.add_argument("--bundle", required=False,
                        help="path to JSON bundle")
    args = parser.parse_args(argv)
    bundle = {}
    if args.bundle:
        with open(args.bundle, encoding="utf-8") as handle:
            bundle = json.load(handle)
    fn = {"har": har_record, "tool-plan": tool_plan,
          "tool-run": tool_run, "dupe-fetch": dupe_fetch,
          "dupe-status": dupe_status,
          "coverage": coverage_margin,
          "auto": auto_pipeline}[args.command]
    print(json.dumps(fn(bundle), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
