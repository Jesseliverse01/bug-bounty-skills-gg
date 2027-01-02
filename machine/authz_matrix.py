#!/usr/bin/env python3
"""Authz matrix runner: endpoint x role x account, recorded.

Account takeover and IDOR Criticals are matrix bugs: one cell
where the wrong account, or the wrong role, gets the data or
the action. This lane grades a recorded matrix of own-account
responses and names the cells that broke. It never sends a
request itself; responses come from fixtures or a recorded
own-account session, so nothing here touches a third party.

Two distinct own accounts are the floor. A matrix recorded
with one account proves nothing about authorization and is
refused, not graded leniently. Results are leads: a broken
cell still needs reproduction and proof grading before it is
a finding, and claimed severity rides verbatim.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

ROLE_RANK = {"anonymous": 0, "user": 1, "member": 1,
             "moderator": 2, "admin": 3, "owner": 4}
SUCCESS = range(200, 300)


def _hash(payload):
    canonical = json.dumps(payload, sort_keys=True,
                           default=str).encode()
    return hashlib.sha256(canonical).hexdigest()


def build_matrix(bundle):
    """Expand endpoints x accounts into the cells to record.

    Each endpoint names its owner account and the minimum role
    that should reach it. The expansion is the checklist a
    recorded session has to fill; unrecorded cells stay in the
    denominator as NOT RUN.
    """
    bundle = bundle or {}
    accounts = bundle.get("accounts") or []
    endpoints = bundle.get("endpoints") or []
    cells = []
    for endpoint in endpoints:
        endpoint = endpoint or {}
        for account in accounts:
            account = account or {}
            owner = endpoint.get("owner_account")
            actor = account.get("id")
            min_role = str(endpoint.get("min_role") or "user")
            actor_role = str(account.get("role") or "user")
            expect_allow = (
                actor == owner
                or ROLE_RANK.get(actor_role, 1)
                >= ROLE_RANK.get(min_role, 1)
                and endpoint.get("role_reachable", True)
                and actor == owner)
            if endpoint.get("shared"):
                expect_allow = ROLE_RANK.get(actor_role, 1) >= \
                    ROLE_RANK.get(min_role, 1)
            cells.append({
                "endpoint": endpoint.get("path"),
                "method": endpoint.get("method", "GET"),
                "owner_account": owner, "actor_account": actor,
                "actor_role": actor_role, "min_role": min_role,
                "graphql_field": endpoint.get("graphql_field"),
                "expect": "allow" if expect_allow else "deny"})
    return {"cells": cells, "accounts": len(accounts),
            "endpoints": len(endpoints),
            "submit": "owner-decision-only"}


def _cell_broken(cell):
    status = cell.get("status")
    allowed = isinstance(status, int) and status in SUCCESS
    marker = bool(cell.get("owner_marker_present"))
    action_done = bool(cell.get("action_performed"))
    if cell.get("expect") != "deny":
        return None
    if not (allowed and (marker or action_done)):
        return None
    if cell.get("graphql_field"):
        return "graphql-field-authz-gap"
    if cell.get("actor_account") != cell.get("owner_account") \
            and marker:
        return "idor"
    return "privilege-escalation"


def grade(bundle):
    """Grade recorded matrix cells into authz leads.

    Bundle: accounts (two or more own accounts), cells with
    expect, status, owner_marker_present, action_performed.
    A deny cell that answered success with the owner's marker
    or performed the action is a broken cell. Allow cells that
    failed are noise, not security signal.
    """
    bundle = bundle or {}
    out = {"claimed_severity": bundle.get("claimed_severity"),
           "submit": "owner-decision-only"}
    accounts = bundle.get("accounts") or []
    distinct = {str(a.get("id")) for a in accounts
                if isinstance(a, dict) and a.get("id")}
    if len(distinct) < 2:
        out.update(verdict="rejected", proof="NOT RUN", findings=0,
                   reason="two distinct own accounts are the "
                          "floor; one account proves nothing "
                          "about authorization")
        return out
    cells = bundle.get("cells") or []
    if not cells:
        out.update(verdict="not-run", proof="NOT RUN", findings=0,
                   leads=[],
                   reason="no recorded cells; the matrix never "
                          "ran")
        return out
    leads = []
    unrecorded = 0
    for cell in cells:
        cell = cell or {}
        if cell.get("status") is None:
            unrecorded += 1
            continue
        broken = _cell_broken(cell)
        if broken:
            leads.append({
                "class": broken,
                "endpoint": cell.get("endpoint"),
                "method": cell.get("method", "GET"),
                "graphql_field": cell.get("graphql_field"),
                "owner_account": cell.get("owner_account"),
                "actor_account": cell.get("actor_account"),
                "actor_role": cell.get("actor_role"),
                "status": cell.get("status"),
                "next": "reproduce with the same two own "
                        "accounts, then grade proof two rounds"})
    out.update(cells=len(cells), unrecorded=unrecorded,
               leads=leads, findings=0, proof="NOT RUN",
               output_hash=_hash(leads))
    if leads:
        out.update(verdict="leads",
                   reason="deny cells answered with owner data "
                          "or performed the action; leads until "
                          "proof grading, not findings")
    elif unrecorded:
        out.update(verdict="incomplete",
                   reason="some cells never recorded; incomplete "
                          "is not clean")
    else:
        out.update(verdict="no-broken-cells",
                   reason="every recorded deny cell held")
    return out


def auto_pipeline(bundle):
    bundle = bundle or {}
    if bundle.get("cells"):
        return grade(bundle)
    return build_matrix(bundle)


def _load(path):
    if path and path != "-":
        return json.loads(Path(path).read_text())
    return json.loads(sys.stdin.read() or "{}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("build", "grade", "auto"):
        cmd = sub.add_parser(name)
        cmd.add_argument("bundle", nargs="?", default="-")
    args = parser.parse_args(argv)
    handler = {"build": build_matrix, "grade": grade,
               "auto": auto_pipeline}[args.command]
    print(json.dumps(handler(_load(args.bundle)), indent=2,
                     default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
