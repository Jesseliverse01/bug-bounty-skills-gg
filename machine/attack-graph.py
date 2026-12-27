#!/usr/bin/env python3
"""Attack graph store: Goal -> Intent -> Fact/Finding -> Asset, in one JSON file.

A small local notebook for a hunt, so the state of an investigation lives
in data on disk instead of in a model's memory. Every node gets a stable
id (GOAL-1, INTENT-1, FACT-1, FIND-1, ASSET-1) and links to its parent
by id:

  goal    what you are trying to prove or reach
  intent  one line of attack under a goal        (--goal GOAL-n)
  fact    something observed while pursuing it   (--intent INTENT-n)
  finding a candidate issue worth reporting      (--intent, --asset)
  asset   host / endpoint / contract / account the nodes touch

`report` renders a Markdown summary purely from the stored JSON.
Text fields are pattern-redacted before they are stored (same masks as
evidence.py: token/password/cookie values, Authorization headers, JWTs,
common key shapes), so a pasted secret does not land in the graph file.
Redaction is best-effort; eyeball the file before sharing it.

Examples:
  python3 attack-graph.py init --store hunt.json
  python3 attack-graph.py add-goal --store hunt.json "IDOR on invoice API"
  python3 attack-graph.py add-intent --store hunt.json --goal GOAL-1 "Replay invoice ids as second account"
  python3 attack-graph.py add-asset --store hunt.json --kind endpoint "https://example.test/api/invoices/{id}"
  python3 attack-graph.py add-fact --store hunt.json --intent INTENT-1 --asset ASSET-1 "Invoice ids are sequential integers"
  python3 attack-graph.py add-finding --store hunt.json --intent INTENT-1 --asset ASSET-1 "Cross-account invoice read" --detail "200 with victim body"
  python3 attack-graph.py list --store hunt.json
  python3 attack-graph.py report --store hunt.json --out GRAPH.md

Exit codes: 0 = ok, 2 = bad input (missing store, unknown id, ...).
Stdlib only, no network.
"""

import argparse
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    from zoneinfo import ZoneInfo
    WIB = ZoneInfo("Asia/Jakarta")
except Exception:  # no tzdata: WIB is a fixed UTC+7, no DST
    WIB = timezone(timedelta(hours=7), name="WIB")

REDACTED = "[REDACTED]"

# Same redaction masks as machine/evidence.py, applied in order.
_REDACTIONS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
                re.S), REDACTED),
    (re.compile(r"(?i)\b(authorization\s*[:=]\s*)(?:bearer|basic|token)?\s*\S+"),
     r"\1" + REDACTED),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-+/=]{8,}"), "Bearer " + REDACTED),
    (re.compile(r"(?i)\b(cookie|set-cookie)\s*[:=]\s*([^\n]+)"),
     lambda m: m.group(1) + ": " + "; ".join(
         (p.split("=", 1)[0].strip() + "=" + REDACTED) if "=" in p else p.strip()
         for p in m.group(2).split(";"))),
    (re.compile(r"(?i)\b(api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|"
                r"auth[_-]?token|token|secret|client[_-]?secret|password|passwd|pwd|"
                r"session[_-]?id|sessionid|session|cookie|private[_-]?key|"
                r"aws[_-]?secret[_-]?access[_-]?key)\b"
                r"(\s*[\"']?\s*[:=]\s*[\"']?)(?!\[REDACTED\])([^\s\"',;&}\]]+)"),
     r"\1\2" + REDACTED),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\b"),
     REDACTED),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), REDACTED),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), REDACTED),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), REDACTED),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"), REDACTED),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"), REDACTED),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b"), REDACTED),
]


def redact(text):
    """Mask secrets in text. Best-effort; see module docstring."""
    if not text:
        return text
    for pattern, repl in _REDACTIONS:
        text = pattern.sub(repl, text)
    return text


# kind -> (store key, id prefix)
KINDS = {
    "goal": ("goals", "GOAL"),
    "intent": ("intents", "INTENT"),
    "fact": ("facts", "FACT"),
    "finding": ("findings", "FIND"),
    "asset": ("assets", "ASSET"),
}


def now_wib_iso():
    return datetime.now(WIB).isoformat(timespec="seconds")


def empty_store():
    return {
        "tool": "attack-graph.py",
        "version": 1,
        "created_at_wib": now_wib_iso(),
        "counters": {kind: 0 for kind in KINDS},
        **{key: [] for key, _prefix in KINDS.values()},
    }


def load_store(path):
    """Return the store dict, or raise ValueError with a human message."""
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"store not found: {p} (run 'init --store {p}' first)")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"cannot read store {p}: {exc.strerror or exc}")
    except json.JSONDecodeError as exc:
        raise ValueError(f"store does not parse as JSON: {p}: {exc}")
    if not isinstance(data, dict):
        raise ValueError(f"store is not a JSON object: {p}")
    for kind, (key, _prefix) in KINDS.items():
        if not isinstance(data.get(key), list):
            raise ValueError(f"store is missing '{key}' list: {p} "
                             "(not an attack-graph store?)")
        data.setdefault("counters", {}).setdefault(kind, len(data[key]))
    return data


def save_store(path, data):
    """Write atomically: temp file in the same dir, then replace."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n",
                   encoding="utf-8")
    tmp.replace(p)


def find_node(data, kind, node_id):
    key, _prefix = KINDS[kind]
    for node in data[key]:
        if node.get("id") == node_id:
            return node
    return None


def require_ref(data, kind, node_id, flag):
    if node_id is not None and find_node(data, kind, node_id) is None:
        raise ValueError(f"{flag} {node_id}: no such {kind} in store "
                         f"(see 'list')")


def add_node(data, kind, fields):
    """Assign the next id, stamp, append. Returns the node."""
    key, prefix = KINDS[kind]
    data["counters"][kind] = int(data["counters"].get(kind, 0)) + 1
    node = {"id": f"{prefix}-{data['counters'][kind]}",
            **fields,
            "created_at_wib": now_wib_iso()}
    data[key].append(node)
    return node


def clean(value):
    """Redact + strip a free-text field; None stays None."""
    if value is None:
        return None
    return redact(value).strip()


# ---------------------------------------------------------------- commands

def cmd_init(args):
    p = Path(args.store)
    if p.exists() and not args.force:
        print(f"error: store already exists: {p} "
              "(use --force to overwrite it)", file=sys.stderr)
        return 2
    try:
        save_store(p, empty_store())
    except OSError as exc:
        print(f"error: cannot write store: {exc.strerror or exc}",
              file=sys.stderr)
        return 2
    print(f"Attack graph store created: {p}")
    return 0


def _add(args, kind, build_fields):
    """Shared add-* flow: load, validate refs, append, save, print id."""
    try:
        data = load_store(args.store)
        fields = build_fields(data)  # may raise ValueError on bad refs
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    node = add_node(data, kind, fields)
    try:
        save_store(args.store, data)
    except OSError as exc:
        print(f"error: cannot write store: {exc.strerror or exc}",
              file=sys.stderr)
        return 2
    label = node.get("title") or node.get("name") or ""
    print(f"{node['id']}  {label}")
    return 0


def cmd_add_goal(args):
    return _add(args, "goal", lambda data: {
        "title": clean(args.title),
        "detail": clean(args.detail),
        "status": args.status,
    })


def cmd_add_intent(args):
    def build(data):
        require_ref(data, "goal", args.goal, "--goal")
        return {"goal_id": args.goal, "title": clean(args.title),
                "detail": clean(args.detail), "status": args.status}
    return _add(args, "intent", build)


def cmd_add_fact(args):
    def build(data):
        require_ref(data, "intent", args.intent, "--intent")
        require_ref(data, "asset", args.asset, "--asset")
        return {"intent_id": args.intent, "asset_id": args.asset,
                "title": clean(args.title), "detail": clean(args.detail),
                "source": clean(args.source)}
    return _add(args, "fact", build)


def cmd_add_finding(args):
    def build(data):
        require_ref(data, "intent", args.intent, "--intent")
        require_ref(data, "asset", args.asset, "--asset")
        return {"intent_id": args.intent, "asset_id": args.asset,
                "title": clean(args.title), "detail": clean(args.detail),
                # Never self-claim: default defers to the program/triage.
                "severity": args.severity or "defer to triage",
                "evidence": clean(args.evidence),
                "status": args.status}
    return _add(args, "finding", build)


def cmd_add_asset(args):
    return _add(args, "asset", lambda data: {
        "name": clean(args.name),
        "kind": args.kind,
        "detail": clean(args.detail),
    })


def _node_line(kind, node):
    label = node.get("title") or node.get("name") or ""
    links = []
    for field in ("goal_id", "intent_id", "asset_id"):
        if node.get(field):
            links.append(f"{field[:-3]}={node[field]}")
    extra = ""
    if kind == "asset" and node.get("kind"):
        extra = f" ({node['kind']})"
    if kind == "finding":
        extra = f" [severity: {node.get('severity', 'defer to triage')}]"
    suffix = f"  <- {', '.join(links)}" if links else ""
    return f"{node['id']}{extra}  {label}{suffix}"


def cmd_list(args):
    try:
        data = load_store(args.store)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    kinds = list(KINDS) if args.type == "all" else [args.type]
    if args.json:
        out = {KINDS[k][0]: data[KINDS[k][0]] for k in kinds}
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0
    total = 0
    for kind in kinds:
        nodes = data[KINDS[kind][0]]
        total += len(nodes)
        print(f"{kind}s ({len(nodes)}):")
        for node in nodes:
            print(f"  {_node_line(kind, node)}")
        if not nodes:
            print("  (none)")
    print(f"Total: {total} node(s) in {args.store}")
    return 0


def _md_cell(text):
    return str(text or "").replace("|", "\\|").replace("\n", " ")


def build_report(data, store_label):
    """Markdown summary rendered only from stored data."""
    stamp = datetime.now(WIB).strftime("%Y-%m-%d %H:%M:%S %Z (Asia/Jakarta)")
    counts = {kind: len(data[key]) for kind, (key, _p) in KINDS.items()}
    lines = [
        "# Attack graph report",
        "",
        f"- Generated: {stamp}",
        f"- Store: `{store_label}`",
        "- Nodes: " + ", ".join(f"{counts[k]} {k}(s)" for k in KINDS),
        "",
        "> Rendered from the store file only. Verify findings manually "
        "before reporting; severity defers to triage unless recorded.",
        "",
    ]

    assets = {a["id"]: a for a in data["assets"]}
    intents = {i["id"]: i for i in data["intents"]}

    def asset_ref(asset_id):
        if not asset_id:
            return ""
        asset = assets.get(asset_id)
        name = asset.get("name") if asset else "?"
        return f" @ `{asset_id}` {name}"

    def fact_lines(fact, indent):
        out = [f"{indent}- **{fact['id']}** {fact.get('title', '')}"
               f"{asset_ref(fact.get('asset_id'))}"]
        if fact.get("detail"):
            out.append(f"{indent}  - {fact['detail']}")
        if fact.get("source"):
            out.append(f"{indent}  - source: {fact['source']}")
        return out

    def finding_lines(finding, indent):
        out = [f"{indent}- **{finding['id']}** {finding.get('title', '')} "
               f"[severity: {finding.get('severity', 'defer to triage')}; "
               f"status: {finding.get('status', 'open')}]"
               f"{asset_ref(finding.get('asset_id'))}"]
        if finding.get("detail"):
            out.append(f"{indent}  - {finding['detail']}")
        if finding.get("evidence"):
            out.append(f"{indent}  - evidence: {finding['evidence']}")
        return out

    lines += ["## Goals", ""]
    if not data["goals"]:
        lines += ["No goals recorded.", ""]
    for goal in data["goals"]:
        lines.append(f"### {goal['id']}: {goal.get('title', '')} "
                     f"[{goal.get('status', 'open')}]")
        lines.append("")
        if goal.get("detail"):
            lines += [goal["detail"], ""]
        goal_intents = [i for i in data["intents"]
                        if i.get("goal_id") == goal["id"]]
        if not goal_intents:
            lines += ["No intents under this goal yet.", ""]
        for intent in goal_intents:
            lines.append(f"- **{intent['id']}** {intent.get('title', '')} "
                         f"[{intent.get('status', 'open')}]")
            if intent.get("detail"):
                lines.append(f"  - {intent['detail']}")
            facts = [f for f in data["facts"]
                     if f.get("intent_id") == intent["id"]]
            findings = [f for f in data["findings"]
                        if f.get("intent_id") == intent["id"]]
            if facts:
                lines.append("  - facts:")
                for fact in facts:
                    lines += fact_lines(fact, "    ")
            if findings:
                lines.append("  - findings:")
                for finding in findings:
                    lines += finding_lines(finding, "    ")
            if not facts and not findings:
                lines.append("  - (no facts or findings yet)")
        lines.append("")

    # Nodes whose parent link is empty or dangling still get shown:
    # a report that silently drops data is worse than an untidy one.
    orphan_intents = [i for i in data["intents"]
                      if not i.get("goal_id")
                      or find_node(data, "goal", i["goal_id"]) is None]
    orphan_facts = [f for f in data["facts"]
                    if not f.get("intent_id") or f["intent_id"] not in intents]
    orphan_findings = [f for f in data["findings"]
                       if not f.get("intent_id")
                       or f["intent_id"] not in intents]
    if orphan_intents or orphan_facts or orphan_findings:
        lines += ["## Unlinked nodes", ""]
        for intent in orphan_intents:
            lines.append(f"- **{intent['id']}** (intent, no goal) "
                         f"{intent.get('title', '')}")
        for fact in orphan_facts:
            lines += fact_lines(fact, "")
        for finding in orphan_findings:
            lines += finding_lines(finding, "")
        lines.append("")

    lines += ["## Assets", ""]
    if not data["assets"]:
        lines += ["No assets recorded.", ""]
    else:
        lines += ["| ID | Kind | Name | Detail |", "|---|---|---|---|"]
        for asset in data["assets"]:
            lines.append(f"| {asset['id']} | {_md_cell(asset.get('kind'))} "
                         f"| {_md_cell(asset.get('name'))} "
                         f"| {_md_cell(asset.get('detail'))} |")
        lines.append("")

    lines += ["## Findings index", ""]
    if not data["findings"]:
        lines += ["No findings recorded.", ""]
    else:
        lines += ["| ID | Severity | Status | Title | Asset |",
                  "|---|---|---|---|---|"]
        for finding in data["findings"]:
            asset = assets.get(finding.get("asset_id") or "")
            lines.append(
                f"| {finding['id']} "
                f"| {_md_cell(finding.get('severity', 'defer to triage'))} "
                f"| {_md_cell(finding.get('status', 'open'))} "
                f"| {_md_cell(finding.get('title'))} "
                f"| {_md_cell(asset.get('name') if asset else '')} |")
        lines.append("")
    return "\n".join(lines)


def cmd_report(args):
    try:
        data = load_store(args.store)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    report = build_report(data, args.store)
    if args.out and args.out != "-":
        try:
            out = Path(args.out)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(report, encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write report: {exc.strerror or exc}",
                  file=sys.stderr)
            return 2
        print(f"Report written: {args.out}")
    else:
        print(report)
    return 0


# ---------------------------------------------------------------- main

def parse_args(argv):
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--store", default="attack-graph.json",
                        help="graph JSON store (default: %(default)s)")

    p = argparse.ArgumentParser(
        prog="attack-graph.py",
        description="Local attack graph: Goal -> Intent -> Fact/Finding "
                    "-> Asset, stored as JSON, reported as Markdown.",
        epilog="Text fields are pattern-redacted before storage "
               "(best-effort). No network, stdlib only.")
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("init", parents=[common],
                        help="create an empty store")
    sp.add_argument("--force", action="store_true",
                    help="overwrite an existing store")
    sp.set_defaults(func=cmd_init)

    sp = sub.add_parser("add-goal", parents=[common], help="add a goal")
    sp.add_argument("title")
    sp.add_argument("--detail")
    sp.add_argument("--status", default="open",
                    choices=["open", "done", "dropped"])
    sp.set_defaults(func=cmd_add_goal)

    sp = sub.add_parser("add-intent", parents=[common],
                        help="add an intent under a goal")
    sp.add_argument("title")
    sp.add_argument("--goal", required=True, help="parent goal id, e.g. GOAL-1")
    sp.add_argument("--detail")
    sp.add_argument("--status", default="open",
                    choices=["open", "done", "dropped"])
    sp.set_defaults(func=cmd_add_intent)

    sp = sub.add_parser("add-fact", parents=[common],
                        help="add an observed fact")
    sp.add_argument("title")
    sp.add_argument("--intent", help="intent id this fact belongs to")
    sp.add_argument("--asset", help="asset id this fact touches")
    sp.add_argument("--detail")
    sp.add_argument("--source", help="where the fact came from (file, tool, URL)")
    sp.set_defaults(func=cmd_add_fact)

    sp = sub.add_parser("add-finding", parents=[common],
                        help="add a candidate finding")
    sp.add_argument("title")
    sp.add_argument("--intent", help="intent id this finding came from")
    sp.add_argument("--asset", help="asset id this finding touches")
    sp.add_argument("--detail")
    sp.add_argument("--severity",
                    help="only if the program supplied one; "
                         "default: defer to triage")
    sp.add_argument("--evidence",
                    help="evidence reference (vault name, file, hash)")
    sp.add_argument("--status", default="open",
                    choices=["open", "reported", "confirmed", "dropped"])
    sp.set_defaults(func=cmd_add_finding)

    sp = sub.add_parser("add-asset", parents=[common], help="add an asset")
    sp.add_argument("name", help="host, URL, contract address, account, ...")
    sp.add_argument("--kind", default="other",
                    choices=["host", "endpoint", "contract", "account",
                             "repo", "other"])
    sp.add_argument("--detail")
    sp.set_defaults(func=cmd_add_asset)

    sp = sub.add_parser("list", parents=[common], help="list nodes")
    sp.add_argument("--type", default="all",
                    choices=["all", *KINDS],
                    help="only this node type (default: all)")
    sp.add_argument("--json", action="store_true",
                    help="print nodes as JSON")
    sp.set_defaults(func=cmd_list)

    sp = sub.add_parser("report", parents=[common],
                        help="Markdown summary from the store")
    sp.add_argument("--out", help="write to this file (default: stdout)")
    sp.set_defaults(func=cmd_report)

    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
