#!/usr/bin/env python3
"""Version pinning and retest lifecycle for a hunt.

A manifest freezes what was actually tested: target commit or tag,
chain and block and contract addresses for Web3, a hash of the scope
snapshot, SHA-256 of every artifact, tool versions, and the status of
each finding (open, fixed, retest, closed). Later, diff two manifests
to see what moved, verify artifact hashes, and walk findings through
the retest lifecycle with a recorded history.

Config snapshots pin deployment and runtime configuration the same
way artifacts are pinned: each --config-file is hashed, and JSON
configs also record their flattened keys with secret-looking values
redacted, so a retest diff shows which config keys moved without
leaking values.

Usage:
  manifest.py create --out manifest.json --target-name example \
      --commit abc123 --scope-file scope.txt \
      --artifact findings.json --tool nuclei=3.2.0 \
      --config-file deployment.json \
      --finding F-1:"Cross-account invoice read":open
  manifest.py create --out manifest.json --chain base --block 21000000 \
      --contract 0xabc...:Vault --artifact fork-test.log
  manifest.py verify manifest.json
  manifest.py diff manifest-old.json manifest-new.json [--json]
  manifest.py set-status manifest.json F-1 fixed --note "patched in v2"
  manifest.py set-status manifest.json F-1 retest
  manifest.py set-status manifest.json F-1 closed --note "retest clean"

Status moves allowed: open -> fixed/closed, fixed -> retest/open,
retest -> closed/open/fixed, closed -> open (regression).
Exit codes: 0 ok, 1 verify/diff found changes or a move was refused,
2 bad input. Stdlib only, no network.
"""

import argparse
import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    from zoneinfo import ZoneInfo
    WIB = ZoneInfo("Asia/Jakarta")
except Exception:
    WIB = timezone(timedelta(hours=7), name="WIB")

STATUSES = ("open", "fixed", "retest", "closed")
TRANSITIONS = {
    "open": {"fixed", "closed"},
    "fixed": {"retest", "open"},
    "retest": {"closed", "open", "fixed"},
    "closed": {"open"},
}


def now_wib_iso():
    return datetime.now(WIB).isoformat(timespec="seconds")


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def artifact_entry(path, base_dir=None):
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"artifact not found: {path}")
    shown = str(p)
    if base_dir is not None:
        try:
            shown = str(p.resolve().relative_to(Path(base_dir).resolve()))
        except ValueError:
            shown = str(p)
    return {"path": shown, "sha256": sha256_file(p),
            "size": p.stat().st_size}


SECRET_KEY_MARKERS = ("key", "secret", "token", "password", "private",
                      "seed", "mnemonic", "credential")


def _flatten_config(value, prefix=""):
    rows = {}
    if isinstance(value, dict):
        for key in sorted(value):
            rows.update(_flatten_config(
                value[key], f"{prefix}.{key}" if prefix else str(key)))
    elif isinstance(value, list):
        rows[prefix] = f"list[{len(value)}]"
    else:
        leaf = prefix.rsplit(".", 1)[-1].lower()
        if any(marker in leaf for marker in SECRET_KEY_MARKERS):
            rows[prefix] = "<redacted>"
        else:
            rows[prefix] = value
    return rows


def config_entry(path, base_dir=None):
    entry = artifact_entry(path, base_dir)
    entry["keys"] = {}
    try:
        parsed = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return entry
    if isinstance(parsed, dict):
        entry["keys"] = _flatten_config(parsed)
    return entry


def build_manifest(target_name="", commit="", tag="", chain="",
                   block=None, contracts=None, scope_text=None,
                   scope_source="", artifacts=None, tools=None,
                   findings=None, base_dir=None, config_files=None):
    contract_rows = []
    for raw in contracts or []:
        if isinstance(raw, dict):
            contract_rows.append({"address": str(raw.get("address", "")),
                                  "label": str(raw.get("label", ""))})
        else:
            address, _, label = str(raw).partition(":")
            contract_rows.append({"address": address.strip(),
                                  "label": label.strip()})
    contract_rows.sort(key=lambda c: c["address"].lower())

    finding_rows = []
    for raw in findings or []:
        if isinstance(raw, dict):
            row = {"id": str(raw.get("id", "")),
                   "title": str(raw.get("title", "")),
                   "status": str(raw.get("status", "open")).lower()}
        else:
            parts = str(raw).split(":", 2)
            row = {"id": parts[0].strip(),
                   "title": parts[1].strip() if len(parts) > 1 else "",
                   "status": (parts[2].strip().lower()
                              if len(parts) > 2 else "open")}
        if not row["id"]:
            raise ValueError("finding needs an id")
        if row["status"] not in STATUSES:
            raise ValueError(f"finding {row['id']}: status must be one of "
                             f"{', '.join(STATUSES)}")
        row["history"] = [{"status": row["status"], "at_wib": now_wib_iso(),
                           "note": "recorded at manifest creation"}]
        finding_rows.append(row)
    ids = [r["id"] for r in finding_rows]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate finding id in manifest")
    finding_rows.sort(key=lambda r: r["id"])

    artifact_rows = [artifact_entry(a, base_dir) for a in artifacts or []]
    artifact_rows.sort(key=lambda a: a["path"])

    scope = None
    if scope_text is not None:
        lines = [ln.strip() for ln in scope_text.splitlines() if ln.strip()]
        scope = {"source": scope_source, "sha256": sha256_text(scope_text),
                 "lines": lines}

    return {
        "tool": "manifest.py",
        "version": 1,
        "created_at_wib": now_wib_iso(),
        "target": {"name": target_name, "commit": commit, "tag": tag,
                   "chain": chain,
                   "block": int(block) if block not in (None, "") else None,
                   "contracts": contract_rows},
        "scope": scope,
        "config": sorted((config_entry(c, base_dir)
                           for c in config_files or []),
                          key=lambda c: c["path"]),
        "artifacts": artifact_rows,
        "tools": dict(sorted((tools or {}).items())),
        "findings": finding_rows,
    }


def load_manifest(path):
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"manifest not found: {path}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"manifest does not parse as JSON: {path}: {exc}")
    if not isinstance(data, dict) or data.get("tool") != "manifest.py":
        raise ValueError(f"not a manifest.py manifest: {path}")
    return data


def save_manifest(path, data):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n",
                   encoding="utf-8")
    tmp.replace(p)


def verify_manifest(data, base_dir):
    """Return list of problems; empty means every hash still matches."""
    problems = []
    for artifact in data.get("artifacts", []):
        path = Path(artifact["path"])
        if not path.is_absolute():
            path = Path(base_dir) / path
        if not path.is_file():
            problems.append(f"missing artifact: {artifact['path']}")
        elif sha256_file(path) != artifact["sha256"]:
            problems.append(f"hash changed: {artifact['path']}")
    for config in data.get("config", []):
        path = Path(config["path"])
        if not path.is_absolute():
            path = Path(base_dir) / path
        if not path.is_file():
            problems.append(f"missing config: {config['path']}")
        elif sha256_file(path) != config["sha256"]:
            problems.append(f"config hash changed: {config['path']}")
    scope = data.get("scope")
    if scope and scope.get("source"):
        source = Path(scope["source"])
        if not source.is_absolute():
            source = Path(base_dir) / source
        if source.is_file():
            if sha256_text(source.read_text(encoding="utf-8")) != scope["sha256"]:
                problems.append("scope snapshot hash changed: "
                                f"{scope['source']}")
        # a missing scope file is not fatal: the snapshot lines are kept
    return problems


def diff_manifests(old, new):
    diff = {"target": {}, "scope_changed": False,
            "artifacts": {"added": [], "removed": [], "changed": []},
            "config": {"added": [], "removed": [], "changed": [],
                       "keys_changed": {}},
            "tools": {"added": {}, "removed": {}, "changed": {}},
            "findings": {"added": [], "removed": [], "status_changed": []}}
    for key in ("name", "commit", "tag", "chain", "block"):
        before, after = old["target"].get(key), new["target"].get(key)
        if before != after:
            diff["target"][key] = {"from": before, "to": after}
    old_contracts = {c["address"].lower(): c
                     for c in old["target"].get("contracts", [])}
    new_contracts = {c["address"].lower(): c
                     for c in new["target"].get("contracts", [])}
    if old_contracts != new_contracts:
        diff["target"]["contracts"] = {
            "added": sorted(set(new_contracts) - set(old_contracts)),
            "removed": sorted(set(old_contracts) - set(new_contracts))}
    old_scope = (old.get("scope") or {}).get("sha256")
    new_scope = (new.get("scope") or {}).get("sha256")
    diff["scope_changed"] = old_scope != new_scope

    old_art = {a["path"]: a["sha256"] for a in old.get("artifacts", [])}
    new_art = {a["path"]: a["sha256"] for a in new.get("artifacts", [])}
    diff["artifacts"]["added"] = sorted(set(new_art) - set(old_art))
    diff["artifacts"]["removed"] = sorted(set(old_art) - set(new_art))
    diff["artifacts"]["changed"] = sorted(
        p for p in set(old_art) & set(new_art) if old_art[p] != new_art[p])

    old_cfg = {c["path"]: c for c in old.get("config", [])}
    new_cfg = {c["path"]: c for c in new.get("config", [])}
    diff["config"]["added"] = sorted(set(new_cfg) - set(old_cfg))
    diff["config"]["removed"] = sorted(set(old_cfg) - set(new_cfg))
    diff["config"]["changed"] = sorted(
        p for p in set(old_cfg) & set(new_cfg)
        if old_cfg[p]["sha256"] != new_cfg[p]["sha256"])
    for path in diff["config"]["changed"]:
        old_keys = old_cfg[path].get("keys", {})
        new_keys = new_cfg[path].get("keys", {})
        moved = {}
        for key in sorted(set(old_keys) | set(new_keys)):
            if old_keys.get(key) != new_keys.get(key):
                moved[key] = {"from": old_keys.get(key),
                              "to": new_keys.get(key)}
        if moved:
            diff["config"]["keys_changed"][path] = moved

    old_tools, new_tools = old.get("tools", {}), new.get("tools", {})
    diff["tools"]["added"] = {k: new_tools[k] for k in
                              sorted(set(new_tools) - set(old_tools))}
    diff["tools"]["removed"] = {k: old_tools[k] for k in
                                sorted(set(old_tools) - set(new_tools))}
    diff["tools"]["changed"] = {
        k: {"from": old_tools[k], "to": new_tools[k]}
        for k in sorted(set(old_tools) & set(new_tools))
        if old_tools[k] != new_tools[k]}

    old_find = {f["id"]: f for f in old.get("findings", [])}
    new_find = {f["id"]: f for f in new.get("findings", [])}
    diff["findings"]["added"] = sorted(set(new_find) - set(old_find))
    diff["findings"]["removed"] = sorted(set(old_find) - set(new_find))
    diff["findings"]["status_changed"] = [
        {"id": fid, "from": old_find[fid]["status"],
         "to": new_find[fid]["status"]}
        for fid in sorted(set(old_find) & set(new_find))
        if old_find[fid]["status"] != new_find[fid]["status"]]
    diff["changed"] = bool(
        diff["target"] or diff["scope_changed"]
        or any(diff["artifacts"].values())
        or any(diff["config"].values())
        or any(diff["tools"].values())
        or any(diff["findings"].values()))
    return diff


def set_status(data, finding_id, status, note=""):
    """Move one finding through the lifecycle. Returns the finding."""
    status = status.strip().lower()
    if status not in STATUSES:
        raise ValueError(f"status must be one of {', '.join(STATUSES)}")
    for finding in data.get("findings", []):
        if finding["id"] == finding_id:
            current = finding["status"]
            if status == current:
                raise ValueError(f"{finding_id} is already {status}")
            if status not in TRANSITIONS[current]:
                allowed = ", ".join(sorted(TRANSITIONS[current]))
                raise ValueError(f"{finding_id}: {current} -> {status} is "
                                 f"not allowed (allowed: {allowed})")
            finding["status"] = status
            finding.setdefault("history", []).append(
                {"status": status, "at_wib": now_wib_iso(),
                 "note": note or f"{current} -> {status}"})
            return finding
    raise ValueError(f"no finding with id {finding_id}")


def render_diff(diff):
    if not diff["changed"]:
        return "manifests match: no target, scope, artifact, tool, or "\
               "finding changes\n"
    lines = []
    for key, change in diff["target"].items():
        lines.append(f"target {key}: {change}")
    if diff["scope_changed"]:
        lines.append("scope snapshot changed")
    for kind in ("added", "removed", "changed"):
        for path in diff["artifacts"][kind]:
            lines.append(f"artifact {kind}: {path}")
    for kind in ("added", "removed", "changed"):
        for path in diff.get("config", {}).get(kind, []):
            lines.append(f"config {kind}: {path}")
    for path, moved in diff.get("config", {}).get(
            "keys_changed", {}).items():
        for key, change in moved.items():
            lines.append(f"config key {path}:{key} "
                         f"{change['from']!r} -> {change['to']!r}")
    for kind in ("added", "removed", "changed"):
        for name, value in diff["tools"][kind].items():
            lines.append(f"tool {kind}: {name} {value}")
    for fid in diff["findings"]["added"]:
        lines.append(f"finding added: {fid}")
    for fid in diff["findings"]["removed"]:
        lines.append(f"finding removed: {fid}")
    for change in diff["findings"]["status_changed"]:
        lines.append(f"finding {change['id']}: {change['from']} -> "
                     f"{change['to']}")
    return "\n".join(lines) + "\n"


def cmd_create(args):
    tools = {}
    for raw in args.tool or []:
        name, sep, version = raw.partition("=")
        if not sep or not name.strip():
            print(f"error: --tool needs name=version, got {raw!r}",
                  file=sys.stderr)
            return 2
        tools[name.strip()] = version.strip()
    scope_text = None
    if args.scope_file:
        try:
            scope_text = Path(args.scope_file).read_text(encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot read scope file: {exc}", file=sys.stderr)
            return 2
    out = Path(args.out)
    try:
        data = build_manifest(
            target_name=args.target_name, commit=args.commit, tag=args.tag,
            chain=args.chain, block=args.block, contracts=args.contract,
            scope_text=scope_text, scope_source=args.scope_file or "",
            artifacts=args.artifact, tools=tools, findings=args.finding,
            base_dir=out.resolve().parent,
            config_files=args.config_file)
        save_manifest(out, data)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"manifest written: {out} "
          f"({len(data['artifacts'])} artifacts, "
          f"{len(data['findings'])} findings)")
    return 0


def cmd_verify(args):
    try:
        data = load_manifest(args.manifest)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    base = Path(args.base_dir) if args.base_dir else \
        Path(args.manifest).resolve().parent
    problems = verify_manifest(data, base)
    if problems:
        for problem in problems:
            print(f"[FAIL] {problem}")
        return 1
    print(f"[PASS] {len(data.get('artifacts', []))} artifact hashes match")
    return 0


def cmd_diff(args):
    try:
        diff = diff_manifests(load_manifest(args.old),
                              load_manifest(args.new))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(diff, indent=2))
    else:
        sys.stdout.write(render_diff(diff))
    return 1 if diff["changed"] else 0


def cmd_set_status(args):
    try:
        data = load_manifest(args.manifest)
        finding = set_status(data, args.finding_id, args.status, args.note)
        save_manifest(args.manifest, data)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"{finding['id']}: {finding['status']}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Pin versions and track retest status for a hunt. "
                    "Offline, stdlib only.")
    sub = parser.add_subparsers(dest="command", required=True)

    create = sub.add_parser("create", help="write a new manifest")
    create.add_argument("--out", required=True)
    create.add_argument("--target-name", default="")
    create.add_argument("--commit", default="")
    create.add_argument("--tag", default="")
    create.add_argument("--chain", default="")
    create.add_argument("--block", type=int, default=None)
    create.add_argument("--contract", action="append",
                        help="address or address:label, repeatable")
    create.add_argument("--scope-file")
    create.add_argument("--artifact", action="append",
                        help="file to hash, repeatable")
    create.add_argument("--config-file", action="append",
                        help="deployment/runtime config to snapshot, "
                             "repeatable; JSON keys recorded with "
                             "secret-looking values redacted")
    create.add_argument("--tool", action="append",
                        help="name=version, repeatable")
    create.add_argument("--finding", action="append",
                        help="id:title:status, repeatable")
    create.set_defaults(func=cmd_create)

    verify = sub.add_parser("verify", help="recheck artifact hashes")
    verify.add_argument("manifest")
    verify.add_argument("--base-dir")
    verify.set_defaults(func=cmd_verify)

    diff = sub.add_parser("diff", help="diff two manifests")
    diff.add_argument("old")
    diff.add_argument("new")
    diff.add_argument("--json", action="store_true")
    diff.set_defaults(func=cmd_diff)

    status = sub.add_parser("set-status", help="move a finding status")
    status.add_argument("manifest")
    status.add_argument("finding_id")
    status.add_argument("status", choices=STATUSES)
    status.add_argument("--note", default="")
    status.set_defaults(func=cmd_set_status)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
