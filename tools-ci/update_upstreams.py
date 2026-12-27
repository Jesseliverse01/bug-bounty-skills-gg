#!/usr/bin/env python3
"""Upstream drift report. Python 3 stdlib + `gh` CLI only.

For each upstream repo below, fetch via `gh api`:
  - default branch
  - latest commit SHA on that branch
  - number of SKILL.md files in the recursive git tree
and compare against the matching local group under skills/ and,
when present, the recorded baseline in upstreams-baseline.json
next to this script (branch, SHA and SKILL.md count from the last
time a human looked and decided the local copy was current).

This script NEVER imports, clones, or overwrites skill content.
Updating stays a decision. The only write it can make is the
baseline file, and only with an explicit --record-baseline.

Note: the upstream count is every SKILL.md in that repo's tree.
The local group may be a curated subset (or carry local additions),
so a non-zero diff is a prompt to look, not proof of staleness.
Drift means the upstream SHA moved since the baseline, or the
counts disagree. Either way a human reads the upstream diff
before anything gets copied in.

Usage:
  update_upstreams.py [repo-root] [--json] [--fail-on-drift]
  update_upstreams.py --fixture FILE [--json] [--fail-on-drift]
  update_upstreams.py --record-baseline
  update_upstreams.py --record-baseline-synced
  update_upstreams.py --self-test

The report names the exact skill directories that differ
(upstream-only and local-only), not just the count gap, so a
reviewer can decide about named skills instead of a number.
--record-baseline-synced records a baseline only for upstreams
that are in sync; drifted upstreams stay unbaselined on purpose,
so recording progress on the clean ones never hides the rest.

Repo root defaults to the parent directory of this script's folder.
--fixture reads upstream answers from a JSON file instead of the
network, shaped {"owner/repo": {"branch": ..., "sha": ...,
"skill_count": ..., "truncated": false}}. That is the offline test
path; fixtures/upstream-drift-fixture.json is a sample.

Exit: 0 when every upstream was checked (and no drift, if
--fail-on-drift was given); 1 when any check errored; 3 when
--fail-on-drift found drift. self-test 0 only when the offline
fixture math checks out.
"""

import datetime
import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASELINE = HERE / "upstreams-baseline.json"

# (upstream "owner/repo", local group under skills/)
UPSTREAMS = [
    ("trailofbits/skills", "trailofbits"),
    ("pashov/skills", "pashov"),
    ("Cyfrin/solskill", "cyfrin"),
    ("elementalsouls/Claude-BugHunter", "claude-bughunter"),
]

GH_TIMEOUT_SECONDS = 60


def gh_api(path):
    """Run `gh api <path>` and return parsed JSON. Raise on failure."""
    proc = subprocess.run(
        ["gh", "api", path],
        capture_output=True,
        text=True,
        timeout=GH_TIMEOUT_SECONDS,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        raise RuntimeError(
            "gh api %s failed (exit %d): %s"
            % (path, proc.returncode, detail[0] if detail else "no output")
        )
    return json.loads(proc.stdout)


def fetch_upstream(repo):
    """Live upstream state via gh. Raises on failure."""
    meta = gh_api("repos/%s" % repo)
    branch = meta.get("default_branch") or "main"
    commit = gh_api("repos/%s/commits/%s" % (repo, branch))
    sha = commit.get("sha", "?")
    tree = gh_api("repos/%s/git/trees/%s?recursive=1" % (repo, sha))
    entries = tree.get("tree", [])
    skill_entries = [
        e for e in entries
        if e.get("type") == "blob"
        and Path(e.get("path", "")).name == "SKILL.md"
    ]
    return {"branch": branch, "sha": sha,
            "skill_count": len(skill_entries),
            "skill_names": sorted({Path(e["path"]).parent.name
                                   for e in skill_entries}),
            "skill_blob_shas": {
                Path(e["path"]).parent.name: e.get("sha", "")
                for e in skill_entries},
            "truncated": bool(tree.get("truncated"))}


def local_skill_names(root, local_group):
    local_dir = root / "skills" / local_group
    if not local_dir.is_dir():
        return []
    return sorted({p.parent.name
                   for p in local_dir.glob("**/SKILL.md")})


def git_blob_sha(path):
    data = path.read_bytes()
    return hashlib.sha1(
        b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def local_skill_blob_shas(root, local_group):
    local_dir = root / "skills" / local_group
    if not local_dir.is_dir():
        return {}
    return {p.parent.name: git_blob_sha(p)
            for p in local_dir.glob("**/SKILL.md")}


def local_count(root, local_group):
    local_dir = root / "skills" / local_group
    if not local_dir.is_dir():
        return 0
    return len(list(local_dir.glob("**/SKILL.md")))


def load_baseline(path=BASELINE):
    if not path.is_file():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8")).get("upstreams", {})
    except Exception:
        return {}


def assess(repo, local_group, root, upstream, baseline):
    """Build one report row from an upstream state dict."""
    local = local_count(root, local_group)
    diff = upstream["skill_count"] - local
    base = baseline.get(repo)
    sha_moved = bool(base) and base.get("sha") != upstream["sha"]
    if diff == 0 and not sha_moved:
        verdict = "in sync (by count and baseline SHA)" if base else "in sync (by count)"
    elif sha_moved and diff == 0:
        verdict = "upstream moved since baseline, count unchanged"
    elif diff > 0:
        verdict = "upstream has %d more" % diff
    else:
        verdict = "local has %d more" % (-diff)
    upstream_names = upstream.get("skill_names")
    if upstream_names is None:
        upstream_only, local_only = None, None
    else:
        # Local copies may carry a group prefix the upstream does
        # not (claude-bughunter skills are cbh-* locally). Compare
        # canonical names so a rename is not reported as 88
        # missing skills plus 89 extra ones.
        def canonical(name):
            return name[4:] if name.startswith("cbh-") else name
        local_names = {canonical(n)
                       for n in local_skill_names(root, local_group)}
        upstream_set = {canonical(n) for n in upstream_names}
        upstream_only = sorted(upstream_set - local_names)
        local_only = sorted(local_names - upstream_set)
    def canon(name):
        return name[4:] if name.startswith("cbh-") else name
    upstream_shas = {canon(k): v for k, v in
                     (upstream.get("skill_blob_shas") or {}).items()}
    local_shas = {canon(k): v for k, v in
                  local_skill_blob_shas(root, local_group).items()}
    changed = sorted(
        name for name, sha in upstream_shas.items()
        if name in local_shas and sha and sha != local_shas[name])
    identical = sorted(
        name for name, sha in upstream_shas.items()
        if name in local_shas and sha and sha == local_shas[name])
    return {
        "repo": repo,
        "local_group": local_group,
        "branch": upstream["branch"],
        "sha": upstream["sha"],
        "upstream_skill_count": upstream["skill_count"],
        "local_skill_count": local,
        "count_diff": diff,
        "upstream_only_skills": upstream_only,
        "local_only_skills": local_only,
        "content_changed_skills": changed,
        "content_identical_skills": identical,
        "baseline_sha": base.get("sha") if base else None,
        "sha_moved_since_baseline": sha_moved,
        "tree_truncated": upstream.get("truncated", False),
        "drift": bool(diff != 0 or sha_moved),
        "verdict": verdict,
    }


def format_row(row):
    truncated = (" [tree truncated by GitHub, count is a lower bound]"
                 if row["tree_truncated"] else "")
    line = ("%s @ %s %s: upstream %d SKILL.md vs local skills/%s %d "
            "-> %s%s"
            % (row["repo"], row["branch"], row["sha"][:12],
               row["upstream_skill_count"], row["local_group"],
               row["local_skill_count"], row["verdict"], truncated))
    if row.get("upstream_only_skills"):
        line += ("\n    upstream only: "
                 + ", ".join(row["upstream_only_skills"]))
    if row.get("local_only_skills"):
        line += ("\n    local only: "
                 + ", ".join(row["local_only_skills"]))
    if row.get("content_changed_skills"):
        names = row["content_changed_skills"]
        line += ("\n    content differs from upstream (%d): %s"
                 % (len(names), ", ".join(names[:20])
                    + (" ..." if len(names) > 20 else "")))
    if row.get("content_identical_skills"):
        line += ("\n    content identical to upstream: %d"
                 % len(row["content_identical_skills"]))
    return line


def collect(root, fixture=None):
    """Return (rows, errors). Fixture dict replaces the network."""
    baseline = load_baseline()
    rows, errors = [], []
    for repo, local_group in UPSTREAMS:
        try:
            if fixture is not None:
                if repo not in fixture:
                    raise RuntimeError("repo missing from fixture")
                upstream = fixture[repo]
            else:
                upstream = fetch_upstream(repo)
            rows.append(assess(repo, local_group, root, upstream, baseline))
        except FileNotFoundError:
            errors.append({"repo": repo, "error": "gh CLI not found on PATH"})
        except subprocess.TimeoutExpired:
            errors.append({"repo": repo,
                           "error": "gh api timed out after %ds" % GH_TIMEOUT_SECONDS})
        except Exception as exc:  # keep going for the other upstreams
            errors.append({"repo": repo, "error": str(exc)})
    return rows, errors


def record_baseline(root):
    rows, errors = collect(root)
    if errors:
        for err in errors:
            print("%s: ERROR %s" % (err["repo"], err["error"]))
        print("Baseline not recorded: fix the errors first.")
        return 1
    data = {
        "note": ("Recorded by hand with update_upstreams.py "
                 "--record-baseline after reviewing upstream drift. "
                 "Recording a baseline imports nothing."),
        "upstreams": {
            row["repo"]: {"branch": row["branch"], "sha": row["sha"],
                          "skill_count": row["upstream_skill_count"]}
            for row in rows
        },
    }
    BASELINE.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n",
                        encoding="utf-8")
    print("Baseline recorded to %s (%d upstreams). Nothing imported."
          % (BASELINE, len(rows)))
    return 0


def record_baseline_synced(root, fixture=None):
    """Baseline only the in-sync upstreams; leave drift visible."""
    rows, errors = collect(root, fixture=fixture)
    for err in errors:
        print("%s: ERROR %s" % (err["repo"], err["error"]))
    if errors:
        print("Baseline not recorded: fix the errors first.")
        return 1
    synced = [row for row in rows if not row["drift"]]
    drifted = [row for row in rows if row["drift"]]
    existing = {}
    if BASELINE.is_file():
        try:
            existing = json.loads(
                BASELINE.read_text(encoding="utf-8")).get(
                    "upstreams", {})
        except Exception:
            existing = {}
    for row in synced:
        existing[row["repo"]] = {
            "branch": row["branch"], "sha": row["sha"],
            "skill_count": row["upstream_skill_count"]}
    data = {
        "note": ("Recorded with update_upstreams.py "
                 "--record-baseline-synced after reviewing "
                 "upstream drift. Only in-sync upstreams are "
                 "baselined; drifted ones stay unbaselined until "
                 "a human decides. Recording a baseline imports "
                 "nothing."),
        "recorded_at": datetime.date.today().isoformat(),
        "upstreams": existing,
    }
    BASELINE.write_text(json.dumps(data, indent=2, sort_keys=True)
                        + "\n", encoding="utf-8")
    print("Baseline recorded to %s for in-sync upstreams: %s. "
          "Nothing imported."
          % (BASELINE, ", ".join(r["repo"] for r in synced)
             or "none"))
    for row in drifted:
        print("Left unbaselined (drift): %s" % format_row(row))
    return 0


def self_test(root):
    fixture_path = HERE / "fixtures" / "upstream-drift-fixture.json"
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    rows, errors = collect(root, fixture=fixture)
    for row in rows:
        print(format_row(row))
    for err in errors:
        print("%s: ERROR %s" % (err["repo"], err["error"]))
    by_repo = {row["repo"]: row for row in rows}
    ok = (
        not errors
        and len(rows) == len(UPSTREAMS)
        # fixture pins trailofbits one above the local count
        and by_repo["trailofbits/skills"]["count_diff"]
            == fixture["trailofbits/skills"]["skill_count"]
            - by_repo["trailofbits/skills"]["local_skill_count"]
        and all(row["drift"] == (row["count_diff"] != 0
                                 or row["sha_moved_since_baseline"])
                for row in rows)
    )
    print("self-test: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


def main(argv):
    args = argv[1:]
    as_json = "--json" in args
    fail_on_drift = "--fail-on-drift" in args
    args = [a for a in args if a not in ("--json", "--fail-on-drift")]

    root = Path(__file__).resolve().parents[1]
    fixture = None
    if "--self-test" in args:
        return self_test(root)
    if "--record-baseline-synced" in args:
        return record_baseline_synced(root)
    if "--record-baseline" in args:
        return record_baseline(root)
    if "--fixture" in args:
        idx = args.index("--fixture")
        try:
            fixture = json.loads(Path(args[idx + 1]).read_text(encoding="utf-8"))
        except Exception as exc:
            print("bad fixture: %s" % exc, file=sys.stderr)
            return 2
        args = args[:idx] + args[idx + 2:]
    if args:
        root = Path(args[0]).resolve()

    rows, errors = collect(root, fixture=fixture)
    drift = [row for row in rows if row["drift"]]

    if as_json:
        print(json.dumps({
            "repo_root": str(root),
            "mode": "fixture" if fixture is not None else "live",
            "upstreams": rows,
            "errors": errors,
            "drift_count": len(drift),
        }, indent=2, sort_keys=True))
    else:
        print("Upstream drift report (report only, nothing imported)")
        print("Repo root: %s" % root)
        print()
        for row in rows:
            print(format_row(row))
        for err in errors:
            print("%s: ERROR %s" % (err["repo"], err["error"]))
        print()
        if errors:
            print("Done with %d error(s) out of %d upstreams."
                  % (len(errors), len(UPSTREAMS)))
        elif drift:
            print("Done: %d of %d upstreams show drift. "
                  "Review upstream diffs by hand before importing anything."
                  % (len(drift), len(UPSTREAMS)))
        else:
            print("Done: all %d upstreams checked, no drift." % len(UPSTREAMS))

    if errors:
        return 1
    if fail_on_drift and drift:
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
