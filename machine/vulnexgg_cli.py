#!/usr/bin/env python3
"""vulnexgg one-command entry point.

  vulnexgg update [--repo DIR]   git pull --ff-only + drift check
  vulnexgg dashboard ...         local one-page dashboard
  vulnexgg rag build|query ...   local knowledge index
  vulnexgg report ...            humanized finding report
  vulnexgg lint FILE             AI-slop lint
  vulnexgg record ...            packet recorder (own traffic)
  vulnexgg mcp                   MCP server on stdio
  vulnexgg daemon ...            daemon queue commands
  vulnexgg auto init|run|status|report ...  autonomous pentest loop
  vulnexgg delta ingest|har-import|triage|frontier ...  scan ingest, HAR, triage
  vulnexgg status [--log FILE]   observability: metrics + recent events

Install: pipx install .  (from a clone) or pip install .
"""

import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))


def repo_root() -> Path:
    return HERE.parent


def update(argv: list[str]) -> int:
    repo = repo_root()
    if "--repo" in argv:
        repo = Path(argv[argv.index("--repo") + 1])
    pull = subprocess.run(
        ["git", "-C", str(repo), "pull", "--ff-only"], capture_output=True, text=True
    )
    print(pull.stdout.strip() or pull.stderr.strip())
    if pull.returncode != 0:
        print("pull failed; resolve locally, nothing was overwritten", file=sys.stderr)
        return pull.returncode
    drift = repo / "tools-ci" / "update_upstreams.py"
    if drift.exists():
        print("upstream drift check (report only, imports nothing):")
        r = subprocess.run([sys.executable, str(drift)], capture_output=True, text=True)
        print((r.stdout or r.stderr).strip()[:4000])
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    cmd, rest = argv[0], argv[1:]
    if cmd == "update":
        return update(rest)
    if cmd == "dashboard":
        import dashboard

        return dashboard.main(rest)
    if cmd == "rag":
        import knowledge_rag

        return knowledge_rag.main(rest)
    if cmd == "report":
        import human_report

        return human_report.main(rest)
    if cmd == "lint":
        import ai_slop_lint

        return ai_slop_lint.main(rest)
    if cmd == "record":
        import packet_recorder

        return packet_recorder.main(rest)
    if cmd == "mcp":
        import mcp_server

        mcp_server.main()
        return 0
    if cmd == "auto":
        import autonomous

        return autonomous.main(rest)
    if cmd == "delta":
        import artex_delta

        return artex_delta.main(rest)
    if cmd == "status":
        from observability import EventLog

        log = None
        if "--log" in rest:
            log = Path(rest[rest.index("--log") + 1])
        print(json.dumps(EventLog(log).status(), indent=2))
        return 0
    if cmd == "daemon":
        import daemon

        return daemon.main(rest)
    print(f"unknown command: {cmd}\n{__doc__}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
