#!/usr/bin/env python3
"""vulnexgg daemon: queue, inbox trigger, resumable stages.

Usage:
  daemon.py enqueue --queue q.json --target example.test \
      --scope-file scope.txt --surface surface.json --workdir runs/x
  daemon.py run-once --queue q.json
  daemon.py watch --queue q.json --inbox inbox/ --once
  daemon.py status --queue q.json

Stages per job: scope -> recon -> hypothesis -> dispatch ->
validate. State persists in the queue file after every stage, so a
restart resumes instead of repeating finished work. Recon here is
scope-gated surface intake; live recon stays in recon.sh behind the
same scope file. No submit stage exists.
"""
import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import auto_machine as am  # noqa: E402
from observability import EventLog  # noqa: E402

STAGES = ["scope", "recon", "hypothesis", "dispatch", "validate"]


def load_queue(path):
    if Path(path).exists():
        return json.loads(Path(path).read_text())
    return {"jobs": []}


def save_queue(path, queue):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(queue, indent=2))


def enqueue(queue, job):
    job.setdefault("id", f"job-{int(time.time())}-{len(queue['jobs'])}")
    job.setdefault("stages_done", [])
    job.setdefault("status", "queued")
    queue["jobs"].append(job)
    return job


def run_job(job):
    workdir = Path(job["workdir"])
    workdir.mkdir(parents=True, exist_ok=True)
    guard = am.resource_guard(workdir)
    if not guard["ok"]:
        job["status"] = "blocked-resource"
        job["resource_guard"] = guard
        return job
    for stage in STAGES:
        if stage in job["stages_done"]:
            continue
        if stage == "scope":
            gate = am.scope_check(job["target"], job["scope_file"])
            job["scope_gate"] = gate
            if not gate["in_scope"]:
                job["status"] = "blocked-scope"
                return job
        elif stage == "recon":
            surface = job.get("surface")
            if not surface or not Path(surface).exists():
                job["status"] = "blocked-recon"
                job["reason"] = "no surface file; run recon.sh first"
                return job
            job["surface_items"] = len(json.loads(
                Path(surface).read_text()).get("assets", []))
        elif stage == "hypothesis":
            ranked = am.hypothesis_rank(job["surface"], top=10)
            job["hypotheses"] = ranked["hypotheses"]
            if not ranked["ok"]:
                job["status"] = "blocked-hypothesis"
                return job
        elif stage == "dispatch":
            job["dispatch"] = am.dispatch_hypotheses(
                job.get("hypotheses", []), workdir,
                lab=bool(job.get("lab")))
        elif stage == "validate":
            findings = job.get("findings")
            if findings and Path(findings).exists():
                job["validation"] = am.auto_validate(
                    findings, job["scope_file"], workdir)
                job["status"] = ("validated" if job["validation"]["ok"]
                                 else "blocked-validation")
            else:
                job["status"] = "awaiting-findings"
        job["stages_done"].append(stage)
    if job["status"] == "queued":
        job["status"] = "done"
    EventLog(Path(workdir) / "events.jsonl").event(
        "daemon.job", job=job["id"], status=job["status"],
        stages=len(job["stages_done"]))
    am.notify(f"daemon job {job['id']}: {job['status']}", workdir)
    return job


def main(argv=None):
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("enqueue", "run-once", "watch", "status"):
        p = sub.add_parser(name)
        p.add_argument("--queue", required=True)
        if name == "enqueue":
            p.add_argument("--target", required=True)
            p.add_argument("--scope-file", required=True)
            p.add_argument("--surface")
            p.add_argument("--findings")
            p.add_argument("--workdir", required=True)
            p.add_argument("--lab", action="store_true")
        if name == "watch":
            p.add_argument("--inbox", required=True)
            p.add_argument("--once", action="store_true")
            p.add_argument("--interval", type=int, default=30)
    args = parser.parse_args(argv)
    queue = load_queue(args.queue)
    if args.cmd == "enqueue":
        job = enqueue(queue, {"target": args.target,
                              "scope_file": args.scope_file,
                              "surface": args.surface,
                              "findings": args.findings,
                              "workdir": args.workdir, "lab": args.lab})
        save_queue(args.queue, queue)
        print(json.dumps(job, indent=2))
    elif args.cmd == "status":
        print(json.dumps(queue, indent=2))
    elif args.cmd == "run-once":
        for job in queue["jobs"]:
            if job["status"] in ("queued", "blocked-resource"):
                run_job(job)
                save_queue(args.queue, queue)
        print(json.dumps(queue, indent=2))
    elif args.cmd == "watch":
        while True:
            inbox = Path(args.inbox)
            inbox.mkdir(parents=True, exist_ok=True)
            for drop in sorted(inbox.glob("*.json")):
                job = json.loads(drop.read_text())
                enqueue(queue, job)
                drop.rename(drop.with_suffix(".queued"))
            save_queue(args.queue, queue)
            for job in queue["jobs"]:
                if job["status"] == "queued":
                    run_job(job)
                    save_queue(args.queue, queue)
            if args.once:
                break
            time.sleep(args.interval)
        print(json.dumps(queue, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
