#!/usr/bin/env python3
"""Public benchmark lab runner with an honest denominator.

Every case is accounted: total, runnable, build-failed,
start-failed, solved, unsolved. Solve rate is reported over
runnable cases AND over total cases; a headline rate over a
partial denominator is refused. Cases are declarative local
fixtures (pattern present or absent), deterministic, no network,
no model. Pattern idea adapted from Armur-Ai/Pentest-Swarm-AI
(AGPL-3.0, pointer only); original code, no upstream material.
"""
import argparse
import json
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

# Detector classes: pattern that marks the vulnerable shape.
DETECTORS = {
    "sqli-concat": r"(SELECT|INSERT|UPDATE|DELETE)[^;\n]*(\+|%|\.format|f\")",
    "xss-innerhtml": r"innerHTML\s*=\s*[^;\n]*(location|document\.|input|param)",
    "idor-no-owner": r"def\s+\w+\(id\)\s*:\s*\n\s*return\s+\w+\.get\(id\)",
    "ssrf-user-url": r"requests\.get\(\s*(url|target|request\.)",
    "jwt-none": r"verify\s*=\s*False|algorithms\s*=\s*\[\s*['\"]none",
    "reentrancy-call-first": r"\.call\{value:[^}]*\}.*\n.*balances\[",
}


def run_case(case):
    status = case.get("status", "runnable")
    if status in ("build-failed", "start-failed"):
        return {"id": case["id"], "outcome": status}
    detector = DETECTORS.get(case.get("detector", ""))
    if detector is None:
        return {"id": case["id"], "outcome": "start-failed",
                "reason": "unknown detector"}
    found = bool(re.search(detector, case.get("code", ""),
                           re.IGNORECASE | re.MULTILINE))
    expected = bool(case.get("vulnerable"))
    return {"id": case["id"],
            "outcome": "solved" if found == expected else "unsolved",
            "detector_fired": found, "expected_vulnerable": expected}


def _denominator(results):
    total = len(results)
    build_failed = sum(r["outcome"] == "build-failed" for r in results)
    start_failed = sum(r["outcome"] == "start-failed" for r in results)
    solved = sum(r["outcome"] == "solved" for r in results)
    runnable = total - build_failed - start_failed
    unsolved = runnable - solved
    denom = {"total": total, "runnable": runnable,
             "build_failed": build_failed,
             "start_failed": start_failed, "solved": solved,
             "unsolved": unsolved}
    rate_runnable = round(solved / runnable, 4) if runnable else None
    rate_total = round(solved / total, 4) if total else None
    partial = runnable < total
    return {"denominator": denom,
            "solve_rate_runnable": rate_runnable,
            "solve_rate_total": rate_total,
            "headline": (f"{solved}/{runnable} runnable, "
                         f"{solved}/{total} total"
                         if partial else f"{solved}/{total}"),
            "headline_refused_partial": partial,
            "note": ("partial denominator: quote both rates, never "
                     "the runnable rate alone" if partial else
                     "full denominator ran"),
            "results": results}


def run_benchmark(cases):
    return _denominator([run_case(c) for c in cases])


class LabError(Exception):
    """Lab lifecycle failure; outcome says which denominator bin."""

    def __init__(self, outcome, reason):
        super().__init__(reason)
        self.outcome = outcome
        self.reason = reason


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _fetch(url, timeout=3.0):
    req = urllib.request.Request(
        url, headers={"User-Agent": "vulnexgg-benchmark-lab"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(65536).decode(
                "utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(65536).decode("utf-8", "replace")


def _start_lab(lab, port, allow_docker):
    """Start one lab; returns a stop callable. Failures are
    LabError with the honest denominator outcome, never a skip."""
    kind = lab.get("kind", "command")
    if kind == "compose":
        compose = lab.get("compose_file")
        if not compose or not Path(compose).exists():
            raise LabError("build-failed",
                           "compose file not present; lab NOT RUN")
        if not allow_docker:
            raise LabError("build-failed",
                           "docker not allowed (--allow-docker); "
                           "lab NOT RUN")
        if not shutil.which("docker"):
            raise LabError("build-failed",
                           "docker not installed; lab NOT RUN")
        cmd = ["docker", "compose", "-f", compose, "up", "-d"]
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=300)
        if proc.returncode != 0:
            raise LabError("build-failed",
                           f"compose up failed: {proc.stderr[-300:]}")

        def stop_compose():
            subprocess.run(["docker", "compose", "-f", compose,
                            "down", "-v"], capture_output=True,
                           timeout=120)
        return stop_compose
    if kind == "docker":
        if not allow_docker:
            raise LabError("build-failed",
                           "docker not allowed (--allow-docker); "
                           "lab NOT RUN")
        if not shutil.which("docker"):
            raise LabError("build-failed",
                           "docker not installed; lab NOT RUN")
        inner = lab.get("inner_port", lab.get("port", 3000))
        name = f"vulnexgg-bench-{lab['id']}"
        proc = subprocess.run(
            ["docker", "run", "-d", "--rm", "--name", name,
             "-p", f"127.0.0.1:{port}:{inner}", lab["image"]],
            capture_output=True, text=True, timeout=600)
        if proc.returncode != 0:
            raise LabError("build-failed",
                           f"docker run failed: {proc.stderr[-300:]}")

        def stop_docker():
            subprocess.run(["docker", "rm", "-f", name],
                           capture_output=True, timeout=60)
        return stop_docker
    if kind == "command":
        argv = [str(a).replace("{port}", str(port))
                for a in lab["command"]]
        try:
            proc = subprocess.Popen(
                argv, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL)
        except OSError as exc:
            raise LabError("start-failed",
                           f"command failed to start: {exc}") from exc

        def stop_command():
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        return stop_command
    raise LabError("build-failed", f"unknown lab kind {kind!r}")


def run_public_lab(manifest, allow_docker=False, starter=None,
                   fetcher=None, health_timeout_s=30.0):
    """Run public labs (crAPI, Juice Shop, local command labs).

    Lifecycle per lab: start, health-wait, probe each case over
    HTTP, teardown always. A lab that cannot build or start puts
    every one of its cases in that denominator bin with the
    reason; nothing silently leaves the total. Docker labs need
    allow_docker and a docker binary, otherwise they are
    build-failed NOT RUN, never solved-by-absence.
    """
    fetcher = fetcher or _fetch
    results, labs_out = [], []
    for lab in manifest.get("labs", []):
        cases = lab.get("cases", [])
        port = lab.get("port") or _free_port()
        base = f"http://127.0.0.1:{port}"
        stop = None
        try:
            stop = (starter(lab, port) if starter
                    else _start_lab(lab, port, allow_docker))
            deadline = time.monotonic() + health_timeout_s
            health = lab.get("health_path", "/")
            while True:
                try:
                    status, _ = fetcher(base + health)
                    if status < 500:
                        break
                except Exception:
                    pass
                if time.monotonic() > deadline:
                    raise LabError(
                        "start-failed",
                        f"health check {health} never answered "
                        f"within {health_timeout_s}s")
                time.sleep(0.2)
            for case in cases:
                try:
                    status, body = fetcher(base + case["path"])
                except Exception as exc:
                    results.append(
                        {"id": case["id"], "lab": lab["id"],
                         "outcome": "unsolved",
                         "reason": f"probe failed: {exc}"})
                    continue
                ok = status == case.get("expect_status", 200)
                if case.get("expect_contains"):
                    ok = ok and case["expect_contains"] in body
                if case.get("expect_absent"):
                    ok = ok and case["expect_absent"] not in body
                results.append(
                    {"id": case["id"], "lab": lab["id"],
                     "outcome": "solved" if ok else "unsolved",
                     "status": status})
            labs_out.append({"id": lab["id"], "outcome": "ran",
                             "port": port, "cases": len(cases)})
        except LabError as exc:
            for case in cases:
                results.append({"id": case["id"], "lab": lab["id"],
                                "outcome": exc.outcome,
                                "reason": exc.reason})
            labs_out.append({"id": lab["id"], "outcome": exc.outcome,
                             "reason": exc.reason,
                             "cases": len(cases)})
        finally:
            if stop is not None:
                try:
                    stop()
                except Exception:
                    pass
    out = _denominator(results)
    out["labs"] = labs_out
    out["stages"] = {"build": "run", "start": "run",
                     "health": "run", "probe": "run",
                     "teardown": "run", "denominator": "run"}
    return out


def load_cases(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return data["cases"] if isinstance(data, dict) else data


def main(argv=None):
    p = argparse.ArgumentParser(prog="benchmark_lab")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("cases_json")
    pub = sub.add_parser("public")
    pub.add_argument("manifest_json")
    pub.add_argument("--allow-docker", action="store_true")
    pub.add_argument("--health-timeout", type=float, default=30.0)
    sub.add_parser("self-test")
    args = p.parse_args(argv)
    if args.cmd == "self-test":
        out = run_benchmark([
            {"id": "a", "detector": "jwt-none", "vulnerable": True,
             "code": "jwt.decode(t, verify=False)"},
            {"id": "b", "detector": "jwt-none", "vulnerable": True,
             "status": "build-failed"}])
        assert out["denominator"]["total"] == 2
        assert out["headline_refused_partial"] is True
        print("self-test ok")
        return 0
    if args.cmd == "public":
        manifest = json.loads(
            Path(args.manifest_json).read_text(encoding="utf-8"))
        print(json.dumps(run_public_lab(
            manifest, allow_docker=args.allow_docker,
            health_timeout_s=args.health_timeout), indent=2))
        return 0
    print(json.dumps(run_benchmark(load_cases(args.cases_json)),
                     indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
