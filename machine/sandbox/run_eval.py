#!/usr/bin/env python3
"""Sandbox eval harness: starts lab.py on a free 127.0.0.1 port, runs
one detection per bug class, writes ../SANDBOX-COVERAGE.md as it
actually happened, then shuts the lab down itself.
127.0.0.1 is the only target. Exit 0 when everything passes, 1 on any FAIL.
"""
import datetime
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
COVERAGE = HERE.parent / "SANDBOX-COVERAGE.md"
TOOL_DIRS = [os.environ.get("HUNT_MACHINE_BIN", ""),
             str(Path.home() / "workspace/hunt-machine/bin"),
             str(HERE.parent / "bin")]

# proxy-free opener: the target is loopback only
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def find_tool(name):
    for d in TOOL_DIRS:
        if d and (Path(d) / name).is_file() and os.access(Path(d) / name, os.X_OK):
            return str(Path(d) / name)
    return shutil.which(name)


def child_env():
    env = {k: v for k, v in os.environ.items()
           if k.lower() not in ("http_proxy", "https_proxy", "all_proxy")}
    env["NO_PROXY"] = env["no_proxy"] = "127.0.0.1,localhost"
    return env


def http_get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with OPENER.open(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def run(cmd, stdin=None, timeout=180):
    try:
        p = subprocess.run(cmd, input=stdin, capture_output=True, text=True,
                           timeout=timeout, env=child_env())
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"").decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        return None, out + f"\n[TIMEOUT {timeout}s]"
    except OSError as e:
        return None, f"[exec error: {e}]"


def snippet(text, needle=None, width=300):
    text = " ".join(text.split())
    if needle and needle.lower() in text.lower():
        i = text.lower().index(needle.lower())
        return text[max(0, i - 60):i + width]
    return text[:width]


def dalfox_scan(dalfox, url):
    return run([dalfox, "pipe", "--silence", "--no-color", "--no-spinner",
                "--skip-headless", "--skip-bav", "--skip-mining-all",
                "-w", "20", "--timeout", "5", "--limit-result", "1"],
               stdin=url + "\n", timeout=180)


def is_xss_finding(out):
    low = out.lower()
    return any(m in low for m in ("[poc]", "[v]", "[r]", "verified", "reflected xss", "xss")) \
        and "no xss" not in low and "not vulnerable" not in low


def main():
    results = []  # (class, pass, method, evidence)
    lab = subprocess.Popen([sys.executable, str(HERE / "lab.py"), "0"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        line = lab.stdout.readline().strip()
        if not line.startswith("PORT="):
            print(f"lab failed to start: {line}", file=sys.stderr)
            return 1
        port = int(line.split("=", 1)[1])
        base = f"http://127.0.0.1:{port}"
        print(f"lab: {base}")

        dalfox, nuclei, sqlmap = find_tool("dalfox"), find_tool("nuclei"), find_tool("sqlmap")
        for name, path in (("dalfox", dalfox), ("nuclei", nuclei), ("sqlmap", sqlmap),
                           ("arjun", find_tool("arjun")),
                           ("interactsh-client", find_tool("interactsh-client"))):
            print(f"tool {name}: {path or 'tool not installed'}")

        # 1. XSS via dalfox
        if dalfox:
            rc, out = dalfox_scan(dalfox, f"{base}/xss?q=test")
            ok = is_xss_finding(out)
            results.append(("XSS (reflected)", ok, "dalfox pipe to /xss?q=test",
                            snippet(out, "poc") or f"rc={rc} empty output"))
        else:
            _, body = http_get(f"{base}/xss?q=" + urllib.parse.quote("<script>alert(1)</script>"))
            results.append(("XSS (reflected)", "<script>alert(1)</script>" in body,
                            "dalfox not installed; manual HTTP check for unescaped reflection",
                            snippet(body, "script")))

        # 2. SQLi via sqlmap / manual
        if sqlmap:
            rc, out = run([sqlmap, "-u", f"{base}/sqli?id=1", "--batch",
                           "--level=1", "--risk=1", "--timeout=10", "--retries=1",
                           "--disable-coloring"], timeout=300)
            ok = "is vulnerable" in out.lower() or "parameter 'id'" in out.lower() and "injectable" in out.lower()
            results.append(("SQLi", ok, "sqlmap batch level=1 risk=1 against /sqli?id=1",
                            snippet(out, "vulnerable")))
        else:
            _, base_body = http_get(f"{base}/sqli?id=1")
            _, err_body = http_get(f"{base}/sqli?id=" + urllib.parse.quote("1'"))
            _, union_body = http_get(f"{base}/sqli?id=" + urllib.parse.quote(
                "0 UNION SELECT id,name,email FROM users"))
            ok = ("SQL error" in err_body) and ("Bob Dummy" in union_body) and ("Bob Dummy" not in base_body)
            results.append(("SQLi", ok,
                            "sqlmap not installed; manual error-based + UNION probe via urllib",
                            f"error: {snippet(err_body, 'SQL error', 160)} | union leaked Bob: {'Bob Dummy' in union_body}"))

        # 3. IDOR manual
        status, body = http_get(f"{base}/api/users/2")
        _, body_hdr = http_get(f"{base}/api/users/3", headers={"X-User-Id": "2"})
        ok = status == 200 and "bob@example.invalid" in body and "carol@example.invalid" in body_hdr
        results.append(("IDOR/BOLA", ok,
                        "urllib GET /api/users/2 with no auth + /api/users/3 with X-User-Id: 2 (ignored by the lab)",
                        snippet(body)))

        # 4. SSRF manual check (loopback only)
        target = urllib.parse.quote(f"{base}/.env", safe="")
        status, body = http_get(f"{base}/ssrf?url={target}")
        ext_status, _ = http_get(f"{base}/ssrf?url=" + urllib.parse.quote("http://example.com/", safe=""))
        ok = status == 200 and "DB_PASSWORD=dummy-not-real" in body
        results.append(("SSRF", ok,
                        "urllib GET /ssrf?url=http://127.0.0.1:<port>/.env",
                        f"{snippet(body, 'DB_PASSWORD', 120)} | non-loopback rejected by lab: HTTP {ext_status}"))

        # 5. Exposed: nuclei + manual
        status, body = http_get(f"{base}/.env")
        manual_ok = status == 200 and "DB_PASSWORD=dummy-not-real" in body
        templates = Path.home() / "nuclei-templates"
        if nuclei and templates.is_dir():
            rc, out = run([nuclei, "-u", base, "-t", str(templates / "http/exposures"),
                           "-tags", "exposure,config", "-silent", "-no-color",
                           "-disable-update-check", "-timeout", "5", "-retries", "1",
                           "-rate-limit", "50"], timeout=300)
            nuclei_ok = bool(out.strip())
            method = "nuclei -tags exposure,config (templates http/exposures) + direct HTTP check of /.env"
            evidence = f"nuclei: {snippet(out, width=220) or 'no finding'} | manual /.env HTTP {status}"
            ok = manual_ok  # pass rests on the manual evidence; nuclei output is recorded as-is
        else:
            method = "nuclei/templates missing (tool not installed); direct HTTP check of /.env"
            evidence = f"manual /.env HTTP {status}: {snippet(body, 'DB_PASSWORD', 120)}"
            ok = manual_ok
        results.append(("Exposed config/log", ok, method, evidence))

        # 6. False positive: the safe /search page must not flag as XSS
        if dalfox:
            rc, out = dalfox_scan(dalfox, f"{base}/search?q=test")
            flagged = is_xss_finding(out)
            results.append(("False-positive check (safe /search)", not flagged,
                            "dalfox pipe to /search?q=test must NOT flag",
                            snippet(out, "poc") or "no finding (empty output/silence)"))
        else:
            _, body = http_get(f"{base}/search?q=" + urllib.parse.quote("<script>alert(1)</script>"))
            results.append(("False-positive check (safe /search)",
                            "<script>alert(1)</script>" not in body,
                            "dalfox not installed; manual HTTP check that output is escaped",
                            snippet(body, "script")))
    finally:
        lab.terminate()
        try:
            lab.wait(timeout=10)
        except subprocess.TimeoutExpired:
            lab.kill()
            lab.wait()

    passed = sum(1 for _, ok, _, _ in results if ok)
    total = len(results)
    date = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=7))).strftime("%Y-%m-%d %H:%M WIB")
    lines = ["# Sandbox Coverage", "",
             f"Date: {date}. Score: {passed}/{total}.", "",
             "Lab: `machine/sandbox/lab.py`, a local Python stdlib lab bound to 127.0.0.1. "
             "It is home-grown, so Juice Shop and every external target stay "
             "untouched. Lab secrets are obvious dummies, and lab SSRF is "
             "restricted to loopback.", "",
             "| Class | Result | Method | Evidence (short) |",
             "|---|---|---|---|"]
    for cls, ok, method, evidence in results:
        ev = evidence.replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {cls} | {'PASS' if ok else 'FAIL'} | {method} | {ev} |")
    lines += ["", "Rerun with `python3 machine/sandbox/run_eval.py`. It starts "
              "the lab on a free port, shuts it down itself, and rewrites this "
              "file. Exit 0 when everything passes, 1 on any FAIL.", ""]
    COVERAGE.write_text("\n".join(lines), encoding="utf-8")

    for cls, ok, method, evidence in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {cls}: {method}\n       {evidence}")
    print(f"Score: {passed}/{total} -> {COVERAGE}")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
