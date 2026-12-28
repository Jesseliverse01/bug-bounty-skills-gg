#!/usr/bin/env python3
"""Local tests for attack-graph.py + vault.py. Dummy data only, no network.

Run:  python3 tests/test_tools.py
Everything happens in a temp dir that is removed afterwards.
Exit 0 = all checks passed, 1 = a check failed.
"""

import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

TOOLS = Path(__file__).resolve().parent.parent
GRAPH = TOOLS / "attack-graph.py"
VAULT = TOOLS / "vault.py"

FAILURES = []


def run(script, *args, cwd):
    return subprocess.run([sys.executable, str(script), *args],
                          cwd=cwd, capture_output=True, text=True)


def check(label, condition, detail=""):
    status = "PASS" if condition else "FAIL"
    print(f"[{status}] {label}" + (f" -- {detail}" if detail and not condition else ""))
    if not condition:
        FAILURES.append(label)


def test_graph(work):
    store = work / "hunt.json"
    s = ["--store", str(store)]

    r = run(GRAPH, "init", *s, cwd=work)
    check("graph init exit 0", r.returncode == 0, r.stderr)
    r = run(GRAPH, "init", *s, cwd=work)
    check("graph init refuses overwrite (exit 2)", r.returncode == 2)

    r = run(GRAPH, "add-goal", *s, "IDOR on invoice API (dummy)", cwd=work)
    check("add-goal -> GOAL-1", r.returncode == 0 and r.stdout.startswith("GOAL-1"), r.stdout + r.stderr)
    r = run(GRAPH, "add-intent", *s, "--goal", "GOAL-1",
            "Replay invoice ids as second account", cwd=work)
    check("add-intent -> INTENT-1", r.returncode == 0 and r.stdout.startswith("INTENT-1"), r.stdout + r.stderr)
    r = run(GRAPH, "add-intent", *s, "--goal", "GOAL-99", "bogus", cwd=work)
    check("add-intent unknown goal rejected (exit 2)", r.returncode == 2)
    r = run(GRAPH, "add-asset", *s, "--kind", "endpoint",
            "https://example.test/api/invoices/{id}", cwd=work)
    check("add-asset -> ASSET-1", r.returncode == 0 and r.stdout.startswith("ASSET-1"), r.stdout + r.stderr)
    r = run(GRAPH, "add-fact", *s, "--intent", "INTENT-1", "--asset", "ASSET-1",
            "Invoice ids are sequential integers",
            "--detail", "token=dummysecretvalue123 seen in request",
            cwd=work)
    check("add-fact -> FACT-1", r.returncode == 0 and r.stdout.startswith("FACT-1"), r.stdout + r.stderr)
    r = run(GRAPH, "add-finding", *s, "--intent", "INTENT-1", "--asset", "ASSET-1",
            "Cross-account invoice read (dummy)",
            "--detail", "attacker got 200 with victim body",
            "--evidence", "vault:invoice-1.txt", cwd=work)
    check("add-finding -> FIND-1", r.returncode == 0 and r.stdout.startswith("FIND-1"), r.stdout + r.stderr)

    raw = store.read_text(encoding="utf-8")
    check("dummy secret redacted before storage",
          "dummysecretvalue123" not in raw and "[REDACTED]" in raw)
    data = json.loads(raw)
    check("finding links intent+asset by id",
          data["findings"][0]["intent_id"] == "INTENT-1"
          and data["findings"][0]["asset_id"] == "ASSET-1")
    check("severity defaults to defer to triage",
          data["findings"][0]["severity"] == "defer to triage")

    r = run(GRAPH, "list", *s, cwd=work)
    check("list shows all node types",
          r.returncode == 0 and all(x in r.stdout for x in
                                    ("GOAL-1", "INTENT-1", "FACT-1", "FIND-1", "ASSET-1")),
          r.stdout)
    r = run(GRAPH, "list", *s, "--type", "finding", "--json", cwd=work)
    check("list --type finding --json parses",
          r.returncode == 0 and len(json.loads(r.stdout)["findings"]) == 1)

    r = run(GRAPH, "report", *s, cwd=work)
    check("report renders goal/intent/fact/finding/asset from data",
          r.returncode == 0 and all(x in r.stdout for x in (
              "GOAL-1", "INTENT-1", "FACT-1", "FIND-1", "ASSET-1",
              "Cross-account invoice read (dummy)", "defer to triage")),
          r.stdout)
    check("report does not leak dummy secret",
          "dummysecretvalue123" not in r.stdout)

    out = work / "GRAPH.md"
    r = run(GRAPH, "report", *s, "--out", str(out), cwd=work)
    check("report --out writes file",
          r.returncode == 0 and out.is_file() and "FIND-1" in out.read_text(encoding="utf-8"))

    r = run(GRAPH, "list", "--store", str(work / "nope.json"), cwd=work)
    check("list on missing store exit 2", r.returncode == 2)
    r = run(GRAPH, "--help", cwd=work)
    check("graph --help exit 0", r.returncode == 0 and "add-finding" in r.stdout)


def test_vault(work):
    vault = work / "vault"
    v = ["--vault", str(vault)]
    secret = "dummysecretvalue123"
    src = work / "invoice-1.txt"
    src.write_text(
        "GET /api/invoices/1 HTTP/1.1\n"
        f"Authorization: Bearer {secret}\n"
        f"Cookie: session={secret}\n"
        f"api_key={secret}\n"
        "status: 200 victim body\n", encoding="utf-8")

    r = run(VAULT, "capture", str(src), *v, "--note", "dummy capture", cwd=work)
    check("vault capture exit 0", r.returncode == 0, r.stdout + r.stderr)
    stored = (vault / "invoice-1.txt").read_text(encoding="utf-8")
    check("dummy secret redacted in stored copy",
          secret not in stored and "[REDACTED]" in stored, stored)
    check("non-secret content survives redaction",
          "status: 200 victim body" in stored)

    manifest = json.loads((vault / "manifest.json").read_text(encoding="utf-8"))
    entry = manifest["entries"][0]
    digest = hashlib.sha256((vault / "invoice-1.txt").read_bytes()).hexdigest()
    check("manifest sha256 matches stored file", entry["sha256"] == digest)
    check("manifest marks redacted=true", entry["redacted"] is True)
    sums = (vault / "sha256sums.txt").read_text(encoding="utf-8")
    check("sha256sums.txt has hash + name",
          sums.strip() == f"{digest}  invoice-1.txt", sums)

    r = run(VAULT, "capture", str(src), *v, cwd=work)
    check("overwrite same name refused (exit 2)", r.returncode == 2, r.stdout + r.stderr)
    check("refused overwrite left file untouched",
          hashlib.sha256((vault / "invoice-1.txt").read_bytes()).hexdigest() == digest)

    r = run(VAULT, "verify", *v, cwd=work)
    check("verify OK before tamper", r.returncode == 0 and "VERIFY OK" in r.stdout, r.stdout)

    # Tamper exactly one byte, same length.
    path = vault / "invoice-1.txt"
    data = bytearray(path.read_bytes())
    data[0] ^= 0x01
    path.write_bytes(bytes(data))
    r = run(VAULT, "verify", *v, cwd=work)
    check("verify detects 1-byte tamper (exit 1)",
          r.returncode == 1 and "VERIFY FAILED" in r.stdout
          and "sha256 mismatch" in r.stdout, r.stdout)

    # Restore, then drop an unmanifested file in: also a failure.
    data[0] ^= 0x01
    path.write_bytes(bytes(data))
    (vault / "sneaky.txt").write_text("not captured\n", encoding="utf-8")
    r = run(VAULT, "verify", *v, cwd=work)
    check("verify flags unmanifested extra file (exit 1)",
          r.returncode == 1 and "sneaky.txt" in r.stdout, r.stdout)
    (vault / "sneaky.txt").unlink()
    r = run(VAULT, "verify", *v, cwd=work)
    check("verify OK again after restore", r.returncode == 0, r.stdout)

    # Binary capture: byte-for-byte, not redacted, still write-once.
    blob = work / "shot.bin"
    blob.write_bytes(b"\x89PNG\x00\x01\x02dummy")
    r = run(VAULT, "capture", str(blob), *v, cwd=work)
    check("binary capture exit 0", r.returncode == 0, r.stdout + r.stderr)
    check("binary stored byte-for-byte",
          (vault / "shot.bin").read_bytes() == b"\x89PNG\x00\x01\x02dummy")

    r = run(VAULT, "capture", str(work / "missing.txt"), *v, cwd=work)
    check("capture missing file exit 2", r.returncode == 2)
    r = run(VAULT, "capture", str(src), *v, "--name", "../escape.txt", cwd=work)
    check("capture path-escape name rejected (exit 2)", r.returncode == 2)
    r = run(VAULT, "list", *v, cwd=work)
    check("list shows both captures",
          r.returncode == 0 and "invoice-1.txt" in r.stdout and "shot.bin" in r.stdout,
          r.stdout)
    r = run(VAULT, "--help", cwd=work)
    check("vault --help exit 0", r.returncode == 0 and "capture" in r.stdout)


def main():
    with tempfile.TemporaryDirectory(prefix="dsh-tools-test-") as tmp:
        work = Path(tmp)
        test_graph(work)
        test_vault(work)
    if FAILURES:
        print(f"\n{len(FAILURES)} check(s) FAILED: {', '.join(FAILURES)}")
        return 1
    print("\nAll checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
