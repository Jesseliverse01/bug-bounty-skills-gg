#!/usr/bin/env python3
"""Local proof for machine/jsast.py. Static fixture only, no network."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "machine"))
import jsast  # noqa: E402

EXPECTED = {
    "/api/v2/admin/export",                    # decoder calls + concat
    "/api/v2/users/{userId}/sessions",         # template + binding + decoder
    "/api/v2/internal/billing/refund",         # alias decoder + literals
    "/api/v2/health",                          # binding + literal
    "/api/v2/internal/audit/impersonate",      # source map sourcesContent
}


def main():
    source = (HERE / "obfuscated.js").read_text()
    for endpoint in EXPECTED:
        assert endpoint not in source, f"fixture leaks {endpoint} in plain text"
    print("PASS fixture hides every expected endpoint from plain grep")

    report = jsast.analyze(source, str(HERE / "obfuscated.js"))
    found = {item["endpoint"] for item in report["endpoints"]}
    missing = EXPECTED - found
    assert not missing, f"missing {missing}; found {sorted(found)}"
    for item in report["endpoints"]:
        print(f"     {item['endpoint']}  via {item['recovered_via']}")
    print(f"PASS {len(EXPECTED)} hidden endpoints recovered "
          f"(engine={report['engine']}, acorn: {report['acorn_note'] or 'used'})")

    assert report["decoders"]["_0xdec"] == {"array": "_0xarr", "offset": 16}
    assert report["string_arrays"]["_0xarr"] == 8
    methods = {(c["method"], c["endpoint"]) for c in report["call_sites"]}
    assert ("POST", "/api/v2/internal/billing/refund") in methods, methods
    print(f"PASS decoder offset + call sites {sorted(methods)}")

    smap = report["source_map"]
    assert "webpack://app/src/internal/billing.ts" in smap["sources"]
    assert smap["names"] == ["fetchRefund", "loadSessions"]
    assert smap["segments"] == 4 and smap["mapped_lines"] == 2, smap
    print(f"PASS source map decoded: {smap['segments']} segments, "
          f"sources={smap['sources']}")

    # CLI path, the way an operator runs it.
    proc = subprocess.run(
        [sys.executable, str(ROOT / "machine" / "jsast.py"),
         str(HERE / "obfuscated.js")],
        capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    cli = json.loads(proc.stdout)
    assert EXPECTED <= {i["endpoint"] for i in cli["endpoints"]}
    print("PASS CLI emits the same endpoints as JSON")
    print("PASS js-ast lab")


if __name__ == "__main__":
    main()
