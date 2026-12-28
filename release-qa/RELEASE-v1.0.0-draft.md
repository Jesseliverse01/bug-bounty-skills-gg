# Release v1.0.0 draft

Tag and publish stay with the owner. This draft is ready to paste.

## What changed

First tagged release of vulnexgg: 595 skills, hunt machine, MCP server
with 26 tools, daemon, autonomous pentest loop with blackboard view,
proof capsule with machine oracle, OPPLAN/RoE dispatch, dashboard,
packet recorder, knowledge RAG, human report generator in English,
Indonesian, and Chinese, self-fingerprint and attribution discipline.

## Verification

| Check | Result | Evidence |
|---|---|---|
| Metadata matches the release tag | Pending tag | release-qa/check.py |
| Metadata checker tests | Pass | run_tests.py |
| Supported Python versions | 3.10-3.13 matrix | validate workflow |
| Distribution contents | Pass | tools-ci/check_wheel.py |
| Coverage at or above floor | 40 percent, floor 38 | run_tests.py --coverage |
| SBOM, SHA256SUMS, provenance attached | Generated locally | release-qa/sbom.py |

## Independent review

- Scope reviewed: release metadata, CI matrix, coverage gate, SBOM.
- Version or commit reviewed: see provenance.json at tag time.
- Reviewer: external technical review, 28 December 2026.
- Exceptions and out-of-scope items: live-target proof, mobile device.
- Findings and fix status: P0-P2 closed.
- Re-verification evidence: CI validate success on main.

Security reports follow [SECURITY.md](../SECURITY.md).

## Known limitations

No accepted finding from this stack yet. Coverage is 40 percent.
Mobile real-device and ARM/Windows installs are unproven.
