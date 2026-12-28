# Security policy

VulnexGG is a bug-bounty hunting toolkit. Its own code should hold up
to the same scrutiny it applies to targets.

## Reporting a vulnerability

Open a private report through GitHub Security Advisories on this
repository (Security tab, "Report a vulnerability"). Do not open a
public issue for an exploitable flaw in the machine, the scope guard,
the credential handling, or the evidence chain.

Include the affected version or commit, the exact command or input,
what happened, and what you expected. A minimal reproduction against
the local lab fixtures is ideal. Never include real credentials,
session tokens, or third-party data in a report.

## Scope

In scope: code in `machine/`, `tools-ci/`, and `release-qa/`, plus
install scripts. Skill documents under `skills/` are guidance text;
report a skill only if following it as written would make the agent
act outside the operator's authorized scope.

Out of scope: findings that require the operator to point the tool at
a target they are not authorized to test. The scope guard fails
closed, and mutating lanes wait for operator approval by design.

## Response

Reports are acknowledged on a best-effort basis by the maintainer.
Fixes land with a regression test, and the release notes record the
review scope, exceptions, and fix status for each release.
