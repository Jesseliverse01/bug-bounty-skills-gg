# CI tools

`validate.py` checks every skill frontmatter, the skill count in
README and INDEX, and relative links. Run it locally any time:

```bash
python3 tools-ci/validate.py
```

The same check runs in GitHub Actions from
`.github/workflows/validate.yml` on every push. A copy of the
workflow lives here as `github-workflow-validate.yml` for reference.

## Upstream drift

`update_upstreams.py` reports drift between the big auditor skill
upstreams (trailofbits/skills, pashov/skills, Cyfrin/solskill,
elementalsouls/Claude-BugHunter) and the local groups under
`skills/`. It writes nothing and imports nothing. Updating stays a
decision a human makes after reading the upstream diff.

```bash
python3 tools-ci/update_upstreams.py               # live report via gh
python3 tools-ci/update_upstreams.py --json        # machine-readable
python3 tools-ci/update_upstreams.py --fail-on-drift   # exit 3 on drift
python3 tools-ci/update_upstreams.py --self-test   # offline, fixture based
python3 tools-ci/update_upstreams.py --fixture tools-ci/fixtures/upstream-drift-fixture.json
```

Drift means the SKILL.md counts disagree, or the upstream SHA moved
since the recorded baseline. Local groups are curated subsets, so a
count diff is a prompt to look, not proof the local copy is stale.

After reviewing drift and deciding the local copy is current,
record the baseline so the next run can tell a fresh upstream move
from an old known diff:

```bash
python3 tools-ci/update_upstreams.py --record-baseline
```

That writes `tools-ci/upstreams-baseline.json` and nothing else.
Reviewed on 2026-12-27: trailofbits/skills shows 100 SKILL.md
against 98 local, but the two upstream-only names, `panel-review`
and `review-pr`, are test fixtures under
`plugins/code-improver/tests/fixtures/`, not real skills, so nothing
was imported. Claude-BugHunter shows 88 upstream against 89 local;
every upstream skill is present locally and the extra local entry is
the `overview` page. Pashov and Cyfrin are in sync and baselined in
`tools-ci/upstreams-baseline.json`. The two drifted upstreams stay
unbaselined so a fresh move still shows.

`github-workflow-upstream-drift.yml` is a light weekly workflow
that runs the offline self-test, then the live report as JSON. It
is report only and never imports. Copy it to
`.github/workflows/upstream-drift.yml` to enable it. Add
`--fail-on-drift` to the report step if a red job on drift is
wanted; the default keeps the job green and lets the report speak.

## Technical maturity stack

One command runs the whole local suite, machine tests plus release-qa:

```bash
python3 tools-ci/run_tests.py
python3 tools-ci/run_tests.py --coverage   # needs coverage installed
python3 tools-ci/compat_check.py           # Python 3.10 floor, grammar + API scan
python3 tools-ci/check_wheel.py            # wheel + sdist contents
python3 tools-ci/repro_build.py            # wheel twice, hash compare
python3 tools-ci/audit_deps.py             # pin agreement + pip-audit
ruff check machine tools-ci release-qa     # lint, config in pyproject.toml
```

Dev tools are pinned in `requirements-dev.txt` and `constraints.txt`
and mirrored in the pyproject `dev` extra. Runtime stays dependency
free. Dependabot watches pip and GitHub Actions weekly from
`.github/dependabot.yml`. Pre-commit hooks live in
`.pre-commit-config.yaml`.

The expanded CI proposal in `github-workflow-validate.yml` adds a
Python 3.10 to 3.13 matrix, machine tests, release-qa, ruff, coverage,
wheel and reproducible-build checks, dependency audit, and a docs
build check. The live `.github/workflows/validate.yml` still runs the
old single check until the proposal is copied over it by hand, the
same manual step the release-metadata and upstream-drift workflows
need. Release steps live in `release-qa/CHECKLIST.md`, changes in
`CHANGELOG.md`. Daemon and autonomous runs write structured JSON
events with rotation and persisted counters through
`machine/observability.py`; read them back with `vulnexgg status`.
