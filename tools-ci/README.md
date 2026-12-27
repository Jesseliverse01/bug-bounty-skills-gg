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
