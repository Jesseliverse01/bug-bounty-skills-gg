# Release checklist

Run from the repository root. Every box needs evidence, not memory.

- [ ] CHANGELOG.md has an entry for this version, dated.
- [ ] pyproject.toml version matches the tag: `python release-qa/check.py --tag vX.Y.Z`
- [ ] Full test suite green: `python tools-ci/run_tests.py`
- [ ] Lint clean: `ruff check machine tools-ci release-qa`
- [ ] Python 3.10 compatibility: `python tools-ci/compat_check.py`
- [ ] Wheel and sdist contents checked: `python tools-ci/check_wheel.py`
- [ ] Reproducible build proof: `python tools-ci/repro_build.py`
- [ ] Dependency audit: `python tools-ci/audit_deps.py`
- [ ] Skill validator green: `python tools-ci/validate.py`
- [ ] Coverage gate green: `python tools-ci/run_tests.py --coverage`
- [ ] SBOM, hashes, provenance generated and verified:
      `python release-qa/sbom.py --dist dist --out release-evidence`
      then the same command with `--verify`; attach all three files.
- [ ] Independent review recorded in the release notes: scope, version,
      exceptions, reviewer, fix status, re-verification evidence.
- [ ] RELEASE.template.md filled with results and known limitations.
- [ ] Tag created only after every box above has evidence attached.
