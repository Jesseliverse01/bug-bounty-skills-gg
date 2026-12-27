# Check release metadata

Run these commands from the repository root in a Python 3.11+ virtual environment.
The checker uses tomllib and packaging. It never imports the project.

```sh
python -m pip install -r release-qa/requirements.txt
python -m unittest discover -s release-qa -v
python release-qa/check.py
python release-qa/check.py --tag v1.0.0
```

Replace the example tag with the release you intend to publish. Both 1.0.0
and v1.0.0 match version 1.0.0. To check another file, pass its path as
the first argument.

The checker validates the distribution name and requires-python syntax.
This project policy requires a static X.Y.Z version with no leading zeros.
Prereleases and dynamic values for the three checked fields are out of scope.

With dependencies installed, exit 0 means the checks passed, 1 means a
metadata or tag mismatch, and 2 means an argument, file or TOML error.

The workflow proposal lives at tools-ci/github-workflow-release-metadata.yml.
Copy it to .github/workflows/release-metadata.yml to activate it. Once active
it runs on pull requests,
manual dispatch and pushes of tags starting with v. A tag check runs after
the tag exists. It cannot block tag creation or publish a release.

A passing result says nothing about wheel contents, whether the Python
constraints admit a usable interpreter, or whether the application runs.
Record that evidence separately in RELEASE.template.md.
