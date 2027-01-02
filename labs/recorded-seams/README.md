# Recorded seams lab

Four lanes used to stop at a plan: browser HAR evidence, the
external tool lane, the dupe corpus fetch, and the coverage
margin. `machine/recorded_seams.py` is where each becomes a
recorded run without weakening a gate. The HAR comes from
the owner's own test account and is redacted before storage,
the tool executor runs only after the existing plan gate
(scope, argv, sandbox, approval), the dupe fetch plans by
default and executes against the GitHub API only on a
recorded owner approval with the token as an env var name,
and the coverage report is graded with its margin named.

Run `run_lab.py`. It exercises all four seams with fixtures
and a stub binary; nothing dials a hunt target and no live
fetch happens in the lab.
