# Bug map lab

Fixture proof for `machine/bug_map.py`: 35 classic plus 35 modern
bug classes, each with a home area, surface signals, and a lane.
The pre-hunt gate checks planned areas against known records
before hunter work; a home whose bug is already known is skipped
with the record as the reason.

Run: `python3 labs/bug-map/run_lab.py`
