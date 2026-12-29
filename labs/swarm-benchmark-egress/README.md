# Swarm, benchmark, egress lab

Local fixtures only, no network, no target.

- `machine/swarm_scheduler.py`: pheromone deposit, decay, lane
  trigger predicates, emergent chain candidates, budget cap.
- `machine/benchmark_lab.py run cases.json`: denominator first.
  Build/start failures stay in the total; the runnable-only rate
  is never the headline alone.
- `machine/egress_guard.py`: resolve-once pinned dial plan,
  rebinding recheck refusal, kernel jail plan labelled NOT RUN.

Pattern ideas adapted from Armur-Ai/Pentest-Swarm-AI (AGPL-3.0,
pointer only); all code here is original.
