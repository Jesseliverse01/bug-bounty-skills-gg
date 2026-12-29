# Public benchmark lab

Real lab lifecycles with an honest denominator. No target, local
labs only.

- `machine/benchmark_lab.py public labs/public-benchmark/manifest.json`
  runs each lab: build, start, health-wait, HTTP probe per case,
  teardown always.
- `local-fixture` is a command lab (`local_lab.py`, deliberately
  vulnerable IDOR/XSS shapes) and runs anywhere python3 does.
- `juice-shop` is a docker lab; it needs `--allow-docker` and a
  docker binary. Without either it is build-failed NOT RUN and
  its cases stay in the total.
- `crapi` is a compose lab; point `compose_file` at a crAPI
  checkout's compose file and pass `--allow-docker`. Until then
  it is build-failed NOT RUN in the denominator.

Quote both rates. A runnable-only headline over a partial
denominator is refused by the runner itself.
