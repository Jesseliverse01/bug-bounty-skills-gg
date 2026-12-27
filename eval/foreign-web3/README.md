# Foreign Web3 eval: DeFiHackLabs subset, evmbench pointer

This folder scores a pattern detector against real exploit source
from SunWeb3Sec/DeFiHackLabs (Apache-2.0). The pool held 949
`*_exp.sol` cases when fetched on 2026-12-28. `cases.json` pins a
16-case subset, four per primary class, picked as well-known
incidents with a clear primary class: reentrancy (Cream 2021-08,
dForce, Conic, Penpie), oracle manipulation (Harvest, Cream
2021-10, Bonq, UwU Lend), access control (PolyNetwork, Nomad,
TempleDAO, OlympusDAO), and flash-loan assistance (Euler,
Beanstalk, PancakeBunny, Inverse). Secondary labels are recorded
only where the technique is part of the known exploit, so a
flash-funded oracle attack expects both labels.

Case source is fetched from the public repo at run time and never
vendored here. Each case carries the sha256 of the file that was
scored, and the runner flags any case whose upstream file changed
since.

```bash
python3 machine/foreign_eval.py web3 --cases eval/foreign-web3/cases.json
python3 machine/foreign_eval.py web3-snippets labs/foreign-eval/web3
```

## Recorded result, 2026-12-28

`results.json` holds the full run:

- Primary-class recall 15/16 = 0.9375. Per class: reentrancy 4/4,
  oracle manipulation 4/4, flash-loan 4/4, access control 3/4.
- Label precision 0.8333 (25 true-positive labels, 5 false).
  The false labels are oracle-manipulation on Cream 2021-08,
  Conic, and Penpie (swap-then-move inside a flash flow looks like
  price manipulation to the rule), reentrancy on Cream 2021-10,
  and access-control on Beanstalk (the attacker's own `sweep`
  helper reads as an unguarded privileged function).
- The one miss is OlympusDAO. The PoC is a fake token plus a
  `redeem` call; nothing in the source names a privileged entry
  point, so the access-control rule has nothing to grab. That is a
  real blind spot of pattern matching, kept in the set on purpose.
- The original vuln/safe snippet pairs in `labs/foreign-eval/web3`
  score 8/8 exact: each vulnerable twin flags only its class, each
  safe twin flags nothing.

## How to read these numbers

Comments and string literals are stripped before matching, so a
PoC that merely mentions "reentrancy" in a log line earns nothing.
Even so, this is pattern recall on exploit PoC source. A PoC is
written to demonstrate the bug, so its shape gives the detector
more to work with than victim code would. Treat 0.9375 as an upper
bound and a regression gate, not as audit accuracy.

The rules also saw this subset while being written. Two oracle
misses in the first run (Cream 2021-10 pricing off `pricePerShare`,
Bonq naming Tellor as its oracle) led to generic vocabulary
additions, and a bug where `receive`/`fallback` bodies leaked into
the access-control rule was fixed the same way. So the subset is
in-sample. A held-out run over cases the rules never saw is the
honest next step before quoting recall anywhere else.

## evmbench

paradigmxyz/evmbench (Apache-2.0) stays a pointer, same as in
`eval/README.md`. Its eval cases live in the `frontier-evals`
submodule (openai/frontier-evals), and the harness needs Docker or
Kubernetes plus a model API key. Docker is not installed on this
box and no model budget was approved for this task, so evmbench
did not run. Nothing here claims an evmbench score.
