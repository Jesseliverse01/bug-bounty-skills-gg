# Kontrol lab: symbolic properties ready, install blocked on this machine

Kontrol is Runtime Verification's symbolic execution engine for
Foundry tests: the same test file, with amounts as arguments, runs
concretely under `forge test` as fuzzing and symbolically under
`kontrol prove` as a proof over all inputs. This lab holds a small
target written that way, a vault whose property is that nobody
withdraws more than they deposited, plus a vulnerable twin with
the balance check dropped inside an `unchecked` block.

The honest headline: the symbolic proof did not run here. The
concrete run passes and the counterexample against the vulnerable
twin is shown, but Kontrol itself could not be installed on this
machine within a sane timebox. The raw evidence is below so the
next person does not re-derive it.

## Run what runs

```bash
bash labs/kontrol/run.sh
```

Forge fuzz-runs the two properties (256 runs each) and the concrete
drain, then the script checks for `kontrol` and, finding none,
prints that the symbolic proof was not run instead of dressing the
fuzz result up as one.

## Recorded result

Run on 2026-12-28 WIB with forge 1.5.1 and solc 0.8.24:

```text
Ran 3 tests for test/VaultSymbolic.t.sol:VaultSymbolicTest
[PASS] testOverdrawAlwaysReverts(uint256,uint256) (runs: 256)
[PASS] testVulnerableVaultConcreteDrain()
[PASS] testWithdrawNeverExceedsDeposit(uint256,uint256) (runs: 256)
Suite result: ok. 3 passed; 0 failed; 0 skipped
kontrol: not installed, symbolic proof NOT run
```

## Why Kontrol is not installed: the blocker, raw

Checked 2026-12-28 WIB on this machine (Ubuntu 24.04, x86_64,
99 GB disk free, so disk was never the problem):

```text
$ id
uid=0(root) gid=0(root) groups=0(root)
$ command -v docker nix kup kontrol
docker/nix/kup/kontrol: none on PATH
$ ls -ld /nix
ls: cannot access '/nix': No such file or directory
$ free -h
Mem: 7.8Gi total, 7.1Gi used, 763Mi available
```

Every documented install route hits one of those facts:

- **kup, the documented fast install.** Upstream's README says
  `bash <(curl https://kframework.org/install)` then
  `kup install kontrol`, and warns the first run fetches libraries
  and compiles sources for 30 minutes to an hour. The installer
  script itself refuses this machine before doing anything: it
  checks the user id and exits with "Please run this script as a
  regular user" when run as root, and this environment is root
  with no regular user to drop to. It also installs Nix, which is
  absent.
- **Docker.** No docker binary on the machine, so a container
  image route cannot start.
- **pip.** There is a PyPI package named `kontrol`, and it is the
  wrong software: version 1.0.0b1, "KAGRA control python package",
  depending on numpy, scipy, matplotlib, and python-control. It is
  a control-theory library that happens to share the name.
  Installing it would prove nothing about EVM bytecode, so it was
  not installed.
- **Build from source.** Upstream's route needs the K Framework
  (again via kup/Nix), `uv`, and a `kdist` build of the KEVM
  semantics. That is the multi-GB, long-compile path the timebox
  rules out, on a machine with under 1 GB of RAM available at
  check time.

## What unblocks it

Any one of: a non-root user on a machine where the kup installer
may install Nix, a Docker daemon, or a prebuilt Kontrol release
binary. Then, from this directory:

```bash
bash <(curl https://kframework.org/install)   # kup, regular user
kup install kontrol
bash labs/kontrol/run.sh   # now takes the kontrol build + prove path
```

Expect the first `kontrol build` to be slow; it compiles the KEVM
semantics for the project. The properties to prove are
`testWithdrawNeverExceedsDeposit` and `testOverdrawAlwaysReverts`
against the safe vault. Pointing the same overdraw property at
`VulnerableVault` should produce a counterexample with concrete
amounts; that run is the real test of the lab, and it stays
unproven until someone executes it on a machine that can install
the tool.

## Limits

Until that run exists, this lab proves only that the properties
hold on 256 sampled input pairs each and that the vulnerable twin
drains on the concrete amounts in the test. It does not prove the
vault correct, and it does not prove Kontrol would find the
counterexample, however standard that expectation is. The
`formal-verification` and `multi-contract-formal-automation`
skills cover where symbolic execution fits in a hunt; this
directory is the runnable target waiting for the engine.
