# Install profiles: slim (default) and full

`machine/install.sh` used to install everything by default and
offer `INSTALL_SLIM=1` for tight disks. That is backwards for a
first install on a small box, so slim is the default now and the
old behaviour is one flag away.

```bash
bash machine/install.sh                  # slim
bash machine/install.sh --profile full   # the old default
bash machine/install.sh --dry-run        # resolved profile, installs nothing
bash machine/install.sh --help
```

`INSTALL_PROFILE=slim|full` works too, the flag wins over the
variable, and `INSTALL_SLIM=1` still means slim for old scripts
(`INSTALL_SLIM=0` alone means full).

## What slim keeps, what it drops

Slim is the recon and web core, 16 tools: subfinder, httpx,
shuffledns, katana, ffuf, gotator, gau, anew, waybackurls,
dalfox, interactsh-client, dnsgen, sqlmap, arjun, massdns,
gitleaks, plus the resolvers list and the ffuf wordlist.
`machine/recon.sh` runs on slim as-is; its nuclei stage skips
cleanly when nuclei is absent.

Dropped on slim: nuclei and its templates (about 191 MB of
binary plus 88 MB of templates, the biggest single saving),
halmos, kr, heimdall, clairvoyance and graphql-cop, echidna,
medusa, crytic-compile, slither, and blitzstrike. In other
words the web3, formal, and GraphQL lanes wait for full.

Heavy opt-ins never install on slim, even when their variable
is set: hevm (`INSTALL_HEVM`), multi-formal Foundry
(`INSTALL_MULTI_FORMAL`), Wake (`INSTALL_WAKE`), Scribble
(`INSTALL_SCRIBBLE`), Mythril (`INSTALL_MYTHRIL`), and the
toolchain labs (`INSTALL_TOOLCHAINS`). Slim prints a note and
skips them. On full they stay opt-in exactly as before; full
means the old default, not literally everything.

## Disk budget

Estimates, not promises. The basis (measured binary sizes and
the fresh-install proof) and the ranges live in
`machine/slim_profile_check.py`.

| Profile | Installed, after cleanup | Peak while building |
|---|---|---|
| slim | about 0.45-0.7 GB | about 2.5-5 GB |
| full | about 1.1-1.6 GB | about 6-8.5 GB |

Most of the peak is Go module and build cache. Slim checks for
4 GB free before starting (`MIN_FREE_GB` overrides) and deletes
the Go build and module caches at the end; binaries stay, a
rerun re-downloads what it needs. Full warns below 8 GB free
instead of failing, keeps its caches for faster rebuilds, and
prints the command to drop them.

Upgrading is a rerun: `bash machine/install.sh --profile full`
on a slim install adds the missing tools and leaves the rest
alone. Going the other way removes nothing; slim on a full
install just skips sections and cleans caches.

## PATH

The script puts the bin directory on PATH for its own process
only and never edits shell startup files. The machine's own
scripts call tools by full path, so PATH is optional. To use
the tools by name, run the export line the script prints at
the start and end of every run:

```bash
export PATH="$HOME/workspace/hunt-machine/bin:$PATH"
```

(Adjust if `HUNT_MACHINE_HOME` points somewhere else; the
printed line already carries the right path.)

## Proof

Fresh-install proof, measured 2026-12-28 on this box with an
empty `HOME` and a new `HUNT_MACHINE_HOME`, default profile
(no flags): exit 0 in 15m41s, 419 MB installed after cleanup
(bin 367 MB, venv 51 MB), smoke 16/16 tools present. That
beats the 0.45-0.7 GB estimate above; the estimate stays as
the budget for slower or fatter toolchains. Go is a hard
prerequisite: with no Go on PATH the same run fails loud in
under a minute (`FAIL go not found on PATH`), installs the
Python and release tools, and reports the 11 missing Go tools
by name instead of pretending success. Install Go first on a
small box, then run the script.

```bash
python3 machine/slim_profile_check.py
python3 machine/tests/test_slim_profile.py
```

The check script holds the profile contract (tool lists, skip
sections, size ranges), parses `install.sh`, and fails if the
two drift, if slim stops being a strict subset of full, or if
an opt-in leaks into slim. The test drives `install.sh
--dry-run` for every resolution path: default, flag, variable,
legacy alias, conflicts, unknown profile, opt-ins on slim.
Neither touches the network or installs anything.
