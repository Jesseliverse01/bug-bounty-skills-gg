# Fresh install proof

Date: 2026-12-28 (WIB). Machine: this VM, x86_64, Go 1.22.2,
Node 24, Python 3.12 already on PATH. No sudo, no account, and no
API key was used anywhere below.

This time it was the full install, one run, nothing skipped. The
script ran under `env -i` with an empty HOME in a scratch directory,
a PATH with only the system tool directories, and empty tmp and
cache directories. `HUNT_MACHINE_HOME` was not set, so everything
landed in the default place inside that HOME,
`$HOME/workspace/hunt-machine`, and the real hunt-machine was never
touched. The only variables passed through from the host were the
proxy settings and the system CA bundle paths, because this VM
reaches the internet through an egress proxy. On a normal box you
need neither.

```bash
env -i HOME=<scratch>/home \
  PATH=/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin:<npm dir> \
  TMPDIR=<scratch>/tmp XDG_CACHE_HOME=<scratch>/cache \
  bash machine/install.sh
```

No `GO_PACKAGES` subset and no `SKIP_SECTIONS`. All twelve Go
packages compiled, including the ten the earlier subset proof had
not rebuilt: subfinder, httpx, nuclei, shuffledns, katana, ffuf,
gotator, gau, dalfox, and interactsh-client. Nuclei templates
installed too, 14,933 template files, about 88 MB under
`~/nuclei-templates`.

## Result

Clean run: exit 0, 1,702 seconds, about 28 minutes. Most of that is
Go compiles on a small box. The smoke section at the end listed all
27 tools present and none missing. The scratch HOME came to 7.7 GB,
of which the hunt-machine directory is 7.5 GB: 636 MB of binaries,
3.3 GB of Go module cache, 3.2 GB of Go build cache, plus three
Python venvs and the npm install. The caches are the bulk of it and
can be deleted after install if disk is tight. The binaries
themselves are the 636 MB.

Second run, same command, same HOME: exit 0 in 46 seconds. Every
installed tool skipped with an "already present" line instead of
being rebuilt or re-downloaded. Resolvers (12,123 lines), the ffuf
wordlist (4,751 lines), and the nuclei template check run every
time. That is where most of the 46 seconds goes, and it keeps those
three current.

After that, every tool answered a version or help call from the
fresh bin directory. Versions seen: subfinder v2.17.0, httpx
v1.13.1, nuclei v3.11.1, shuffledns v1.2.1, katana v1.9.0, ffuf
2.1.0-dev, gau 2.2.4, dalfox v2.13.2, interactsh-client 1.4.1,
sqlmap 1.10.12#pip, halmos 0.3.3, heimdall 0.9.2, gitleaks 8.30.1,
echidna 2.4.0, crytic-compile 0.4.2, slither 0.11.6, blitzstrike
2.4.198. The rest (gotator, anew, waybackurls, dnsgen, arjun,
massdns, kr, clairvoyance, graphql-cop, medusa) printed their usage
text, which is the smoke check that matters for them.

## The bug this found

The first full attempt failed, exit 1 after about 41 minutes, and
the failure was worth having. Eleven Go packages built fine on the
old local Go 1.22.2 because they carry a toolchain line, so Go
quietly downloaded go1.26.12 and used it. interactsh does not carry
one, and its install died with:

```text
go: github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest:
github.com/projectdiscovery/interactsh@v1.4.1 requires go >= 1.26.0
(running go 1.22.2)
```

install.sh now checks the local Go version first. If it is older
than 1.26 and the caller has not set GOTOOLCHAIN, the script exports
`GOTOOLCHAIN=go1.26.12+auto`, so the newer toolchain is fetched once
and every package builds with it. The `+auto` part still lets a
package demand something newer later. If a future package raises
its Go floor past 1.26 without a toolchain line, this floor needs
the same bump. That is the limit of the fix, stated plainly.

The same first attempt also failed blitzstrike with an npm
certificate error. That one was the proof harness, not the script:
`env -i` had stripped the system CA bundle variables this VM needs
for its proxy, so npm could not verify the registry. Passing those
variables through, the clean rerun installed blitzstrike 2.4.198
with no change to install.sh. On a box without a TLS-intercepting
proxy, none of that applies.

An earlier subset proof from 2026-12-27 still stands for what it
covered: anew and waybackurls fresh, massdns built from source,
heimdall, kr, and gitleaks from checksum-verified releases, the
Python venv tools, and the formal and GraphQL sections. The fixes
from that round (skip when present, loud FAIL lines, temp dirs under
the hunt-machine home, verified venv binaries) are all still in the
script, and this full run exercised them again.

## Not proven

Anything needing sudo or an account. install.sh needs neither by
design, and nothing here proved otherwise. Other architectures: the
kr and gitleaks release assets are pinned x86_64 builds and the
script fails loudly on anything else instead of installing a binary
that cannot run. The opt-in toolchain labs (`INSTALL_TOOLCHAINS=1`)
were not part of this run.

A full install on a fresh box is just `bash machine/install.sh`
with no overrides. Budget half an hour and about 8 GB of disk on a
box this size, less time on a faster one.

## One command, everything

`bootstrap.sh` at the repo root wraps this installer and the parts it
does not cover (repo venv, dev deps, `vulnexgg` CLI, bbot, solc,
clang), then verifies and smoke-tests the pipeline. It is idempotent:
a second run skips what exists.

```bash
bash bootstrap.sh                 # slim profile, all six stages
bash bootstrap.sh --profile full  # + nuclei templates, formal fuzzers
bash bootstrap.sh --doctor        # read-only preflight
bash bootstrap.sh --dry-run       # print the plan, change nothing
```

Stage 3 of bootstrap calls this file's installer unchanged; the flags
above still work if you want the lower-level control.
