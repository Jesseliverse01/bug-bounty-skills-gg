#!/bin/bash
# Install the hunt machine into ~/workspace/hunt-machine/bin/
#
# Profiles:
#   bash machine/install.sh                  slim (the default)
#   bash machine/install.sh --profile slim   same, said out loud
#   bash machine/install.sh --profile full   the old default install
#   bash machine/install.sh --dry-run        print the resolved
#                                            profile, install nothing
#   bash machine/install.sh --doctor         read-only preflight
#                                            (disk, go, tools,
#                                            cooldown), no writes
#   bash machine/install.sh --rollback DIR   restore the exact
#                                            pre-install bytes a
#                                            session snapshotted
# Installs snapshot bin/ and .versions into an install session
# first (INSTALL_SESSION=0 skips); a failed install leaves the
# session open and prints the rollback command.
#   bash machine/install.sh --help
# INSTALL_PROFILE=slim|full does the same as --profile; the flag
# wins when both are set. INSTALL_SLIM=1 still works as a legacy
# alias for slim (INSTALL_SLIM=0 alone means full).
#
# Slim is the recon and web core: subfinder, httpx, shuffledns,
# katana, ffuf, gotator, gau, anew, waybackurls, dalfox,
# interactsh-client, dnsgen, sqlmap, arjun, massdns, gitleaks,
# plus resolvers and the ffuf wordlist. It skips nuclei and its
# templates (the single biggest saving, about 191 MB of binary
# plus 88 MB of templates), halmos, kr, heimdall, the GraphQL
# lane, the formal fuzzers and slither, and blitzstrike. Heavy
# opt-ins (hevm, multi-formal Foundry, Wake, Scribble, Mythril,
# toolchain labs) never install on slim, even if their INSTALL_*
# variable is set; slim wins and prints a note. Use --profile
# full for those. recon.sh skips its nuclei stage cleanly when
# nuclei is absent, so slim still runs the pipeline.
# Rough disk budget, estimates not promises (basis and ranges in
# machine/slim_profile_check.py): slim about 0.45-0.7 GB installed
# after cache cleanup, 2.5-5 GB peak while Go builds; full about
# 1.1-1.6 GB installed, 6-8.5 GB peak. Slim checks for 4 GB free
# (MIN_FREE_GB overrides) and deletes the Go build and module
# caches at the end. Full keeps its caches for faster rebuilds
# and prints how to drop them.
#
# PATH note: this script puts $BIN on PATH for its own process
# only. It never edits your shell startup files. The machine's
# own scripts call tools by full path, so PATH is optional; to
# use the tools by name in your shell, add the export line the
# script prints at the end.
#
# Overrides, mostly for fresh-install proof in a clean HOME:
#   HUNT_MACHINE_HOME=/tmp/fresh/workspace/hunt-machine
#   GO_PACKAGES="github.com/tomnomnom/anew@latest"   (subset proof)
#   SKIP_SECTIONS=go,python,massdns,resolvers,wordlist,templates,
#                 heimdall,releases,graphql,formal,blitzstrike,hevm,multiformal,wake,scribble,mythril,toolchains
#   INSTALL_HEVM=1         pinned hevm binary + z3 (local symbolic
#                          execution, no account or key)
#   INSTALL_WAKE=1         Wake detectors/fuzz (eth-wake venv, ~238 MB)
#   INSTALL_SCRIBBLE=1     Scribble invariant instrumentation (~92 MB)
#   INSTALL_MYTHRIL=1      Mythril symbolic per-contract (~624 MB, slow)
#   INSTALL_MULTI_FORMAL=1 Foundry (forge/cast/anvil) for the
#                          multi-contract formal lab; echidna/medusa/
#                          halmos come from the formal/python sections,
#                          hevm from INSTALL_HEVM=1. All local, no signup.
#   INSTALL_SLIM=1         tight-disk mode: TMPDIR in workspace,
#                          disk check, heavy sections skipped,
#                          build caches cleaned at the end
#   INSTALL_TOOLCHAINS=1   also build the real-toolchain labs
#                 (Circom, Move, Soroban, Anchor; several GB, opt-in)
set -u

# --- profile resolution, before anything touches disk ---------
PROFILE_FLAG=""
DRY_RUN=0
DOCTOR=0
ROLLBACK_DIR=""
while [ $# -gt 0 ]; do
  case "$1" in
    --profile)
      [ $# -ge 2 ] || { echo "FAIL --profile needs slim or full" >&2; exit 2; }
      PROFILE_FLAG=$2; shift 2 ;;
    --profile=*) PROFILE_FLAG=${1#--profile=}; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --doctor) DOCTOR=1; shift ;;
    --rollback)
      [ $# -ge 2 ] || { echo "FAIL --rollback needs a session dir" >&2; exit 2; }
      ROLLBACK_DIR=$2; shift 2 ;;
    --help|-h)
      awk 'NR==1{next} /^set -u/{exit} {sub(/^# ?/,""); print}' "$0"
      exit 0 ;;
    *) echo "FAIL unknown argument: $1 (try --help)" >&2; exit 2 ;;
  esac
done
PROFILE=${PROFILE_FLAG:-${INSTALL_PROFILE:-}}
if [ -z "$PROFILE" ]; then
  case "${INSTALL_SLIM:-}" in
    1) PROFILE=slim ;;
    0) PROFILE=full ;;
    "") PROFILE=slim ;;
    *) echo "FAIL INSTALL_SLIM must be 0 or 1, got: $INSTALL_SLIM" >&2; exit 2 ;;
  esac
elif [ -n "${INSTALL_SLIM:-}" ]; then
  echo "=== note: --profile/INSTALL_PROFILE=$PROFILE wins over INSTALL_SLIM=$INSTALL_SLIM"
fi
case "$PROFILE" in
  slim|full) ;;
  *) echo "FAIL unknown profile: $PROFILE (want slim or full)" >&2; exit 2 ;;
esac

BASE=${HUNT_MACHINE_HOME:-$HOME/workspace/hunt-machine}
BIN=$BASE/bin
export GOPATH=$BASE/gopath GOBIN=$BIN
# Keep Go build cache/temp inside the workspace: /tmp is small on
# this box and compiles died there with "no space left on device".
export GOCACHE=$BASE/gocache GOTMPDIR=$BASE/gotmp
# /usr/local/go/bin covers the tarball install; $HOME/go/bin covers
# a per-user toolchain. A fresh HOME loses the second one, which is
# why both are listed.
export PATH=$BIN:/usr/local/go/bin:$HOME/go/bin:$HOME/.local/bin:$PATH
# Foundry and friends unpack into $TMPDIR; a small tmpfs /tmp died
# with "No space left" on a real install. Always unpack in workspace.
export TMPDIR=$BASE/tmp
SKIP_SECTIONS=${SKIP_SECTIONS:-}
# Keep in sync with machine/slim_profile_check.py; its --check
# parses these two blocks and fails the contract on drift.
SLIM_SKIP_SECTIONS="templates,heimdall,graphql,formal,blitzstrike,hevm,multiformal,scribble,toolchains,wake,mythril"
if [ "$PROFILE" = "slim" ]; then
  SKIP_SECTIONS="${SKIP_SECTIONS:+$SKIP_SECTIONS,}$SLIM_SKIP_SECTIONS"
  for opt in INSTALL_HEVM INSTALL_MULTI_FORMAL INSTALL_WAKE \
             INSTALL_SCRIBBLE INSTALL_MYTHRIL INSTALL_TOOLCHAINS; do
    eval "opt_val=\${$opt:-0}"
    if [ "$opt_val" = "1" ]; then
      echo "=== note: $opt=1 ignored on slim; rerun with --profile full for opt-ins"
    fi
  done
fi

# Tool lists per profile, for the banner, dry-run, and smoke.
if [ "$PROFILE" = "slim" ]; then
  PROFILE_TOOLS="subfinder httpx shuffledns katana ffuf gotator gau anew waybackurls dalfox interactsh-client dnsgen sqlmap arjun massdns gitleaks"
  EST_INSTALLED_MB="450-700"; EST_PEAK_MB="2500-5000"; DEFAULT_MIN_FREE_GB=4
else
  PROFILE_TOOLS="subfinder httpx nuclei shuffledns katana ffuf gotator gau anew waybackurls dalfox interactsh-client dnsgen sqlmap arjun halmos massdns heimdall kr gitleaks clairvoyance graphql-cop echidna medusa crytic-compile slither blitzstrike"
  EST_INSTALLED_MB="1100-1600"; EST_PEAK_MB="6000-8500"; DEFAULT_MIN_FREE_GB=8
fi
GG_REPO=${GG_REPO:-$(cd "$(dirname "$0")/.." && pwd)}
GOVERNANCE_PY="$GG_REPO/machine/tool_governance.py"
if [ -n "$ROLLBACK_DIR" ]; then
  command -v python3 >/dev/null 2>&1 || { echo "FAIL rollback needs python3" >&2; exit 2; }
  exec python3 "$GOVERNANCE_PY" session-rollback "$ROLLBACK_DIR"
fi
if [ "$DOCTOR" = "1" ]; then
  command -v python3 >/dev/null 2>&1 || { echo "FAIL doctor needs python3" >&2; exit 2; }
  exec python3 "$GOVERNANCE_PY" doctor --profile "$PROFILE" --base "$BASE"
fi
echo "=== profile=$PROFILE tools=$(printf '%s' "$PROFILE_TOOLS" | wc -w) est_installed_mb=$EST_INSTALLED_MB est_peak_mb=$EST_PEAK_MB"
echo "=== PATH note: tools land in $BIN; this script does not edit shell startup files"
echo "=== PATH note: for use by name, run: export PATH=\"$BIN:\$PATH\""
if [ "$DRY_RUN" = "1" ]; then
  echo "profile=$PROFILE"
  echo "tools=$(printf '%s' "$PROFILE_TOOLS" | tr ' ' ',')"
  echo "skip_sections=${SKIP_SECTIONS:-none}"
  echo "est_installed_mb=$EST_INSTALLED_MB"
  echo "est_peak_mb=$EST_PEAK_MB"
  echo "bin=$BIN"
  echo "dry-run: nothing installed"
  exit 0
fi
mkdir -p "$BIN" "$GOPATH" "$GOBIN" "$GOCACHE" "$GOTMPDIR" "$BASE/tmp"
SESSION_DIR=""
if [ "${INSTALL_SESSION:-1}" != "0" ] && command -v python3 >/dev/null 2>&1; then
  SESSION_DIR=$(python3 "$GOVERNANCE_PY" session-begin --root "$BASE" --include bin,.versions --label "$PROFILE" 2>/dev/null | sed -n 's/.*"session_dir": "\([^"]*\)".*/\1/p')
  if [ -n "$SESSION_DIR" ]; then
    echo "=== install session snapshot: $SESSION_DIR"
    echo "=== rollback if this goes wrong: bash machine/install.sh --rollback $SESSION_DIR"
  else
    echo "=== note: install session snapshot unavailable; continuing without rollback"
  fi
fi
free_kb=$(df -Pk "$BASE" | awk 'NR==2{print $4}')
min_free_gb=${MIN_FREE_GB:-$DEFAULT_MIN_FREE_GB}
min_kb=$(( min_free_gb * 1024 * 1024 ))
echo "=== disk: $((free_kb/1024/1024)) GB free, $PROFILE budget wants ${min_free_gb} GB"
if [ "$free_kb" -lt "$min_kb" ]; then
  if [ "$PROFILE" = "slim" ]; then
    echo "FAIL not enough free disk for slim install; free space first (MIN_FREE_GB overrides)"
    exit 1
  fi
  echo "=== warning: below the full-profile disk budget; Go builds may die with no space left"
fi

FAIL=0
skip() { case ",$SKIP_SECTIONS," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }

FULL_GO_PACKAGES="github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
github.com/projectdiscovery/httpx/cmd/httpx@latest
github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
github.com/projectdiscovery/shuffledns/cmd/shuffledns@v1.2.1
github.com/projectdiscovery/katana/cmd/katana@latest
github.com/ffuf/ffuf/v2@latest
github.com/Josue87/gotator@latest
github.com/lc/gau/v2/cmd/gau@latest
github.com/tomnomnom/anew@latest
github.com/tomnomnom/waybackurls@latest
github.com/hahwul/dalfox/v2@latest
github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest"
# Slim drops nuclei only: biggest binary, and its templates are
# skipped too, so the pair goes together. GO_PACKAGES still
# overrides either list for subset proof runs.
SLIM_GO_PACKAGES="github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
github.com/projectdiscovery/httpx/cmd/httpx@latest
github.com/projectdiscovery/shuffledns/cmd/shuffledns@v1.2.1
github.com/projectdiscovery/katana/cmd/katana@latest
github.com/ffuf/ffuf/v2@latest
github.com/Josue87/gotator@latest
github.com/lc/gau/v2/cmd/gau@latest
github.com/tomnomnom/anew@latest
github.com/tomnomnom/waybackurls@latest
github.com/hahwul/dalfox/v2@latest
github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest"
if [ "$PROFILE" = "slim" ]; then
  DEFAULT_GO_PACKAGES=$SLIM_GO_PACKAGES
else
  DEFAULT_GO_PACKAGES=$FULL_GO_PACKAGES
fi
if skip go; then
  echo "=== go tools skipped (SKIP_SECTIONS)"
elif command -v go >/dev/null 2>&1; then
  # Old local Go: most packages carry a toolchain line, so Go
  # auto-downloads a newer toolchain and builds fine. interactsh
  # does not, and `go install ...@latest` on go1.22 dies with
  # "requires go >= 1.26.0 (running go 1.22.2)". Pin a floor
  # toolchain when local Go is older than the packages need;
  # +auto still lets a package demand something newer. A GOTOOLCHAIN
  # the caller set on purpose is left alone.
  go_ver=$(go version | cut -d' ' -f3)
  go_minor=$(printf '%s' "$go_ver" | sed -n 's/go1\.\([0-9][0-9]*\).*/\1/p')
  if [ -z "${GOTOOLCHAIN:-}" ] && [ -n "$go_minor" ] && [ "$go_minor" -lt 26 ]; then
    export GOTOOLCHAIN=go1.26.12+auto
    echo "=== local $go_ver is older than the Go tools need; using GOTOOLCHAIN=$GOTOOLCHAIN"
  fi
  for pkg in ${GO_PACKAGES:-$DEFAULT_GO_PACKAGES}; do
    # Binary name is the last path element, except version suffixes
    # (ffuf/v2 -> ffuf, dalfox/v2 -> dalfox, nuclei/v3/cmd/nuclei).
    bin_name=$(basename "${pkg%@*}")
    case "$bin_name" in v[0-9]*) bin_name=$(basename "$(dirname "${pkg%@*}")") ;; esac
    if [ -x "$BIN/$bin_name" ]; then
      echo "=== $pkg (already present: $bin_name, skipping; delete it to reinstall)"
      continue
    fi
    echo "=== $pkg"
    go install -v "$pkg" 2>&1 | tail -2
    if [ "${PIPESTATUS[0]}" -ne 0 ]; then
      echo "FAIL $pkg"
      FAIL=1
    fi
  done
else
  echo "FAIL go not found on PATH; install Go first, Go tools skipped"
  FAIL=1
fi

if skip python; then echo "=== python venv tools skipped (SKIP_SECTIONS)"; else
# halmos is formal-lane weight; slim leaves it out. A slim venv
# upgraded later with --profile full just gains halmos on rerun.
if [ "$PROFILE" = "slim" ]; then PY_TOOLS="dnsgen sqlmap arjun"; else PY_TOOLS="dnsgen sqlmap arjun halmos"; fi
echo "=== $PY_TOOLS (venv, profile=$PROFILE)"
# Own venv: a user-site pip install breaks when the system Python
# version moves. That already happened once.
py_present=1
for t in $PY_TOOLS; do [ -x "$BIN/$t" ] && [ -x "$BASE/venv/bin/$t" ] || py_present=0; done
if [ "$py_present" = "1" ]; then
  echo "$PY_TOOLS already present, skipping (delete a link to reinstall)"
elif python3 -m venv "$BASE/venv" \
   && "$BASE/venv/bin/pip" install -q --upgrade $PY_TOOLS; then
  py_ok=1
  for t in $PY_TOOLS; do
    ln -sf "$BASE/venv/bin/$t" "$BIN/$t"
    [ -x "$BASE/venv/bin/$t" ] || py_ok=0
  done
  if [ "$py_ok" = "1" ]; then echo "$PY_TOOLS ok"; else echo "FAIL $PY_TOOLS"; FAIL=1; fi
else
  echo "FAIL $PY_TOOLS"
  FAIL=1
fi
fi

echo "=== massdns"
if skip massdns; then
  echo "massdns skipped (SKIP_SECTIONS)"
elif [ -x "$BIN/massdns" ]; then
  echo "massdns already present, skipping"
elif true; then
  mkdir -p "$BASE/src"
  if [ ! -d "$BASE/src/massdns" ]; then
    git clone -q --depth 1 https://github.com/blechschmidt/massdns "$BASE/src/massdns" || FAIL=1
  fi
  if [ -d "$BASE/src/massdns" ]; then
    make -s -C "$BASE/src/massdns" && cp "$BASE/src/massdns/bin/massdns" "$BIN/" || FAIL=1
  fi
fi

echo "=== resolvers"
if skip resolvers; then
  echo "resolvers skipped (SKIP_SECTIONS)"
elif curl -fsSL --retry 3 --retry-delay 2 https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt \
     -o "$BASE/resolvers.txt.tmp"; then
  mv "$BASE/resolvers.txt.tmp" "$BASE/resolvers.txt"
else
  echo "FAIL resolvers download, keeping any existing list"
  rm -f "$BASE/resolvers.txt.tmp"
  FAIL=1
fi
[ -f "$BASE/resolvers.txt" ] && wc -l "$BASE/resolvers.txt"

echo "=== ffuf wordlist"
mkdir -p "$BASE/wordlists"
if skip wordlist; then
  echo "wordlist skipped (SKIP_SECTIONS)"
elif curl -fsSL --retry 3 --retry-delay 2 https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt \
     -o "$BASE/wordlists/dirs.txt.tmp"; then
  mv "$BASE/wordlists/dirs.txt.tmp" "$BASE/wordlists/dirs.txt"
  wc -l "$BASE/wordlists/dirs.txt"
else
  echo "FAIL wordlist download, keeping any existing list"
  rm -f "$BASE/wordlists/dirs.txt.tmp"
  FAIL=1
fi

echo "=== nuclei templates"
if skip templates; then
  echo "nuclei templates skipped (SKIP_SECTIONS)"
elif [ -x "$BIN/nuclei" ]; then
  "$BIN/nuclei" -update-templates -silent || { echo "FAIL nuclei templates"; FAIL=1; }
else
  echo "FAIL nuclei missing, templates not installed (run the go section first)"
  FAIL=1
fi

echo "=== heimdall (bytecode decompiler, prebuilt binary)"
# Release asset per arch; no cargo build needed.
case "$(uname -m)" in
  x86_64) HEIMDALL_ASSET=heimdall-linux-amd64 ;;
  aarch64|arm64) HEIMDALL_ASSET=heimdall-linux-arm64 ;;
  *) HEIMDALL_ASSET="" ;;
esac
if skip heimdall; then
  echo "heimdall skipped (SKIP_SECTIONS)"
elif [ -x "$BIN/heimdall" ]; then
  echo "heimdall already present, skipping"
elif [ -z "$HEIMDALL_ASSET" ]; then
  echo "FAIL heimdall: no prebuilt asset for arch $(uname -m)"
  FAIL=1
elif curl -fsSL --retry 3 --retry-delay 2 "https://github.com/Jon-Becker/heimdall-rs/releases/latest/download/$HEIMDALL_ASSET" -o "$BIN/heimdall.tmp"; then
  chmod +x "$BIN/heimdall.tmp" && mv "$BIN/heimdall.tmp" "$BIN/heimdall" && echo "heimdall ok"
else
  echo "FAIL heimdall download"
  rm -f "$BIN/heimdall.tmp"
  FAIL=1
fi

echo "=== kiterunner/gitleaks/clairvoyance/graphql-cop"
# Slice B tools: kiterunner (AGPL-3.0, binary only), gitleaks (MIT),
# clairvoyance (Apache-2.0), graphql-cop (MIT). Nothing vendored into repo;
# binaries/venvs live in ~/workspace/hunt-machine. Verified 2026-12-27.

# --- kiterunner v1.0.2 + gitleaks v8.30.1: official releases, checksum-verified
dl_release() { # repo tag asset checksums_asset binary_name
  local tmp; tmp=$(mktemp -d "$BASE/.dl.XXXXXX")
  if curl -fsSL -o "$tmp/a.tar.gz" "https://github.com/$1/releases/download/$2/$3" \
     && curl -fsSL -o "$tmp/sums.txt" "https://github.com/$1/releases/download/$2/$4" \
     && (cd "$tmp" && grep -F " $3" sums.txt | sed "s|$3|a.tar.gz|" | sha256sum -c -) \
     && tar xzf "$tmp/a.tar.gz" -C "$tmp" \
     && install -m755 "$tmp/$5" "$BIN/$5"; then
    echo "$5 ok"
  else
    echo "FAIL $5"; FAIL=1
  fi
  rm -rf "$tmp"
}
# Release assets below are amd64/x64 builds. On other arches, fail
# loudly instead of installing a binary that cannot run.
if skip releases; then
  echo "kiterunner/gitleaks skipped (SKIP_SECTIONS)"
elif [ "$(uname -m)" != "x86_64" ]; then
  echo "FAIL kiterunner/gitleaks: pinned release assets are x86_64 only, this box is $(uname -m)"
  FAIL=1
else
  if [ "$PROFILE" = "slim" ]; then
    echo "kr skipped (slim profile; --profile full installs it)"
  elif [ -x "$BIN/kr" ]; then echo "kr already present, skipping"; else
    dl_release assetnote/kiterunner v1.0.2 \
      kiterunner_1.0.2_linux_amd64.tar.gz kiterunner_1.0.2_checksums.txt kr
  fi
  if [ -x "$BIN/gitleaks" ]; then echo "gitleaks already present, skipping"; else
    dl_release gitleaks/gitleaks v8.30.1 \
      gitleaks_8.30.1_linux_x64.tar.gz gitleaks_8.30.1_checksums.txt gitleaks
  fi
fi
# Assetnote route dataset: download on demand, capped, cached OUTSIDE repo
# (~/.cache/kiterunner). Do NOT commit it (AGPL + size). Small first:
#   kr scan https://HOST -A=apiroutes-210228:20000
#   kr wordlist list   # see cached/remote wordlists

# --- clairvoyance (PyPI) + graphql-cop (no PyPI package: shallow checkout)
if skip graphql; then
  echo "clairvoyance/graphql-cop skipped (SKIP_SECTIONS)"
elif [ -x "$BIN/clairvoyance" ] && [ -x "$BASE/venv-graphql/bin/clairvoyance" ]; then
  echo "clairvoyance already present, skipping"
elif python3 -m venv "$BASE/venv-graphql" \
   && "$BASE/venv-graphql/bin/pip" install -q clairvoyance \
   && ln -sf "$BASE/venv-graphql/bin/clairvoyance" "$BIN/clairvoyance"; then
  echo "clairvoyance ok"
else
  echo "FAIL clairvoyance"; FAIL=1
fi
if skip graphql; then
  echo "graphql-cop skipped (SKIP_SECTIONS)"
elif [ ! -d "$BASE/graphql-cop-src" ]; then
  git clone --depth 1 https://github.com/dolevf/graphql-cop.git \
    "$BASE/graphql-cop-src" || FAIL=1
fi
if skip graphql; then
  :
elif [ -x "$BIN/graphql-cop" ] && [ -x "$BASE/venv-graphql/bin/python" ] \
     && [ -f "$BASE/graphql-cop-src/graphql-cop.py" ]; then
  echo "graphql-cop already present, skipping"
elif [ -d "$BASE/graphql-cop-src" ] \
   && "$BASE/venv-graphql/bin/pip" install -q \
        -r "$BASE/graphql-cop-src/requirements.txt"; then
  # Wrapper embeds the install-time BASE, so a non-default
  # HUNT_MACHINE_HOME keeps working after install.
  cat > "$BIN/graphql-cop" <<WRAP
#!/bin/sh
exec "$BASE/venv-graphql/bin/python" \
  "$BASE/graphql-cop-src/graphql-cop.py" "\$@"
WRAP
  chmod +x "$BIN/graphql-cop"; echo "graphql-cop ok"
else
  echo "FAIL graphql-cop"; FAIL=1
fi
echo "=== formal fuzzers: echidna + medusa + crytic-compile"
# Echidna 2.4.0 and Medusa 1.5.1 official release binaries, verified
# locally 2026-12-27. External tools only, nothing vendored.
if skip formal; then
  echo "formal fuzzers skipped (SKIP_SECTIONS)"
else
  case "$(uname -m)" in
    x86_64) ECHIDNA_ASSET=echidna-2.4.0-x86_64-linux.tar.gz; MEDUSA_ASSET=medusa-linux-x64.tar.gz ;;
    aarch64|arm64) ECHIDNA_ASSET=echidna-2.4.0-aarch64-linux.tar.gz; MEDUSA_ASSET="" ;;
    *) ECHIDNA_ASSET=""; MEDUSA_ASSET="" ;;
  esac
  formal_tmp=$(mktemp -d "$BASE/.formal.XXXXXX")
  if [ -x "$BIN/echidna" ]; then
    echo "echidna already present, skipping"
  elif [ -n "$ECHIDNA_ASSET" ] && curl -fsSL --retry 3 --retry-delay 2 \
      "https://github.com/crytic/echidna/releases/download/v2.4.0/$ECHIDNA_ASSET" \
      -o "$formal_tmp/echidna.tar.gz" \
      && tar xzf "$formal_tmp/echidna.tar.gz" -C "$formal_tmp" \
      && install -m755 "$formal_tmp/echidna" "$BIN/echidna"; then
    echo "echidna ok"
  else
    echo "FAIL echidna"; FAIL=1
  fi
  if [ -x "$BIN/medusa" ]; then
    echo "medusa already present, skipping"
  elif [ -n "$MEDUSA_ASSET" ] && curl -fsSL --retry 3 --retry-delay 2 \
      "https://github.com/crytic/medusa/releases/download/v1.5.1/$MEDUSA_ASSET" \
      -o "$formal_tmp/medusa.tar.gz" \
      && tar xzf "$formal_tmp/medusa.tar.gz" -C "$formal_tmp" \
      && install -m755 "$formal_tmp/medusa" "$BIN/medusa"; then
    echo "medusa ok"
  else
    echo "FAIL medusa"; FAIL=1
  fi
  rm -rf "$formal_tmp"
  if [ -x "$BIN/crytic-compile" ] && [ -x "$BIN/slither" ] \
     && [ -x "$BASE/venv-web3/bin/slither" ]; then
    echo "crytic-compile/slither already present, skipping"
  elif python3 -m venv "$BASE/venv-web3" \
     && "$BASE/venv-web3/bin/pip" install -q crytic-compile slither-analyzer \
     && ln -sf "$BASE/venv-web3/bin/crytic-compile" "$BIN/crytic-compile" \
     && ln -sf "$BASE/venv-web3/bin/slither" "$BIN/slither"; then
    echo "crytic-compile/slither ok"
  else
    echo "FAIL crytic-compile/slither"; FAIL=1
  fi
fi

echo "=== blitzstrike MCP (npm, pinned)"
# shinthink/blitzstrike (MIT). Pinned to the npm release verified
# 2026-12-27; GitHub main can be ahead of npm. Installed outside the
# repo with its own prefix; node_modules is never committed. No API
# key/account needed (FOFA/H1 env vars optional, left unset).
# --ignore-scripts: the package needs no install scripts.
BLITZ_VERSION=2.4.198
if skip blitzstrike; then
  echo "blitzstrike skipped (SKIP_SECTIONS)"
elif [ -x "$BIN/blitzstrike" ] \
     && grep -q "\"version\": \"$BLITZ_VERSION\"" \
          "$BASE/blitzstrike/node_modules/blitzstrike/package.json" 2>/dev/null; then
  echo "blitzstrike $BLITZ_VERSION already present, skipping"
elif command -v npm >/dev/null 2>&1 && command -v node >/dev/null 2>&1; then
  mkdir -p "$BASE/blitzstrike" "$BASE/blitzstrike-home"
  if (cd "$BASE/blitzstrike" \
      && { [ -f package.json ] || npm init -y >/dev/null 2>&1; } \
      && npm install --ignore-scripts --no-audit --no-fund \
           "blitzstrike@$BLITZ_VERSION"); then
    cat > "$BIN/blitzstrike" <<WRAP
#!/bin/sh
exec node "$BASE/blitzstrike/node_modules/blitzstrike/dist/index.js" "\$@"
WRAP
    chmod +x "$BIN/blitzstrike"
    if BLITZSTRIKE_HOME="$BASE/blitzstrike-home" "$BIN/blitzstrike" version; then
      echo "blitzstrike ok"
    else
      echo "FAIL blitzstrike installed but 'version' check failed"
      FAIL=1
    fi
  else
    echo "FAIL blitzstrike"; FAIL=1
  fi
else
  echo "FAIL node/npm not found; install Node first, blitzstrike skipped"
  FAIL=1
fi

echo "=== hevm (opt-in, INSTALL_HEVM=1)"
# Local symbolic execution for labs/hevm-vault. Pinned to 0.55.1:
# 0.58.0 crashes on symbolic-caller storage in that lab. No account,
# no key, no cloud. z3 comes from the hunt venv via z3-solver.
HEVM_VERSION="0.55.1"
if skip hevm; then
  echo "hevm skipped (SKIP_SECTIONS)"
elif [ "${INSTALL_HEVM:-0}" != "1" ]; then
  echo "hevm not requested; set INSTALL_HEVM=1 to install hevm + z3"
elif [ "$(uname -s)" != "Linux" ] || [ "$(uname -m)" != "x86_64" ]; then
  echo "FAIL hevm pinned asset is linux x86_64 only; install hevm $HEVM_VERSION manually"
  FAIL=1
elif curl -fsSL -o "$BIN/hevm" \
    "https://github.com/argotorg/hevm/releases/download/release/$HEVM_VERSION/hevm-x86_64-linux" \
   && chmod +x "$BIN/hevm" \
   && python3 -m venv "$BASE/venv" \
   && "$BASE/venv/bin/pip" install -q --upgrade z3-solver \
   && "$BIN/hevm" version \
   && "$BASE/venv/bin/z3" --version; then
  echo "hevm $HEVM_VERSION + z3 ok (fully local)"
else
  echo "FAIL hevm"
  FAIL=1
fi

echo "=== multi-contract formal lab: Foundry (opt-in, INSTALL_MULTI_FORMAL=1)"
# labs/multi-contract-formal lanes: Foundry invariant + Echidna +
# Medusa + Halmos + hevm. Echidna/Medusa install in the formal
# section above, Halmos in the python section, hevm via
# INSTALL_HEVM=1. Foundry is the only piece not already covered;
# foundryup installs into $BASE/foundry, binaries linked into $BIN.
# Kontrol/Wake/Mythril/Manticore/Scribble stay optional pointers in
# the multi-contract-formal-automation skill, never default installs.
if skip multiformal; then
  echo "multi-formal skipped (SKIP_SECTIONS)"
elif [ "${INSTALL_MULTI_FORMAL:-0}" != "1" ]; then
  echo "multi-formal not requested; set INSTALL_MULTI_FORMAL=1 for Foundry"
elif [ -x "$BIN/forge" ] && "$BIN/forge" --version >/dev/null 2>&1; then
  echo "forge already present, skipping"
elif curl -fsSL https://foundry.paradigm.xyz -o "$BASE/foundryup.sh" \
   && FOUNDRY_DIR="$BASE/foundry" bash "$BASE/foundryup.sh" \
   && FOUNDRY_DIR="$BASE/foundry" "$BASE/foundry/bin/foundryup" \
   && ln -sf "$BASE/foundry/bin/forge" "$BIN/forge" \
   && ln -sf "$BASE/foundry/bin/cast" "$BIN/cast" \
   && ln -sf "$BASE/foundry/bin/anvil" "$BIN/anvil" \
   && "$BIN/forge" --version; then
  echo "foundry ok (multi-contract formal lab ready with formal + hevm sections)"
else
  echo "FAIL foundry"
  FAIL=1
fi

echo "=== Wake / Scribble / Mythril (opt-in formal lanes)"
# Evaluated locally 2026-12-28, no signup anywhere: Wake 5.0.0
# (238 MB venv), Scribble 0.7.10 (92 MB), Mythril 0.24.8 (624 MB,
# needs setuptools<81). Wake cannot fetch its solc list through some
# proxies (urllib IncompleteRead crash), so the solc list and the
# pinned 0.8.29 binary are seeded with curl first.
if skip wake; then
  echo "wake skipped (SKIP_SECTIONS)"
elif [ "${INSTALL_WAKE:-0}" != "1" ]; then
  echo "wake not requested; set INSTALL_WAKE=1"
elif [ -x "$BIN/wake" ] && "$BIN/wake" --version >/dev/null 2>&1; then
  echo "wake already present, skipping"
elif python3 -m venv "$BASE/venv-wake" \
   && "$BASE/venv-wake/bin/pip" install -q eth-wake \
   && ln -sf "$BASE/venv-wake/bin/wake" "$BIN/wake" \
   && mkdir -p "$HOME/.local/share/wake/compilers" \
   && curl -fsSL https://binaries.soliditylang.org/linux-amd64/list.json \
        -o "$HOME/.local/share/wake/compilers/solc.json" \
   && curl -fsSL https://binaries.soliditylang.org/linux-amd64/solc-linux-amd64-v0.8.29+commit.ab55807c \
        -o "$HOME/.local/share/wake/compilers/solc-linux-amd64-v0.8.29+commit.ab55807c" \
   && chmod +x "$HOME/.local/share/wake/compilers/solc-linux-amd64-v0.8.29+commit.ab55807c" \
   && "$BIN/wake" --version; then
  echo "wake ok (solc 0.8.29 seeded)"
else
  echo "FAIL wake"
  FAIL=1
fi

if skip scribble; then
  echo "scribble skipped (SKIP_SECTIONS)"
elif [ "${INSTALL_SCRIBBLE:-0}" != "1" ]; then
  echo "scribble not requested; set INSTALL_SCRIBBLE=1"
elif [ -x "$BIN/scribble" ]; then
  echo "scribble already present, skipping"
elif command -v npm >/dev/null 2>&1 \
   && mkdir -p "$BASE/scribble" \
   && (cd "$BASE/scribble" && { [ -f package.json ] || npm init -y >/dev/null 2>&1; } \
       && npm install --ignore-scripts --no-audit --no-fund eth-scribble@0.7.10) \
   && ln -sf "$BASE/scribble/node_modules/.bin/scribble" "$BIN/scribble" \
   && [ -x "$BIN/scribble" ]; then
  echo "scribble ok"
else
  echo "FAIL scribble"
  FAIL=1
fi

if skip mythril; then
  echo "mythril skipped (SKIP_SECTIONS)"
elif [ "${INSTALL_MYTHRIL:-0}" != "1" ]; then
  echo "mythril not requested; set INSTALL_MYTHRIL=1 (heavy, ~624 MB)"
elif [ -x "$BIN/myth" ] && "$BIN/myth" version >/dev/null 2>&1; then
  echo "mythril already present, skipping"
elif python3 -m venv "$BASE/venv-mythril" \
   && "$BASE/venv-mythril/bin/pip" install -q mythril "setuptools<81" \
   && ln -sf "$BASE/venv-mythril/bin/myth" "$BIN/myth" \
   && "$BIN/myth" version; then
  echo "mythril ok"
else
  echo "FAIL mythril"
  FAIL=1
fi

echo "=== real-toolchain labs (opt-in, INSTALL_TOOLCHAINS=1)"
# Pinned versions live in each lab run.sh: circom 2.2.3 + snarkjs
# 0.8.1, Aptos CLI 9.7.0, Stellar CLI 30.1.0 + soroban-sdk 30.1.0,
# Anchor 1.2.2 + Solana Agave 4.1.2. Toolchains land in
# $BASE/toolchains/, never in the repo. Default install stays light.
if skip toolchains; then
  echo "toolchains skipped (SKIP_SECTIONS)"
elif [ "${INSTALL_TOOLCHAINS:-0}" != "1" ]; then
  echo "toolchains not requested; set INSTALL_TOOLCHAINS=1 to build labs"
else
  GG_REPO=${GG_REPO:-$(cd "$(dirname "$0")/.." && pwd)}
  for lab in circom-toolchain move-toolchain soroban-toolchain anchor-toolchain; do
    if bash "$GG_REPO/labs/$lab/run.sh"; then
      echo "$lab ok"
    else
      echo "FAIL $lab"; FAIL=1
    fi
  done
fi

if [ "$PROFILE" = "slim" ]; then
  # The caches are the bulk of a slim install (see
  # FRESH-INSTALL.md), so slim drops build and module cache.
  # Binaries stay; a later rerun re-downloads what it needs.
  # Guard the rm: BASE must be a real, non-root path.
  case "$BASE" in
    ""|"/"|"$HOME") echo "FAIL refusing cache cleanup for BASE=$BASE"; FAIL=1 ;;
    *)
      echo "=== slim cleanup: dropping Go build/module cache and temp"
      rm -rf "$GOCACHE" "$GOTMPDIR" "$GOPATH/pkg/mod" "$BASE/tmp"
      mkdir -p "$BASE/tmp" ;;
  esac
  du -sh "$BASE" 2>/dev/null || true
else
  echo "=== full profile keeps Go caches for faster rebuilds;"
  echo "=== drop them any time with: rm -rf \"$GOCACHE\" \"$GOPATH/pkg/mod\""
fi
ls -la "$BIN/"
echo "=== smoke: $PROFILE profile tools present in $BIN"
for tool in $PROFILE_TOOLS; do
  if [ -x "$BIN/$tool" ]; then echo "present $tool"; else echo "missing $tool"; fi
done
echo "=== PATH note: add the tools to your shell with:"
echo "export PATH=\"$BIN:\$PATH\"" 
if [ "$FAIL" -ne 0 ]; then
  echo "install finished WITH FAILURES, see FAIL lines above"
  if [ -n "$SESSION_DIR" ]; then
    echo "session left open; rollback: bash machine/install.sh --rollback $SESSION_DIR"
  fi
  exit 1
fi
if [ -n "$SESSION_DIR" ]; then
  python3 "$GOVERNANCE_PY" session-finish "$SESSION_DIR" >/dev/null 2>&1 \
    && echo "=== install session committed: $SESSION_DIR" \
    || echo "=== note: session finish failed; rollback still available: $SESSION_DIR"
fi
echo "install ok"
