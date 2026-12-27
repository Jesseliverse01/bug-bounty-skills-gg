#!/usr/bin/env bash
# hevm vault lab runner. Fully local: no account, no key, no cloud.
#
# hevm is pinned to 0.55.1. The 0.58.0 release crashes on this lab
# with an internal symbolic-caller storage error, so do not bump the
# pin without rerunning both directions below.
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPS_ROOT="${GG_LAB_DEPS:-$HOME/.cache/gg-labs}/hevm-vault"
HUNT_BIN="$HOME/workspace/hunt-machine/bin"
HUNT_VENV_BIN="$HOME/workspace/hunt-machine/venv/bin"

FORGE="$(command -v forge || true)"
[ -z "$FORGE" ] && [ -x "$HUNT_BIN/forge" ] && FORGE="$HUNT_BIN/forge"
[ -z "$FORGE" ] && [ -x "$HOME/.foundry/bin/forge" ] && FORGE="$HOME/.foundry/bin/forge"
if [ -z "$FORGE" ]; then
    echo "forge not found; install Foundry or run machine/install.sh" >&2
    exit 1
fi

HEVM="$(command -v hevm || true)"
[ -z "$HEVM" ] && [ -x "$HUNT_BIN/hevm" ] && HEVM="$HUNT_BIN/hevm"
if [ -z "$HEVM" ]; then
    echo "hevm not found; INSTALL_HEVM=1 bash machine/install.sh" >&2
    exit 1
fi

# hevm shells out to an SMT solver; z3 from the hunt venv counts.
if ! command -v z3 >/dev/null 2>&1 && [ -x "$HUNT_VENV_BIN/z3" ]; then
    PATH="$HUNT_VENV_BIN:$PATH"
fi
if ! command -v z3 >/dev/null 2>&1; then
    echo "z3 not found; INSTALL_HEVM=1 bash machine/install.sh" >&2
    exit 1
fi

# fetch_dep <name> <git-url> <pinned-commit>
fetch_dep() {
    local name="$1" url="$2" pin="$3" dir="$DEPS_ROOT/$1"
    if [ -d "$dir/.git" ] && [ "$(git -C "$dir" rev-parse HEAD 2>/dev/null)" = "$pin" ]; then
        echo "dep ok: $name @ $pin"
        return
    fi
    echo "fetching $name @ $pin (outside repo: $dir)"
    mkdir -p "$dir"
    if [ ! -d "$dir/.git" ]; then
        git -C "$dir" init -q
        git -C "$dir" remote add origin "$url"
    fi
    git -C "$dir" fetch -q --depth 1 origin "$pin"
    git -C "$dir" checkout -q FETCH_HEAD
    local head
    head="$(git -C "$dir" rev-parse HEAD)"
    if [ "$head" != "$pin" ]; then
        echo "pin mismatch for $name: got $head want $pin" >&2
        exit 1
    fi
}

mkdir -p "$DEPS_ROOT"
# ds-test (GPL-3.0), fetched pinned outside the repo, never vendored.
fetch_dep ds-test https://github.com/dapphub/ds-test.git e282159d5170298eb2455a6c05280ab5a73a4ef0

if [ -e "$LAB_DIR/.deps" ] && [ ! -L "$LAB_DIR/.deps" ]; then
    echo "$LAB_DIR/.deps exists and is not a symlink; refusing to overwrite" >&2
    exit 1
fi
ln -sfn "$DEPS_ROOT" "$LAB_DIR/.deps"

cd "$LAB_DIR"
"$FORGE" --version
"$HEVM" version
"$FORGE" build --ast --force

echo "=== hevm: safe twin must prove (solvency + access control)"
"$HEVM" test --match 'prove_safe' --solver z3 --assertion-type DSTest

echo "=== hevm: vulnerable twin must fail with counterexamples"
if "$HEVM" test --match 'prove_vulnerable' --solver z3 --assertion-type DSTest; then
    echo "FAIL: vulnerable twin proved; the planted bugs are gone" >&2
    exit 1
fi

echo "lab PASS: safe proven, vulnerable counterexamples found, all local"
