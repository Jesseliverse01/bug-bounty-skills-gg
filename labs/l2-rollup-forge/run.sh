#!/usr/bin/env bash
# L2 rollup Forge lab runner.
#
# Dependencies are fetched pinned into a cache directory OUTSIDE this
# repo and symlinked in as .deps. Scroll contracts and OpenZeppelin
# are MIT, but nothing is vendored or committed here anyway; the lab
# always builds against the pinned upstream checkouts.
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPS_ROOT="${GG_LAB_DEPS:-$HOME/.cache/gg-labs}/l2-rollup-forge"

FORGE="$(command -v forge || true)"
if [ -z "$FORGE" ] && [ -x "$HOME/.foundry/bin/forge" ]; then
    FORGE="$HOME/.foundry/bin/forge"
fi
if [ -z "$FORGE" ]; then
    echo "forge not found. Install Foundry first: https://book.getfoundry.sh/getting-started/installation" >&2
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
# Scroll contracts (MIT), pinned commit
fetch_dep scroll-contracts https://github.com/scroll-tech/scroll-contracts.git 34e1e8035169b8cd8870881a9faadd349e87428d
# OpenZeppelin contracts v4.9.6 (MIT), the 4.9 line Scroll builds against
fetch_dep openzeppelin-contracts https://github.com/OpenZeppelin/openzeppelin-contracts.git dc44c9f1a4c3b10af99492eed84f83ed244203f6
fetch_dep openzeppelin-contracts-upgradeable https://github.com/OpenZeppelin/openzeppelin-contracts-upgradeable.git 2d081f24cac1a867f6f73d512f2022e1fa987854
# forge-std (MIT/Apache-2.0)
fetch_dep forge-std https://github.com/foundry-rs/forge-std.git 1de6eecf821de7fe2c908cc48d3ab3dced20717f

if [ -e "$LAB_DIR/.deps" ] && [ ! -L "$LAB_DIR/.deps" ]; then
    echo "$LAB_DIR/.deps exists and is not a symlink; refusing to overwrite" >&2
    exit 1
fi
ln -sfn "$DEPS_ROOT" "$LAB_DIR/.deps"

cd "$LAB_DIR"
"$FORGE" --version
"$FORGE" test -vv "$@"
