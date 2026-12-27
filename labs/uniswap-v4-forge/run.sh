#!/usr/bin/env bash
# Uniswap v4 Forge lab runner.
#
# Dependencies are fetched pinned into a cache directory OUTSIDE this
# repo and symlinked in as .deps. v4-core is BUSL-1.1 (non-production
# use; see README), so its code is never vendored or committed here.
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPS_ROOT="${GG_LAB_DEPS:-$HOME/.cache/gg-labs}/uniswap-v4-forge"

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
# Uniswap v4-core v4.0.0 (BUSL-1.1 core, MIT interfaces)
fetch_dep v4-core https://github.com/Uniswap/v4-core.git e50237c43811bd9b526eff40f26772152a42daba
# forge-std, the commit v4-core v4.0.0 pins as its submodule
fetch_dep forge-std https://github.com/foundry-rs/forge-std.git 1de6eecf821de7fe2c908cc48d3ab3dced20717f
# solmate, likewise pinned by v4-core (PoolManager's ProtocolFees uses it)
fetch_dep solmate https://github.com/transmissions11/solmate.git 4b47a19038b798b4a33d9749d25e570443520647

if [ -e "$LAB_DIR/.deps" ] && [ ! -L "$LAB_DIR/.deps" ]; then
    echo "$LAB_DIR/.deps exists and is not a symlink; refusing to overwrite" >&2
    exit 1
fi
ln -sfn "$DEPS_ROOT" "$LAB_DIR/.deps"

cd "$LAB_DIR"
"$FORGE" --version
"$FORGE" test -vv "$@"
