#!/usr/bin/env bash
# OP Stack + Arbitrum relay lab runner. No dependencies to fetch:
# the contracts are original pattern models and the tests use a
# minimal cheatcode interface instead of forge-std.
set -euo pipefail
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FORGE="$(command -v forge || true)"
if [ -z "$FORGE" ] && [ -x "$HOME/.foundry/bin/forge" ]; then
    FORGE="$HOME/.foundry/bin/forge"
fi
if [ -z "$FORGE" ]; then
    echo "forge not found. Install Foundry first: https://book.getfoundry.sh/getting-started/installation" >&2
    exit 1
fi
cd "$LAB_DIR"
"$FORGE" --version
"$FORGE" test -vv "$@"
