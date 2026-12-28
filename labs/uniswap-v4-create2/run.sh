#!/usr/bin/env bash
# Uniswap v4 CREATE2 salt mining lab runner: Forge test mines and
# deploys for real, then the Python miner repeats the search against
# the compiled hook bytecode from the Foundry artifact.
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
python3 mine_salt.py --self-test
# Manager argument 0x1234, matching the Forge test fixture. The
# deployer here is the canonical CREATE2 deployer, so the salt this
# prints is the one a real deployment through it would use.
python3 mine_salt.py \
    --forge-artifact out/AfterSwapHook.sol/AfterSwapHook.json \
    --args 0000000000000000000000000000000000000000000000000000000000001234 \
    --flags afterSwap,afterSwapReturnDelta
