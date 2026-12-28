#!/usr/bin/env bash
# Kontrol lab runner. Runs the properties concretely under Forge
# (fuzz sampling), then symbolically under Kontrol when it is
# installed. When Kontrol is absent this prints the blocker instead
# of pretending the fuzz run was a proof. See README.md.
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
if command -v kontrol >/dev/null 2>&1; then
    kontrol --version || true
    kontrol build
    kontrol prove --match-test 'VaultSymbolicTest.testWithdrawNeverExceedsDeposit' \
        --match-test 'VaultSymbolicTest.testOverdrawAlwaysReverts'
else
    echo "kontrol: not installed, symbolic proof NOT run (see labs/kontrol/README.md)"
fi
