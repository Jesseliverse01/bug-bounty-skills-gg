#!/usr/bin/env bash
# Reproduce the Move capability lab with the real Aptos CLI.
#
# The CLI is pinned. If it is missing, this script downloads the
# official Ubuntu 24.04 x86_64 release zip, checks its SHA-256
# against the digest published with the GitHub release, and unpacks
# it into the toolchain directory. Nothing is installed system-wide
# and no account is needed.
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REAL_HOME="${HOME:?HOME must be set}"
TOOLCHAIN_DIR="${MOVE_TOOLCHAIN_DIR:-$REAL_HOME/workspace/hunt-machine/toolchains/move}"
APTOS_BIN="${APTOS_BIN:-$TOOLCHAIN_DIR/aptos}"

APTOS_VERSION="9.7.0"
APTOS_ZIP="aptos-cli-${APTOS_VERSION}-Ubuntu-24.04-x86_64.zip"
APTOS_URL="https://github.com/aptos-labs/aptos-core/releases/download/aptos-cli-v${APTOS_VERSION}/${APTOS_ZIP}"
APTOS_SHA256="1c48dc49d9cc97dab7926d42834b5b76bafc97fed98619cdaba028e2e96128dc"

cleanup_builds() {
    if [ "${KEEP_BUILD:-0}" != "1" ]; then
        rm -rf "$LAB_DIR/vulnerable/build" "$LAB_DIR/safe/build"
        rm -f "$LAB_DIR/vulnerable/Move.lock" "$LAB_DIR/safe/Move.lock"
    fi
}
trap cleanup_builds EXIT

if [ ! -x "$APTOS_BIN" ]; then
    echo "Aptos CLI not found at $APTOS_BIN, downloading pinned v$APTOS_VERSION"
    mkdir -p "$TOOLCHAIN_DIR"
    curl -fL --retry 3 -o "$TOOLCHAIN_DIR/$APTOS_ZIP" "$APTOS_URL"
    echo "$APTOS_SHA256  $TOOLCHAIN_DIR/$APTOS_ZIP" | sha256sum -c -
    unzip -o "$TOOLCHAIN_DIR/$APTOS_ZIP" -d "$TOOLCHAIN_DIR"
    chmod +x "$APTOS_BIN"
    rm -f "$TOOLCHAIN_DIR/$APTOS_ZIP"
fi

VERSION_OUT="$("$APTOS_BIN" --version)"
echo "$VERSION_OUT"
if [ "$VERSION_OUT" != "aptos $APTOS_VERSION" ]; then
    echo "error: expected aptos $APTOS_VERSION, got: $VERSION_OUT" >&2
    echo "point APTOS_BIN at the pinned binary or remove it and rerun" >&2
    exit 1
fi

# Keep any CLI cache inside the toolchain directory instead of
# scattering it under the real home directory. The packages have no
# external Move dependencies, so after the CLI download above this
# runs fully offline.
mkdir -p "$TOOLCHAIN_DIR/home"
export HOME="$TOOLCHAIN_DIR/home"

echo "== compile vulnerable =="
"$APTOS_BIN" move compile --package-dir "$LAB_DIR/vulnerable"

echo "== compile safe =="
"$APTOS_BIN" move compile --package-dir "$LAB_DIR/safe"

echo "== test vulnerable: a stranger drains the vault =="
"$APTOS_BIN" move test --package-dir "$LAB_DIR/vulnerable"

echo "== test safe: the same stranger is rejected, the admin is not =="
"$APTOS_BIN" move test --package-dir "$LAB_DIR/safe"

echo "PASS: vulnerable drain and safe rejection both reproduced"
