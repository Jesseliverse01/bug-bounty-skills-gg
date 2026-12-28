#!/usr/bin/env bash
# Reproduce the Soroban vault lab with the real Stellar toolchain.
#
# Everything is pinned and nothing is installed system-wide. Rust
# lives under the toolchain directory so other Rust labs can reuse
# the same rustup and cargo homes, and the Stellar CLI sits next to
# it. If either is missing, this script downloads the official
# release artifact, checks its SHA-256, and unpacks it there. No
# account is needed for any of this.
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REAL_HOME="${HOME:?HOME must be set}"
TOOLCHAIN_DIR="${SOROBAN_TOOLCHAIN_DIR:-$REAL_HOME/workspace/hunt-machine/toolchains}"
RUST_DIR="$TOOLCHAIN_DIR/rust"
export RUSTUP_HOME="${RUSTUP_HOME:-$RUST_DIR/rustup}"
export CARGO_HOME="${CARGO_HOME:-$RUST_DIR/cargo}"
STELLAR_BIN="${STELLAR_BIN:-$TOOLCHAIN_DIR/stellar/stellar}"

RUST_VERSION="1.101.0"
RUSTC_VERSION_LINE="rustc 1.101.0 (4fe83d837 2026-12-22)"
RUSTUP_VERSION="1.29.4"
RUSTUP_INIT_URL="https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/x86_64-unknown-linux-gnu/rustup-init"
RUSTUP_INIT_SHA256="dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13"
STELLAR_VERSION="30.1.0"
STELLAR_TAR="stellar-cli-${STELLAR_VERSION}-x86_64-unknown-linux-gnu.tar.gz"
STELLAR_URL="https://github.com/stellar/stellar-cli/releases/download/v${STELLAR_VERSION}/${STELLAR_TAR}"
STELLAR_SHA256="3b63e324c205273d06bced9a629b8b797b39bd160c75badfc261cebf0fcba67b"
WASM_TARGET="wasm32v1-none"

# The pinned artifacts below are the Linux x86_64 builds. On another
# platform, install the same versions by hand and point STELLAR_BIN
# and the rustup/cargo homes at them.
if [ "$(uname -s)" != "Linux" ] || [ "$(uname -m)" != "x86_64" ]; then
    echo "error: pinned downloads in this script are Linux x86_64 only" >&2
    echo "got $(uname -s) $(uname -m); install Rust $RUST_VERSION and Stellar CLI $STELLAR_VERSION manually" >&2
    exit 1
fi

cleanup_builds() {
    if [ "${KEEP_BUILD:-0}" != "1" ]; then
        rm -rf "$LAB_DIR/target"
        rm -rf "$LAB_DIR/contracts/vulnerable/test_snapshots"
        rm -rf "$LAB_DIR/contracts/safe/test_snapshots"
    fi
}
trap cleanup_builds EXIT

download_verified() {
    # $1 = url, $2 = sha256, $3 = destination file
    curl -fL --retry 3 -o "$3" "$1"
    echo "$2  $3" | sha256sum -c -
}

# --- Rust, through the official rustup -------------------------------
if [ ! -x "$CARGO_HOME/bin/rustup" ]; then
    echo "rustup not found under $CARGO_HOME, installing Rust $RUST_VERSION"
    mkdir -p "$RUSTUP_HOME" "$CARGO_HOME" "$TOOLCHAIN_DIR/downloads"
    download_verified "$RUSTUP_INIT_URL" "$RUSTUP_INIT_SHA256" \
        "$TOOLCHAIN_DIR/downloads/rustup-init"
    chmod +x "$TOOLCHAIN_DIR/downloads/rustup-init"
    "$TOOLCHAIN_DIR/downloads/rustup-init" -y --no-modify-path \
        --profile minimal --default-toolchain "$RUST_VERSION" \
        --target "$WASM_TARGET"
    rm -f "$TOOLCHAIN_DIR/downloads/rustup-init"
fi
export PATH="$CARGO_HOME/bin:$PATH"

# The lab's rust-toolchain.toml selects the pinned toolchain, but
# make sure it and the Wasm target are actually installed in case
# this rustup home was set up for another lab first.
if ! rustup toolchain list | grep -q "^${RUST_VERSION}-"; then
    rustup toolchain install "$RUST_VERSION" --profile minimal
fi
if ! rustup target list --installed --toolchain "$RUST_VERSION" \
        | grep -qx "$WASM_TARGET"; then
    rustup target add --toolchain "$RUST_VERSION" "$WASM_TARGET"
fi

# --- Stellar CLI, official release binary ----------------------------
if [ ! -x "$STELLAR_BIN" ]; then
    echo "Stellar CLI not found at $STELLAR_BIN, downloading pinned v$STELLAR_VERSION"
    mkdir -p "$(dirname "$STELLAR_BIN")" "$TOOLCHAIN_DIR/downloads"
    download_verified "$STELLAR_URL" "$STELLAR_SHA256" \
        "$TOOLCHAIN_DIR/downloads/$STELLAR_TAR"
    tar -xzf "$TOOLCHAIN_DIR/downloads/$STELLAR_TAR" \
        -C "$(dirname "$STELLAR_BIN")"
    chmod +x "$STELLAR_BIN"
    rm -f "$TOOLCHAIN_DIR/downloads/$STELLAR_TAR"
fi

# Keep the CLI config inside the toolchain directory instead of the
# real home directory, and settle the dotenv setting it warns about.
export XDG_CONFIG_HOME="${XDG_CONFIG_HOME:-$TOOLCHAIN_DIR/stellar/config}"
if [ ! -f "$XDG_CONFIG_HOME/stellar/config.toml" ]; then
    mkdir -p "$XDG_CONFIG_HOME/stellar"
    printf '[settings]\ndotenv_parent_resolution = false\n' \
        > "$XDG_CONFIG_HOME/stellar/config.toml"
fi

# --- Version gate -----------------------------------------------------
cd "$LAB_DIR"
RUSTC_OUT="$(rustc --version)"
echo "$RUSTC_OUT"
if [ "$RUSTC_OUT" != "$RUSTC_VERSION_LINE" ]; then
    echo "error: expected $RUSTC_VERSION_LINE, got: $RUSTC_OUT" >&2
    exit 1
fi
cargo --version
STELLAR_OUT="$("$STELLAR_BIN" --version | head -n 1)"
echo "$STELLAR_OUT"
case "$STELLAR_OUT" in
    "stellar $STELLAR_VERSION "*) ;;
    *)
        echo "error: expected stellar $STELLAR_VERSION, got: $STELLAR_OUT" >&2
        echo "point STELLAR_BIN at the pinned binary or remove it and rerun" >&2
        exit 1
        ;;
esac

# Two parallel jobs is the budget this lab was proven under. The
# Soroban host environment the tests link against is the heavy part.
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export CARGO_INCREMENTAL=0

echo "== build both contracts to Wasm ($WASM_TARGET) =="
"$STELLAR_BIN" contract build --manifest-path "$LAB_DIR/Cargo.toml" --locked
for wasm in \
    "$LAB_DIR/target/$WASM_TARGET/release/soroban_vault_vulnerable.wasm" \
    "$LAB_DIR/target/$WASM_TARGET/release/soroban_vault_safe.wasm"; do
    if [ ! -s "$wasm" ]; then
        echo "error: expected Wasm file is missing or empty: $wasm" >&2
        exit 1
    fi
    ls -l "$wasm"
    sha256sum "$wasm"
done

echo "== test vulnerable: a stranger drains the vault =="
cargo test --locked -j2 -p soroban-vault-vulnerable
echo "== test safe: the same stranger is rejected, the admin is not =="
cargo test --locked -j2 -p soroban-vault-safe

echo "PASS: Wasm build, vulnerable drain, and safe rejection all reproduced"
