#!/usr/bin/env bash
# Reproduce the Anchor vault lab with the real Solana and Anchor
# toolchains.
#
# Everything is pinned, free, and needs no account. Nothing is
# installed system-wide. Rust, Solana, and Anchor live under the
# toolchain directory so other labs can reuse them, and the
# platform-tools download that `cargo build-sbf` performs is kept
# in a cache directory in the same place. If a piece is missing,
# this script downloads the official release artifact, checks its
# SHA-256, and unpacks it there.
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REAL_HOME="${HOME:?HOME must be set}"
TOOLCHAIN_DIR="${ANCHOR_TOOLCHAIN_DIR:-$REAL_HOME/workspace/hunt-machine/toolchains}"
RUST_DIR="$TOOLCHAIN_DIR/rust"
export RUSTUP_HOME="${RUSTUP_HOME:-$RUST_DIR/rustup}"
export CARGO_HOME="${CARGO_HOME:-$RUST_DIR/cargo}"
SOLANA_DIR="$TOOLCHAIN_DIR/solana/4.1.2"
ANCHOR_BIN="$TOOLCHAIN_DIR/anchor/bin/anchor"

RUST_VERSION="1.101.0"
RUSTC_VERSION_LINE="rustc 1.101.0 (4fe83d837 2026-12-22)"
RUSTUP_VERSION="1.29.4"
RUSTUP_INIT_URL="https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/x86_64-unknown-linux-gnu/rustup-init"
RUSTUP_INIT_SHA256="dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13"
SOLANA_VERSION="4.1.2"
SOLANA_TAR="solana-release-x86_64-unknown-linux-gnu.tar.bz2"
SOLANA_URL="https://github.com/anza-xyz/agave/releases/download/v${SOLANA_VERSION}/${SOLANA_TAR}"
SOLANA_SHA256="5991d027a686eb419a709a479178b33eb83501e8a2bfbf599a81a286bfcbf770"
ANCHOR_VERSION="1.2.2"
ANCHOR_ASSET="anchor-${ANCHOR_VERSION}-x86_64-unknown-linux-gnu"
ANCHOR_URL="https://github.com/otter-sec/anchor/releases/download/v${ANCHOR_VERSION}/${ANCHOR_ASSET}"
ANCHOR_SHA256="e2c35a973bcfe476f3a89b120e99820f917229faf33d3e71f6625bd94199e741"
# The pairing Anchor 1.2.2 recommends: platform-tools v1.57 and
# SBPF architecture v3. These are also the `anchor build` defaults.
TOOLS_VERSION="v1.57"
SBPF_ARCH="v3"

# The pinned artifacts below are the Linux x86_64 builds. On
# another platform, install the same versions by hand and point
# the rustup/cargo homes and the toolchain directory at them.
if [ "$(uname -s)" != "Linux" ] || [ "$(uname -m)" != "x86_64" ]; then
    echo "error: pinned downloads in this script are Linux x86_64 only" >&2
    echo "got $(uname -s) $(uname -m); install Rust $RUST_VERSION, Solana $SOLANA_VERSION and Anchor $ANCHOR_VERSION manually" >&2
    exit 1
fi

cleanup_builds() {
    if [ "${KEEP_BUILD:-0}" != "1" ]; then
        rm -rf "$LAB_DIR/target" "$LAB_DIR/.anchor" "$LAB_DIR/test-ledger"
    fi
}
trap cleanup_builds EXIT

download_verified() {
    # $1 = url, $2 = sha256, $3 = destination file
    curl -fL --retry 3 -o "$3" "$1"
    echo "$2  $3" | sha256sum -c -
}

# --- Rust, through the official rustup -------------------------------
# The lab's rust-toolchain.toml selects the pinned toolchain. The
# SBF build does not use it, since cargo-build-sbf brings its own
# platform-tools rustc, but the LiteSVM host tests do.
if [ ! -x "$CARGO_HOME/bin/rustup" ]; then
    echo "rustup not found under $CARGO_HOME, installing Rust $RUST_VERSION"
    mkdir -p "$RUSTUP_HOME" "$CARGO_HOME" "$TOOLCHAIN_DIR/downloads"
    download_verified "$RUSTUP_INIT_URL" "$RUSTUP_INIT_SHA256" \
        "$TOOLCHAIN_DIR/downloads/rustup-init"
    chmod +x "$TOOLCHAIN_DIR/downloads/rustup-init"
    "$TOOLCHAIN_DIR/downloads/rustup-init" -y --no-modify-path \
        --profile minimal --default-toolchain "$RUST_VERSION"
    rm -f "$TOOLCHAIN_DIR/downloads/rustup-init"
fi
export PATH="$CARGO_HOME/bin:$PATH"
if ! rustup toolchain list | grep -q "^${RUST_VERSION}-"; then
    rustup toolchain install "$RUST_VERSION" --profile minimal
fi

# --- Solana CLI, official Agave release tarball ----------------------
if [ ! -x "$SOLANA_DIR/bin/solana" ]; then
    echo "Solana CLI not found at $SOLANA_DIR, downloading pinned v$SOLANA_VERSION"
    mkdir -p "$SOLANA_DIR" "$TOOLCHAIN_DIR/downloads"
    download_verified "$SOLANA_URL" "$SOLANA_SHA256" \
        "$TOOLCHAIN_DIR/downloads/$SOLANA_TAR"
    tar -xjf "$TOOLCHAIN_DIR/downloads/$SOLANA_TAR" \
        -C "$SOLANA_DIR" --strip-components=1
    rm -f "$TOOLCHAIN_DIR/downloads/$SOLANA_TAR"
fi
export PATH="$SOLANA_DIR/bin:$PATH"

# --- Anchor CLI, official release binary -----------------------------
# This is the same binary AVM installs for this version. Taking it
# straight from the release avoids compiling AVM itself just to
# download one file.
if [ ! -x "$ANCHOR_BIN" ]; then
    echo "Anchor CLI not found at $ANCHOR_BIN, downloading pinned v$ANCHOR_VERSION"
    mkdir -p "$(dirname "$ANCHOR_BIN")" "$TOOLCHAIN_DIR/downloads"
    download_verified "$ANCHOR_URL" "$ANCHOR_SHA256" \
        "$TOOLCHAIN_DIR/downloads/$ANCHOR_ASSET"
    install -m 0755 "$TOOLCHAIN_DIR/downloads/$ANCHOR_ASSET" \
        "$(dirname "$ANCHOR_BIN")/anchor-$ANCHOR_VERSION"
    ln -sfn "anchor-$ANCHOR_VERSION" "$ANCHOR_BIN"
    rm -f "$TOOLCHAIN_DIR/downloads/$ANCHOR_ASSET"
fi
export PATH="$(dirname "$ANCHOR_BIN"):$PATH"
export AVM_HOME="${AVM_HOME:-$TOOLCHAIN_DIR/anchor/avm}"

# --- Version gate -----------------------------------------------------
cd "$LAB_DIR"
RUSTC_OUT="$(rustc --version)"
echo "$RUSTC_OUT"
if [ "$RUSTC_OUT" != "$RUSTC_VERSION_LINE" ]; then
    echo "error: expected $RUSTC_VERSION_LINE, got: $RUSTC_OUT" >&2
    exit 1
fi
cargo --version
SOLANA_OUT="$(solana --version)"
echo "$SOLANA_OUT"
case "$SOLANA_OUT" in
    "solana-cli $SOLANA_VERSION "*) ;;
    *)
        echo "error: expected solana-cli $SOLANA_VERSION, got: $SOLANA_OUT" >&2
        exit 1
        ;;
esac
ANCHOR_OUT="$(anchor --version)"
echo "$ANCHOR_OUT"
if [ "$ANCHOR_OUT" != "anchor-cli $ANCHOR_VERSION" ]; then
    echo "error: expected anchor-cli $ANCHOR_VERSION, got: $ANCHOR_OUT" >&2
    exit 1
fi

# Two parallel jobs is the budget this lab was proven under. The
# LiteSVM tests link the full Solana runtime into a host binary,
# and that is the heavy part of the build.
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export CARGO_INCREMENTAL=0
# Skip interactive waits and confirmation prompts. Nothing in this
# lab deploys anywhere, so there is nothing to confirm.
export NO_DNA=1
# cargo-build-sbf downloads platform-tools into ~/.cache/solana
# and offers no environment variable to move it. Point HOME at a
# directory inside the toolchain folder for the build and test
# steps so the download lands there instead of the real home
# directory. The rustup and cargo homes above are absolute, so
# this does not disturb them, and nothing here reads a wallet or
# a Solana CLI config from HOME.
export HOME="$TOOLCHAIN_DIR/solana/home"
mkdir -p "$HOME"

echo "== anchor build both programs (platform-tools $TOOLS_VERSION, arch $SBPF_ARCH) =="
# --ignore-keys because the lab program ids have no deploy
# keypair, on purpose. Anchor would otherwise warn that the
# keypair file it generates in target/deploy does not match
# declare_id!, which is expected here and not a build problem.
anchor build --ignore-keys \
    --tools-version "$TOOLS_VERSION" --arch "$SBPF_ARCH" -- -j2
for so in \
    "$LAB_DIR/target/deploy/vault_vulnerable.so" \
    "$LAB_DIR/target/deploy/vault_safe.so"; do
    if [ ! -s "$so" ]; then
        echo "error: expected program file is missing or empty: $so" >&2
        exit 1
    fi
    ls -l "$so"
    sha256sum "$so"
done

echo "== anchor test: LiteSVM, stranger drains vulnerable and is rejected by safe =="
# Anchor.toml sets skip_local_validator, so this runs the test
# script without starting a validator or deploying. The script is
# `cargo test -j2 --locked -- --nocapture`. --skip-build reuses
# the programs built above instead of compiling them twice.
anchor test --skip-build

echo "PASS: anchor build, vulnerable drain, and safe rejection all reproduced"
