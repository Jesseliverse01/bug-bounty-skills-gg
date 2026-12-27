# Soroban toolchain lab: vault withdrawal with and without `require_auth`

This lab compiles and tests two real Soroban contracts with the
official Stellar CLI and the Soroban SDK test utilities. It is the
compiled version of the auth shape the Python model in
`labs/soroban-proof` only sketches.

Both contracts are the same vault. The constructor records an admin
address and a balance of 100. A withdrawal moves an amount out of
the balance and credits a payout entry for the recipient, so a test
can show exactly who ended up with the money.

The vulnerable contract checks the amount and nothing else. It never
asks who authorized the call, so any address can name itself as the
recipient and take the whole balance. The safe contract adds one
line at the top of `withdraw`. It reads the admin out of storage
and calls `require_auth` on that address, so the host only lets the
call through when the admin authorized this exact invocation,
arguments included.

Binding the check to the stored admin is the part worth remembering.
Calling `require_auth` on an address the caller passed in only
proves the caller signed, and a stranger happily signs while
draining a vault. The safe test below has the stranger do exactly
that, and it still fails.

## Toolchain

Everything is pinned, free, and needs no account:

| Piece | Version |
| --- | --- |
| Rust (`rustc` and `cargo`) | 1.101.0 |
| rustup | 1.29.4 |
| Stellar CLI | 30.1.0 |
| `soroban-sdk` crate | 30.1.0, pinned with `=30.1.0` |
| Wasm target | `wasm32v1-none` |

The Wasm target is the one Stellar CLI 30.1.0 builds for. You can
see it without building anything:

```bash
stellar contract build --print-commands-only
# ... cargo rustc --locked --manifest-path=contracts/vulnerable/Cargo.toml \
#     --crate-type=cdylib --target=wasm32v1-none --release
```

Older Soroban material targets `wasm32-unknown-unknown`. That is
stale for this CLI version, so do not copy it into new labs.

The downloads are the official Linux x86_64 artifacts, verified by
SHA-256 before use. The rustup installer comes from the versioned
archive at `static.rust-lang.org/rustup/archive/1.29.4/`, 21,372,136
bytes, SHA-256
`dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13`.
The Stellar CLI tarball comes from the `v30.1.0` GitHub release of
`stellar/stellar-cli`, 26,796,558 bytes, SHA-256
`3b63e324c205273d06bced9a629b8b797b39bd160c75badfc261cebf0fcba67b`,
which matches the digest published with the release. The unpacked
`stellar` binary is 156,782,680 bytes.

Nothing is installed system-wide. Rust lives at
`~/workspace/hunt-machine/toolchains/rust/`, with the rustup home
and cargo home in `rustup/` and `cargo/` under it, so another Rust
lab can reuse the same homes instead of downloading a second
toolchain. The Stellar CLI sits at
`~/workspace/hunt-machine/toolchains/stellar/stellar`. On the
machine where this lab was proven, the Rust directory came to
793,268,692 bytes after the first build, about 130 MB of that being
the cargo registry cache for this lab's locked dependencies.

## Run it

```bash
labs/soroban-toolchain/run.sh
```

If the toolchain is missing, the script downloads and verifies the
pinned artifacts above and installs them in the locations just
described. It then refuses to run if `rustc` or `stellar` report a
different version, builds both contracts to Wasm, and runs both
test suites. Override the toolchain location with
`SOROBAN_TOOLCHAIN_DIR`, or point `STELLAR_BIN` at an existing
pinned binary. The pinned downloads are Linux x86_64 builds. On
another platform the script stops and tells you to install the same
versions by hand.

Cargo runs with two parallel jobs. The tests link against the full
Soroban host environment, and that is the heavy part of the build.
Expect the `target/` directory to reach roughly 1.1 GB while the
lab runs. The script deletes `target/` and the generated
`test_snapshots/` directories when it finishes, pass or fail. Set
`KEEP_BUILD=1` to keep them for inspection. `Cargo.lock` is tracked
on purpose, since the locked dependency set is part of the proof.
Build output, Wasm files, and test snapshots are covered by the lab
`.gitignore` and should not be committed.

The commands inside the script are plain:

```bash
stellar contract build --manifest-path labs/soroban-toolchain/Cargo.toml --locked
cargo test --locked -j2 -p soroban-vault-vulnerable
cargo test --locked -j2 -p soroban-vault-safe
```

## Result on 2026-12-27

Run on Ubuntu 24.04 x86_64 with the versions above. Both contracts
compiled to optimized Wasm, and all three tests passed:

```text
rustc 1.101.0 (4fe83d837 2026-12-22)
cargo 1.101.0 (6b5fa4792 2026-12-16)
stellar 30.1.0 (91ab0ef30cfe5c01264433970f496d54fac70b7a)
== build both contracts to Wasm (wasm32v1-none) ==
    Wasm File: target/wasm32v1-none/release/soroban_vault_vulnerable.wasm (1998 bytes optimized (original size was 2392 bytes))
    Wasm Hash: ad8b8310039f6b31c47fd996675ce4a23bdbf851e5ce02deb89409aef2a59b48
✅ Build Complete
    Wasm File: target/wasm32v1-none/release/soroban_vault_safe.wasm (2101 bytes optimized (original size was 2505 bytes))
    Wasm Hash: 5c30b9d415284222099db3aa8cee97c0a868e8e6b8e56fd170fc5ba3d86a71c1
✅ Build Complete
== test vulnerable: a stranger drains the vault ==
test test::stranger_drains_the_vault ... ok
test result: ok. 1 passed; 0 failed
== test safe: the same stranger is rejected, the admin is not ==
test test::stranger_is_rejected_even_signing_for_themselves ... ok
test test::admin_can_still_withdraw ... ok
test result: ok. 2 passed; 0 failed
PASS: Wasm build, vulnerable drain, and safe rejection all reproduced
```

The vulnerable test mocks no authorization at all. It registers the
vault with an admin and a balance of 100, calls `withdraw` paying a
stranger the full 100, and asserts the vault is empty, the stranger
was paid 100, and the host recorded no authorization for the call.
That test passing is the bug, reproduced by the real SDK host.

The safe package runs the same withdrawal with the stranger's own
authorization mocked for the exact call, which is everything a real
attacker can sign for themselves. `try_withdraw` returns an error
and the balance stays at 100. A second test withdraws 40 with the
admin's authorization mocked and asserts the remaining balance is
60 and the authorization the host recorded belongs to the admin.
That second test is what shows the rejection is the admin check
doing its job, not a withdrawal that is broken for everyone.

## Limits of this proof

The balance is a plain `u64` in instance storage, not a SEP-41
token transfer, and nothing is deployed to a network. A production
vault would call a token contract, and that call brings its own
authorization, footprint, and trust questions, including whether
the token contract id comes from storage or from the caller. None
of that changes the question tested here, which is whether the
withdrawal is bound to the stored admin at all.

The constructor trusts whoever deploys the contract to pass the
real admin and an honest starting balance. That matches how
Soroban constructors are normally used, and it means a bad deploy
is out of scope for this lab.

Authorization entries in the tests are mocked with the SDK's
`mock_auths` test utility. The host enforcement of which address
must authorize which invocation is real, and that is the behavior
under test. Cryptographic signature checking, auth entry expiry,
footprints, fees, storage TTL and archival, and anything about a
live network are not exercised here. Those need a deployed
contract on a local network or testnet that you own.

The first run needs network access for the toolchain and crate
downloads. After that, the build and tests run offline against the
locked dependencies. What carries over to a real review is the
rule. Trace every function that moves pooled value back to the
stored address whose `require_auth` gates it. A public withdrawal
with no such check, or with the check bound to a caller-supplied
address, is the finding shape.
