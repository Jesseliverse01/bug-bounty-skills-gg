# Anchor toolchain lab: vault withdrawal with and without a signer check

This lab compiles two real Anchor programs with the official Solana
and Anchor toolchains and runs them in LiteSVM. It is the compiled
version of the missing signer check that the Python model in
`labs/solana-anchor-proof` only sketches.

Both programs are the same vault. `initialize` creates a PDA with
seeds `[b"vault"]`, records the authority that signed, and moves
2 SOL into it on top of the rent-exempt minimum. `withdraw` moves
lamports out of the vault to a recipient the caller names.

The vulnerable program never asks who is calling. Its `Withdraw`
accounts hold the vault, an unchecked caller account, and the
recipient. There is no `Signer` type and no `has_one` constraint,
so anyone can send the instruction, name their own wallet as the
recipient, and take the money. The test does that with a stranger
keypair that has no relationship with the vault. The only
signature on the transaction is the stranger paying the fee.

The safe program changes nothing in the handler. The difference is
in the accounts. The vault carries `has_one = authority`, which
binds the instruction to the authority recorded at initialize
time, and the authority account is a `Signer`, so that exact key
has to sign. Either check on its own is not enough. `has_one`
without a signer lets anyone pass the authority's public key,
which is public information. A signer without `has_one` lets any
stranger sign with their own key, which the safe test has them do.
It still fails, and a second test shows the real authority
withdrawing without trouble, so the rejection is the check doing
its job rather than a withdrawal that is broken for everyone.

## Toolchain

Everything is pinned, free, and needs no account:

| Piece | Version |
| --- | --- |
| Rust (`rustc` and `cargo`) | 1.101.0 |
| Solana CLI (Agave) | 4.1.2 |
| Anchor CLI and `anchor-lang` crate | 1.2.2 |
| Platform tools | v1.57 |
| SBPF architecture | v3 |
| LiteSVM crate | 0.15.0, pinned with `=0.15.0` |

Anchor 1.2.2 is the current stable release, and its release notes
recommend Solana 4.1.2 with platform-tools v1.57 and SBPF
architecture v3. Those last two are also the defaults
`anchor build` passes to `cargo build-sbf`, and `run.sh` passes
them explicitly so the build does not quietly change if a future
Anchor release moves the defaults. Anchor 1.2.2 declares an MSRV
of Rust 1.89.0. This lab builds the host side with Rust 1.101.0,
the toolchain the other Rust labs in this repo already reuse, and
the SBF side with the rustc inside platform-tools, which is how
Solana program builds normally work.

LiteSVM stays at 0.15.0 even though newer releases exist. That is
the version `anchor init` generates for a LiteSVM workspace on
Anchor 1.2.2, and it loads the sBPFv3 programs this toolchain
builds. The dev-dependencies in each program follow that template.

`Cargo.lock` matters more than usual here. It starts from the
lockfile the Anchor 1.2.2 LiteSVM template ships, with the
template package renamed to the two vault programs and the
`anchor-*` crates bumped from 1.2.0 to 1.2.2. Resolving the same
manifests from scratch in December 2026 picks newer Solana crate
releases that LiteSVM 0.15.0 no longer compiles against. The
first build of this lab proved that the hard way: the SBF program
compiled, then IDL generation failed inside `litesvm` with type
mismatches between two versions of `solana-svm-transaction` in
one graph. So do not run a bare `cargo update` in this lab and
expect it to keep working. Update one crate at a time and rerun
`run.sh`.

The downloads are the official Linux x86_64 artifacts, verified by
SHA-256 before use. The Solana tarball comes from the `v4.1.2`
GitHub release of `anza-xyz/agave`, 218,318,551 bytes, SHA-256
`5991d027a686eb419a709a479178b33eb83501e8a2bfbf599a81a286bfcbf770`,
which matches the digest published with the release. The Anchor
binary comes from the `v1.2.2` GitHub release of `otter-sec/anchor`,
22,886,016 bytes, SHA-256
`e2c35a973bcfe476f3a89b120e99820f917229faf33d3e71f6625bd94199e741`,
also matching the published digest. That is the same binary AVM
installs for this version. Taking it straight from the release
avoids compiling AVM itself just to download one file. The
platform-tools tarball that `cargo build-sbf` fetches on the
first build is the `v1.57` Linux x86_64 asset from
`anza-xyz/platform-tools`, 531,380,716 bytes. It is the biggest
download in the lab by a wide margin, and it is cached after the
first build.

Nothing is installed system-wide. Rust lives at
`~/workspace/hunt-machine/toolchains/rust/`, with the rustup home
and cargo home in `rustup/` and `cargo/` under it. Solana sits at
`~/workspace/hunt-machine/toolchains/solana/4.1.2/` and Anchor at
`~/workspace/hunt-machine/toolchains/anchor/bin/anchor-1.2.2`,
with an `anchor` symlink next to it. `cargo build-sbf` downloads
platform-tools into `~/.cache/solana` and offers no environment
variable to move it, so `run.sh` points `HOME` at
`~/workspace/hunt-machine/toolchains/solana/home/` for the build
and test steps and the download lands there instead.

The program ids in `Anchor.toml` and `declare_id!` are lab-only.
Each one is the base58 encoding of a SHA-256 hash of a lab string,
so no deploy keypair exists for either id and none is committed.
LiteSVM loads the compiled programs at those ids. `anchor build`
runs with `--ignore-keys` for the same reason. Without it, Anchor
warns that the keypair file it generates in `target/deploy` does
not match `declare_id!`, which is expected here. Deploying
anywhere real would need fresh keypairs and `anchor keys sync`.

## Run it

```bash
labs/anchor-toolchain/run.sh
```

If the toolchain is missing, the script downloads and verifies
the pinned artifacts above and installs them in the locations
just described. It then refuses to run if `rustc`, `solana`, or
`anchor` report a different version, builds both programs, and
runs the tests. Override the toolchain location with
`ANCHOR_TOOLCHAIN_DIR`. The pinned downloads are Linux x86_64
builds. On another platform the script stops and tells you to
install the same versions by hand.

Cargo runs with two parallel jobs. The LiteSVM tests link the
full Solana runtime into a host test binary, and that is the
heavy part of the build. The script deletes `target/`, `.anchor/`,
and `test-ledger/` when it finishes, pass or fail. Set
`KEEP_BUILD=1` to keep them for inspection. `Cargo.lock` and
`Anchor.toml` are tracked on purpose, since the locked
dependencies and the toolchain pins are part of the proof. Build
output, compiled programs, and generated IDLs are covered by the
lab `.gitignore` and should not be committed.

The commands inside the script are plain:

```bash
anchor build --ignore-keys --tools-version v1.57 --arch v3 -- -j2
anchor test --skip-build
```

`Anchor.toml` sets `skip_local_validator = true`, which is what
`anchor init` writes for its LiteSVM template. That makes
`anchor test` run the test script, `cargo test -j2 --locked --
--nocapture`, without starting a validator or deploying anything.
Do not pass `--skip-local-validator` on the command line instead.
Anchor reads that flag as "a validator is already running" and
tries to deploy to it first. `--skip-build` reuses the programs
from the `anchor build` step rather than compiling them twice.
Running `anchor test` on its own, without `--skip-build`, also
works and builds first.

One consequence of the LiteSVM template is worth knowing before
you run the tests by hand. Each test embeds the compiled program
with `include_bytes!` from `target/deploy/`, so `cargo test` on a
clean tree fails to compile until `anchor build` has run once.
That is the template working as generated, not a broken lab.

## Result on 2026-12-27

Run on Ubuntu 24.04 x86_64 with the versions above, through
`labs/anchor-toolchain/run.sh` with two cargo jobs. Both programs
compiled to sBPFv3, both IDLs generated, and all three tests
passed. The full run took about six minutes on a machine that
already had the toolchain and platform-tools cached, most of it
compiling the LiteSVM dependency graph for the host. Expect the
`target/` directory to reach roughly 1.6 GB while the lab runs.

```text
rustc 1.101.0 (4fe83d837 2026-12-22)
cargo 1.101.0 (6b5fa4792 2026-12-16)
solana-cli 4.1.2 (src:182084b8; feat:c763ae0a, client:Agave)
anchor-cli 1.2.2
== anchor build both programs (platform-tools v1.57, arch v3) ==
-rwxrwx--- 1 root root 141800 .../target/deploy/vault_vulnerable.so
24daa5ab7656a2157e026a78bd284fe1e60863c5dab7108805d8ae8f62cc5bf0  vault_vulnerable.so
-rwxrwx--- 1 root root 142168 .../target/deploy/vault_safe.so
97823b7b25b161180fc5fae21400dc32e986b9fce3c3d9289009e9e7226fd5a8  vault_safe.so
== anchor test: LiteSVM, stranger drains vulnerable and is rejected by safe ==
vault initialized: authority=... vault_lamports=2001176240
stranger drained 1500000000 lamports: vault 2001176240 -> 501176240, stranger 1000000000 -> 2499995000
test stranger_drains_the_vault ... ok
test result: ok. 1 passed; 0 failed
stranger withdraw rejected: InstructionError(0, Custom(2001))
  log: Program log: AnchorError caused by account: vault. Error Code: ConstraintHasOne. Error Number: 2001. Error Message: A has one constraint was violated.
vault unchanged at 2001176240 lamports
test stranger_is_rejected_even_signing_for_themselves ... ok
authority withdrew 500000000 lamports: vault 2001176240 -> 1501176240, authority 2998818760 -> 3498813760
test authority_can_still_withdraw ... ok
test result: ok. 2 passed; 0 failed
PASS: anchor build, vulnerable drain, and safe rejection all reproduced
```

The vault starts at 2,001,176,240 lamports. That is the 2 SOL
funding plus 1,176,240 lamports of rent-exempt minimum for the
41-byte account. The stranger takes 1.5 SOL of it and pays the
5,000 lamport transaction fee, which is why their balance rises
by 1,499,995,000. On the safe program the same stranger, signing
with their own key, hits Anchor error 2001, `ConstraintHasOne`,
and the vault balance does not move. The authority then withdraws
0.5 SOL in the second safe test.

On the machine where this lab was proven, the Solana directory
came to about 2.1 GB after the first build. Roughly 413 MB of
that is the Solana CLI release itself and about 1.7 GB is the
cached platform-tools under `solana/home/.cache/`. The Anchor
binary is 22,886,016 bytes. Rust is shared with the other labs
and its cargo registry cache grows with every lab that uses it,
so its size is not a cost of this lab alone.

One warning shows up in the test build and is harmless. Cargo
reports `anchor-lang` as an unused dependency of each program
when it compiles the host test binaries. The programs do use it
in `lib.rs`, so the warning is a quirk of how the host build sees
the crate rather than a missing dependency.

## Limits of this proof

The vault holds plain lamports in its PDA, not SPL tokens, and
nothing is deployed to a network. A production vault would move
tokens through the token program, and that brings its own account
checks for the mint, the token accounts, and the transfer
authority. None of that changes the question tested here, which
is whether the withdrawal is bound to the stored authority at all.

There is one vault per program, because the PDA seeds are just
`[b"vault"]`. A real program would usually seed by authority or
by some vault id so users do not collide. That also changes the
attack shape slightly. With authority in the seeds, a stranger
still only needs the authority's public key to derive the PDA,
and public keys are public. The missing signer check is the bug
either way.

LiteSVM runs the real Solana runtime in-process, so account
loading, signature verification, Anchor's constraint checks, and
lamport accounting are the genuine article. What it does not
exercise is everything around the runtime: RPC, a validator's
block production, rent collection over time, transaction
propagation, and deployment through the upgradeable loader. Those
need a local validator or a cluster you own. The fee in the tests
is the standard 5,000 lamports for one signature, which is why
the stranger's balance rises by the drained amount minus that
fee.

`initialize` trusts whoever calls it first to be the authority,
and the vault can only be initialized once. That matches how a
singleton vault would be deployed, and it means front-running the
initialize call on a real deployment is a separate question from
the withdraw check tested here.

The first run needs network access for the toolchain, platform
tools, and crate downloads. After that, the build and tests run
against the locked dependencies and the cached platform tools.
What carries over to a real review is the rule. Trace every
instruction that moves pooled value back to the stored authority,
and check that the account carrying that authority is both a
`Signer` and bound to the stored value with `has_one` or an
equivalent constraint. A public withdrawal with either half
missing is the finding shape.
