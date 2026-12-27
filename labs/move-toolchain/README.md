# Move toolchain lab: vault withdrawal with and without a capability

This lab compiles and tests two real Move packages with the official
Aptos CLI. It replaces guesswork about the finding shape with a
compiler and VM run you can repeat.

The vulnerable package has a vault that anyone can withdraw from.
The withdrawal checks the amount and nothing else, so a stranger who
knows the vault address can take the whole balance. The safe package
is the same vault with one change. Setup creates an `AdminCap`
resource under the admin, and the value-moving function takes that
capability as a required argument. A caller check also refuses
anyone whose own account does not hold the capability. The
capability has no `copy` or `drop`, and only the vault module can
create it, so a stranger cannot forge one.

## Toolchain

Aptos CLI 9.7.0, pinned. The official Ubuntu 24.04 x86_64 release
zip is 49,192,641 bytes, which is why this lab uses Aptos instead of
Sui. The current Sui release tarball for the same platform is over
1.1 GB. The zip SHA-256 is
`1c48dc49d9cc97dab7926d42834b5b76bafc97fed98619cdaba028e2e96128dc`,
matching the digest published with the GitHub release
`aptos-cli-v9.7.0`. The unpacked `aptos` binary is 142,106,384
bytes. No account is needed for any of this.

The two packages have no external Move dependencies. The lab needs
no framework coin types, so it skips the AptosFramework and
MoveStdlib downloads entirely and runs offline once the CLI itself
is present. The tradeoff is spelled out under limits below.

## Run it

```bash
labs/move-toolchain/run.sh
```

The script looks for the CLI at
`~/workspace/hunt-machine/toolchains/move/aptos`. If it is missing,
the script downloads the pinned release zip, verifies the SHA-256
above, unpacks it there, and deletes the zip. Override the location
with `MOVE_TOOLCHAIN_DIR`, or point `APTOS_BIN` at an existing
pinned binary. The script refuses to run with a different CLI
version. It compiles both packages, runs both test suites, and
removes the build directories and lock files when it finishes. Set
`KEEP_BUILD=1` to keep them for inspection. Build output and
binaries are covered by the lab `.gitignore` and should not be
committed.

The commands inside the script are plain:

```bash
aptos --version
aptos move compile --package-dir labs/move-toolchain/vulnerable
aptos move compile --package-dir labs/move-toolchain/safe
aptos move test --package-dir labs/move-toolchain/vulnerable
aptos move test --package-dir labs/move-toolchain/safe
```

## Result on 2026-12-27

Run with Aptos CLI 9.7.0 on Ubuntu 24.04 x86_64. Both packages
compiled to module `0xcafe::vault`, and all three tests passed:

```text
aptos 9.7.0
== compile vulnerable ==
BUILDING VaultVulnerable
== compile safe ==
BUILDING VaultSafe
== test vulnerable: a stranger drains the vault ==
[ PASS    ] 0xcafe::vault::stranger_drains_the_vault
Test result: OK. Total tests: 1; passed: 1; failed: 0
== test safe: the same stranger is rejected, the admin is not ==
[ PASS    ] 0xcafe::vault::admin_can_still_withdraw
[ PASS    ] 0xcafe::vault::stranger_is_rejected
Test result: OK. Total tests: 2; passed: 2; failed: 0
PASS: vulnerable drain and safe rejection both reproduced
```

The vulnerable test funds a vault with 100 under the admin address,
calls `withdraw` as a stranger at a different address, and asserts
the stranger received 100 and the vault is empty. That test passing
is the bug, reproduced by the real Move VM.

The safe package runs the same withdrawal for the stranger and
expects it to abort with code 2, `E_NOT_ADMIN`. A second test
withdraws 40 as the admin and asserts the remaining balance is 60,
so the rejection is the capability check doing its job, not a
broken withdrawal.

## Limits of this proof

The balance here is a plain `u64` in a resource, not a real coin or
fungible asset, and nothing is published to a network. That keeps
the lab small and offline, and it does not change the authorization
question being tested.

One piece is modeled rather than compiled. A capability reference
cannot be a transaction argument on Aptos, so a production package
wraps the check in an entry function that derives the caller
address from the signer, using `signer::address_of` from MoveStdlib,
and then runs the same `exists<AdminCap>` check this lab tests in
its private `withdraw_for_caller`. The lab leaves that wrapper out
because pulling in MoveStdlib means cloning the aptos-core
repository on first run, which is a heavy price for one function.
The address passed to `withdraw_for_caller` in the tests stands in
for the signer-derived address. It must never come from a
transaction argument in real code, since a stranger would simply
pass the admin address. That is also why the helper stays private.

Resource ownership on a live chain, transaction construction, and
framework coin types still need checking on a real target package.
What carries over is the review rule. Trace every function that
moves shared or pooled value back to the capability, witness, or
sender check that authorizes it. A public withdrawal with none of
those is the finding shape, in Move and anywhere else.
