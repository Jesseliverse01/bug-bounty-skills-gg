# Soroban auth and storage proof lab

An original Python model of three Soroban failure shapes, each run as
attacker call on a vulnerable model, same call on a safe model, and a
legitimate call on the safe model as a negative control.

Cases: `require_auth` checked without binding it to the function
arguments being spent, persistent storage entries that archive because
nothing extends their TTL on access, permissionless uncapped
`extend_ttl` used to pin stale entries alive, and a SEP-41 token
wrapper that spends allowance without spender auth and trusts a
caller-supplied token contract id.

Run it with:

```bash
python3 labs/soroban-proof/run_lab.py
```

What this proves: the authorization and TTL logic shapes, and that the
bound checks reject the attack while the honest path still works, in a
small deterministic model.

What this does not prove: anything about a deployed Soroban contract.
The `.rs` files are reading fixtures in Soroban SDK shape. They are not
compiled here, no Stellar toolchain ran, and real auth entry semantics,
footprints, rent, and archival restore behavior need the real SDK and
a local network or testnet contract you own.
