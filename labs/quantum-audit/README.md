# Quantum audit lab

Fixtures for `machine/quantum_audit.py`: one deliberately
vulnerable post-quantum configuration (truncated signature,
wrong context, unsigned fields, parameter-set downgrade below
the floor, a removable hybrid leg, classical-only fallback,
pre-standard algorithm names) and a safe twin. The machine must
fail the first with each broken check named, pass the second,
and reject every mutation in the ML-DSA-65 sweep while accepting
the honest seed.

Run it with:

```bash
python3 labs/quantum-audit/run_lab.py
python3 machine/quantum_audit.py self-test
python3 machine/quantum_audit.py detect --text "ML-KEM-768 hybrid"
python3 machine/quantum_audit.py mutate --parameter-set ML-DSA-65
```

What this proves: the detection, size, binding, downgrade, and
hybrid checks fire on the shapes they claim to catch, and stay
quiet on a correct configuration.

What this does not prove: anything about a real implementation.
The toy signatures are keyed hashes standing in for ML-DSA, no
real key or target is touched, and canonical-encoding checks
here are length and shape, not full FIPS decoding. On a real
target the same spec describes the actual artifacts and the
mutation cases run against the compiled verifier.
