# L2 rollup trust proof lab

An original Python model of the operator roles an L2 asks users to
trust, and what happens when each role has no on-chain constraint.
Four cases, each run as faulty-operator action on a vulnerable model,
same action on a safe model, and the honest path on the safe model as
a negative control.

Cases: sequencer censorship with no forced inclusion from L1, a
batcher withholding data availability while withdrawals still
finalize, a validity proof that is not bound to the state root, batch,
or chain id and so replays against a forged root, and an upgrade key
that swaps the bridge implementation instantly with no timelock.

Run it with:

```bash
python3 labs/l2-rollup-proof/run_lab.py
```

What this proves: the trust shapes. Each safe variant is the standard
mitigation in miniature: an L1 forced-inclusion queue with a deadline,
DA required before finalization, proof public inputs bound to the
transition being finalized, and a queued timelocked upgrade.

What this does not prove: anything about a real rollup. No contract,
sequencer, batcher, or prover ran. Real systems differ in where these
checks live, challenge windows, escape hatches, and stage
decentralization. On a real target, read the L1 contracts for the
inbox, batch posting, verifier public inputs, and upgrade path, and
test against a local devnet you control.
