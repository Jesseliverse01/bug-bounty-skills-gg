#!/usr/bin/env python3
"""Original Python model of L2 rollup trust failures.

A logic model of sequencer, batcher, prover, and upgrade-key roles.
No chain, contract, or prover is run. Each case runs an attacker or
faulty-operator action on a vulnerable model, the same action on a
safe model, and the honest path on the safe model as a negative
control.
"""
import hashlib

USER_TX = ("withdraw", "alice", 100)
CENSOR_TX = ("liquidate", "attacker-position")


def batch_hash(txs):
    return hashlib.sha256(repr(txs).encode()).hexdigest()[:16]


# --- Case 1: sequencer censorship / forced inclusion ------------------
# Vulnerable: the sequencer is the only inbox. A censored transaction
# simply never lands, and nothing on L1 can force it in.
# Safe: users can enqueue on L1; after the forced-inclusion deadline
# the sequencer must include queued txs in order or block production
# halts (the standard forced-inclusion / escape-hatch shape).
class Sequencer:
    def __init__(self, safe, deadline=10):
        self.safe = safe
        self.deadline = deadline
        self.l1_queue = []      # (enqueue_block, tx)
        self.included = []
        self.block = 0

    def enqueue_l1(self, tx):
        self.l1_queue.append((self.block, tx))

    def produce_block(self, sequencer_txs):
        self.block += 1
        overdue = [tx for (b, tx) in self.l1_queue
                   if self.block - b > self.deadline]
        if self.safe and overdue and not all(tx in sequencer_txs for tx in overdue):
            return False  # block rejected: forced txs missing
        self.included.extend(sequencer_txs)
        self.l1_queue = [(b, tx) for (b, tx) in self.l1_queue
                         if tx not in sequencer_txs]
        return True


def censorship_case(safe):
    seq = Sequencer(safe=safe)
    seq.enqueue_l1(CENSOR_TX)
    # Sequencer censors the liquidation for 15 blocks. Censorship only
    # "works" if the chain keeps producing blocks without the tx. In
    # the safe model block production halts past the deadline, so the
    # sequencer must include it or stop the chain in public view.
    produced = sum(1 for _ in range(15) if seq.produce_block([USER_TX]))
    return CENSOR_TX not in seq.included and produced == 15


def forced_inclusion_legit():
    seq = Sequencer(safe=True)
    seq.enqueue_l1(CENSOR_TX)
    for _ in range(11):
        seq.produce_block([USER_TX])
    # Past deadline, sequencer includes it and blocks flow again.
    return seq.produce_block([CENSOR_TX]) and CENSOR_TX in seq.included


# --- Case 2: batcher DA withholding ------------------------------------
# Vulnerable: L1 accepts a batch hash with no data availability check,
# so the batcher posts a state root nobody can reconstruct or
# challenge. Withdrawals against that root still finalize.
# Safe: the batch is only accepted with a DA attestation / data posted
# to L1 blobs, and finalization requires the data to be retrievable.
def post_batch(txs, data_available, safe):
    if safe and not data_available:
        return None
    return {"hash": batch_hash(txs), "txs": txs if data_available else None}


def finalize_withdrawal(batch):
    return batch is not None


# --- Case 3: prover proof binding --------------------------------------
# Vulnerable: the verifier checks "a valid proof exists" but the proof
# is not bound to the claimed state root, batch, or chain id, so an
# old proof replays to finalize a forged root.
# Safe: public inputs bind (prev_root, new_root, batch_hash, chain_id)
# and the verifier recomputes the expected public input hash.
def make_proof(prev_root, new_root, bhash, chain_id):
    return hashlib.sha256(f"{prev_root}|{new_root}|{bhash}|{chain_id}".encode()).hexdigest()


def verify(proof, prev_root, new_root, bhash, chain_id, safe):
    if not safe:
        return len(proof) == 64  # "looks like a proof" is all it checks
    return proof == make_proof(prev_root, new_root, bhash, chain_id)


# --- Case 4: upgrade key without timelock ------------------------------
# Vulnerable: a single admin key upgrades the bridge implementation
# instantly, so a compromised key drains escrow in one transaction.
# Safe: upgrades are queued behind a timelock with a public delay;
# execution before the delay, or of a different implementation than
# queued, is rejected. Users get a window to exit.
class UpgradeManager:
    def __init__(self, safe, delay=7 * 24 * 3600):
        self.safe = safe
        self.delay = delay
        self.impl = "v1"
        self.queued = None  # (impl, eta)

    def queue(self, impl, now):
        self.queued = (impl, now + self.delay)

    def execute(self, impl, now):
        if self.safe:
            if self.queued is None:
                return False
            q_impl, eta = self.queued
            if impl != q_impl or now < eta:
                return False
        self.impl = impl
        return True


def main():
    results = []

    results.append(("sequencer censorship, no forced inclusion",
                    censorship_case(safe=False),
                    censorship_case(safe=True),
                    forced_inclusion_legit()))

    withheld = post_batch([USER_TX], data_available=False, safe=False)
    withheld_safe = post_batch([USER_TX], data_available=False, safe=True)
    honest = post_batch([USER_TX], data_available=True, safe=True)
    results.append(("batcher DA withholding finalizes anyway",
                    finalize_withdrawal(withheld),
                    finalize_withdrawal(withheld_safe),
                    finalize_withdrawal(honest)))

    old_proof = make_proof("root0", "root1", batch_hash([USER_TX]), 42161)
    # Replay the old proof against a forged root on another chain.
    results.append(("proof not bound to root/batch/chain (replay)",
                    verify(old_proof, "root1", "forged-root", "other-batch", 1, safe=False),
                    verify(old_proof, "root1", "forged-root", "other-batch", 1, safe=True),
                    verify(old_proof, "root0", "root1", batch_hash([USER_TX]), 42161, safe=True)))

    now = 1_000_000
    vuln_mgr, safe_mgr = UpgradeManager(safe=False), UpgradeManager(safe=True)
    safe_mgr.queue("v2-evil", now)
    legit_mgr = UpgradeManager(safe=True)
    legit_mgr.queue("v2", now)
    results.append(("instant upgrade key, no timelock",
                    vuln_mgr.execute("v2-evil", now),
                    safe_mgr.execute("v2-evil", now + 60),
                    legit_mgr.execute("v2", now + legit_mgr.delay + 1)))

    for name, vuln_ok, safe_ok, legit_ok in results:
        print(f"{name}: vulnerable exploit={'SUCCEEDED' if vuln_ok else 'failed'} "
              f"safe exploit={'SUCCEEDED' if safe_ok else 'rejected'} "
              f"safe legit={'ok' if legit_ok else 'BROKEN'}")
        assert vuln_ok, f"exploit did not land on vulnerable model: {name}"
        assert not safe_ok, f"safe model accepted exploit: {name}"
        assert legit_ok, f"negative control broke: {name}"
    print(f"PASS l2-rollup-proof: {len(results)} cases, exploits land on "
          "vulnerable model, safe model rejects, legit paths still work")


if __name__ == "__main__":
    main()
