#!/usr/bin/env python3
"""Bounded witness search for under-constrained ZK statements.

Original case: validity signal and amount under-constrained.
Added cases: nullifier reuse, recipient not bound into the
statement, and a missing range check that wraps in the field.
"""

def vulnerable(balance, amount, valid):
    return valid == 1

def safe(balance, amount, valid):
    return valid == 1 and amount <= balance

def find_counterexample(fn):
    for balance in range(0, 21):
        for amount in range(0, 41):
            for valid in (0, 1):
                if fn(balance, amount, valid) and amount > balance:
                    return {"balance": balance, "amount": amount, "valid": valid}
    return None

FIELD_P = 2**31 - 1  # toy field prime for the wrap case


class Pool:
    """Nullifier set: the proof stays valid, only recording the spent
    nullifier stops a second withdrawal. Vulnerable verifier skips it."""

    def __init__(self, safe):
        self.safe = safe
        self.spent = set()
        self.paid = 0

    def withdraw(self, nullifier, amount):
        if self.safe and nullifier in self.spent:
            return False
        if self.safe:
            self.spent.add(nullifier)
        self.paid += amount
        return True


def withdraw_recipient(proof_recipient, payout_recipient, safe):
    """Recipient outside the statement: anyone who sees the proof can
    resubmit it paying themselves. Safe hashes recipient into the
    public inputs the verifier checks."""
    if safe and proof_recipient != payout_recipient:
        return False
    return True


def withdraw_range(balance, amount, safe):
    """No bit-length constraint: balance - amount wraps in the field
    to p - k, still a valid field element, so the check passes.
    Safe range-checks amount and difference."""
    diff = (balance - amount) % FIELD_P
    if safe:
        return amount < 2**32 and diff < 2**32 and amount <= balance
    return diff < FIELD_P  # always true in the field: the bug


def main():
    vuln = find_counterexample(vulnerable)
    fixed = find_counterexample(safe)
    print(f"vulnerable counterexample: {vuln}")
    print(f"safe counterexample: {fixed}")
    assert vuln is not None
    assert fixed is None
    print("PASS zk-proof original: vulnerable accepts over-balance, safe rejects it")

    results = []
    pool_v, pool_s = Pool(safe=False), Pool(safe=True)
    pool_v.withdraw("nullifier-1", 50)
    pool_s.withdraw("nullifier-1", 50)
    results.append(("nullifier reuse (double spend)",
                    pool_v.withdraw("nullifier-1", 50) and pool_v.paid == 100,
                    pool_s.withdraw("nullifier-1", 50),
                    Pool(safe=True).withdraw("nullifier-2", 50)))
    results.append(("recipient not bound into statement (redirect)",
                    withdraw_recipient("alice", "attacker", safe=False),
                    withdraw_recipient("alice", "attacker", safe=True),
                    withdraw_recipient("alice", "alice", safe=True)))
    results.append(("missing range check, field wrap past balance",
                    withdraw_range(100, 150, safe=False),
                    withdraw_range(100, 150, safe=True),
                    withdraw_range(100, 60, safe=True)))
    for name, vuln_ok, safe_ok, legit_ok in results:
        print(f"{name}: vulnerable exploit={'SUCCEEDED' if vuln_ok else 'failed'} "
              f"safe exploit={'SUCCEEDED' if safe_ok else 'rejected'} "
              f"safe legit={'ok' if legit_ok else 'BROKEN'}")
        assert vuln_ok, f"exploit did not land on vulnerable model: {name}"
        assert not safe_ok, f"safe model accepted exploit: {name}"
        assert legit_ok, f"negative control broke: {name}"
    print(f"PASS zk-proof: original case plus {len(results)} added cases")

if __name__ == "__main__":
    main()
