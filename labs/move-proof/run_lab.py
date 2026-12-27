#!/usr/bin/env python3
"""State model plus static capability check for the Move fixture.

Original case: shared vault withdrawal with no capability gate.
Added cases: capability with copy ability, flash-loan receipt
with drop ability. Static checks read the .move fixtures.
"""
from pathlib import Path

HERE = Path(__file__).resolve().parent

def withdraw(balance, amount, has_cap, gated):
    if gated and not has_cap:
        return balance, False
    if amount > balance:
        return balance, False
    return balance - amount, True

class Cap:
    """has copy, drop lets a holder duplicate admin rights to a
    stranger. Safe cap has key only as an object: it moves, never duplicates."""

    def __init__(self, copyable):
        self.copyable = copyable

    def duplicate(self):
        return Cap(self.copyable) if self.copyable else None


def flash_loan(pool, amount, droppable, repay):
    """Hot-potato receipt only forces repayment if it has no drop
    ability. With drop, the borrower drops it and keeps the loan."""
    pool -= amount
    if repay:
        return pool + amount, True
    if droppable:
        return pool, True  # receipt dropped, loan kept, tx succeeds
    return pool + amount, False  # tx cannot end, repayment forced


def main():
    vuln_source = (HERE / "vulnerable.move").read_text()
    safe_source = (HERE / "safe.move").read_text()
    assert "AdminCap" not in vuln_source
    assert "_cap: &AdminCap" in safe_source
    balance, ok = withdraw(100, 100, has_cap=False, gated=False)
    assert ok and balance == 0
    balance, ok = withdraw(100, 100, has_cap=False, gated=True)
    assert not ok and balance == 100
    balance, ok = withdraw(100, 40, has_cap=True, gated=True)
    assert ok and balance == 60
    print("PASS move-proof original: stranger drains vulnerable, safe requires AdminCap")

    assert "CopyCap has copy, drop" in vuln_source
    assert "Receipt has drop" in vuln_source
    assert "has copy" not in safe_source
    assert "has drop" not in safe_source
    assert "Receipt {" in safe_source

    results = []
    stranger_v = Cap(copyable=True).duplicate()
    stranger_s = Cap(copyable=False).duplicate()
    _, drained_v = withdraw(100, 100, has_cap=stranger_v is not None, gated=True)
    _, drained_s = withdraw(100, 100, has_cap=stranger_s is not None, gated=True)
    _, legit = withdraw(100, 40, has_cap=True, gated=True)
    results.append(("capability with copy ability duplicated to stranger",
                    drained_v, drained_s, legit))
    pool_v, kept_v = flash_loan(1000, 1000, droppable=True, repay=False)
    pool_s, kept_s = flash_loan(1000, 1000, droppable=False, repay=False)
    pool_l, repaid = flash_loan(1000, 1000, droppable=False, repay=True)
    results.append(("flash-loan receipt with drop ability, loan kept",
                    kept_v and pool_v == 0,
                    kept_s and pool_s == 0,
                    repaid and pool_l == 1000))
    for name, vuln_ok, safe_ok, legit_ok in results:
        print(f"{name}: vulnerable exploit={'SUCCEEDED' if vuln_ok else 'failed'} "
              f"safe exploit={'SUCCEEDED' if safe_ok else 'rejected'} "
              f"safe legit={'ok' if legit_ok else 'BROKEN'}")
        assert vuln_ok, f"exploit did not land on vulnerable model: {name}"
        assert not safe_ok, f"safe model accepted exploit: {name}"
        assert legit_ok, f"negative control broke: {name}"
    print(f"PASS move-proof: original case plus {len(results)} added cases")

if __name__ == "__main__":
    main()
