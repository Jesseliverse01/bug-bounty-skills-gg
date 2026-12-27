#!/usr/bin/env python3
"""Original Python model of Uniswap v4 hook failures.

A logic model, not a PoolManager. The Solidity file beside this runner
is a reading fixture in v4 shape; it is compiled only as a syntax check
when solc happens to be available, and no Foundry test, fork, or live
pool is run. Each case runs an attacker action on a vulnerable model,
the same action on a safe model, and the honest path on the safe model
as a negative control.
"""
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent

# v4 encodes hook permissions in the low bits of the hook address.
BEFORE_SWAP = 1 << 7
AFTER_SWAP = 1 << 6
BEFORE_SWAP_RETURNS_DELTA = 1 << 3
AFTER_SWAP_RETURNS_DELTA = 1 << 2


# --- Case 1: permission flags vs hook address mismatch ----------------
# Vulnerable pool creation trusts the hook's declared permissions
# struct and never checks it against the address bits. A hook can then
# claim beforeSwapReturnsDelta (take a cut of every swap) while its
# address says otherwise, or the reverse: the pool expects a callback
# that never fires and accounting that depended on it silently skips.
# Safe: declared permissions must equal the address-encoded flags,
# the check Hooks.validateHookPermissions performs.
def create_pool(hook_address_flags, declared, safe):
    if safe and hook_address_flags != declared:
        return False
    return True


# --- Case 2: delta accounting imbalance -------------------------------
# Inside unlock, every currency delta must net to zero before the
# callback returns or PoolManager reverts (CurrencyNotSettled).
# Vulnerable model hook takes tokens out and returns a delta it never
# settles, and the vulnerable manager forgets the final zero check.
# Safe model enforces net zero per currency at unlock exit.
class Manager:
    def __init__(self, safe):
        self.safe = safe
        self.deltas = {}
        self.unlocked = False
        self.hook_balance = 0

    def _add(self, currency, amount):
        self.deltas[currency] = self.deltas.get(currency, 0) + amount

    def unlock(self, callback):
        snapshot = (dict(self.deltas), self.hook_balance)
        self.unlocked = True
        callback(self)
        self.unlocked = False
        if self.safe and any(v != 0 for v in self.deltas.values()):
            # CurrencyNotSettled reverts the whole unlock, token
            # movements included, exactly like an EVM revert.
            self.deltas, self.hook_balance = snapshot
            return False
        return True

    def swap(self, amount_in):
        # v4 sign convention: negative delta means the user owes the
        # manager, positive means the manager owes the user. Trader
        # owes 100 ETH in, is owed 99 USDC out.
        self._add("ETH", -amount_in)
        self._add("USDC", 99)

    def hook_take(self, currency, amount):
        # take() sends real tokens to the hook and books a delta the
        # hook must settle. The vulnerable hook never settles it.
        self.hook_balance += amount
        self._add(currency, -amount)

    def settle(self, currency, amount):
        self._add(currency, amount)


def delta_case(safe):
    mgr = Manager(safe=safe)

    def cb(m):
        m.swap(100)
        m.hook_take("ETH", 1)   # hook pockets 1 ETH, books -1 delta
        m.settle("ETH", 100)    # trader pays what the trader owes
        m.settle("USDC", -99)   # trader takes the output
        # ETH delta is still -1: the hook never settled its take.

    settled = mgr.unlock(cb)
    # Exploit succeeded if unlock completed with tokens in hook hands.
    return settled and mgr.hook_balance == 1


def delta_legit():
    mgr = Manager(safe=True)

    def cb(m):
        m.swap(100)
        m.settle("ETH", 100)
        m.settle("USDC", -99)

    return mgr.unlock(cb)


# --- Case 3: callback reentrancy during unlock ------------------------
# Vulnerable hook reenters the manager from its afterSwap callback and
# calls take/swap again before the first swap's deltas are settled,
# reading stale reserves and double-spending the unsettled delta.
# Safe model: manager operations that move value are blocked while a
# hook callback is on the stack (reentrancy guard / onlyPoolManager
# style discipline on the hook side, lock checks on the manager side).
class ReentrantManager:
    def __init__(self, safe):
        self.safe = safe
        self.in_callback = False
        self.taken = 0

    def take(self, amount):
        if self.safe and self.in_callback:
            return False
        self.taken += amount
        return True

    def swap_with_hook(self):
        self.in_callback = True
        # Hook callback tries to take again mid-swap.
        ok = self.take(50)
        self.in_callback = False
        return ok


# --- Case 4: hook fee skim beyond the declared fee --------------------
# Pool declares a 0.30% LP fee and a hook fee capped at, say, 10 bps
# taken via afterSwap delta in the unspecified currency. Vulnerable
# model lets the hook return an arbitrary delta, so it skims 5% and
# the trader's minimum-out check (done pre-hook) never sees it.
# Safe model caps the hook delta at the declared fee and applies the
# trader's min-out after hook fees.
def swap_with_hook_fee(amount, hook_fee_bps, declared_cap_bps, min_out, safe):
    fee = amount * hook_fee_bps // 10_000
    if safe and hook_fee_bps > declared_cap_bps:
        return None
    out = amount - fee
    if safe and out < min_out:
        return None
    return out


def main():
    results = []

    declared = BEFORE_SWAP | BEFORE_SWAP_RETURNS_DELTA
    address_flags = BEFORE_SWAP  # address does not encode returns-delta
    results.append(("hook permission flags vs address mismatch",
                    create_pool(address_flags, declared, safe=False),
                    create_pool(address_flags, declared, safe=True),
                    create_pool(declared, declared, safe=True)))

    results.append(("unsettled hook delta at unlock exit",
                    delta_case(safe=False),
                    delta_case(safe=True),
                    delta_legit()))

    vuln_mgr, safe_mgr = ReentrantManager(safe=False), ReentrantManager(safe=True)
    results.append(("hook callback reentrancy during unlock",
                    vuln_mgr.swap_with_hook() and vuln_mgr.taken == 50,
                    safe_mgr.swap_with_hook(),
                    ReentrantManager(safe=True).take(50)))

    # Trader expects at least 9_900 of 10_000. Hook skims 500 bps.
    vuln_out = swap_with_hook_fee(10_000, 500, 10, 9_900, safe=False)
    safe_out = swap_with_hook_fee(10_000, 500, 10, 9_900, safe=True)
    legit_out = swap_with_hook_fee(10_000, 10, 10, 9_900, safe=True)
    results.append(("hook fee skim beyond declared cap",
                    vuln_out is not None and vuln_out < 9_900,
                    safe_out is not None,
                    legit_out == 9_990))

    for name, vuln_ok, safe_ok, legit_ok in results:
        print(f"{name}: vulnerable exploit={'SUCCEEDED' if vuln_ok else 'failed'} "
              f"safe exploit={'SUCCEEDED' if safe_ok else 'rejected'} "
              f"safe legit={'ok' if legit_ok else 'BROKEN'}")
        assert vuln_ok, f"exploit did not land on vulnerable model: {name}"
        assert not safe_ok, f"safe model accepted exploit: {name}"
        assert legit_ok, f"negative control broke: {name}"

    solc = shutil.which("solc")
    if solc:
        subprocess.run([solc, "--bin", str(HERE / "HooksFixture.sol")],
                       check=True, capture_output=True)
        print("solidity fixture syntax: PASS via solc (compile only, no execution)")
    else:
        print("solidity fixture syntax: SKIPPED, solc not found")
    print(f"PASS uniswap-v4-hooks-proof: {len(results)} cases, exploits land on "
          "vulnerable model, safe model rejects, legit paths still work")


if __name__ == "__main__":
    main()
