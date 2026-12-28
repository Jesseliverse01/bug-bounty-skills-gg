#!/usr/bin/env python3
"""Original Python model of Soroban authorization and storage failures.

A logic model, not a Soroban contract. Nothing is compiled with the
Stellar toolchain and no network is touched. Each case runs an attacker
call on a vulnerable model, the same call on a safe model, and a
legitimate call on the safe model as a negative control.
"""

ADMIN = "admin"
ALICE = "alice"
ATTACKER = "attacker"


class Auth:
    """Model of Soroban auth entries. require_auth() in a real contract
    binds the authorizer to the exact invocation tree: contract,
    function, and arguments. The vulnerable model records only that
    *someone* authorized *something*, which is the classic bug shape
    when a contract checks auth for one argument set and spends
    another, or when a wrapper forwards auth it never bound."""

    def __init__(self):
        self.entries = []  # (authorizer, contract, function, args tuple)

    def authorize(self, authorizer, contract, function, args):
        self.entries.append((authorizer, contract, function, tuple(args)))

    def require_auth_bound(self, authorizer, contract, function, args):
        return (authorizer, contract, function, tuple(args)) in self.entries

    def require_auth_unbound(self, authorizer):
        # Bug shape: "the admin signed something in this transaction".
        return any(e[0] == authorizer for e in self.entries)


# --- Case 1: require_auth not bound to arguments ----------------------
# Admin authorizes withdraw(alice, 10). Attacker replays the signed
# invocation shape with withdraw(attacker, 100) because the vulnerable
# contract only checks that admin authorized, not what for.
def withdraw(auth, to, amount, safe):
    if safe:
        if not auth.require_auth_bound(ADMIN, "vault", "withdraw", (to, amount)):
            return False
    else:
        if not auth.require_auth_unbound(ADMIN):
            return False
    return True


# --- Case 2: storage TTL / archival griefing --------------------------
# Soroban persistent entries archive when their TTL runs out and must be
# restored before use. Two griefing shapes:
#  a) The contract writes user state with a tiny TTL and never extends
#     it on access, so an attacker just waits (or the entry is born
#     close to archival) and the victim's position becomes unreadable
#     mid-liquidation.
#  b) extend_ttl is permissionless and uncapped in the vulnerable
#     model, so an attacker pins junk entries alive forever at the
#     contract's rent expense, or extends a victim entry past a
#     deadline the protocol assumed would archive it (e.g. an expired
#     auction or a stale oracle entry that should have died).
# Safe model: extend on every access up to a protocol cap, and only
# the entry owner (or the contract itself) may extend beyond the cap.
class Entry:
    def __init__(self, owner, ttl):
        self.owner = owner
        self.ttl = ttl


def access_entry(entry, ledgers_passed, safe):
    entry.ttl -= ledgers_passed
    if entry.ttl <= 0:
        return False  # archived, read fails
    if safe:
        entry.ttl = max(entry.ttl, 1000)  # bump on access
    return True


def extend_ttl(entry, caller, new_ttl, safe, cap=5000):
    if safe and caller != entry.owner and new_ttl > cap:
        return False
    entry.ttl = new_ttl
    return True


# --- Case 3: SEP-41 token wrapper -------------------------------------
# Vulnerable wrapper: transfer_from checks allowance but never calls
# require_auth on the spender, so anyone can spend anyone's allowance
# once an approval exists. It also trusts a caller-supplied token
# contract address, so a fake SEP-41 token that always returns Ok
# stands in for the real asset.
# Safe wrapper: spender require_auth bound to (from, to, amount), and
# the token contract id pinned at init.
class Token:
    def __init__(self, contract_id):
        self.contract_id = contract_id
        self.balances = {ALICE: 100}
        self.allowances = {(ALICE, "wrapper"): 100}


def wrapper_transfer_from(auth, token, pinned_token_id, spender, frm, to, amount, safe):
    if safe and token.contract_id != pinned_token_id:
        return False
    if safe and not auth.require_auth_bound(
            spender, "wrapper", "transfer_from", (frm, to, amount)):
        return False
    if token.allowances.get((frm, "wrapper"), 0) < amount:
        return False
    if token.balances.get(frm, 0) < amount:
        return False
    token.balances[frm] -= amount
    token.balances[to] = token.balances.get(to, 0) + amount
    return True


def main():
    results = []

    # 1: auth argument binding. Admin signed withdraw(alice, 10) only.
    auth = Auth()
    auth.authorize(ADMIN, "vault", "withdraw", (ALICE, 10))
    results.append(("require_auth not bound to arguments",
                    withdraw(auth, ATTACKER, 100, safe=False),
                    withdraw(auth, ATTACKER, 100, safe=True),
                    withdraw(auth, ALICE, 10, safe=True)))

    # 2a: TTL decay. Entry born with ttl 100, 150 ledgers pass.
    e_vuln, e_safe = Entry(ALICE, 100), Entry(ALICE, 100)
    # Safe path touches the entry early, which bumps its TTL.
    access_entry(e_safe, 50, safe=True)
    results.append(("persistent entry archives, never extended on access",
                    not access_entry(e_vuln, 150, safe=False),
                    not access_entry(e_safe, 150, safe=True),
                    access_entry(Entry(ALICE, 100), 10, safe=True)))

    # 2b: permissionless uncapped extend pins a stale entry alive.
    stale_v, stale_s = Entry(ALICE, 10), Entry(ALICE, 10)
    results.append(("permissionless uncapped extend_ttl griefing",
                    extend_ttl(stale_v, ATTACKER, 10_000_000, safe=False),
                    extend_ttl(stale_s, ATTACKER, 10_000_000, safe=True),
                    extend_ttl(Entry(ALICE, 10), ALICE, 4000, safe=True)))

    # 3a: SEP-41 wrapper spends allowance without spender auth.
    auth2 = Auth()  # attacker never authorized anything
    results.append(("SEP-41 wrapper transfer_from without spender auth",
                    wrapper_transfer_from(auth2, Token("real-token"), "real-token",
                                          ATTACKER, ALICE, ATTACKER, 100, safe=False),
                    wrapper_transfer_from(auth2, Token("real-token"), "real-token",
                                          ATTACKER, ALICE, ATTACKER, 100, safe=True),
                    _legit_wrapper()))

    # 3b: fake token contract substituted for the pinned asset.
    auth3 = Auth()
    auth3.authorize(ATTACKER, "wrapper", "transfer_from", (ALICE, ATTACKER, 100))
    fake = Token("fake-token")
    results.append(("SEP-41 wrapper trusts caller-supplied token id",
                    wrapper_transfer_from(auth3, fake, "real-token",
                                          ATTACKER, ALICE, ATTACKER, 100, safe=False),
                    wrapper_transfer_from(auth3, Token("fake-token"), "real-token",
                                          ATTACKER, ALICE, ATTACKER, 100, safe=True),
                    _legit_wrapper()))

    for name, vuln_ok, safe_ok, legit_ok in results:
        print(f"{name}: vulnerable exploit={'SUCCEEDED' if vuln_ok else 'failed'} "
              f"safe exploit={'SUCCEEDED' if safe_ok else 'rejected'} "
              f"safe legit={'ok' if legit_ok else 'BROKEN'}")
        assert vuln_ok, f"exploit did not land on vulnerable model: {name}"
        assert not safe_ok, f"safe model accepted exploit: {name}"
        assert legit_ok, f"negative control broke: {name}"
    print(f"PASS soroban-proof: {len(results)} cases, exploits land on "
          "vulnerable model, safe model rejects, legit calls still work")


def _legit_wrapper():
    auth = Auth()
    auth.authorize(ALICE, "wrapper", "transfer_from", (ALICE, "bob", 40))
    tok = Token("real-token")
    return wrapper_transfer_from(auth, tok, "real-token",
                                 ALICE, ALICE, "bob", 40, safe=True)


if __name__ == "__main__":
    main()
