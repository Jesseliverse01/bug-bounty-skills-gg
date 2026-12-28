#!/usr/bin/env python3
"""Original Python model of Solana/Anchor account-validation failures.

This is a logic model, not an Anchor program. Nothing here is compiled
with the Solana toolchain, and no cluster, account, or key is touched.
Each case runs the same attacker call against a vulnerable model and a
safe model, then runs a legitimate call against the safe model as a
negative control.
"""
import hashlib

PROGRAM = "LabProgram111111111111111111111111111111111"
TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
TOKEN_2022 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
ADMIN = "admin"
ATTACKER = "attacker"


def pda(seeds, bump, program=PROGRAM):
    """Toy PDA derivation. Real PDAs must also fall off the ed25519 curve;
    the model only needs seed and bump binding to be observable."""
    h = hashlib.sha256()
    for s in seeds:
        h.update(s.encode())
        h.update(b"|")
    h.update(bytes([bump]))
    h.update(program.encode())
    return h.hexdigest()[:32]


def canonical_bump(seeds):
    # Model convention: the canonical bump is the first one the program
    # stored at init. Attackers supply a different bump and a different
    # account that still hashes from the same seeds.
    return 254


class Vault:
    def __init__(self):
        self.balance = 100
        self.authority = ADMIN
        self.vault_pda = pda(["vault", ADMIN], canonical_bump(["vault", ADMIN]))


# --- Case 1: missing signer check -------------------------------------
# Vulnerable: authority is read from account data, never required to sign.
# Safe: Anchor Signer<'info> equivalent, is_signer must be true.
def withdraw_signer(vault, caller, is_signer, amount, safe):
    if safe and not is_signer:
        return False
    if caller != vault.authority:
        return False
    vault.balance -= amount
    return True


# --- Case 2: missing owner check --------------------------------------
# Vulnerable: any account with the right byte layout is trusted, even one
# owned by an attacker program (account substitution / type cosplay).
# Safe: account.owner must equal the program id.
def read_config(account_owner, account_data_admin, safe):
    if safe and account_owner != PROGRAM:
        return None
    return account_data_admin  # trusted admin key read from account data


# --- Case 3: non-canonical PDA bump -----------------------------------
# Vulnerable: seeds checked, bump taken from the caller, so a second
# account derived with another bump is accepted as "the" vault.
# Safe: stored canonical bump enforced (Anchor seeds + bump = stored).
def withdraw_pda(vault, supplied_account, supplied_bump, amount, safe):
    derived = pda(["vault", ADMIN], supplied_bump)
    if derived != supplied_account:
        return False
    if safe and supplied_bump != canonical_bump(["vault", ADMIN]):
        return False
    if safe and supplied_account != vault.vault_pda:
        return False
    vault.balance -= amount
    return True


# --- Case 4: CPI to an unchecked program id ---------------------------
# Vulnerable: the token program account is caller-supplied, so a fake
# program that always returns success stands in for the token program.
# Safe: program id pinned to the real token program.
def cpi_transfer(supplied_program, safe):
    if safe and supplied_program != TOKEN_PROGRAM:
        return False
    # Fake program reports success without moving anything; the caller
    # then credits the attacker off the back of that success.
    return True


# --- Case 5: remaining accounts trusted positionally ------------------
# Vulnerable: reward recipients come from remaining_accounts with no
# validation, so the attacker inserts themselves and takes the payout.
# Safe: every remaining account must be a known, registered recipient.
def distribute(remaining, registered, safe):
    paid = {}
    for acct in remaining:
        if safe and acct not in registered:
            return None  # whole instruction rejected
        paid[acct] = paid.get(acct, 0) + 10
    return paid


# --- Case 6: Token-2022 transfer hook ---------------------------------
# Vulnerable: hook program and extra account metas are taken from the
# caller, so a malicious hook can reenter / skim, and a transfer that
# should have run the real hook runs the attacker's instead. Also the
# classic variant: extra accounts for the hook are not forwarded at all,
# so the hook check is silently skipped.
# Safe: hook program id read from mint extension data and pinned, extra
# metas resolved from the hook's own validation account.
def transfer_with_hook(mint_hook_program, supplied_hook, extra_metas, safe):
    if safe:
        if supplied_hook != mint_hook_program:
            return False
        if extra_metas != ["validation-account", "allowlist"]:
            return False
    return True


def main():
    results = []

    # 1 signer: attacker names the admin as authority but does not sign.
    v, s = Vault(), Vault()
    results.append(("missing signer check",
                    withdraw_signer(v, ADMIN, is_signer=False, amount=100, safe=False),
                    withdraw_signer(s, ADMIN, is_signer=False, amount=100, safe=True),
                    withdraw_signer(Vault(), ADMIN, is_signer=True, amount=10, safe=True)))

    # 2 owner: attacker-owned account claiming attacker is admin.
    results.append(("missing owner check (account substitution)",
                    read_config("AttackerProgram", ATTACKER, safe=False) == ATTACKER,
                    read_config("AttackerProgram", ATTACKER, safe=True) == ATTACKER,
                    read_config(PROGRAM, ADMIN, safe=True) == ADMIN))

    # 3 PDA bump: attacker derives a shadow vault account, bump 253.
    shadow = pda(["vault", ADMIN], 253)
    results.append(("non-canonical PDA bump",
                    withdraw_pda(Vault(), shadow, 253, 100, safe=False),
                    withdraw_pda(Vault(), shadow, 253, 100, safe=True),
                    withdraw_pda(Vault(), Vault().vault_pda, 254, 10, safe=True)))

    # 4 CPI trust: fake token program.
    results.append(("CPI to unchecked program id",
                    cpi_transfer("FakeTokenProgram", safe=False),
                    cpi_transfer("FakeTokenProgram", safe=True),
                    cpi_transfer(TOKEN_PROGRAM, safe=True)))

    # 5 remaining accounts: attacker inserts self as recipient.
    results.append(("unvalidated remaining accounts",
                    (distribute(["alice", ATTACKER], {"alice"}, safe=False) or {}).get(ATTACKER, 0) > 0,
                    (distribute(["alice", ATTACKER], {"alice"}, safe=True) or {}).get(ATTACKER, 0) > 0,
                    (distribute(["alice"], {"alice"}, safe=True) or {}).get("alice", 0) == 10))

    # 6 Token-2022 hook: attacker hook substituted, metas dropped.
    results.append(("Token-2022 transfer hook substitution",
                    transfer_with_hook("RealHook", "AttackerHook", [], safe=False),
                    transfer_with_hook("RealHook", "AttackerHook", [], safe=True),
                    transfer_with_hook("RealHook", "RealHook",
                                       ["validation-account", "allowlist"], safe=True)))

    for name, vuln_ok, safe_ok, legit_ok in results:
        print(f"{name}: vulnerable exploit={'SUCCEEDED' if vuln_ok else 'failed'} "
              f"safe exploit={'SUCCEEDED' if safe_ok else 'rejected'} "
              f"safe legit={'ok' if legit_ok else 'BROKEN'}")
        assert vuln_ok, f"exploit did not land on vulnerable model: {name}"
        assert not safe_ok, f"safe model accepted exploit: {name}"
        assert legit_ok, f"negative control broke: {name}"
    print(f"PASS solana-anchor-proof: {len(results)} cases, exploits land on "
          "vulnerable model, safe model rejects, legit calls still work")


if __name__ == "__main__":
    main()
