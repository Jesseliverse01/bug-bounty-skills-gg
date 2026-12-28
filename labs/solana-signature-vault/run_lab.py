#!/usr/bin/env python3
"""Original Python model of Solana signature-vault failure shapes.

This is a logic model for the LiteSVM mutation harness described in
skills/curated/solana-signature-vault-audit/. The "signatures" here
are keyed hashes standing in for Ed25519 and ML-DSA-44; nothing is
compiled with a Solana toolchain, no cluster, account, or real key
is touched, and no live target is involved. Each case runs the same
attacker call against a vulnerable model and a safe model, then a
legitimate call against the safe model as a negative control.
"""
import hashlib
import hmac
import struct

VAULT_DOMAIN = b"vault2"
MLDSA_SIG_LEN = 2420
U64_MAX = 2**64 - 1


def _sig(key, message):
    return hmac.new(key, message, hashlib.sha256).digest()


def mldsa_sign(key, message, context=b""):
    """Toy ML-DSA-44 signature: 2,420 bytes. The first 32 bytes
    bind the message, the next 32 bind the context string, the
    rest is padding, so a lax verifier that only compares the
    message part accepts truncated signatures and signatures made
    under a different context."""
    body = _sig(key, message)
    tag = _sig(key, b"ctx:" + context)
    return body + tag + bytes(MLDSA_SIG_LEN - len(body) - len(tag))


def mldsa_verify(key, message, signature, context=b"", strict=True):
    if strict and len(signature) != MLDSA_SIG_LEN:
        return False
    expected = mldsa_sign(key, message, context)
    if strict:
        return hmac.compare_digest(signature, expected)
    # Vulnerable shape: only the first 32 bytes are ever compared,
    # so truncation and trailing garbage both pass.
    return hmac.compare_digest(signature[:32], expected[:32])


def order_bytes(amount, fee, destination, nonce, expiry, vault_id):
    return struct.pack("<QQ", amount, fee) + destination.encode() \
        + struct.pack("<QQ", nonce, expiry) + vault_id.encode()


def pda(seeds, bump=254):
    h = hashlib.sha256()
    for seed in seeds:
        h.update(len(seed).to_bytes(2, "little"))
        h.update(seed)
    h.update(bytes([bump]))
    return h.hexdigest()[:32]


class Vault:
    def __init__(self, wallet_key=b"wallet-key", pq_key=b"pq-key",
                 context=b"signature-vault"):
        self.wallet_key = wallet_key
        self.pq_key = pq_key
        self.context = context
        seed_material = hashlib.sha256(pq_key + b"|" + wallet_key).digest()
        self.address = pda([VAULT_DOMAIN, seed_material])
        self.balance = 10_000
        self.consumed = set()
        self.closed = False

    def sign_order(self, amount, fee, destination, nonce, expiry):
        message = order_bytes(amount, fee, destination, nonce, expiry,
                              self.address)
        return {
            "amount": amount, "fee": fee, "destination": destination,
            "nonce": nonce, "expiry": expiry,
            "wallet_sig": _sig(self.wallet_key, message),
            "pq_sig": mldsa_sign(self.pq_key, message, self.context),
            "message": message,
        }


def execute(vault, order, safe=True, now=100, ed25519_ix=None,
            vault_account=None, token_program="Tokenkeg"):
    """Run one execute against the model. Returns True if funds move."""
    if vault.closed:
        return False
    amount, fee = order["amount"], order["fee"]
    message = order_bytes(amount, fee, order["destination"],
                          order["nonce"], order["expiry"], vault.address)
    # Instructions sysvar: the Ed25519 instruction must be the one
    # immediately before execute, carrying this order's message.
    if ed25519_ix is not None:
        if safe:
            if ed25519_ix.get("position") != "previous":
                return False
            if ed25519_ix.get("message") != message:
                return False
            if ed25519_ix.get("index_field") != 0xFFFF:
                return False
        # Vulnerable: any earlier Ed25519 instruction is accepted,
        # whatever message it carried.
    elif not hmac.compare_digest(order["wallet_sig"],
                                 _sig(vault.wallet_key, message)):
        return False
    if not mldsa_verify(vault.pq_key, message, order["pq_sig"],
                        vault.context, strict=safe):
        return False
    if safe and vault_account is not None \
            and vault_account != vault.address:
        return False
    if safe and token_program != "Tokenkeg":
        return False
    if safe and order["nonce"] in vault.consumed:
        return False
    if safe and now > order["expiry"]:
        return False
    total = amount + fee
    if safe:
        if total > U64_MAX or total > vault.balance:
            return False
        if order["destination"] == vault.address:
            return False
    else:
        total %= 2**64  # wrapping arithmetic, the overflow shape
        if total > vault.balance:
            return False
    vault.balance -= total
    vault.consumed.add(order["nonce"])
    return True


def close_and_reopen(vault, safe=True):
    """Close the vault, reopen under new keys at the same address."""
    residual = set(vault.consumed)
    new = Vault(wallet_key=b"new-wallet", pq_key=b"new-pq",
                context=vault.context)
    new.address = vault.address  # same PDA, reopened
    if not safe:
        # Vulnerable: the residual record survives close, and with
        # it the old key binding the reopen inherits.
        new.wallet_key = vault.wallet_key
        new.pq_key = vault.pq_key
        new.consumed = residual
    return new


def _case(name, attack, legit):
    """attack(safe) -> bool funds moved; legit() -> bool funds moved."""
    return {
        "case": name,
        "vulnerable_accepts_attack": attack(False),
        "safe_rejects_attack": not attack(True),
        "safe_accepts_legit": legit(),
    }


def run_cases():
    cases = []

    def fresh():
        return Vault()

    # 1. Truncated ML-DSA signature.
    def attack_truncated(safe):
        v = fresh()
        order = v.sign_order(500, 5, "dest", 1, 200)
        order["pq_sig"] = order["pq_sig"][:64]
        return execute(v, order, safe=safe)
    cases.append(_case("truncated-ml-dsa-signature", attack_truncated,
                       lambda: execute(fresh(),
                                       fresh().sign_order(500, 5, "dest", 1, 200))))

    # 2. Signature made under a different context (cross-protocol).
    def attack_context(safe):
        v = fresh()
        order = v.sign_order(500, 5, "dest", 1, 200)
        order["pq_sig"] = mldsa_sign(v.pq_key, order["message"],
                                     b"other-protocol")
        return execute(v, order, safe=safe)
    cases.append(_case("ml-dsa-context-replay", attack_context,
                       lambda: execute(fresh(),
                                       fresh().sign_order(500, 5, "dest", 1, 200))))

    # 3. Amount changed after signing.
    def attack_amount(safe):
        v = fresh()
        order = v.sign_order(500, 5, "dest", 1, 200)
        order["amount"] = 9_000
        return execute(v, order, safe=safe)
    cases.append(_case("amount-swapped-after-signing", attack_amount,
                       lambda: execute(fresh(),
                                       fresh().sign_order(500, 5, "dest", 1, 200))))

    # 4. Ed25519 instruction planted earlier in the bundle with a
    #    different message (sysvar introspection substitution).
    def attack_sysvar(safe):
        v = fresh()
        order = v.sign_order(500, 5, "dest", 1, 200)
        planted = {"position": "earlier", "message": b"other order",
                   "index_field": 0}
        return execute(v, order, safe=safe, ed25519_ix=planted)
    cases.append(_case("sysvar-instruction-substitution", attack_sysvar,
                       lambda: execute(fresh(),
                                       fresh().sign_order(500, 5, "dest", 1, 200))))

    # 5. Lookalike vault account at a non-canonical address.
    def attack_pda(safe):
        v = fresh()
        order = v.sign_order(500, 5, "dest", 1, 200)
        lookalike = pda([VAULT_DOMAIN, b"attacker-seed"], bump=253)
        return execute(v, order, safe=safe, vault_account=lookalike)
    cases.append(_case("pda-account-substitution", attack_pda,
                       lambda: execute(fresh(),
                                       fresh().sign_order(500, 5, "dest", 1, 200))))

    # 6. Replay of a consumed order.
    def attack_replay(safe):
        v = fresh()
        order = v.sign_order(500, 5, "dest", 1, 200)
        execute(v, order, safe=safe)
        return execute(v, order, safe=safe)
    cases.append(_case("order-replay", attack_replay,
                       lambda: execute(fresh(),
                                       fresh().sign_order(500, 5, "dest", 1, 200))))

    # 7. Expired order.
    def attack_expiry(safe):
        v = fresh()
        order = v.sign_order(500, 5, "dest", 1, 50)
        return execute(v, order, safe=safe, now=100)
    cases.append(_case("expired-order", attack_expiry,
                       lambda: execute(fresh(),
                                       fresh().sign_order(500, 5, "dest", 1, 200))))

    # 8. Close, reopen with new keys, replay the old order.
    def attack_reopen(safe):
        v = fresh()
        order = v.sign_order(500, 5, "dest", 7, 200)
        reopened = close_and_reopen(v, safe=safe)
        return execute(reopened, order, safe=safe)
    cases.append(_case("close-reopen-old-order", attack_reopen,
                       lambda: execute(fresh(),
                                       fresh().sign_order(500, 5, "dest", 1, 200))))

    # 9. Fake token program in the burn CPI.
    def attack_token(safe):
        v = fresh()
        order = v.sign_order(500, 5, "dest", 1, 200)
        return execute(v, order, safe=safe, token_program="FakeToken")
    cases.append(_case("token-program-substitution", attack_token,
                       lambda: execute(fresh(),
                                       fresh().sign_order(500, 5, "dest", 1, 200))))

    # 10. Amount plus fee wrapping u64 past the balance check.
    def attack_overflow(safe):
        v = fresh()
        order = v.sign_order(U64_MAX - 4, 10, "dest", 1, 200)
        return execute(v, order, safe=safe)
    cases.append(_case("amount-fee-overflow", attack_overflow,
                       lambda: execute(fresh(),
                                       fresh().sign_order(500, 5, "dest", 1, 200))))

    return cases


def mutation_sweep():
    """Flip bytes across the signature and order; safe model must
    reject every mutation while accepting the honest seed."""
    v = fresh_vault = Vault()
    seed = v.sign_order(500, 5, "dest", 1, 200)
    positions = [0, 1, 31, 32, 100, 1000, MLDSA_SIG_LEN - 1]
    rejected = 0
    for pos in positions:
        mutated = dict(seed)
        sig = bytearray(seed["pq_sig"])
        sig[pos] ^= 0xFF
        mutated["pq_sig"] = bytes(sig)
        if not execute(Vault(), mutated, safe=True):
            rejected += 1
    for field, value in [("amount", 501), ("fee", 0),
                         ("destination", "attacker"), ("nonce", 2),
                         ("expiry", 999)]:
        mutated = dict(seed)
        mutated[field] = value
        if not execute(Vault(), mutated, safe=True):
            rejected += 1
    honest = execute(fresh_vault, seed, safe=True)
    return {"mutations": len(positions) + 5, "rejected": rejected,
            "honest_accepted": honest}


def main():
    cases = run_cases()
    sweep = mutation_sweep()
    ok = True
    for case in cases:
        passed = case["safe_rejects_attack"] and case["safe_accepts_legit"]
        ok = ok and passed
        print(f"{case['case']}: vulnerable_accepts="
              f"{case['vulnerable_accepts_attack']} "
              f"safe_rejects={case['safe_rejects_attack']} "
              f"legit_ok={case['safe_accepts_legit']}")
    print(f"mutation sweep: {sweep['rejected']}/{sweep['mutations']} "
          f"rejected, honest_accepted={sweep['honest_accepted']}")
    ok = ok and sweep["rejected"] == sweep["mutations"] \
        and sweep["honest_accepted"]
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
