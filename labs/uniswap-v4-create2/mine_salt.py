#!/usr/bin/env python3
"""Mine a CREATE2 salt so a Uniswap v4 hook lands on a flagged address.

A v4 hook's permissions are not stored anywhere. They are the low
14 bits of the hook address itself (v4-core `Hooks.sol`:
ALL_HOOK_MASK = (1 << 14) - 1, AFTER_SWAP_FLAG = 1 << 6,
AFTER_SWAP_RETURNS_DELTA_FLAG = 1 << 2, and so on). The PoolManager
reads those bits to decide which callbacks to invoke, and a hook
constructor that calls `validateHookPermissions` reverts unless the
address bits match the declared permissions exactly. So deploying a
hook means searching salts until the CREATE2 address

    keccak256(0xff ++ deployer ++ salt ++ keccak256(initCode))[12:]

carries exactly the wanted flag bits and no others. Exact match on
14 bits means about 16,384 tries on average; each extra required
zero bit is already counted in that, which is why mining a hook
with few permissions is not cheaper than mining one with many.

Usage:
    # demo: canonical CREATE2 deployer, placeholder init code hash
    python3 labs/uniswap-v4-create2/mine_salt.py

    # real hook: creation code from a Foundry artifact plus the
    # ABI-encoded constructor arguments appended to it
    python3 labs/uniswap-v4-create2/mine_salt.py \
        --forge-artifact labs/uniswap-v4-create2/out/AfterSwapHook.sol/AfterSwapHook.json \
        --args 0000000000000000000000000000000000000000000000000000000000001234 \
        --deployer 0x4e59b44847b379578588920cA78FbF26c0B4956C \
        --flags afterSwap,afterSwapReturnDelta

    python3 labs/uniswap-v4-create2/mine_salt.py --self-test

Pure standard library. Keccak-256 is implemented here because
hashlib.sha3_256 is NIST SHA-3, a different padding and different
digests; the self-test pins the implementation to known vectors.
"""

from __future__ import annotations

import argparse
import json
import sys
import time

# v4-core Hooks.sol flag bits, checked against upstream 2026-12-28.
FLAGS = {
    "beforeInitialize": 1 << 13,
    "afterInitialize": 1 << 12,
    "beforeAddLiquidity": 1 << 11,
    "afterAddLiquidity": 1 << 10,
    "beforeRemoveLiquidity": 1 << 9,
    "afterRemoveLiquidity": 1 << 8,
    "beforeSwap": 1 << 7,
    "afterSwap": 1 << 6,
    "beforeDonate": 1 << 5,
    "afterDonate": 1 << 4,
    "beforeSwapReturnDelta": 1 << 3,
    "afterSwapReturnDelta": 1 << 2,
    "afterAddLiquidityReturnDelta": 1 << 1,
    "afterRemoveLiquidityReturnDelta": 1 << 0,
}
ALL_HOOK_MASK = (1 << 14) - 1

# A return-delta flag without its action flag is an invalid hook
# address (Hooks.isValidHookAddress), so refuse to mine for one.
RETURN_DELTA_REQUIRES = {
    "beforeSwapReturnDelta": "beforeSwap",
    "afterSwapReturnDelta": "afterSwap",
    "afterAddLiquidityReturnDelta": "afterAddLiquidity",
    "afterRemoveLiquidityReturnDelta": "afterRemoveLiquidity",
}

CANONICAL_CREATE2_DEPLOYER = "0x4e59b44847b379578588920cA78FbF26c0B4956C"

# --- Keccak-256 (original Keccak padding, rate 1088, capacity 512) ---

_MASK64 = (1 << 64) - 1
_ROUND_CONSTANTS = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROTATION = [
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
]
_PI = [
    0, 10, 20, 5, 15,
    16, 1, 11, 21, 6,
    7, 17, 2, 12, 22,
    23, 8, 18, 3, 13,
    14, 24, 9, 19, 4,
]


def _rotl(value: int, shift: int) -> int:
    if shift == 0:
        return value
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def keccak256(data: bytes) -> bytes:
    rate = 136  # bytes absorbed per permutation for Keccak-256
    padded = bytearray(data)
    padded.append(0x01)  # original Keccak pad10*1, not SHA-3's 0x06
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)

    state = [0] * 25
    for block_start in range(0, len(padded), rate):
        block = padded[block_start:block_start + rate]
        for lane in range(rate // 8):
            state[lane] ^= int.from_bytes(block[lane * 8:(lane + 1) * 8], "little")
        for rc in _ROUND_CONSTANTS:
            columns = [
                state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
                for x in range(5)
            ]
            delta = [columns[(x - 1) % 5] ^ _rotl(columns[(x + 1) % 5], 1)
                     for x in range(5)]
            for x in range(5):
                for y in range(5):
                    state[x + 5 * y] ^= delta[x]
            moved = [0] * 25
            for index in range(25):
                moved[_PI[index]] = _rotl(state[index], _ROTATION[index])
            for y in range(5):
                row = moved[5 * y:5 * y + 5]
                for x in range(5):
                    state[x + 5 * y] = (
                        row[x] ^ ((~row[(x + 1) % 5]) & row[(x + 2) % 5])
                    ) & _MASK64
            state[0] ^= rc
    return b"".join(state[lane].to_bytes(8, "little") for lane in range(4))


def create2_address(deployer: bytes, salt: int, init_code_hash: bytes) -> bytes:
    preimage = b"\xff" + deployer + salt.to_bytes(32, "big") + init_code_hash
    return keccak256(preimage)[12:]


def parse_flags(text: str) -> tuple[int, list[str]]:
    names = [name.strip() for name in text.split(",") if name.strip()]
    unknown = [name for name in names if name not in FLAGS]
    if unknown:
        raise SystemExit(f"unknown flag(s): {', '.join(unknown)}\n"
                         f"known: {', '.join(FLAGS)}")
    for name in names:
        required = RETURN_DELTA_REQUIRES.get(name)
        if required and required not in names:
            raise SystemExit(
                f"{name} without {required} is an invalid hook address; "
                "the PoolManager would refuse the pool")
    if not names:
        raise SystemExit("a hook needs at least one flag (or dynamic fees)")
    value = 0
    for name in names:
        value |= FLAGS[name]
    return value, names


def hex_bytes(text: str, expected_len: int | None, what: str) -> bytes:
    raw = bytes.fromhex(text.removeprefix("0x"))
    if expected_len is not None and len(raw) != expected_len:
        raise SystemExit(f"{what} must be {expected_len} bytes, got {len(raw)}")
    return raw


def self_test() -> int:
    vectors = {
        b"": "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        b"abc": "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
        b"hello world": "47173285a8d7341e5e972fc677286384f802f8ef42a5ec5f03bbfa254cb01fad",
    }
    for data, expected in vectors.items():
        got = keccak256(data).hex()
        assert got == expected, f"keccak256({data!r}) = {got}, want {expected}"
    # CREATE2 worked example from EIP-1014.
    address = create2_address(bytes(20), 0, keccak256(bytes([0x00])))
    assert address.hex() == "4d1a2e2bb4f88f0250f26ffff098b0b30b26bf38", address.hex()
    print("self-test PASS: keccak256 vectors and EIP-1014 CREATE2 example")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--deployer", default=CANONICAL_CREATE2_DEPLOYER,
                        help="CREATE2 deployer address (default: canonical deployer)")
    parser.add_argument("--flags", default="afterSwap,afterSwapReturnDelta",
                        help="comma-separated hook permissions to encode exactly")
    parser.add_argument("--init-code-hash",
                        help="keccak256 of init code (creation code + constructor args)")
    parser.add_argument("--init-code", help="init code hex; hashed here")
    parser.add_argument("--forge-artifact",
                        help="Foundry artifact JSON; uses its bytecode as creation code")
    parser.add_argument("--args", default="",
                        help="ABI-encoded constructor arguments hex, appended to creation code")
    parser.add_argument("--start-salt", type=int, default=0)
    parser.add_argument("--max-tries", type=int, default=5_000_000)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return self_test()

    flag_value, flag_names = parse_flags(args.flags)
    deployer = hex_bytes(args.deployer, 20, "deployer")

    if args.init_code_hash:
        init_code_hash = hex_bytes(args.init_code_hash, 32, "init-code-hash")
        source = "supplied init code hash"
    elif args.init_code:
        init_code_hash = keccak256(hex_bytes(args.init_code, None, "init-code"))
        source = "supplied init code"
    elif args.forge_artifact:
        with open(args.forge_artifact) as handle:
            artifact = json.load(handle)
        creation = hex_bytes(artifact["bytecode"]["object"], None, "artifact bytecode")
        init_code = creation + hex_bytes(args.args, None, "args")
        init_code_hash = keccak256(init_code)
        source = f"{args.forge_artifact} creation code ({len(creation)} bytes) + args"
    else:
        # Deterministic placeholder so the demo run is reproducible.
        # A real deployment passes its own init code; the salt found
        # here only works for this exact hash.
        init_code_hash = keccak256(b"uniswap-v4-create2-lab-demo-init-code")
        source = "demo placeholder init code (pass --forge-artifact for a real hook)"

    print(f"deployer:       0x{deployer.hex()}")
    print(f"init code:      {source}")
    print(f"init code hash: 0x{init_code_hash.hex()}")
    print(f"flags:          {', '.join(flag_names)} = 0x{flag_value:04x} "
          f"(exact match on low 14 bits, mask 0x{ALL_HOOK_MASK:04x})")

    started = time.time()
    for tries, salt in enumerate(range(args.start_salt, args.start_salt + args.max_tries), 1):
        address = create2_address(deployer, salt, init_code_hash)
        if int.from_bytes(address, "big") & ALL_HOOK_MASK == flag_value:
            elapsed = time.time() - started
            print(f"salt:           {salt} (0x{salt:064x})")
            print(f"hook address:   0x{address.hex()}")
            print(f"address flags:  0x{int.from_bytes(address, 'big') & ALL_HOOK_MASK:04x} "
                  f"== wanted 0x{flag_value:04x}")
            print(f"tries:          {tries} in {elapsed:.2f}s "
                  f"({tries / max(elapsed, 1e-9):,.0f}/s, pure Python)")
            return 0
    print(f"no salt in {args.max_tries} tries; raise --max-tries", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
