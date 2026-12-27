# Archive fork RPC without a token: one of four public endpoints serves old state

Fork testing at a historical block needs archive state. A pruned
full node answers `eth_blockNumber` all day and then refuses the
balance, code, and calls at the fork block, which is exactly where
`forge test --fork-url ... --fork-block-number <old>` dies. Most
free RPC tiers gate archive access behind an account or a token.
This lab checks four public endpoints with no key at all, reading
state at block 15,000,000 (21 Jun 2022).

One endpoint passes. `https://eth.drpc.org` served the balance, the
block, the contract code, and an `eth_call` at block 15,000,000,
and an Anvil fork pinned to that block came up on it and read the
same values back. The other three refuse in three different ways,
all recorded raw below: Ankr wants an API key for everything,
PublicNode wants a personal token for archive requests, and 1RPC
hit its free usage limit and reported the state as pruned.

## Run it

```bash
python3 machine/archive_fork_probe.py
python3 machine/archive_fork_probe.py --block 18000000
python3 machine/archive_fork_probe.py --endpoint https://eth.drpc.org --json
```

The probe is read-only: `eth_blockNumber`, then `eth_getBalance`,
`eth_getBlockByNumber`, `eth_getCode`, and `eth_call` (WETH
`totalSupply()`) at the old block. Archive PASS means the two
historical state reads, balance and call, both succeed. Block
headers do not decide it, because pruned nodes keep headers too.
Exit code is 0 when at least one endpoint passes.

Forking on the passing endpoint, proven locally with Anvil:

```bash
anvil --fork-url https://eth.drpc.org --fork-block-number 15000000
forge test --fork-url https://eth.drpc.org --fork-block-number 15000000
```

## Recorded result

Run on 2026-12-28 04:02 WIB, no API key, no account, latest block
at the time `0x197c77d` (26,724,221):

```text
== https://eth.drpc.org  archive@15000000: PASS
   eth_blockNumber: 0x197c77d
   eth_getBalance@old: 0xadb360ce69138b26bb
   eth_getBlockByNumber@old: number=0xe4e1c0 hash=0x9a71a95be3fe957457b11817587e5af4c7e24836d5b383c430ff25b9286a457f
   eth_getCode@old: 0x6060604052600436106100af576000357c010000000000000000000000000000000000000000000000000000... (6250 chars)
   eth_call@old: 0x00000000000000000000000000000000000000000003ee3fc3913995d7875c5f
== https://rpc.ankr.com/eth  archive@15000000: FAIL
   eth_blockNumber: ERROR -32000: Unauthorized: You must authenticate your request with an API key. Create an account on https://www.ankr.com/rpc/ and generate your personal API key for free.
   eth_getBalance@old: ERROR -32000: Unauthorized: You must authenticate your request with an API key. Create an account on https://www.ankr.com/rpc/ and generate your personal API key for free.
   eth_getBlockByNumber@old: ERROR -32000: Unauthorized: You must authenticate your request with an API key. Create an account on https://www.ankr.com/rpc/ and generate your personal API key for free.
   eth_getCode@old: ERROR -32000: Unauthorized: You must authenticate your request with an API key. Create an account on https://www.ankr.com/rpc/ and generate your personal API key for free.
   eth_call@old: ERROR -32000: Unauthorized: You must authenticate your request with an API key. Create an account on https://www.ankr.com/rpc/ and generate your personal API key for free.
== https://ethereum-rpc.publicnode.com  archive@15000000: FAIL
   eth_blockNumber: 0x197c77e
   eth_getBalance@old: ERROR -32602: Archive requests require a personal token. Get one at: https://www.allnodes.com/publicnode
   eth_getBlockByNumber@old: ERROR -32602: Archive requests require a personal token. Get one at: https://www.allnodes.com/publicnode
   eth_getCode@old: ERROR -32602: Archive requests require a personal token. Get one at: https://www.allnodes.com/publicnode
   eth_call@old: ERROR -32602: Archive requests require a personal token. Get one at: https://www.allnodes.com/publicnode
== https://1rpc.io/eth  archive@15000000: FAIL
   eth_blockNumber: 0x197c77e
   eth_getBalance@old: ERROR -32001: You've reached the usage limit for your current plan. To continue with higher limits and uninterrupted access, please upgrade here: https://www.1rpc.io/#pricing
   eth_getBlockByNumber@old: number=0xe4e1c0 hash=0x9a71a95be3fe957457b11817587e5af4c7e24836d5b383c430ff25b9286a457f
   eth_getCode@old: ERROR -32603: state at block #15000001 is pruned
   eth_call@old: ERROR -32001: You've reached the usage limit for your current plan. To continue with higher limits and uninterrupted access, please upgrade here: https://www.1rpc.io/#pricing

archive endpoints at block 15000000: https://eth.drpc.org
```

The balance `0xadb360ce69138b26bb` is 3,204,212,282,633,000,527,547
wei, and the WETH `totalSupply()` reply decodes to
4,751,876,918,751,531,534,605,407. An Anvil fork on the same
endpoint and block returned exactly those two numbers through
`cast balance` and `cast call`, with `cast block-number` reporting
15000000, so the endpoint carries a real fork and not just five
lucky reads.

## Limits

Free means the terms can change under you. dRPC answered on its
free tier in this run; nothing here promises it still does next
month, and a heavy fork suite will hit rate limits that five probe
calls do not. 1RPC's verdict is the softest of the three failures:
it was already over its usage limit when probed, so its archive
answer on a fresh quota is unproven either way, though the pruned
state error points the same direction. Re-run the probe before a
hunt instead of trusting this page, and pin the fork block in the
test so a moving `latest` does not change the state under it.
