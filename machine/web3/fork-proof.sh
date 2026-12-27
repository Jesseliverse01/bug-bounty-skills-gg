#!/bin/bash
# Fork harness proof, two modes. Neither sends a mainnet transaction,
# neither needs a private key or an API key.
#
#   ./fork-proof.sh public   Fork Ethereum mainnet from a keyless
#                            public RPC at a recent pinned block and
#                            read WETH symbol/totalSupply on the fork.
#                            Old archive blocks fail on public RPCs
#                            (they want a paid token); that is an RPC
#                            limit, stated plainly in the output.
#   ./fork-proof.sh local    Start a local anvil, deploy the sample
#                            Vault with anvil's unlocked dev account,
#                            deposit, then fork that anvil and read
#                            the balance back through the fork test.
#                            Fully offline. This proves the harness
#                            mechanics, not mainnet state.
#
# Tools come from ~/workspace/hunt-machine/bin (override: WEB3_BIN).
set -u
cd "$(dirname "$0")"
BIN=${WEB3_BIN:-$HOME/workspace/hunt-machine/bin}
FORGE=$BIN/forge; CAST=$BIN/cast; ANVIL=$BIN/anvil
for t in "$FORGE" "$CAST" "$ANVIL"; do
  [ -x "$t" ] || { echo "missing $t (set WEB3_BIN)"; exit 2; }
done
MODE=${1:-public}
WETH=0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2

if [ "$MODE" = public ]; then
  RPC=${MAINNET_RPC_URL:-https://ethereum-rpc.publicnode.com}
  echo "== public fork proof via $RPC (read-only, no key)"
  LATEST=$("$CAST" block-number --rpc-url "$RPC") || {
    echo "FAIL: cannot reach RPC $RPC"; exit 1; }
  # Pin a few blocks back: stable across the run, still non-archive.
  BLOCK=${FORK_BLOCK:-$((LATEST - 5))}
  echo "latest=$LATEST pinned fork block=$BLOCK"
  echo "WETH symbol:      $("$CAST" call "$WETH" 'symbol()(string)' \
      --block "$BLOCK" --rpc-url "$RPC")"
  echo "WETH totalSupply: $("$CAST" call "$WETH" 'totalSupply()(uint256)' \
      --block "$BLOCK" --rpc-url "$RPC")"
  cd foundry
  MAINNET_RPC_URL="$RPC" FORK_BLOCK="$BLOCK" \
    "$FORGE" test --match-contract ForkReadOnlyTest -vvv
  exit $?
elif [ "$MODE" = local ]; then
  PORT=${ANVIL_PORT:-18545}
  RPC=http://127.0.0.1:$PORT
  # Anvil's first unlocked dev account. Local only, well-known, holds
  # nothing anywhere real. No private key is used anywhere here.
  DEV=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
  echo "== local anvil fork fixture on $RPC (offline)"
  "$ANVIL" --port "$PORT" --silent &
  ANVIL_PID=$!
  trap 'kill $ANVIL_PID 2>/dev/null' EXIT
  for _ in $(seq 1 50); do
    "$CAST" block-number --rpc-url "$RPC" >/dev/null 2>&1 && break
    sleep 0.2
  done
  cd foundry
  DEPLOY_OUT=$("$FORGE" create src/Vault.sol:Vault --rpc-url "$RPC" \
      --unlocked --from "$DEV" --broadcast 2>&1) || {
    echo "$DEPLOY_OUT"; echo "FAIL: local deploy"; exit 1; }
  VAULT=$(echo "$DEPLOY_OUT" | awk '/Deployed to:/ {print $3}')
  echo "vault deployed at $VAULT"
  "$CAST" send "$VAULT" 'deposit()' --value 1ether --rpc-url "$RPC" \
      --unlocked --from "$DEV" >/dev/null || { echo "FAIL: deposit"; exit 1; }
  echo "vault balance of dev: $("$CAST" call "$VAULT" \
      'balances(address)(uint256)' "$DEV" --rpc-url "$RPC")"
  BLOCK=$("$CAST" block-number --rpc-url "$RPC")
  echo "forking local anvil at block $BLOCK and reading state back"
  MAINNET_RPC_URL="$RPC" FORK_BLOCK="$BLOCK" FORK_TARGET="$VAULT" \
    FORK_BALANCE_OF="$DEV" \
    "$FORGE" test --match-contract ForkReadOnlyTest -vvv
  exit $?
else
  echo "usage: $0 [public|local]"; exit 2
fi
