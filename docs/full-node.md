# Run a full node

A full node downloads every block and checks it by itself: signatures, votes of the validators, balances and the state root. It needs no key and no open ports. Use it if you accept ABM and do not want to trust our RPC.

## Requirements

One CPU core, 512 MB of memory, 5 GB of disk, Rust 1.89 or newer to build.

## Start

```sh
cargo build --release
./target/release/abium run \
  --data ./data \
  --genesis networks/testnet.json \
  --follow https://abiumhub.ru/testnet/rpc
```

`--follow` takes one or more addresses of other nodes, separated by commas. The node needs a single honest one among them: a false block fails the check and is not accepted. Plain `http://` addresses work too, for the same reason. With `https://` the certificate is always checked.

The RPC listens on `127.0.0.1:8645`. Change it with `--rpc`. Do not expose it to the internet without a proxy that limits requests.

```sh
./target/release/abium status
curl -s http://127.0.0.1:8645 -d '{"jsonrpc":"2.0","id":1,"method":"abm_status","params":[]}'
```

A transfer sent to your node is passed on to the nodes it follows.

## Check that you are on the right network

`genesisHash` in the status must be

```
testnet  6f616a15f9c712453d5711f76d8fac7479b101708aeb8fbcd518bf6ba63ad90d
```

The node compares it with every address it follows and takes no blocks from another network.

## Run it as a service

[deploy/abium-node.service](../deploy/abium-node.service) is a systemd unit with a restricted user and a memory limit.

## Update

Build the new version and restart. All blocks on disk are checked again at start. If a file was damaged in the middle, the node stops and says where; delete the data directory to download the chain again.

## Mainnet

Mainnet still runs the earlier version from the [`mainnet`](https://github.com/AbiumFund/abium-chain/tree/mainnet) branch. This version reads and verifies its whole history (`networks/mainnet.json`), but the mainnet node does not hand out raw blocks yet, so there is nothing to follow until it moves to this version. Its RPC is `https://abiumhub.ru/rpc`.
