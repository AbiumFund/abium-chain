# Abium

The node of the Abium network: an independent blockchain written from scratch in Rust. It has its own addresses, transactions, blocks, storage, consensus and RPC, and shares no code with Ethereum or any other chain.

[Website](https://abiumhub.ru) · [Explorer](https://abiumhub.ru/network) · [Developer guide](https://abiumhub.ru/developers) · [Telegram](https://t.me/abiumhub)

## Status

We would rather state this plainly than have you find out.

| | Mainnet | Testnet |
|---|---|---|
| Chain id | 7177 | 7178 |
| Consensus | Proof of Authority with one validator | BFT, more than 2/3 of 4 validators |
| Who runs them | the Abium team | the Abium team, all four on one server |
| Changing the validators | by votes of the validators, 7 days in advance | by votes of the validators, 7 days in advance |
| Software | [release 0.6.1](../../releases/tag/v0.6.1) | [release 0.7.0](../../releases/tag/v0.7.0) |
| Mining | not yet | [on](docs/mining.md) |
| Supply | 21,000,000 ABM, allocated to one team address in genesis | 1,000,000 test ABM without value |

- Mainnet is **not decentralized yet**. You trust one validator to stay online, not to censor transfers and not to rewrite recent blocks. It cannot move your ABM.
- The code has had an [internal review](docs/security-review.md). It has had **no independent audit**.
- There are no smart contracts. The chain transfers and locks ABM, pays rewards for mining and records who owns which NFT, and nothing else.
- Nothing here is an offer or a promise of income.

**Where this is going:** the team should not be able to decide anything alone. The code for that is here: validators are [added and removed by votes](docs/protocol.md#votes-on-the-validator-set), without an administrator key, on mainnet and on the testnet. Code is not enough, though: as long as all validators are ours, so are all votes. Next steps:

1. Independent validators on the testnet, until Abium holds at most one of seven. [Become one](docs/validator.md).
2. ~~Mainnet moves to this version.~~ Done on 23 December 2026. All blocks, balances and NFTs stayed.
3. An [independent audit](docs/audit-scope.md).
4. The same operators join mainnet by the same votes.

## Try it

Rust 1.89 or newer is the only requirement.

```sh
git clone https://github.com/AbiumFund/abium-chain && cd abium-chain
cargo build --release

# a full node of the testnet: downloads every block and checks it, needs no key
./target/release/abium run --data ./data --genesis networks/testnet.json --follow https://abiumhub.ru/testnet/rpc

# the same for mainnet: networks/mainnet.json and https://abiumhub.ru/rpc

# in another terminal
./target/release/abium status
```

Test coins are free: [abiumhub.ru/testnet](https://abiumhub.ru/testnet).

- [Mine with your computer](docs/mining.md)
- [Run a full node](docs/full-node.md)
- [Become a validator](docs/validator.md)
- [Build the same binary as we do](docs/build.md)

## How it works

| Part | Design |
|---|---|
| Addresses | `abm1…`: 20 bytes of the BLAKE3 hash of an Ed25519 public key, own base32 alphabet, checksum against typos |
| Signatures | Ed25519 with strict verification |
| Transfers | own canonical binary format, replay protection through nonce and chain id, memo up to 256 bytes |
| NFTs | single items and editions with numbered copies are built into the chain; a purchase swaps ABM and the item in one transaction |
| Fees | start at 0.0001 ABM and follow network load, at most 12.5 % per second |
| Consensus | Byzantine fault tolerant voting, similar to Tendermint; a block is final with more than 2/3 of the validators |
| Vesting | owners can lock their own coins with a start, a cliff and an end; nobody can shorten or cancel a lock |
| Mining | anyone can earn coins from a pool without a key by proof of work (Argon2id, 16 MiB); no coins are created, blocks stay a matter of the validators |
| Governance | validators vote on who is a validator; more than 2/3 and a delay of 7 days; no administrator key |
| Blocks | every second when there are transfers, a heartbeat block otherwise |
| Storage | one append-only file with checksums; every block is checked and executed again at start |
| RPC | JSON-RPC 2.0, methods `abm_*` |

The byte-level description is in [docs/protocol.md](docs/protocol.md).

## Tests

```sh
cargo test --release                  # unit tests, randomized input, 200 simulated networks
cargo test --release -- --ignored     # proves that the simulation can detect a fork
python3 scripts/cluster-test.py       # six real nodes: killed, restarted, coins locked and released, a miner at work, one voted in and one voted out
python3 scripts/rpc-load-test.py      # requests do not hold up blocks
```

The simulation loses 20 % of all messages, restarts validators every few seconds and makes one of four validators dishonest. The test fails if two blocks ever become final at one height or if the network stops.

## Security

Please report vulnerabilities [privately](SECURITY.md), not in public issues.

## License

[Apache License 2.0](LICENSE)
