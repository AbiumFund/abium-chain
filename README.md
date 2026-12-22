# Abium

The node of the Abium network: an independent blockchain written from scratch in Rust. It has its own addresses, transactions, blocks, storage, consensus and RPC, and shares no code with Ethereum or any other chain.

[Website](https://abiumhub.ru) · [Explorer](https://abiumhub.ru/network) · [Developer guide](https://abiumhub.ru/developers) · [Telegram](https://t.me/abiumhub)

## Status

We would rather state this plainly than have you find out.

| | Mainnet | Testnet |
|---|---|---|
| Chain id | 7177 | 7178 |
| Validators | 1, run by the Abium team | 4, all run by the Abium team on one server |
| Software | branch [`mainnet`](../../tree/mainnet), without voting | branch `master`, BFT voting |
| Supply | 21,000,000 ABM, allocated to one team address in genesis | 1,000,000 test ABM without value |

- Mainnet is **not decentralized yet**. You trust one validator to stay online and not to censor transfers.
- The code has had an [internal review](docs/security-review.md). It has had **no independent audit**.
- There are no smart contracts. The chain transfers ABM and records who owns which NFT, and nothing else.
- Nothing here is an offer or a promise of income.

What comes next: independent validators on the testnet, an [independent audit](docs/audit-scope.md), then several validators on mainnet.

## Try it

Rust 1.89 or newer is the only requirement.

```sh
git clone https://github.com/AbiumFund/abium-chain && cd abium-chain
cargo build --release

# a full node of the testnet: downloads every block and checks it, needs no key
./target/release/abium run --data ./data --genesis networks/testnet.json --follow http://abiumhub.ru/testnet/rpc

# in another terminal
./target/release/abium status
```

Test coins are free: [abiumhub.ru/testnet](https://abiumhub.ru/testnet).

- [Run a full node](docs/full-node.md)
- [Become a validator](docs/validator.md)

## How it works

| Part | Design |
|---|---|
| Addresses | `abm1…`: 20 bytes of the BLAKE3 hash of an Ed25519 public key, own base32 alphabet, checksum against typos |
| Signatures | Ed25519 with strict verification |
| Transfers | own canonical binary format, replay protection through nonce and chain id, memo up to 256 bytes |
| NFTs | single items and editions with numbered copies are built into the chain; a purchase swaps ABM and the item in one transaction |
| Fees | start at 0.0001 ABM and follow network load, at most 12.5 % per second |
| Consensus | Byzantine fault tolerant voting, similar to Tendermint; a block is final with more than 2/3 of the validators |
| Blocks | every second when there are transfers, a heartbeat block otherwise |
| Storage | one append-only file with checksums; every block is checked and executed again at start |
| RPC | JSON-RPC 2.0, methods `abm_*` |

The byte-level description is in [docs/protocol.md](docs/protocol.md).

## Tests

```sh
cargo test --release                  # unit tests and 200 simulated networks
cargo test --release -- --ignored     # proves that the simulation can detect a fork
python3 scripts/cluster-test.py       # five real nodes, killed and restarted
```

The simulation loses 20 % of all messages, restarts validators every few seconds and makes one of four validators dishonest. The test fails if two blocks ever become final at one height or if the network stops.

## Security

Please report vulnerabilities [privately](SECURITY.md), not in public issues.

## License

[Apache License 2.0](LICENSE)
