# Abium: the mainnet node

This branch holds the source code of the node that runs Abium mainnet (chain id 7177) today. The current version with voting, tests and documentation is on [`master`](https://github.com/AbiumFund/abium-chain) and runs the testnet.

Mainnet has **one validator**, run by the Abium team. Its signature is all that backs a block: the team could stop the network, leave out transfers or rewrite recent blocks. It cannot move ABM of others.

Mainnet is going to move to the version on `master`, where validators are [added and removed by votes](https://github.com/AbiumFund/abium-chain/blob/master/docs/protocol.md#votes-on-the-validator-set) and anyone can verify every block with a full node. That version already reads the history of mainnet. The move has not happened yet.

`src/`, including its Russian comments, is exactly what is deployed. `networks/mainnet.json` is the genesis: 21,000,000 ABM allocated to one address of the team, no later issue.

Version 0.1.1 adds NFTs, described in the [protocol](https://github.com/AbiumFund/abium-chain/blob/master/docs/protocol.md#nfts). Version 0.1.2 adds editions with numbered copies. Version 0.1.3 lets a creator seal a collection for good and fixes a crash: an address with a character of several bytes in the wrong place could stop the node through the RPC. Older versions stop at the first transaction they cannot read.

```sh
cargo test --release
cargo build --release
```

Known differences from `master` that matter for security are listed in the [internal review](https://github.com/AbiumFund/abium-chain/blob/master/docs/security-review.md). Please report vulnerabilities [privately](SECURITY.md).

[Apache License 2.0](LICENSE)
