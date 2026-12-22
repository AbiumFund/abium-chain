# Abium: the mainnet node

This branch holds the source code of the node that runs Abium mainnet (chain id 7177) today. The current version with voting, tests and documentation is on [`master`](https://github.com/AbiumFund/abium-chain) and runs the testnet.

Mainnet has **one validator**, run by the Abium team. Blocks are signed by it and carry no votes of others, so a full node from `master` cannot follow mainnet yet. Moving mainnet to the version on `master` is planned.

`src/`, including its Russian comments, is exactly what is deployed. `networks/mainnet.json` is the genesis: 21,000,000 ABM allocated to one address of the team, no later issue.

Version 0.1.1 adds NFTs, described in the [protocol](https://github.com/AbiumFund/abium-chain/blob/master/docs/protocol.md#nfts). Version 0.1.2 adds editions with numbered copies. Older versions stop at the first transaction they cannot read.

```sh
cargo test --release
cargo build --release
```

Known differences from `master` that matter for security are listed in the [internal review](https://github.com/AbiumFund/abium-chain/blob/master/docs/security-review.md). Please report vulnerabilities [privately](SECURITY.md).

[Apache License 2.0](LICENSE)
