# Changes

## 0.7.0

- **Mining.** Anyone can earn ABM by proof of work, with nothing but an address: `abium mine --to abm1…`. Rewards come from a pool that nobody has a key for, and no coins are created. New commands: `abium mine` and `abium mining`. New RPC method: `abm_mining`. [How it works](docs/mining.md).
- Releases contain programs for macOS and Windows as well.

Mining begins when the pool has coins. Nodes of version 0.6 stop at the first reward. Please update.

## 0.6.1

- A node that follows the network sends a transfer again until it is in a block. Before, a transfer could get stuck in the queue of that node if the validator restarted at the same moment.

## 0.6.0

- **Vesting.** Owners can lock their own coins with a start, a cliff and an end. Nobody can shorten or cancel a lock: not the owner, not the validators. New command: `abium lock`. New RPC method: `abm_locks`; `abm_getAccount` returns the available and the locked amount.
- Full nodes refuse blocks that are dated more than 5 minutes ahead. Without this, validators acting together could end a lock or the delay of a vote early.

Nodes of version 0.5 stop at the first lock. Please update.

## 0.5.1

- `--follow` and `--rpc` accept `https://` addresses. Certificates are always checked.
- If a name has several addresses, the node tries all of them.

## 0.5.0

- **Validators vote on the validator set.** More than 2/3 of them add or remove a validator, the change takes effect after 7 days. There is no administrator key. New commands: `abium vote`, `abium validators`. New RPC method: `abm_validators`.
- A future validator can run its node with `--follow` and starts signing by itself once it is voted in.
- NFTs: a creator can seal the collection and give up all power over it for good.
- Reads the history of mainnet, whose first blocks carry no votes (`block_version` in `networks/mainnet.json`).
- Security: an address with a character of several bytes could crash the node through the RPC.
- RPC requests no longer wait for each other or hold up blocks, and statistics do not walk over the blocks of a day.
- Tests: randomized input for everything that reads from outside, a load test, a network that replaces a validator.

Nodes of version 0.4.0 stop at the first vote or seal. Please update.

## 0.4.0

- NFT editions with numbered copies.

## 0.3.0

- NFTs: issue, price, purchase and gift.

## 0.2.0

- First public version: BFT voting, full nodes that verify everything.
