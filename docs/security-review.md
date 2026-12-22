# Internal security review, December 2026

Before opening the code we reviewed the node ourselves. **This is not an independent audit.** We publish the results so that you know what was wrong, what was fixed and what remains.

## Found and fixed

| Severity | Problem | Fix |
|---|---|---|
| High | An address with a character of several bytes in the wrong place crashed the node. One request to the public RPC was enough | Found by our randomized tests on 22 December 2026 and fixed on mainnet (0.1.3) and testnet (0.5.0) the same day. The logs show no crash before that |
| High | A request to `abm_txChart` with 0 days crashed the node. The method was reachable through the public RPC of mainnet | Mainnet was fixed on 22 December 2026. Its logs show no crash before that |
| Critical | A commit certificate could combine votes from different rounds, which can make two blocks final at one height | All votes of a certificate must come from one round |
| Critical | A restarted validator forgot what it had signed and could vote twice | A record is written to disk before every signature |
| High | After a restart of all validators nobody could propose the locked block again, and the network stopped | The locked block is stored with its votes |
| High | A dishonest validator that votes for several blocks could stop the network for good | Such votes count separately, each for its own block |
| High | One lost message could stop a height | Current messages are repeated, and every step has a time limit |
| High | A proposer could move the time of the chain far into the future | No votes for blocks more than 10 seconds ahead |
| High | Anyone could connect to the port of a validator and send frames up to 64 MB | Handshake with proof of a validator key, smaller limits |
| Medium | Unverified messages for future heights filled the memory | They are verified first and strictly limited |
| Medium | Slow or endless HTTP requests occupied the RPC | One deadline for the whole request, limits for line and headers |
| Medium | Transfers without funds could occupy the queue, and a full queue refused higher fees | The sender must cover everything queued; the cheapest transfer gives way |
| Medium | Two nodes could open one data directory | The block file is locked |

Problems in consensus and between validators never affected mainnet, which has a single validator and no such network.

## How it was tested

- 1,200 simulated networks of four validators with 20 % message loss, frequent restarts and, in two thirds of them, one dishonest validator: no fork and no halt. With the record of signatures switched off the same simulation does find forks.
- A real network of five processes that are killed and restarted: `scripts/cluster-test.py`.
- Randomized tests of everything that reads outside input, about 200 million damaged transactions, blocks, messages and requests: `cargo test --release fuzz`. They run in CI for a minute on every change.
- Load: 12 clients with the most expensive requests at once, about 10,000 answers per second, do not delay blocks (`scripts/rpc-load-test.py`).
- About 115,000 random RPC requests and 113,000 broken connections to the port of the validators during block production: no crash, no slowdown.

## Known limitations

- The signature library, `curve25519-dalek` 4.1.3, has a published problem ([RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620)): on CPUs with AVX-512 it can reject a valid signature. Only builds with a nightly compiler contain that code. The repository fixes a stable compiler, and our nodes are built with a stable one on CPUs without AVX-512. We will move to the next major version after testing it. **Do not build a validator with nightly.**
- Validators are added and removed by votes of more than 2/3 of them. As long as one party holds that many votes, it decides alone: today that is the Abium team, on mainnet and on the testnet.
- Locks and the delay of votes follow the time in the blocks. Validators with more than 2/3 of the votes could move it ahead. Full nodes refuse such blocks until their time has come, so this would be visible to everyone who runs one.
- Mining was added in 0.7.0, after this review. It has unit, randomized and network tests, and it runs on the testnet first. A validator can leave a proof of work out of its own blocks, and with some luck choose the time in a block so that the next seed suits it.
- There is no penalty for a dishonest validator yet. Its contradicting votes are ignored, not punished.
- Accounts and indexes are kept in memory, and the state root is computed from all accounts for every block. This suits a small network and will need work as it grows.
- Traffic between validators is not encrypted. An observer learns who talks to whom.
- RPC requests read the chain side by side, and a new block goes before waiting requests. Listing NFTs by owner still visits every copy. A public RPC belongs on a full node and not on a validator. On mainnet a full node without a key answers the requests since 23 December 2026.
- A panic stops the process on purpose: a state that may be half changed is not used any further. The service manager restarts the node, which verifies every block again.
- Addresses have 160 bits. Finding two keys with one address takes about 2⁸⁰ operations; taking over an existing address takes 2¹⁶⁰.
- Votes for "no block" are not bound to a network, so a validator key must not be used on two networks.
- `crypto::pq` (ML-DSA-65) is an experiment. Transfers are not protected against quantum computers.
