# Package for an independent audit

This page is for auditors who want to estimate the work, and the starting point for the audit itself. If you would like to make an offer, write to support on [abiumhub.ru](https://abiumhub.ru/me/support), category "Integration and partnership".

There has been **no independent audit** so far. The [internal review](security-review.md) was done by us and does not replace one.

## System

A Byzantine fault tolerant blockchain that transfers one coin, records who owns which NFT and lets validators vote on the validator set. Rust, one binary, no async runtime, no `unsafe`, no smart contracts. About 7,200 formatted lines, a third of them tests.

## Scope

| Priority | Files | Questions |
|---|---|---|
| 1 | `consensus.rs`, `guard.rs` | Can two blocks become final at one height with fewer than n/3 dishonest validators, including crashes and restarts? Can the network stop for good? |
| 1 | `gov.rs` | Can the validator set change without more than 2/3 of the votes or before the delay? Can two honest nodes disagree about the set? Can a change stop the network? |
| 1 | `lock.rs` | Can locked coins be spent before their time, by the owner, by validators, through fees or through the queue? Can a lock harm anyone but its owner? |
| 1 | `state.rs`, `types.rs`, `codec.rs`, `crypto.rs` | Can ABM be created, lost or moved without the owner's signature? Is every encoding unique? |
| 1 | `chain.rs`, `store.rs`, `fee.rs` | Can two honest nodes disagree about validity? What happens after a crash at any moment? Is the step from blocks of version 1 to version 2 safe? |
| 2 | `nft.rs` | Can an item be taken, copied or bought at another price? Is a sealed creator really without power? |
| 2 | `net.rs`, `follow.rs`, `client.rs` | What can a stranger and a dishonest validator do to memory, CPU and liveness? |
| 2 | `rpc.rs`, `mempool.rs` | Crashes, resource exhaustion, blocking transfers of others |
| 2 | `keystore.rs` | Protection of the validator key on disk |

Out of scope: `crypto::pq` (an experiment that nothing uses), the website, the operating system and the hosting. Separate, optional part: AbiumWallet for macOS (Swift: key derivation, keychain, signing) and the web wallet.

## Threat model

| Who | Can | Must not be able to |
|---|---|---|
| Anyone on the internet | send any bytes to a public RPC and to the port of a validator, submit valid transactions and pay fees | crash or stall a node, read keys, move ABM of others, block transfers of others cheaply |
| An RPC endpoint that a full node follows | lie, lag, stay silent | make the full node accept a false block |
| The network | lose, delay, reorder and repeat messages, read all traffic | cause two final blocks at one height |
| Fewer than n/3 validators | sign contradicting votes, propose nonsense, stay silent, censor in their own turn | create a fork, stop the network for good, change the validator set, move ABM of others |
| A miner | send any proof, work with any computing power, stop at any time | get more than one reward for a proof, take somebody else's, take coins from the pool without the work, slow down a node with junk |
| More than 2/3 of the validators acting together | censor, stop the network, change the validator set, sign a second history, date blocks ahead | move ABM without the owner's key, create ABM or open a lock early in the eyes of full nodes |
| Someone with a copy of a key file | try passwords | learn the key without the password |

We assume that Ed25519, BLAKE3, Argon2id and ChaCha20-Poly1305 are sound, that clocks of honest validators differ by less than 10 seconds, and that a validator key runs in one place only.

**The honest state of things.** Mainnet has one validator and the testnet four, all run by the Abium team. So the last but one row of the table describes what the team can do today.

## Build and run

Rust 1.92.0, fixed in `rust-toolchain.toml`, nothing else. `Cargo.lock` pins every dependency; [build.md](build.md) explains how to get the same binary as we do.

```sh
cargo build --release --locked
cargo test --release --locked                  # unit tests and 200 simulated networks
cargo test --release --locked -- --ignored     # the simulation does detect a fork
ABIUM_FUZZ_SECONDS=600 cargo test --release --locked fuzz
python3 scripts/cluster-test.py                # six real nodes: crashes, votes, a new validator
python3 scripts/rpc-load-test.py
```

`abium genesis --governance-delay-ms 4000` creates a private network where votes take effect after seconds. The public testnet has chain id 7178.

## Known limitations

They are listed in the [internal review](security-review.md#known-limitations). Please do not spend time on finding them again, but do tell us if one of them is worse than we think.

## What we expect

- A public report, including open findings
- Findings with severity and a way to reproduce them, tests where possible
- A second look after the fixes

Read [protocol.md](protocol.md) first, then `src/consensus.rs` and `src/gov.rs`.
