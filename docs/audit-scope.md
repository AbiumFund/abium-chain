# Scope for an independent audit

This page is for auditors who want to estimate the work. If you would like to make an offer, write to support on [abiumhub.ru](https://abiumhub.ru/me/support), category "Integration and partnership".

## System

A Byzantine fault tolerant blockchain that transfers one coin. Rust, one binary, no async runtime, no `unsafe`, no smart contracts. About 4,200 lines, 1,100 of them tests.

| Priority | Files | Questions |
|---|---|---|
| 1 | `consensus.rs`, `guard.rs` | Can two blocks become final at one height with fewer than n/3 dishonest validators, including crashes and restarts? Can the network stop for good? |
| 1 | `state.rs`, `types.rs`, `codec.rs`, `crypto.rs` | Can ABM be created, lost or moved without the owner's signature? Is every encoding unique? |
| 1 | `chain.rs`, `store.rs`, `fee.rs` | Can two honest nodes disagree about validity? What happens after a crash at any moment? |
| 2 | `net.rs`, `follow.rs` | What can a stranger and a dishonest validator do to memory, CPU and liveness? |
| 2 | `rpc.rs`, `mempool.rs` | Crashes, resource exhaustion, blocking transfers of others |
| 2 | `keystore.rs` | Protection of the validator key on disk |

Separate, optional part: AbiumWallet for macOS (Swift: key derivation, keychain, signing) and the web wallet.

## What we expect

- A public report, including open findings
- Findings with severity and a way to reproduce them, tests where possible
- A second look after the fixes

## Start here

[protocol.md](protocol.md), [security-review.md](security-review.md), then `cargo test --release` and `scripts/cluster-test.py`.
