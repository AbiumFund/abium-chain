# Protocol

This document describes the formats of version 1. The code is the reference if the two disagree, and such a disagreement is a bug worth reporting.

## Encoding

Integers are big-endian with a fixed length. `bytes` is a varint length (LEB128, no extra zeros) followed by the data. Every value has exactly one valid encoding, and extra bytes at the end are an error.

`H(domain, data)` is BLAKE3 in derive-key mode with the context `abium/v1/<domain>`, 32 bytes.

## Addresses

An address is the first 20 bytes of `H("address", public key)`. As text: `abm1`, 32 characters of base32 with the alphabet `023456789acdefghjklmnpqrstuvwxyz`, then 6 checksum characters taken from the first 4 bytes of `H("address-check", address)`.

## Transfers

| Field | Bytes |
|---|---|
| version = 1 | 1 |
| chain id | 4 |
| nonce | 8 |
| sender's public key | 32 |
| recipient | 20 |
| amount, in units of 10⁻¹⁸ ABM | 16 |
| fee | 16 |
| memo, at most 256 | `bytes` |
| time, ms | 8 |

The signature is Ed25519 over `H("tx-sign", fields)`, verified strictly (no weak keys, no malleability). An encoded transfer is the fields followed by the 64-byte signature, and its id is `H("tx", encoded)`.

A transfer is valid if the chain id matches, the nonce equals the sender's nonce, the fee is at least the current minimum, the sender differs from the recipient and the balance covers amount and fee. The fee goes to the validator that built the block.

## Blocks

Header: version = 1 (1), chain id (4), height (8), previous block hash (32), time in ms (8), proposer's public key (32), transfer root (32), state root (32), number of transfers (4). The block hash is `H("block", header)`; the proposer signs `H("block-sign", header)`.

An encoded block is header, signature, varint count and `bytes` of each transfer, varint count of votes and, for each vote, voter (32), round (4) and signature (64). Votes are not part of the block hash.

Block 0 is unsigned and commits to the whole genesis file, so two networks never share a history.

**Merkle roots.** Leaves are `H("merkle-leaf", x)`, inner nodes `H("merkle-node", left ‖ right)`, an odd node moves up unchanged, an empty list is `H("merkle-empty", "")`. The state root covers all non-empty accounts sorted by address, each as `H("account", address ‖ balance ‖ nonce)`.

**Limits.** At most 10,000 transfers per block. Time must increase, and a validator does not vote for a block more than 10 seconds ahead of its clock.

## Fee

The minimum fee of a block follows from the block before it and is never stored. The target is 50 transfers per second. Above it the fee grows in proportion to the excess, at most by 1/8 per block; below it the fee falls by the same rule, never under the floor from genesis (0.0001 ABM) and never above 1 ABM.

## Consensus

The validators are listed in genesis. A quorum is more than 2/3 of them. Each height runs in rounds:

1. **Propose.** The proposer of the round, chosen in turn, sends a block. If an earlier round had a quorum of prevotes for a block, it proposes that block again and names the round.
2. **Prevote.** A validator prevotes for a valid block unless it is locked on another one, and for nothing if the proposal is missing, late or invalid.
3. **Precommit.** On a quorum of prevotes for a block in this round it locks on the block and precommits it.
4. A quorum of precommits **from one round** makes the block final. These precommits are the certificate stored with the block.

A lock is given up only for a block with a quorum of prevotes in a later round. A step takes 1 s plus 0.5 s per round, up to 30 s. A validator moves to a later round at once when more validators vote there than can be dishonest.

A vote is signed over `H("vote", kind ‖ height ‖ round ‖ flag ‖ block hash)`.

**Restarts.** Before signing, a validator writes height, round, step and lock to disk (`sign-state.json`, `sign-lock.bin`) and never signs at or below that position again.

**Losses.** While a height is undecided, a validator repeats its current messages every 3 seconds. The state is a pure function of messages and timeouts (`src/consensus.rs`), which makes it possible to simulate whole networks in tests.

## Between validators

TCP frames with a 4-byte length. Both sides send `ABIUM/1\n`, the genesis hash, their public key and a random value, then sign the values of both sides together with their role. Only validators from genesis are accepted. The traffic is authenticated at the start but not encrypted; every vote, block and transfer carries its own signature.

## RPC

JSON-RPC 2.0 over HTTP POST. The methods for wallets and applications are described in the [developer guide](https://abiumhub.ru/developers). Full nodes also use `abm_getRawBlocks [from, count]`, which returns encoded blocks in hex.
