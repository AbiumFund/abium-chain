# Protocol

This document describes the formats of version 1 and the NFT transactions, version 2. The code is the reference if the two disagree, and such a disagreement is a bug worth reporting.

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

## NFTs

An NFT transaction has version = 2 and the fields of a transfer with an empty memo. The action follows the time and is covered by the signature:

| Action | Bytes after the time | Recipient and amount |
|---|---|---|
| issue | 1, content (32), name (`bytes`, at most 64, UTF-8), price (16) | own address, 0 |
| set the price | 2, id (32), price (16) | own address, 0 |
| buy | 3, id (32) | the owner, exactly the price |
| give | 4, id (32) | the new owner, 0 |
| issue an edition | 5, content (32), name (`bytes`, at most 64, UTF-8), price (16), copies (4) | own address, 0 |
| set the price of a copy | 6, id (32), number (4), price (16) | own address, 0 |
| buy a copy | 7, id (32), number (4) | the owner, exactly the price |
| give a copy | 8, id (32), number (4) | the new owner, 0 |

The id of an item is `H("nft-id", creator ‖ content)`, where the content is the plain BLAKE3 hash of the picture file. One creator can therefore issue one picture only once, but anyone can issue the same picture under their own address: check the creator. The picture itself is not on the chain.

A price of 0 means not for sale. A purchase or a gift sets the price to 0. The buyer signs the owner and the price, so if either has changed meanwhile, the purchase is invalid and nothing is taken, not even the fee. Fees are the same as for transfers. The chain knows no royalties.

**Editions.** An edition is one picture with 1 to 1,000,000 numbered copies. Copies are created when they are bought or given away: the first one gets number 1, the next one number 2. The number is assigned by the block, never changes and stays with the copy when it is sold on. The size of an edition cannot be changed after it is issued.

In actions 6, 7 and 8, number 0 means the next new copy. New copies belong to the creator, who alone sets their price and can give them away, also to their own address. Any other number means that copy, and only its owner can sell it or give it away. Creators can turn a single item into an edition while they still own it; its id stays the same.

Actions 5 to 8 need a node of version 0.4.0 (mainnet: 0.1.2), actions 1 to 4 a node of version 0.3.0 (mainnet: 0.1.1). An older node cannot read a newer action and stops at the first block that contains one.

## Blocks

Header: version = 1 (1), chain id (4), height (8), previous block hash (32), time in ms (8), proposer's public key (32), transfer root (32), state root (32), number of transfers (4). The block hash is `H("block", header)`; the proposer signs `H("block-sign", header)`.

An encoded block is header, signature, varint count and `bytes` of each transfer, varint count of votes and, for each vote, voter (32), round (4) and signature (64). Votes are not part of the block hash.

Block 0 is unsigned and commits to the whole genesis file, so two networks never share a history.

**Merkle roots.** Leaves are `H("merkle-leaf", x)`, inner nodes `H("merkle-node", left ‖ right)`, an odd node moves up unchanged, an empty list is `H("merkle-empty", "")`. The state root covers all non-empty accounts sorted by address, each as `H("account", address ‖ balance ‖ nonce)`. Once the first NFT exists, the state root is `H("state", accounts root ‖ NFT root)`, where the NFT root covers all items sorted by id, each as `H("nft", id ‖ creator ‖ owner ‖ content ‖ name ‖ price)`. Once the first edition exists, the NFT root is `H("nfts", items root ‖ editions root)`. The editions root covers all editions sorted by id, each as `H("nft-edition", id ‖ creator ‖ content ‖ name ‖ price ‖ size ‖ copies sold ‖ copies root)`, and the copies root covers the copies in groups of 256, each group as `H("nft-copies", owner ‖ price ‖ …)` in the order of their numbers.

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

JSON-RPC 2.0 over HTTP POST. The methods for wallets and applications are described in the [developer guide](https://abiumhub.ru/developers). NFTs are read with `abm_getNft [id, number]`, `abm_nftsByOwner [address, limit, offset]`, `abm_nftsByCreator [address, limit, offset]`, `abm_nftOffers [id, limit, offset]` and `abm_nftHistory [id, limit, number]`. Without a number, `abm_getNft` returns the whole edition and `abm_nftHistory` the history of all its copies. Full nodes also use `abm_getRawBlocks [from, count]`, which returns encoded blocks in hex.
