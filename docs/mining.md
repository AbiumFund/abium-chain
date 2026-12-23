# Mining

Anyone can mine ABM with an ordinary computer. You need the address that is to be paid, and nothing else: no coins, no registration, no key.

| | Testnet | Mainnet |
|---|---|---|
| Status | on, with test ABM **without value** | not yet: it needs version 0.7.0 and coins in the pool |
| Endpoint | `https://abiumhub.ru/testnet/rpc` | `https://abiumhub.ru/rpc` |

## In a browser

Open [abiumhub.ru/mine](https://abiumhub.ru/mine) and press Start. It works on the testnet, needs no program and stops with the same button. The calculation runs in [a small module](../web-miner) built from this repository. Nothing starts by itself.

Without an address of your own the page makes a temporary one that exists only in that browser. Enter the address of your wallet, and what you have mined moves there.

## With the program

Take the program for your system from the [latest release](https://github.com/AbiumFund/abium-chain/releases/latest) or [build it yourself](../README.md#try-it). You find your address in the [wallet](https://abiumhub.ru/wallet); it is the same on both networks.

```sh
./abium mine --to abm1… --rpc https://abiumhub.ru/testnet/rpc
```

It uses all processor cores but one, and 16 MB of memory for each. `--threads 2` uses two. Every half a minute it shows how fast it is and how long one proof takes your computer on average. Stop it with Ctrl+C at any time, nothing gets lost.

**Never enter your 24 words or a key file into a mining program.** Ours does not ask for them.

`abium mining --rpc …` shows the state of the pool. With a [full node](full-node.md) of your own, use `--rpc http://127.0.0.1:8645`: then you depend on nobody's server.

## Where the coins come from

No coins are created: there are 21,000,000 ABM and there will never be more. Rewards come from a pool, the address

```
abm1e6k7lxdf52qqlvmaftml0wm6gxjr5t4mlv60pv
```

Instead of the hash of a key it contains the 20 letters `abium mining rewards`. Nobody has a key for it, so nobody can take coins out, the Abium team included. Coins leave it in one way only, as rewards. Anyone can add coins with an ordinary transfer, and nobody gets them back.

## How much

- About every **5 minutes** one miner gets the **600,000th part** of what is left in the pool. With 6,000,000 ABM in it that would be 10 ABM.
- So the reward falls slowly with every payment. Half of the pool is paid in about 4 years, half of the rest in the next 4. Bitcoin halves its reward every 4 years as well, in one step.
- The more computers take part, the harder it gets. If miners leave, it gets easier again.
- The fee of the transfer, usually 0.0001 ABM, is taken from the reward.

We promise no income. Mining uses electricity, one computer among many finds a proof rarely, and ABM is not traded on any exchange.

## What mining does here, and what it does not

It hands out coins to people who do the work, without anyone deciding who gets them. It does **not** decide which blocks are valid. Blocks are made and finalized by [validators](validator.md), by votes.

We chose this on purpose. In a small network where computing power decides about blocks, anyone could rent more of it than all miners have for a few hours, and rewrite history. This has happened to several small coins.

What it means for miners: a validator cannot steal your proof, because it is made for your address. It could leave it out of its own blocks. With several independent validators the next one includes it; as long as all validators are run by the Abium team, you have to trust us with that.

## Write your own miner

The rules are in [protocol.md](protocol.md#mining), the reference is [src/mining.rs](../src/mining.rs), [web-miner](../web-miner) is a small module for web pages, and `abm_mining` returns everything a miner needs.
