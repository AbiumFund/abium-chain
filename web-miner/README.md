# Mining on a web page

The proof of work of [`abium mine`](../docs/mining.md) as a small WebAssembly module. [abiumhub.ru/mine](https://abiumhub.ru/mine) uses it, and any other page may.

```sh
rustup target add wasm32-unknown-unknown
./build.sh   # prints the SHA-256 of target/wasm32-unknown-unknown/release/abium_web_miner.wasm
cargo test   # checks it against a proof that the testnet has accepted
```

The module knows no keys and cannot reach the network. A page passes in 108 bytes: the public key of the signer (32), the address that is paid (20), room for the counter (8), the seed of the round (32) and the limit, 2^128 divided by the difficulty (16, big endian).

| Export | |
|---|---|
| `create() → miner` | allocates 16 MB. One instance per worker |
| `input(miner) → pointer` | where the 108 bytes go |
| `search(miner, start: u64, attempts) → i32` | position of the first good counter, or -1. At most 64 attempts per call |
| `seen(miner) → pointer` | the first four bytes of each output as numbers, to draw them |

A page that uses it should start only when the visitor presses a button, and stop the same way.
