//! Random and damaged input for everything that reads bytes from strangers: transactions, blocks, messages between
//! validators, addresses, amounts and RPC requests. Two things must hold: nothing panics, and whatever is accepted
//! encodes to exactly the bytes that came in, so that there is only one form of every value.
//!
//!     ABIUM_FUZZ_SECONDS=60 cargo test --release fuzz        ABIUM_FUZZ_SEED=… repeats a run

use crate::chain::{Alloc, Chain, Genesis};
use crate::codec::{to_hex, DecodeError};
use crate::consensus::{sign_vote, Kind, Msg, Proposal};
use crate::crypto::{Address, Keypair, PublicKey};
use crate::gov::GovOp;
use crate::lock::Lock;
use crate::mining::Proof;
use crate::net::Wire;
use crate::nft::NftOp;
use crate::rpc;
use crate::types::{fmt_abm, parse_abm, Block, CommitSig, SignedTx, Transaction, BLOCK_VERSION, BLOCK_VERSION_SOLO, UNIT};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// Small generator (splitmix64), so that a run can be repeated from its seed.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn pick<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len())]
    }
}

fn time() -> Duration {
    Duration::from_secs(std::env::var("ABIUM_FUZZ_SECONDS").ok().and_then(|s| s.parse().ok()).unwrap_or(2))
}
fn rng(name: &str) -> Rng {
    let seed = std::env::var("ABIUM_FUZZ_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or_else(rpc::now_ms);
    eprintln!("{name}: ABIUM_FUZZ_SEED={seed}");
    Rng(seed)
}

/// Damages valid bytes in one to four places.
fn damage(r: &mut Rng, seeds: &[Vec<u8>]) -> Vec<u8> {
    let mut b = r.pick(seeds).clone();
    for _ in 0..=r.below(4) {
        let at = r.below(b.len());
        match r.below(9) {
            0 if !b.is_empty() => b[at] ^= 1 << r.below(8),
            1 if !b.is_empty() => b[at] = *r.pick(&[0, 1, 2, 3, 0x7f, 0x80, 0xff]),
            2 if !b.is_empty() => b[at] = r.next() as u8,
            3 => b.truncate(at),
            4 => b.insert(at, r.next() as u8),
            5 if !b.is_empty() => {
                b.remove(at);
            }
            // a piece of another message in the middle of this one
            6 => {
                let other = r.pick(seeds).clone();
                let from = r.below(other.len());
                b.splice(at..at, other[from..].iter().copied().take(64));
            }
            // a long length field
            7 => {
                b.splice(at..at, [0xff, 0xff, 0xff, 0xff, 0x0f]);
            }
            _ => b.extend((0..r.below(40)).map(|_| r.next() as u8)),
        }
    }
    b
}

fn transactions(k: &Keypair) -> Vec<SignedTx> {
    let base = Transaction {
        chain_id: 7177,
        nonce: 3,
        from: k.public(),
        to: Address([7; 20]),
        amount: 5 * UNIT,
        fee: UNIT / 1000,
        memo: b"hello".to_vec(),
        timestamp_ms: 9,
        nft: None,
        gov: None,
        lock: None,
        mine: None,
    };
    let (id, name) = ([5; 32], String::from("Genesis"));
    let ops = [
        NftOp::Mint { content: id, name: name.clone(), price: 1 },
        NftOp::List { id, price: 2 },
        NftOp::Buy { id },
        NftOp::Give { id },
        NftOp::Edition { content: id, name, price: 3, supply: 1000 },
        NftOp::ListCopy { id, serial: 1, price: 4 },
        NftOp::BuyCopy { id, serial: 0 },
        NftOp::GiveCopy { id, serial: 2 },
        NftOp::Seal,
    ];
    let gov = [(true, false), (false, false), (true, true), (false, true)].map(|(add, withdraw)| GovOp { key: PublicKey([3; 32]), add, withdraw });
    let mut out = vec![base.clone().sign(k)];
    out.extend(ops.into_iter().map(|op| Transaction { nft: Some(op), memo: vec![], ..base.clone() }.sign(k)));
    let lock = Lock { amount: 5 * UNIT, start: 1, cliff: 2, end: 9_000_000 };
    out.push(Transaction { lock: Some(lock), memo: vec![], ..base.clone() }.sign(k));
    let mine = Proof { seed: id, counter: 11 };
    out.push(Transaction { mine: Some(mine), memo: vec![], amount: 0, ..base.clone() }.sign(k));
    out.extend(gov.into_iter().map(|op| Transaction { gov: Some(op), memo: vec![], ..base.clone() }.sign(k)));
    out
}

fn chain(name: &str, k: &Keypair) -> Chain {
    let dir = std::env::temp_dir().join(format!("abium-fuzz-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let g = Genesis {
        chain_id: 7177,
        name: "fuzz".into(),
        symbol: "ABM".into(),
        timestamp_ms: 1,
        block_time_ms: 1000,
        empty_block_ms: 1000,
        max_block_txs: 100,
        min_fee: "0.0001".into(),
        validators: vec![to_hex(&k.public().0)],
        alloc: vec![Alloc { address: k.address().to_string(), balance: "1000".into() }],
        governance_delay_ms: None,
        mining_interval_ms: None,
        block_version: BLOCK_VERSION,
    };
    Chain::open(&dir, g).unwrap()
}

fn blocks(k: &Keypair) -> Vec<Block> {
    let c = chain(&format!("blocks-{}", k.address()), k);
    let mut b = c.build_block(k, 5000);
    b.txs = transactions(k);
    b.header.tx_count = b.txs.len() as u32;
    b.commit = vec![CommitSig { voter: k.public(), round: 1, sig: [4; 64] }; 3];
    let mut old = b.clone();
    old.header.version = BLOCK_VERSION_SOLO;
    old.commit.clear();
    vec![b, old, c.build_block(k, 5000)]
}

/// Runs until the time is up. `read` returns the encoding of what it has accepted.
fn hammer(name: &str, seeds: Vec<Vec<u8>>, read: impl Fn(&[u8]) -> Result<Vec<u8>, DecodeError>) {
    for s in &seeds {
        assert!(read(s).ok().as_ref() == Some(s), "{name}: a valid message was refused or changed");
    }
    let (mut r, start, limit) = (rng(name), Instant::now(), time());
    let (mut tried, mut accepted) = (0u64, 0u64);
    while start.elapsed() < limit {
        for _ in 0..500 {
            let b = damage(&mut r, &seeds);
            tried += 1;
            if let Ok(again) = read(&b) {
                accepted += 1;
                assert!(again == b, "{name}: two forms of one value: {}", to_hex(&b));
            }
        }
    }
    eprintln!("{name}: {tried} inputs, {accepted} of them readable");
}

#[test]
fn fuzz_transactions() {
    let k = Keypair::generate();
    hammer("transactions", transactions(&k).iter().map(|t| t.encode()).collect(), |b| SignedTx::decode(b).map(|t| t.encode()));
}

#[test]
fn fuzz_blocks() {
    let k = Keypair::generate();
    hammer("blocks", blocks(&k).iter().map(|b| b.encode()).collect(), |b| Block::decode(b).map(|x| x.encode()));
}

#[test]
fn fuzz_messages_between_validators() {
    let k = Keypair::generate();
    let b = blocks(&k);
    let mut all = vec![Wire::GetBlocks { from: 5 }, Wire::Blocks(b.clone()), Wire::Blocks(vec![])];
    all.extend(transactions(&k).into_iter().map(Wire::Tx));
    for (kind, block) in [(Kind::Prevote, None), (Kind::Precommit, Some(b[0].hash()))] {
        all.push(Wire::Consensus(Msg::Vote(sign_vote(&k, kind, 3, 1, block))));
    }
    for pol in [None, Some(0)] {
        all.push(Wire::Consensus(Msg::Proposal(Proposal::new(&k, b[0].header.height, 1, pol, b[0].clone()))));
    }
    hammer("messages", all.iter().map(|w| w.encode()).collect(), |b| Wire::decode(b).map(|w| w.encode()));
}

/// Found by the test below: 38 bytes with a character across the place where the checksum begins stopped the node.
#[test]
fn an_address_cut_inside_a_character_is_only_an_error() {
    for n in 0..=40 {
        for tail in ["я", "€", "😀", "\u{fffd}"] {
            for pad in 0..8 {
                assert!(Address::parse(&format!("abm1{}{tail}{}", "a".repeat(n), "a".repeat(pad))).is_err());
            }
        }
    }
}

#[test]
fn fuzz_text() {
    let k = Keypair::generate();
    let seeds: Vec<Vec<u8>> = [k.address().to_string(), "0.0001".into(), "21000000".into(), "340282366920938463463.374607431768211455".into()]
        .map(String::into_bytes)
        .to_vec();
    let (mut r, start, limit) = (rng("text"), Instant::now(), time());
    while start.elapsed() < limit {
        for _ in 0..500 {
            let b = damage(&mut r, &seeds);
            let s = String::from_utf8_lossy(&b);
            if let Ok(a) = Address::parse(&s) {
                assert_eq!(a.to_string(), s.trim());
            }
            if let Some(v) = parse_abm(&s) {
                assert_eq!(parse_abm(&fmt_abm(v)), Some(v), "{s}");
            }
        }
    }
}

#[test]
fn fuzz_rpc() {
    let k = Keypair::generate();
    let mut c = chain("rpc", &k);
    c.submit(
        Transaction {
            chain_id: 7177,
            nonce: 0,
            from: k.public(),
            to: Address([7; 20]),
            amount: UNIT,
            fee: UNIT / 1000,
            memo: vec![],
            timestamp_ms: 9,
            nft: None,
            gov: None,
            lock: None,
            mine: None,
        }
        .sign(&k),
    )
    .unwrap();
    for i in 1..5 {
        c.produce(&k, i * 86_400_000).unwrap();
    }
    let shared: rpc::Shared = Arc::new(RwLock::new(c));
    let methods: Vec<&str> = include_str!("rpc.rs").split('"').filter(|s| s.starts_with("abm_") && s.len() < 30).collect();
    let (hash, tx) = ("5".repeat(64), to_hex(&transactions(&k)[0].encode()));
    let me = k.address().to_string();
    let values = [
        "null",
        "true",
        "0",
        "1",
        "3",
        "4",
        "-1",
        "1.5",
        "1e400",
        "18446744073709551615",
        "99999999999999999999",
        "\"\"",
        "\"abm1\"",
        "\"abm1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaяaaaaa\"",
        "[]",
        "{}",
        "[[]]",
        "\"\\u0000\"",
        &format!("\"{hash}\""),
        &format!("\"{me}\""),
        &format!("\"{tx}\""),
    ]
    .map(String::from);
    let (mut r, start, limit) = (rng("rpc"), Instant::now(), time());
    while start.elapsed() < limit {
        for _ in 0..50 {
            let params: Vec<&str> = (0..r.below(5)).map(|_| r.pick(&values).as_str()).collect();
            let one = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{}\",\"params\":[{}]}}", r.pick(&methods), params.join(","));
            let body = match r.below(4) {
                0 => damage(&mut r, &[one.into_bytes()]),
                1 => format!("[{one},{one}]").into_bytes(),
                _ => one.into_bytes(),
            };
            rpc::handle_body(&shared, &body);
        }
    }
}
