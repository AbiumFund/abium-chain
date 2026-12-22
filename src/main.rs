//! abium: node and tools of the Abium network, an independent blockchain with its own formats.
//!
//!   abium keygen   --out key.json --pass-file pass.txt
//!   abium genesis  --validator <key.json or public key> [--validator ...] --alloc abm1…=1000000 [--chain-id 7177] [--name Abium]
//!                  [--block-ms 1000] [--empty-ms 30000] [--min-fee 0.0001] --out genesis.json
//!   abium run      --data ./data --genesis genesis.json [--rpc 127.0.0.1:8645]
//!                  full node:                --follow https://node/rpc[,http://other:8645]
//!                  the only validator:       --key key.json --pass-file pass.txt
//!                  one of several validators: --key key.json --pass-file pass.txt --listen 0.0.0.0:7001 --peers host:7001,host:7001
//!                  a future validator:       the same with --follow https://node/rpc, it starts signing when the others have voted it in
//!   abium transfer --key key.json --pass-file pass.txt --to abm1… --amount 1.5 [--fee 0.0001] [--memo text] [--rpc http://127.0.0.1:8645]
//!   abium vote     --key key.json --pass-file pass.txt --add KEY | --remove KEY [--withdraw] [--rpc http://127.0.0.1:8645]
//!   abium lock     --key key.json --pass-file pass.txt --amount 1000 --end 2030-12-31 [--start DATE] [--cliff DATE] [--yes] [--rpc http://127.0.0.1:8645]
//!   abium mine     --to abm1… [--threads 4] [--rpc http://127.0.0.1:8645]     needs no key, only the address that is paid
//!   abium mining   [--rpc http://127.0.0.1:8645]
//!   abium validators [--rpc http://127.0.0.1:8645]
//!   abium status   [--rpc http://127.0.0.1:8645]
//!   abium bench    [--txs 20000]

pub mod chain;
pub mod client;
pub mod codec;
pub mod consensus;
pub mod crypto;
mod fee;
pub mod follow;
#[cfg(test)]
mod fuzz;
pub mod gov;
pub mod guard;
pub mod keystore;
mod lock;
pub mod mempool;
pub mod miner;
pub mod mining;
pub mod net;
pub mod nft;
pub mod rpc;
pub mod state;
pub mod store;
pub mod types;

use chain::{Alloc, Chain, Genesis};
use codec::to_hex;
use crypto::{Address, Keypair};
use serde_json::json;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use types::{fmt_abm, parse_abm, Transaction};

struct Args {
    flags: HashMap<String, Vec<String>>,
}
impl Args {
    fn parse(v: &[String]) -> Self {
        let mut flags: HashMap<String, Vec<String>> = HashMap::new();
        let mut i = 0;
        while i < v.len() {
            if let Some(k) = v[i].strip_prefix("--") {
                let val = v.get(i + 1).filter(|x| !x.starts_with("--")).cloned();
                if val.is_some() {
                    i += 1;
                }
                flags.entry(k.to_string()).or_default().push(val.unwrap_or_default());
            }
            i += 1;
        }
        Self { flags }
    }
    fn get(&self, k: &str) -> Option<&str> {
        self.flags.get(k).and_then(|v| v.last()).map(|s| s.as_str())
    }
    fn all(&self, k: &str) -> Vec<String> {
        self.flags.get(k).cloned().unwrap_or_default()
    }
    fn need(&self, k: &str) -> Result<&str, String> {
        self.get(k).ok_or_else(|| format!("--{k} is required"))
    }
}

fn load_key(a: &Args) -> Result<Keypair, String> {
    let f = keystore::load(Path::new(a.need("key")?))?;
    keystore::decrypt(&f, &keystore::read_pass(a.get("pass-file"))?)
}

fn cmd_keygen(a: &Args) -> Result<(), String> {
    let out = a.need("out")?;
    let pass = keystore::read_pass(a.get("pass-file"))?;
    let k = Keypair::generate();
    keystore::save(Path::new(out), &keystore::encrypt(&k, &pass)?)?;
    println!("Key saved:  {out}\nAddress:    {}\nPublic key: {}", k.address(), to_hex(&k.public().0));
    Ok(())
}

fn cmd_genesis(a: &Args) -> Result<(), String> {
    let out = a.need("out")?;
    if Path::new(out).exists() {
        return Err(format!("{out} already exists"));
    }
    let validators: Vec<String> = a
        .all("validator")
        .iter()
        .map(|p| match codec::from_hex(p) {
            Some(k) if k.len() == 32 => Ok(p.to_string()), // a public key: other validators never hand over their key file
            _ => keystore::load(Path::new(p)).map(|f| f.public_key),
        })
        .collect::<Result<_, _>>()?;
    let alloc = a
        .all("alloc")
        .iter()
        .map(|s| {
            let (addr, amt) = s.split_once('=').ok_or(format!("expected --alloc address=amount, got {s}"))?;
            Address::parse(addr).map_err(|e| format!("{addr}: {e}"))?;
            parse_abm(amt).ok_or(format!("invalid amount {amt}"))?;
            Ok(Alloc { address: addr.into(), balance: amt.into() })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let num = |k: &str, d: u64| -> Result<u64, String> {
        a.get(k).map(|s| s.parse::<u64>().map_err(|_| format!("--{k} must be a number"))).transpose().map(|v| v.unwrap_or(d))
    };
    let g = Genesis {
        chain_id: a.get("chain-id").map(|s| s.parse().map_err(|_| "--chain-id must be a number")).transpose()?.unwrap_or(7177),
        name: a.get("name").unwrap_or("Abium").into(),
        symbol: "ABM".into(),
        timestamp_ms: rpc::now_ms(),
        block_time_ms: num("block-ms", 1000)?,
        empty_block_ms: num("empty-ms", 30_000)?,
        max_block_txs: 10_000,
        min_fee: a.get("min-fee").unwrap_or("0.0001").into(),
        validators,
        alloc,
        mining_interval_ms: a.get("mining-interval-ms").map(|s| s.parse().map_err(|_| "--mining-interval-ms must be a number")).transpose()?,
        governance_delay_ms: a.get("governance-delay-ms").map(|s| s.parse().map_err(|_| "--governance-delay-ms must be a number")).transpose()?,
        block_version: types::BLOCK_VERSION,
    };
    g.check()?;
    g.initial_state()?;
    std::fs::write(out, serde_json::to_string_pretty(&g).unwrap()).map_err(|e| e.to_string())?;
    println!("Genesis saved: {out}");
    Ok(())
}

fn cmd_run(a: &Args) -> Result<(), String> {
    let genesis: Genesis =
        serde_json::from_str(&std::fs::read_to_string(a.need("genesis")?).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let data = Path::new(a.need("data")?);
    let list =
        |k: &str| -> Vec<String> { a.all(k).iter().flat_map(|s| s.split(',')).map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect() };
    let (peers, follow) = (list("peers"), list("follow"));
    let key = match a.get("key") {
        Some(_) => Some(load_key(a)?),
        None => None,
    };
    let t0 = Instant::now();
    let chain = Chain::open(data, genesis).map_err(|e| e.to_string())?;
    let is_validator = key.as_ref().is_some_and(|k| chain.validators().contains(&k.public()));
    if key.is_some() && !is_validator && follow.is_empty() {
        return Err(
            "this key is not a validator of the network yet: add --follow to keep up with it until the others vote the key in, or run without --key"
                .into(),
        );
    }
    eprintln!(
        "abium: network {} (chain id {}), height {}, verified from disk in {:.2} s",
        chain.genesis.name,
        chain.genesis.chain_id,
        chain.height(),
        t0.elapsed().as_secs_f64()
    );
    let alone = is_validator && chain.validators().len() == 1 && a.get("listen").is_none();
    let (block_ms, empty_ms) = (chain.genesis.block_time_ms, chain.genesis.empty_block_ms);
    let shared = Arc::new(RwLock::new(chain));

    let rpc_addr = a.get("rpc").unwrap_or("127.0.0.1:8645").to_string();
    let c = shared.clone();
    let rpc = move || rpc::serve(c, &rpc_addr).map_err(|e| format!("RPC {rpc_addr}: {e}"));
    if !follow.is_empty() {
        let c = shared.clone();
        std::thread::spawn(move || follow::run(c, follow));
    } else if key.is_none() {
        eprintln!("abium: no --key and no --follow: serving the blocks already on disk");
    }
    let Some(key) = key else { return rpc() };
    if is_validator {
        eprintln!("abium: validator {}", key.address());
    } else {
        eprintln!("abium: {} is not a validator yet, public key {}", key.address(), to_hex(&key.public().0));
    }
    if !alone {
        let guard = guard::SignGuard::open(&data.join("sign-state.json"))?;
        let listen = a.need("listen")?;
        std::thread::spawn(move || {
            if let Err(e) = rpc() {
                eprintln!("abium: {e}");
                std::process::exit(1);
            }
        });
        return net::run(shared, key, guard, listen, peers);
    }
    // a network with one validator needs no voting
    let c = shared.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_millis(50));
        let mut ch = rpc::write(&c);
        if ch.validators().len() > 1 {
            eprintln!("abium: the network has several validators now: start this one with --listen and --peers");
            std::process::exit(1);
        }
        let since = rpc::now_ms().saturating_sub(ch.head().timestamp_ms);
        if (!ch.mempool.is_empty() && since >= block_ms) || since >= empty_ms {
            match ch.produce(&key, rpc::now_ms()) {
                Ok(Some(b)) if !b.txs.is_empty() => eprintln!("abium: block #{}, {} transactions", b.header.height, b.txs.len()),
                Ok(_) => {}
                Err(e) => {
                    eprintln!("abium: cannot produce a block: {e}");
                    drop(ch);
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        }
    });
    rpc()
}

fn cmd_transfer(a: &Args) -> Result<(), String> {
    let url = a.get("rpc").unwrap_or("http://127.0.0.1:8645");
    let key = load_key(a)?;
    let to = Address::parse(a.need("to")?)?;
    let amount = parse_abm(a.need("amount")?).ok_or("invalid amount")?;
    let info = client::call(url, "abm_chainInfo", json!([]))?;
    let fee = parse_abm(a.get("fee").unwrap_or(info["min_fee"].as_str().unwrap_or("0.0001"))).ok_or("invalid fee")?;
    let acc = client::call(url, "abm_getAccount", json!([key.address().to_string()]))?;
    let tx = Transaction {
        chain_id: info["chain_id"].as_u64().ok_or("no chain_id in the reply")? as u32,
        nonce: acc["pendingNonce"].as_u64().unwrap_or(0),
        from: key.public(),
        to,
        amount,
        fee,
        memo: a.get("memo").unwrap_or("").as_bytes().to_vec(),
        timestamp_ms: rpc::now_ms(),
        nft: None,
        gov: None,
        lock: None,
        mine: None,
    }
    .sign(&key);
    let id = client::call(url, "abm_sendTx", json!([to_hex(&tx.encode())]))?;
    println!("Sent: {} ABM → {to}\nFee: {} ABM\nTransaction: {}", fmt_abm(amount), fmt_abm(fee), id.as_str().unwrap_or(""));
    Ok(())
}

fn cmd_vote(a: &Args) -> Result<(), String> {
    let url = a.get("rpc").unwrap_or("http://127.0.0.1:8645");
    let key = load_key(a)?;
    let (add, who) = match (a.get("add"), a.get("remove")) {
        (Some(k), None) => (true, k),
        (None, Some(k)) => (false, k),
        _ => return Err("expected --add KEY or --remove KEY".into()),
    };
    let who =
        crypto::PublicKey(codec::from_hex(who).and_then(|b| b.try_into().ok()).ok_or("a validator is named by its public key: 64 hex characters")?);
    let op = gov::GovOp { key: who, add, withdraw: a.get("withdraw").is_some() };
    let info = client::call(url, "abm_chainInfo", json!([]))?;
    let fee = parse_abm(info["min_fee"].as_str().unwrap_or("0.0001")).ok_or("invalid fee")?;
    let acc = client::call(url, "abm_getAccount", json!([key.address().to_string()]))?;
    let tx = Transaction {
        chain_id: info["chain_id"].as_u64().ok_or("no chain_id in the reply")? as u32,
        nonce: acc["pendingNonce"].as_u64().unwrap_or(0),
        from: key.public(),
        to: key.address(),
        amount: 0,
        fee,
        memo: vec![],
        timestamp_ms: rpc::now_ms(),
        nft: None,
        gov: Some(op),
        lock: None,
        mine: None,
    }
    .sign(&key);
    let id = client::call(url, "abm_sendTx", json!([to_hex(&tx.encode())]))?;
    println!("Vote sent: {} {}\nTransaction: {}", op.kind(), who.address(), id.as_str().unwrap_or(""));
    Ok(())
}

/// Locks coins of the own address. It cannot be undone, so without --yes it only shows what would happen.
fn cmd_lock(a: &Args) -> Result<(), String> {
    let url = a.get("rpc").unwrap_or("http://127.0.0.1:8645");
    let key = load_key(a)?;
    let amount = parse_abm(a.need("amount")?).ok_or("invalid amount")?;
    let time = |name: &str, s: &str| lock::parse_time(s).ok_or(format!("--{name}: expected a date like 2030-12-31"));
    let end = time("end", a.need("end")?)?;
    let start = a.get("start").map_or(Ok(rpc::now_ms()), |s| time("start", s))?;
    let cliff = a.get("cliff").map_or(Ok(start), |s| time("cliff", s))?;
    let l = lock::Lock { amount, start, cliff, end };
    if !(start <= cliff && cliff <= end) {
        return Err("the dates must be in order: start, cliff, end".into());
    }
    let info = client::call(url, "abm_chainInfo", json!([]))?;
    let fee = parse_abm(info["min_fee"].as_str().unwrap_or("0.0001")).ok_or("invalid fee")?;
    println!("Address: {}\nLocked:  {} ABM", key.address(), fmt_abm(amount));
    if cliff > start && cliff < end {
        println!("{}: the first {} ABM are released", lock::show_time(cliff), fmt_abm(amount - l.held(cliff)));
    }
    if cliff < end {
        println!("{}: from here on, the rest is released evenly with every block", lock::show_time(cliff));
    }
    println!("{}: everything is released", lock::show_time(end));
    if a.get("yes").is_none() {
        println!("\nNothing has been sent. Nobody can shorten or cancel a lock, not even you. If all of this is right, add --yes.");
        return Ok(());
    }
    let acc = client::call(url, "abm_getAccount", json!([key.address().to_string()]))?;
    let tx = Transaction {
        chain_id: info["chain_id"].as_u64().ok_or("no chain_id in the reply")? as u32,
        nonce: acc["pendingNonce"].as_u64().unwrap_or(0),
        from: key.public(),
        to: key.address(),
        amount: 0,
        fee,
        memo: vec![],
        timestamp_ms: rpc::now_ms(),
        nft: None,
        gov: None,
        lock: Some(l),
        mine: None,
    }
    .sign(&key);
    let id = client::call(url, "abm_sendTx", json!([to_hex(&tx.encode())]))?;
    println!("Transaction: {}", id.as_str().unwrap_or(""));
    Ok(())
}

fn cmd_show(a: &Args, method: &str) -> Result<(), String> {
    let s = client::call(a.get("rpc").unwrap_or("http://127.0.0.1:8645"), method, json!([]))?;
    println!("{}", serde_json::to_string_pretty(&s).unwrap());
    Ok(())
}

/// Benchmark: N signed transfers from different senders, queued and put into blocks written to disk.
fn cmd_bench(a: &Args) -> Result<(), String> {
    let n: usize = a.get("txs").and_then(|s| s.parse().ok()).unwrap_or(20_000);
    let senders = 200usize;
    let v = Keypair::generate();
    let keys: Vec<Keypair> = (0..senders).map(|_| Keypair::generate()).collect();
    let g = Genesis {
        chain_id: 7177,
        name: "bench".into(),
        symbol: "ABM".into(),
        timestamp_ms: 1,
        block_time_ms: 1000,
        empty_block_ms: 30_000,
        max_block_txs: 10_000,
        min_fee: "0.0001".into(),
        validators: vec![to_hex(&v.public().0)],
        alloc: keys.iter().map(|k| Alloc { address: k.address().to_string(), balance: "1000000".into() }).collect(),
        governance_delay_ms: None,
        mining_interval_ms: None,
        block_version: types::BLOCK_VERSION,
    };
    let dir = std::env::temp_dir().join(format!("abium-bench-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut c = Chain::open(&dir, g).map_err(|e| e.to_string())?;
    let to = Keypair::generate().address();
    let t = Instant::now();
    let txs: Vec<_> = (0..n)
        .map(|i| {
            let k = &keys[i % senders];
            Transaction {
                chain_id: 7177,
                nonce: (i / senders) as u64,
                from: k.public(),
                to,
                amount: 1,
                fee: fee::CEILING,
                memo: vec![],
                timestamp_ms: 0,
                nft: None,
                gov: None,
                lock: None,
                mine: None,
            }
            .sign(k)
        })
        .collect();
    let sign_s = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let mut done = 0;
    let mut ts = 1000;
    while done < n {
        // the mempool holds up to 64 transactions per sender, so add them in portions
        for tx in txs.iter().skip(done).take(senders * 60) {
            c.submit(tx.clone()).map_err(|e| e.to_string())?;
        }
        ts += 1000;
        while !c.mempool.is_empty() {
            let b = c.produce(&v, ts).map_err(|e| e.to_string())?.ok_or("not our turn")?;
            done += b.txs.len();
            ts += 1000;
        }
    }
    let exec_s = t.elapsed().as_secs_f64();
    println!(
        "Transactions: {n}, blocks: {}\nSigning (client): {:.0} tx/s\nSignature check, execution, blocks, disk: {:.0} tx/s",
        c.height(),
        n as f64 / sign_s,
        n as f64 / exec_s
    );
    std::fs::remove_dir_all(dir).ok();
    Ok(())
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let cmd = argv.get(1).map(String::as_str).unwrap_or("help");
    let a = Args::parse(&argv[2.min(argv.len())..]);
    let r = match cmd {
        "keygen" => cmd_keygen(&a),
        "genesis" => cmd_genesis(&a),
        "run" => cmd_run(&a),
        "transfer" => cmd_transfer(&a),
        "vote" => cmd_vote(&a),
        "lock" => cmd_lock(&a),
        "mine" => miner::run(a.get("rpc").unwrap_or("http://127.0.0.1:8645"), a.need("to").unwrap_or(""), a.get("threads")),
        "mining" => cmd_show(&a, "abm_mining"),
        "status" => cmd_show(&a, "abm_status"),
        "validators" => cmd_show(&a, "abm_validators"),
        "bench" => cmd_bench(&a),
        "address" => load_key(&a).map(|k| println!("{}", k.address())),
        "validate" => a.need("address").and_then(|s| Address::parse(s).map_err(String::from)).map(|x| println!("ok: {x}")),
        _ => {
            println!(
                "{}",
                include_str!("main.rs")
                    .lines()
                    .map_while(|l| l.strip_prefix("//!"))
                    .map(|l| l.strip_prefix("  ").unwrap_or(l))
                    .collect::<Vec<_>>()
                    .join("\n")
            );
            Ok(())
        }
    };
    if let Err(e) = r {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
