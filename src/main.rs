pub mod chain;
pub mod codec;
pub mod crypto;
mod fee;
pub mod keystore;
pub mod mempool;
pub mod nft;
pub mod rpc;
pub mod state;
pub mod store;
pub mod types;

use chain::{Alloc, Chain, Genesis};
use codec::to_hex;
use crypto::{Address, Keypair};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use types::{fmt_abm, parse_abm, Transaction};

const USAGE: &str = r#" abium — нода и инструменты сети Abium (собственный блокчейн, без кода Ethereum).

 abium keygen   --out key.json --pass-file pass.txt
 abium genesis  --validator key.json --alloc abm1…=1000000 [--chain-id 7177] --out genesis.json
 abium run      --data ./data --genesis genesis.json --key key.json --pass-file pass.txt [--rpc 127.0.0.1:8645]
 abium transfer --key key.json --pass-file pass.txt --to abm1… --amount 1.5 [--fee 0.0001] [--memo текст] [--rpc http://127.0.0.1:8645]
 abium status   [--rpc http://127.0.0.1:8645]
 abium bench    [--txs 20000]"#;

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
                flags
                    .entry(k.to_string())
                    .or_default()
                    .push(val.unwrap_or_default());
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
        self.get(k).ok_or_else(|| format!("нужен параметр --{k}"))
    }
}

fn load_key(a: &Args) -> Result<Keypair, String> {
    let f = keystore::load(Path::new(a.need("key")?))?;
    keystore::decrypt(&f, &keystore::read_pass(a.get("pass-file"))?)
}

fn rpc_call(url: &str, method: &str, params: Value) -> Result<Value, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or("поддерживается только http:// (своя нода)")?;
    let (host, path) = rest
        .split_once('/')
        .map(|(h, p)| (h, format!("/{p}")))
        .unwrap_or((rest, "/".into()));
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
    let mut s = std::net::TcpStream::connect(host).map_err(|e| format!("{host}: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(15))).ok();
    write!(s, "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).map_err(|e| e.to_string())?;
    let mut resp = String::new();
    s.read_to_string(&mut resp).map_err(|e| e.to_string())?;
    let json = resp
        .split_once("\r\n\r\n")
        .map(|x| x.1)
        .ok_or("пустой ответ")?;
    let v: Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    if let Some(e) = v.get("error") {
        return Err(e["message"].as_str().unwrap_or("ошибка").to_string());
    }
    Ok(v["result"].clone())
}

fn cmd_keygen(a: &Args) -> Result<(), String> {
    let out = a.need("out")?;
    let pass = keystore::read_pass(a.get("pass-file"))?;
    let k = Keypair::generate();
    keystore::save(Path::new(out), &keystore::encrypt(&k, &pass)?)?;
    println!(
        "Ключ сохранён: {out}\nАдрес:          {}\nОткрытый ключ:  {}",
        k.address(),
        to_hex(&k.public().0)
    );
    Ok(())
}

fn cmd_genesis(a: &Args) -> Result<(), String> {
    let out = a.need("out")?;
    if Path::new(out).exists() {
        return Err(format!("{out} уже существует"));
    }
    let validators: Vec<String> = a
        .all("validator")
        .iter()
        .map(|p| keystore::load(Path::new(p)).map(|f| f.public_key))
        .collect::<Result<_, _>>()?;
    let alloc = a
        .all("alloc")
        .iter()
        .map(|s| {
            let (addr, amt) = s
                .split_once('=')
                .ok_or(format!("--alloc адрес=сумма, получено {s}"))?;
            Address::parse(addr).map_err(|e| format!("{addr}: {e}"))?;
            parse_abm(amt).ok_or(format!("неверная сумма {amt}"))?;
            Ok(Alloc {
                address: addr.into(),
                balance: amt.into(),
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let g = Genesis {
        chain_id: a
            .get("chain-id")
            .map(|s| s.parse().map_err(|_| "chain-id — число"))
            .transpose()?
            .unwrap_or(7177),
        name: a.get("name").unwrap_or("Abium").into(),
        symbol: "ABM".into(),
        timestamp_ms: rpc::now_ms(),
        block_time_ms: 1000,
        empty_block_ms: 30_000,
        max_block_txs: 10_000,
        min_fee: a.get("min-fee").unwrap_or("0.0001").into(),
        validators,
        alloc,
    };
    g.validator_keys()?;
    g.initial_state()?;
    std::fs::write(out, serde_json::to_string_pretty(&g).unwrap()).map_err(|e| e.to_string())?;
    println!("Генезис сохранён: {out}");
    Ok(())
}

fn cmd_run(a: &Args) -> Result<(), String> {
    let genesis: Genesis = serde_json::from_str(
        &std::fs::read_to_string(a.need("genesis")?).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let data = a.need("data")?;
    let key = match a.get("key") {
        Some(_) => Some(load_key(a)?),
        None => None,
    };
    let t0 = Instant::now();
    let chain = Chain::open(Path::new(data), genesis).map_err(|e| e.to_string())?;
    let is_validator = key
        .as_ref()
        .is_some_and(|k| chain.validators().contains(&k.public()));
    eprintln!(
        "abium: сеть {} (chain id {}), высота {}, проверено с диска за {:.2} с{}",
        chain.genesis.name,
        chain.genesis.chain_id,
        chain.height(),
        t0.elapsed().as_secs_f64(),
        if is_validator {
            format!(", валидатор {}", key.as_ref().unwrap().address())
        } else {
            ", без выпуска блоков".into()
        }
    );
    let (block_ms, empty_ms) = (chain.genesis.block_time_ms, chain.genesis.empty_block_ms);
    let shared = Arc::new(Mutex::new(chain));
    if let (Some(key), true) = (key, is_validator) {
        let c = shared.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_millis(50));
            let mut ch = c.lock().unwrap();
            let since = rpc::now_ms().saturating_sub(ch.head().timestamp_ms);
            if (!ch.mempool.is_empty() && since >= block_ms) || since >= empty_ms {
                match ch.produce(&key, rpc::now_ms()) {
                    Ok(Some(b)) if !b.txs.is_empty() => {
                        eprintln!("abium: блок #{} · {} тр.", b.header.height, b.txs.len())
                    }
                    Ok(_) => {}
                    Err(e) => {
                        eprintln!("abium: не удалось выпустить блок: {e}");
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
            }
        });
    }
    let addr = a.get("rpc").unwrap_or("127.0.0.1:8645");
    eprintln!("abium: RPC на http://{addr}");
    rpc::serve(shared, addr).map_err(|e| format!("RPC {addr}: {e}"))
}

fn cmd_transfer(a: &Args) -> Result<(), String> {
    let url = a.get("rpc").unwrap_or("http://127.0.0.1:8645");
    let key = load_key(a)?;
    let to = Address::parse(a.need("to")?)?;
    let amount = parse_abm(a.need("amount")?).ok_or("неверная сумма")?;
    let info = rpc_call(url, "abm_chainInfo", json!([]))?;
    let fee = parse_abm(
        a.get("fee")
            .unwrap_or(info["min_fee"].as_str().unwrap_or("0.0001")),
    )
    .ok_or("неверная комиссия")?;
    let acc = rpc_call(url, "abm_getAccount", json!([key.address().to_string()]))?;
    let tx = Transaction {
        chain_id: info["chain_id"].as_u64().ok_or("нет chain_id")? as u32,
        nonce: acc["pendingNonce"].as_u64().unwrap_or(0),
        from: key.public(),
        to,
        amount,
        fee,
        memo: a.get("memo").unwrap_or("").as_bytes().to_vec(),
        timestamp_ms: rpc::now_ms(),
        nft: None,
    }
    .sign(&key);
    let id = rpc_call(url, "abm_sendTx", json!([to_hex(&tx.encode())]))?;
    println!(
        "Отправлено: {} ABM → {to}\nКомиссия: {} ABM\nТранзакция: {}",
        fmt_abm(amount),
        fmt_abm(fee),
        id.as_str().unwrap_or("")
    );
    Ok(())
}

fn cmd_status(a: &Args) -> Result<(), String> {
    let s = rpc_call(
        a.get("rpc").unwrap_or("http://127.0.0.1:8645"),
        "abm_status",
        json!([]),
    )?;
    println!("{}", serde_json::to_string_pretty(&s).unwrap());
    Ok(())
}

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
        alloc: keys
            .iter()
            .map(|k| Alloc {
                address: k.address().to_string(),
                balance: "1000000".into(),
            })
            .collect(),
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
            }
            .sign(k)
        })
        .collect();
    let sign_s = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let mut done = 0;
    let mut ts = 1000;
    while done < n {
        for tx in txs.iter().skip(done).take(senders * 60) {
            c.submit(tx.clone()).map_err(|e| e.to_string())?;
        }
        ts += 1000;
        while !c.mempool.is_empty() {
            let b = c
                .produce(&v, ts)
                .map_err(|e| e.to_string())?
                .ok_or("не наш черёд")?;
            done += b.txs.len();
            ts += 1000;
        }
    }
    let exec_s = t.elapsed().as_secs_f64();
    println!("Транзакций: {n}, блоков: {}\nПодпись (клиент): {:.0} тр/с\nПроверка подписи + исполнение + блоки + запись на диск: {:.0} тр/с",
        c.height(), n as f64 / sign_s, n as f64 / exec_s);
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
        "status" => cmd_status(&a),
        "bench" => cmd_bench(&a),
        "address" => load_key(&a).map(|k| println!("{}", k.address())),
        "validate" => a
            .need("address")
            .and_then(|s| Address::parse(s).map_err(String::from))
            .map(|x| println!("ок: {x}")),
        _ => {
            println!("{USAGE}");
            Ok(())
        }
    };
    if let Err(e) = r {
        eprintln!("ошибка: {e}");
        std::process::exit(1);
    }
}
