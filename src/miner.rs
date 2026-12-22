//! `abium mine`: looks for proofs of work and sends them to a node. See mining.rs for the rules.
//!
//! It needs only the address that is to be paid. The proofs are signed with a key that exists while the program runs, so
//! a computer that mines never sees the key of the wallet.

use crate::client;
use crate::codec::{from_hex, to_hex};
use crate::crypto::{Address, Hash, Keypair};
use crate::mining::{meets, Proof, Worker, MEMORY_KIB};
use crate::rpc::now_ms;
use crate::types::{fmt_abm, Transaction};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant};

const POLL: Duration = Duration::from_secs(3);
const REPORT: Duration = Duration::from_secs(30);

/// What the threads work on. None while there is nothing to do.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Job {
    seed: Hash,
    difficulty: u64,
}

#[derive(Default)]
struct Shared {
    job: RwLock<Option<Job>>,
    /// Goes up with every change of the job, so that threads can notice one without waiting for a lock.
    version: AtomicU64,
    attempts: AtomicU64,
}

impl Shared {
    fn set(&self, job: Option<Job>) {
        let mut j = self.job.write().unwrap_or_else(|e| e.into_inner());
        if *j != job {
            *j = job;
            self.version.fetch_add(1, Ordering::SeqCst);
        }
    }
    fn get(&self) -> (u64, Option<Job>) {
        let j = self.job.read().unwrap_or_else(|e| e.into_inner());
        (self.version.load(Ordering::SeqCst), *j)
    }
}

fn work(s: &Shared, from: crate::crypto::PublicKey, to: Address, mut counter: u64, found: &Sender<Proof>) {
    let mut w = Worker::default();
    loop {
        let (version, job) = s.get();
        let Some(job) = job else {
            thread::sleep(Duration::from_millis(100));
            continue;
        };
        while s.version.load(Ordering::Relaxed) == version {
            let p = Proof { seed: job.seed, counter };
            counter = counter.wrapping_add(1);
            let out = w.output(&p, &from, &to);
            s.attempts.fetch_add(1, Ordering::Relaxed);
            if meets(&out, job.difficulty) && found.send(p).is_err() {
                return;
            }
        }
    }
}

fn parse(m: &Value) -> Result<(Option<Job>, u128), String> {
    let bad = "unexpected response: does this node support mining (version 0.7.0)?";
    if m["memoryKiB"].as_u64() != Some(MEMORY_KIB as u64) {
        return Err(bad.into());
    }
    let seed = m["seed"].as_str().and_then(from_hex).and_then(|b| b.try_into().ok()).ok_or(bad)?;
    let job = Job { seed, difficulty: m["difficulty"].as_u64().ok_or(bad)? };
    let fee = m["fee"].as_str().and_then(|s| s.parse().ok()).ok_or(bad)?;
    Ok((m["active"].as_bool().unwrap_or(false).then_some(job), fee))
}

/// `3 h 20 min`
fn duration(seconds: f64) -> String {
    let m = (seconds / 60.0).round() as u64;
    match m {
        0 => "less than a minute".into(),
        1..=59 => format!("{m} min"),
        60..=2879 => format!("{} h {} min", m / 60, m % 60),
        _ => format!("{} days", m / 1440),
    }
}

pub fn run(url: &str, to: &str, threads: Option<&str>) -> Result<(), String> {
    let to = Address::parse(to).map_err(|e| format!("--to: the address that gets the rewards: {e}"))?;
    let all = thread::available_parallelism().map_or(1, |n| n.get());
    let threads = match threads {
        // one stays free for everything else on this computer
        None => all.saturating_sub(1).max(1),
        Some(s) => s.parse().ok().filter(|n| (1..=1024).contains(n)).ok_or("--threads must be a number")?,
    };
    let first = client::call(url, "abm_mining", json!([]))?;
    parse(&first)?;
    let chain_id = first["chainId"].as_u64().ok_or("unexpected response")? as u32;
    let key = Keypair::generate();
    println!(
        "Network {chain_id}, rewards go to {to}\n{threads} {}, {} MB of memory. Stop with Ctrl+C.",
        if threads == 1 { "thread" } else { "threads" },
        threads * MEMORY_KIB as usize / 1024
    );

    let s = Arc::new(Shared::default());
    let (tx, found) = mpsc::channel();
    for i in 0..threads as u64 {
        let (s, tx, from) = (s.clone(), tx.clone(), key.public());
        // every thread has its own range of numbers
        thread::spawn(move || work(&s, from, to, i << 48, &tx));
    }

    let (mut next_poll, mut report, mut idle, mut problem) = (Instant::now(), Instant::now() + Duration::from_secs(10), false, String::new());
    let (mut since, mut proof): (Instant, Option<Proof>) = (Instant::now(), None);
    let mut sent: Option<(Hash, Instant)> = None;
    loop {
        match found.recv_timeout(next_poll.saturating_duration_since(Instant::now())) {
            Ok(p) if proof.is_none() && sent.is_none_or(|(seed, _)| seed != p.seed) => {
                // one is enough for this round
                s.set(None);
                proof = Some(p);
            }
            Ok(_) => continue,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Err("all threads have stopped".into()),
        }
        next_poll = Instant::now() + POLL;
        let state = client::call(url, "abm_mining", json!([])).and_then(|m| parse(&m).map(|(job, fee)| (m, job, fee)));
        let (m, job, fee) = match state {
            Ok(v) => v,
            Err(e) => {
                if e != problem {
                    eprintln!("{e}; trying again");
                }
                problem = e;
                continue;
            }
        };
        problem.clear();
        if job.is_none() != idle {
            idle = job.is_none();
            println!("{}", if idle { "The reward pool is empty. Waiting." } else { "There are rewards again." });
        }
        // a proof for an earlier round is worth nothing any more
        if let Some(p) = proof.filter(|p| job.is_some_and(|j| j.seed == p.seed)) {
            match send(url, &key, to, chain_id, fee, p) {
                Ok(id) => {
                    println!("Found a proof. Transaction: {id}");
                    sent = Some((p.seed, Instant::now()));
                    proof = None;
                }
                Err(e) => eprintln!("the proof was not accepted: {e}; trying again"),
            }
            continue;
        }
        proof = None;
        // the round of a proof that was sent is over, unless it got lost
        if sent.is_some_and(|(seed, at)| job.is_some_and(|j| j.seed != seed) || at.elapsed() > Duration::from_secs(60)) {
            sent = None;
        }
        s.set(if sent.is_some() { None } else { job });
        if Instant::now() >= report && !idle {
            let rate = s.attempts.swap(0, Ordering::Relaxed) as f64 / since.elapsed().as_secs_f64();
            let difficulty = m["difficulty"].as_u64().unwrap_or(0);
            let alone = if rate > 0.0 { duration(difficulty as f64 / rate) } else { "-".into() };
            println!(
                "{rate:.0} attempts/s · one proof takes this computer {alone} on average · reward {} ABM",
                m["reward"].as_str().and_then(|r| r.parse().ok()).map(fmt_abm).unwrap_or_default()
            );
            (since, report) = (Instant::now(), Instant::now() + REPORT);
        }
    }
}

fn send(url: &str, key: &Keypair, to: Address, chain_id: u32, fee: u128, p: Proof) -> Result<String, String> {
    let acc = client::call(url, "abm_getAccount", json!([key.address().to_string()]))?;
    let t = Transaction {
        chain_id,
        nonce: acc["nonce"].as_u64().ok_or("unexpected response")?,
        from: key.public(),
        to,
        amount: 0,
        fee,
        memo: vec![],
        timestamp_ms: now_ms(),
        nft: None,
        gov: None,
        lock: None,
        mine: Some(p),
    }
    .sign(key);
    let id = client::call(url, "abm_sendTx", json!([to_hex(&t.encode())]))?;
    Ok(id.as_str().unwrap_or("").to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_readable() {
        assert_eq!([10.0, 100.0, 12_000.0, 1e6].map(duration), ["less than a minute", "2 min", "3 h 20 min", "11 days"]);
    }

    #[test]
    fn answers_are_checked() {
        let good = json!({ "memoryKiB": MEMORY_KIB, "seed": "11".repeat(32), "difficulty": 5, "fee": "7", "active": true });
        assert!(parse(&good).unwrap() == (Some(Job { seed: [0x11; 32], difficulty: 5 }), 7));
        for (k, v) in [("memoryKiB", json!(1)), ("seed", json!("11")), ("difficulty", Value::Null), ("fee", json!(7))] {
            let mut m = good.clone();
            m[k] = v;
            assert!(parse(&m).is_err(), "{k}");
        }
        let mut empty = good;
        empty["active"] = json!(false);
        assert!(parse(&empty).unwrap().0.is_none());
    }
}
