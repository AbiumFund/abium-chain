//! JSON-RPC 2.0 over HTTP/1.1: a small server on the standard library.
//! abm_* methods: status, blocks, transactions, accounts, sending a signed transaction.

use crate::chain::{Chain, TxLoc};
use crate::codec::{from_hex, to_hex};
use crate::crypto::{Address, Hash, PublicKey};
use crate::lock::Lock;
use crate::mining::{self, Mining, POOL};
use crate::nft::{Copy, Edition, Item, Items, NftOp};
use crate::state::TxError;
use crate::types::{fmt_abm, Block, SignedTx};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The chain. Requests read it side by side; a new block or transaction needs it alone for a moment and goes first.
pub type Shared = Arc<RwLock<Chain>>;

/// A panic while the chain was being changed may have left it half changed. Nothing it says can be trusted then, so the
/// process stops: the next start checks every block on disk again.
fn broken() -> ! {
    eprintln!("abium: a thread failed while changing the chain; stopping, a restart verifies everything from disk");
    std::process::exit(1)
}
pub fn read(c: &Shared) -> RwLockReadGuard<'_, Chain> {
    c.read().unwrap_or_else(|_| broken())
}
pub fn write(c: &Shared) -> RwLockWriteGuard<'_, Chain> {
    c.write().unwrap_or_else(|_| broken())
}

const MAX_BODY: usize = 512 * 1024;
const MAX_HEADER: usize = 16 * 1024;
const WORKERS: usize = 16;
/// The whole request must arrive within this time, so slow senders cannot hold a worker.
const REQUEST_TIME: Duration = Duration::from_secs(15);

static STARTED: OnceLock<u64> = OnceLock::new();

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

struct RpcErr(i64, String);
type R = Result<Value, RpcErr>;
fn invalid(msg: impl Into<String>) -> RpcErr {
    RpcErr(-32602, msg.into())
}

fn hash_param(v: &Value) -> Result<Hash, RpcErr> {
    v.as_str().and_then(from_hex).and_then(|b| b.try_into().ok()).ok_or_else(|| invalid("expected a hash: 64 hex characters"))
}
fn addr_param(v: &Value) -> Result<Address, RpcErr> {
    Address::parse(v.as_str().ok_or_else(|| invalid("expected an abm1… address"))?).map_err(invalid)
}
fn num_param(v: Option<&Value>, def: u64, max: u64) -> u64 {
    v.and_then(|x| x.as_u64()).unwrap_or(def).min(max)
}

fn nft_json(id: &Hash, i: &Item) -> Value {
    json!({ "id": to_hex(id), "name": i.name, "content": to_hex(&i.content), "creator": i.creator.to_string(), "owner": i.owner.to_string(),
        "price": i.price.to_string(), "priceAbm": fmt_abm(i.price), "forSale": i.price > 0 })
}
/// An edition as a whole. While new copies are left, its price is the price of the next one.
fn edition_json(id: &Hash, e: &Edition, all: &Items) -> Value {
    json!({ "id": to_hex(id), "name": e.name, "content": to_hex(&e.content), "creator": e.creator.to_string(), "owner": e.creator.to_string(),
        "price": e.price.to_string(), "priceAbm": fmt_abm(e.price), "forSale": e.price > 0 && e.sold() < e.supply, "supply": e.supply, "sold": e.sold(),
        // a sealed creator can never change the price, give copies away or issue anything else
        "sealed": all.is_sealed(&e.creator) })
}
fn copy_json(id: &Hash, e: &Edition, serial: u32, c: &Copy) -> Value {
    json!({ "id": to_hex(id), "serial": serial, "supply": e.supply, "name": e.name, "content": to_hex(&e.content), "creator": e.creator.to_string(), "owner": c.owner.to_string(),
        "price": c.price.to_string(), "priceAbm": fmt_abm(c.price), "forSale": c.price > 0 })
}
/// Coins an address has locked, as of the last block.
fn locks_json(locks: &[Lock], now: u64) -> Value {
    json!(locks
        .iter()
        .filter(|l| l.end > now)
        .map(|l| json!({ "amountAbm": fmt_abm(l.amount), "lockedAbm": fmt_abm(l.held(now)), "start": l.start, "cliff": l.cliff, "end": l.end }))
        .collect::<Vec<_>>())
}
/// The validators, and every change of the set that is being voted on.
fn validators_json(c: &Chain) -> Value {
    let g = c.state.governance();
    let who = |k: &PublicKey| json!({ "key": to_hex(&k.0), "address": k.address().to_string() });
    json!({
        "validators": g.validators().iter().map(who).collect::<Vec<_>>(), "needed": g.needed(), "delayMs": g.delay_ms(),
        "proposals": g.proposals().map(|(k, add, p)| json!({
            "action": if add { "add" } else { "remove" }, "key": to_hex(&k.0), "address": k.address().to_string(),
            "votes": p.votes.iter().map(|v| PublicKey(*v).address().to_string()).collect::<Vec<_>>(), "opened": p.opened,
            // null: no majority yet
            "effectiveAt": p.at,
        })).collect::<Vec<_>>(),
    })
}
/// One page of a list: at most `limit` after skipping `offset`, and how many there are.
fn page<T>(p: &[Value], all: Vec<T>, show: impl Fn(&T) -> Value) -> Value {
    let (limit, offset) = (num_param(p.get(1), 50, 200) as usize, num_param(p.get(2), 0, 10_000_000) as usize);
    json!({ "total": all.len(), "items": all.iter().skip(offset).take(limit).map(show).collect::<Vec<_>>() })
}
fn op_json(t: &SignedTx, c: &Chain) -> Value {
    let Some(op) = &t.tx.nft else { return Value::Null };
    let id = op.id(&t.tx.sender());
    let name = match op {
        NftOp::Mint { name, .. } | NftOp::Edition { name, .. } => Some(name.as_str()),
        _ => c.state.nfts().name(&id),
    };
    let price = match op {
        NftOp::Mint { price, .. } | NftOp::Edition { price, .. } | NftOp::List { price, .. } | NftOp::ListCopy { price, .. } => *price,
        NftOp::Buy { .. } | NftOp::BuyCopy { .. } => t.tx.amount,
        NftOp::Give { .. } | NftOp::GiveCopy { .. } | NftOp::Seal => 0,
    };
    // a new copy gets its number in the block, until then there is none
    let serial = c.copy_of(&t.id()).or(op.serial().filter(|n| *n > 0));
    let supply = match op {
        NftOp::Edition { supply, .. } => Some(*supply),
        _ => c.state.nfts().edition(&id).map(|e| e.supply),
    };
    json!({ "action": op.kind(), "id": if *op == NftOp::Seal { Value::Null } else { json!(to_hex(&id)) }, "name": name, "priceAbm": fmt_abm(price), "serial": serial, "supply": supply })
}

/// What a miner needs to know, and what the pool looks like.
fn mining_json(c: &Chain) -> Value {
    let (m, pool, now) = (c.state.mining(), c.state.get(&POOL).balance, c.state.now());
    let (reward, difficulty) = (Mining::reward(pool), m.difficulty(now));
    json!({
        "active": reward > c.suggested_fee(), "pool": POOL.to_string(), "poolAbm": fmt_abm(pool), "share": mining::SHARE as u64,
        "reward": reward.to_string(), "rewardAbm": fmt_abm(reward), "paidAbm": fmt_abm(m.paid()), "count": m.count(),
        "seed": to_hex(m.seed()), "difficulty": difficulty, "intervalMs": m.interval_ms(), "memoryKiB": mining::MEMORY_KIB,
        // attempts per second of all miners together, estimated from the difficulty
        "hashrate": if m.count() == 0 { 0.0 } else { difficulty as f64 * 1000.0 / m.interval_ms() as f64 },
        "lastTime": (m.count() > 0).then(|| m.last_ms()), "chainId": c.genesis.chain_id, "fee": c.suggested_fee().to_string(),
    })
}

pub fn tx_json(t: &SignedTx, loc: Option<TxLoc>, c: &Chain) -> Value {
    let id = t.id();
    // a reward comes from the pool. The key that signed the proof only did the work
    let from = if t.tx.mine.is_some() { POOL } else { t.tx.sender() };
    let reward = c.reward_of(&id);
    let amount = reward.map_or(t.tx.amount, |r| r - t.tx.fee);
    json!({
        "id": to_hex(&id), "from": from.to_string(), "to": t.tx.to.to_string(),
        "amount": amount.to_string(), "amountAbm": fmt_abm(amount), "fee": t.tx.fee.to_string(), "feeAbm": fmt_abm(t.tx.fee),
        "nonce": t.tx.nonce, "memo": String::from_utf8_lossy(&t.tx.memo), "timestamp": t.tx.timestamp_ms, "nft": op_json(t, c),
        "governance": t.tx.gov.map(|g| json!({ "action": g.kind(), "key": to_hex(&g.key.0), "address": g.key.address().to_string() })),
        "lock": t.tx.lock.map(|l| json!({ "amountAbm": fmt_abm(l.amount), "start": l.start, "cliff": l.cliff, "end": l.end })),
        "mining": t.tx.mine.map(|p| json!({ "signer": t.tx.sender().to_string(), "seed": to_hex(&p.seed), "counter": p.counter.to_string(), "rewardAbm": reward.map(fmt_abm) })),
        "status": if loc.is_some() { "confirmed" } else { "pending" },
        "block": loc.map(|l| l.height), "index": loc.map(|l| l.index),
        "blockTime": loc.and_then(|l| c.meta(l.height)).map(|m| m.timestamp_ms),
        "confirmations": loc.map(|l| c.height() - l.height + 1).unwrap_or(0),
    })
}
fn block_json(b: &Block, full: bool, c: &Chain) -> Value {
    let h = &b.header;
    json!({
        "height": h.height, "hash": to_hex(&b.hash()), "prev": to_hex(&h.prev), "timestamp": h.timestamp_ms,
        "txRoot": to_hex(&h.tx_root), "stateRoot": to_hex(&h.state_root), "txCount": h.tx_count,
        "proposer": if h.height == 0 { Value::Null } else { json!(h.proposer.address().to_string()) },
        "size": b.encode().len(),
        "txs": if full { b.txs.iter().enumerate().map(|(i, t)| tx_json(t, Some(TxLoc { height: h.height, index: i as u32 }), c)).collect::<Vec<_>>() }
               else { b.txs.iter().map(|t| json!(to_hex(&t.id()))).collect() },
    })
}

/// Load over the last minute in percent of the target.
fn load_pct(c: &Chain) -> f64 {
    let txs = c.txs_between(c.first_since(now_ms().saturating_sub(60_000)), c.height() + 1);
    let target = crate::fee::TARGET_TXS as f64 * 60_000.0 / c.genesis.block_time_ms.max(1) as f64;
    (txs as f64 / target * 1000.0).round() / 10.0
}

fn status(c: &Chain) -> Value {
    let head = c.head();
    let h = c.height();
    // average block time and TPS over the last 100 blocks at most
    let from = h.saturating_sub(100);
    let (avg, tps) = match (c.meta(from), h > from) {
        (Some(m0), true) => {
            let span = head.timestamp_ms.saturating_sub(m0.timestamp_ms).max(1) as f64 / 1000.0;
            let txs = c.txs_between(from + 1, h + 1);
            (span / (h - from) as f64, txs as f64 / span)
        }
        _ => (0.0, 0.0),
    };
    let day = now_ms().saturating_sub(86_400_000);
    let txs24h = c.txs_between(c.first_since(day), h + 1);
    json!({
        "chainId": c.genesis.chain_id, "name": c.genesis.name, "symbol": c.genesis.symbol,
        "height": h, "headHash": to_hex(&head.hash), "headTimestamp": head.timestamp_ms,
        "avgBlockTimeSec": avg, "tps": tps, "txs24h": txs24h, "totalTxs": c.total_txs(), "pending": c.mempool.len(),
        "accounts": c.state.accounts(), "nfts": c.state.nfts().len(), "nftCopies": c.state.nfts().editions().map(|(_, e)| e.sold() as u64).sum::<u64>(), "supply": c.supply.to_string(), "supplyAbm": fmt_abm(c.supply),
        "minFee": c.suggested_fee().to_string(), "minFeeAbm": fmt_abm(c.suggested_fee()),
        // the fee depends on load: now / network floor / how many times above the floor / last minute's load in % of the target
        "nextFeeAbm": fmt_abm(c.next_fee()), "floorFeeAbm": fmt_abm(c.min_fee), "feeRatio": c.next_fee() as f64 / c.min_fee.max(1) as f64,
        "loadPct": load_pct(c), "targetTps": crate::fee::TARGET_TXS as f64 * 1000.0 / c.genesis.block_time_ms.max(1) as f64, "consensus": if c.validators().len() == 1 { "Proof of Authority" } else { "BFT, more than 2/3 of validators" },
        "validators": c.validators().iter().map(|v| v.address().to_string()).collect::<Vec<_>>(),
        "engine": concat!("abium-chain/", env!("CARGO_PKG_VERSION")),
        "genesisHash": c.meta(0).map(|m| to_hex(&m.hash)), "startedAt": STARTED.get().copied(),
        "blockTimeMs": c.genesis.block_time_ms, "emptyBlockMs": c.genesis.empty_block_ms,
    })
}

/// Proofs of work that are being checked. Each takes milliseconds and 16 MiB, so only a few at a time.
static PROOFS: AtomicUsize = AtomicUsize::new(0);
const MAX_PROOFS: usize = 3;

/// Checks the work of a proof without holding up the chain. Everything cheap comes first.
fn check_work(chain: &Shared, t: &SignedTx) -> Result<(), RpcErr> {
    let refuse = |e: String| RpcErr(-32000, e);
    let (mining, now) = {
        let c = read(chain);
        c.check_proof(t).map_err(|e| refuse(e.to_string()))?;
        (c.state.mining().clone(), c.state.now())
    };
    if PROOFS.fetch_add(1, Ordering::SeqCst) >= MAX_PROOFS {
        PROOFS.fetch_sub(1, Ordering::SeqCst);
        return Err(refuse("busy with other proofs of work, try again".into()));
    }
    let r = mining.check_work(&t.tx, now);
    PROOFS.fetch_sub(1, Ordering::SeqCst);
    r.map_err(|e| refuse(e.to_string()))
}

/// The only request that changes something. Decoding and the signature come before the lock, so that junk holds up nobody.
fn send_tx(chain: &Shared, p: &[Value]) -> R {
    let raw = p.first().and_then(|v| v.as_str()).and_then(from_hex).ok_or_else(|| invalid("expected a signed transaction in hex"))?;
    let t = SignedTx::decode(&raw).map_err(|e| invalid(e.to_string()))?;
    if !t.verify_signature() {
        return Err(RpcErr(-32000, TxError::BadSignature.to_string()));
    }
    if t.tx.mine.is_some() {
        check_work(chain, &t)?;
    }
    let id = write(chain).submit_verified(t).map_err(|e| RpcErr(-32000, e.to_string()))?;
    Ok(json!(to_hex(&id)))
}

fn call(chain: &Shared, method: &str, p: &[Value]) -> R {
    if method == "abm_sendTx" {
        return send_tx(chain, p);
    }
    let c = read(chain);
    match method {
        "abm_status" => Ok(status(&c)),
        // min_fee here is the fee that passes right now: wallets read it from this field
        "abm_chainInfo" => {
            let mut g = serde_json::to_value(&c.genesis).unwrap();
            g["min_fee"] = json!(fmt_abm(c.suggested_fee()));
            g["floor_fee"] = json!(c.genesis.min_fee);
            Ok(g)
        }
        // Fee and number of transfers in the last N blocks, oldest first
        "abm_feeHistory" => {
            let n = num_param(p.first(), 60, 500);
            let h = c.height();
            Ok(json!((h.saturating_sub(n.saturating_sub(1))..=h)
                .filter_map(|i| c.meta(i).map(|m| json!({
                "height": i, "timestamp": m.timestamp_ms, "txCount": m.tx_count, "feeAbm": fmt_abm(m.fee) })))
                .collect::<Vec<_>>()))
        }
        "abm_height" => Ok(json!(c.height())),
        "abm_validators" => Ok(validators_json(&c)),
        "abm_mining" => Ok(mining_json(&c)),
        // Every address with locked coins: [limit, offset]
        "abm_locks" => {
            let now = c.state.now();
            let all: Vec<_> = c.state.locks().all().into_iter().filter(|(_, l)| l.iter().any(|l| l.end > now)).collect();
            let total = all.iter().flat_map(|(_, l)| l.iter()).map(|l| l.held(now)).sum();
            let mut v = page(
                &[Value::Null, p.first().cloned().unwrap_or(Value::Null), p.get(1).cloned().unwrap_or(Value::Null)],
                all,
                |(a, l)| json!({ "address": a.to_string(), "lockedAbm": fmt_abm(l.iter().map(|l| l.held(now)).sum()), "locks": locks_json(l, now) }),
            );
            v["lockedAbm"] = json!(fmt_abm(total));
            Ok(v)
        }
        "abm_getBlock" => {
            let full = p.get(1).and_then(|v| v.as_bool()).unwrap_or(false);
            let b = match p.first() {
                Some(Value::Number(n)) => n.as_u64().and_then(|h| c.block(h)),
                Some(v @ Value::String(_)) => c.block_by_hash(&hash_param(v)?),
                None => c.block(c.height()),
                _ => return Err(invalid("expected a block height or hash")),
            };
            Ok(b.map_or(Value::Null, |b| block_json(&b, full, &c)))
        }
        "abm_recentBlocks" => {
            let n = num_param(p.first(), 10, 100);
            let h = c.height();
            Ok(json!((0..n)
                .filter_map(|i| h.checked_sub(i))
                .filter_map(|i| c.meta(i).map(|m| json!({
                "height": i, "hash": to_hex(&m.hash), "timestamp": m.timestamp_ms, "txCount": m.tx_count,
                "proposer": if i == 0 { Value::Null } else { json!(m.proposer.address().to_string()) } })))
                .collect::<Vec<_>>()))
        }
        "abm_recentTxs" => {
            let n = num_param(p.first(), 10, 100) as usize;
            Ok(json!(c.recent_txs(n).iter().map(|(t, l)| tx_json(t, Some(*l), &c)).collect::<Vec<_>>()))
        }
        "abm_getTx" => {
            let id = hash_param(p.first().ok_or_else(|| invalid("expected a transaction id"))?)?;
            Ok(c.tx(&id).map_or(Value::Null, |(t, loc)| tx_json(&t, loc, &c)))
        }
        "abm_getAccount" => {
            let a = addr_param(p.first().ok_or_else(|| invalid("expected an address"))?)?;
            let (acc, available) = (c.state.get(&a), c.state.available(&a));
            Ok(json!({ "address": a.to_string(), "balance": acc.balance.to_string(), "balanceAbm": fmt_abm(acc.balance), "nonce": acc.nonce,
                "availableAbm": fmt_abm(available), "lockedAbm": fmt_abm(acc.balance - available), "locks": locks_json(c.state.locks().of(&a), c.state.now()),
                "pendingNonce": c.mempool.pending_nonce(&a, &c.state), "txCount": c.address_tx_count(&a),
                "isValidator": c.validators().iter().any(|v| v.address() == a) }))
        }
        "abm_addressTxs" => {
            let a = addr_param(p.first().ok_or_else(|| invalid("expected an address"))?)?;
            let limit = num_param(p.get(1), 20, 100) as usize;
            let offset = num_param(p.get(2), 0, 1_000_000) as usize;
            Ok(json!(c.address_txs(&a, limit, offset).iter().map(|(t, l)| tx_json(t, Some(*l), &c)).collect::<Vec<_>>()))
        }
        // Transactions per day (UTC) for the last N days: [{ day: "2026-12-20", txs, blocks }]
        "abm_txChart" => {
            let days = num_param(p.first(), 7, 90).max(1);
            let today = now_ms() / 86_400_000;
            let from = today.saturating_sub(days - 1);
            // block 0 is not counted
            let start = |day: u64| c.first_since(day * 86_400_000).max(1);
            Ok(json!((from..=today)
                .map(|day| {
                    let (a, b) = (start(day), start(day + 1));
                    json!({ "day": civil(day), "txs": c.txs_between(a, b), "blocks": b.saturating_sub(a) })
                })
                .collect::<Vec<_>>()))
        }
        // Encoded blocks with validator certificates, for full nodes: at most 100 blocks and about 1 MB per call
        "abm_getRawBlocks" => {
            let from = p.first().and_then(|v| v.as_u64()).ok_or_else(|| invalid("expected the height of the first block"))?;
            let n = num_param(p.get(1), 100, 100) as usize;
            Ok(json!(c.raw_blocks(from, n, 1 << 20).iter().map(|b| to_hex(b)).collect::<Vec<_>>()))
        }
        "abm_getNft" => {
            let id = hash_param(p.first().ok_or_else(|| invalid("expected an NFT id"))?)?;
            let (n, all) = (num_param(p.get(1), 0, u32::MAX as u64) as u32, c.state.nfts());
            Ok(match (all.edition(&id), n) {
                (Some(e), 0) => edition_json(&id, e, all),
                (Some(e), n) => e.copy(n).map_or(Value::Null, |k| copy_json(&id, e, n, k)),
                (None, _) => all.get(&id).map_or(Value::Null, |i| nft_json(&id, i)),
            })
        }
        // Copies of an edition that their owners are selling, cheapest first
        "abm_nftOffers" => {
            let id = hash_param(p.first().ok_or_else(|| invalid("expected an NFT id"))?)?;
            let Some(e) = c.state.nfts().edition(&id) else { return Ok(json!({ "total": 0, "items": [] })) };
            let mut on: Vec<_> = e.copies().filter(|(_, k)| k.price > 0).collect();
            on.sort_by_key(|(n, k)| (k.price, *n));
            Ok(page(p, on, |(n, k)| copy_json(&id, e, *n, k)))
        }
        "abm_nftsByOwner" | "abm_nftsByCreator" => {
            let a = addr_param(p.first().ok_or_else(|| invalid("expected an address"))?)?;
            enum Row<'a> {
                Single(&'a Hash, &'a Item),
                Whole(&'a Hash, &'a Edition),
                One(&'a Hash, &'a Edition, u32, &'a Copy),
            }
            let (own, all) = (method == "abm_nftsByOwner", c.state.nfts());
            let mut rows: Vec<Row> =
                all.iter().filter(|(_, i)| if own { i.owner == a } else { i.creator == a }).map(|(id, i)| Row::Single(id, i)).collect();
            for (id, e) in all.editions() {
                if own {
                    rows.extend(e.copies().filter(|(_, k)| k.owner == a).map(|(n, k)| Row::One(id, e, n, k)));
                } else if e.creator == a {
                    rows.push(Row::Whole(id, e));
                }
            }
            Ok(page(p, rows, |r| match r {
                Row::Single(id, i) => nft_json(id, i),
                Row::Whole(id, e) => edition_json(id, e, all),
                Row::One(id, e, n, k) => copy_json(id, e, *n, k),
            }))
        }
        "abm_nftHistory" => {
            let id = hash_param(p.first().ok_or_else(|| invalid("expected an NFT id"))?)?;
            Ok(json!(c
                .nft_txs(&id, num_param(p.get(2), 0, u32::MAX as u64) as u32, num_param(p.get(1), 20, 100) as usize)
                .iter()
                .map(|(t, l)| tx_json(t, Some(*l), &c))
                .collect::<Vec<_>>()))
        }
        "abm_validateAddress" => Ok(json!(p.first().and_then(|v| v.as_str()).map(|s| Address::parse(s).is_ok()).unwrap_or(false))),
        _ => Err(RpcErr(-32601, format!("unknown method {method}"))),
    }
}

/// Days since 1970-01-01 to "YYYY-MM-DD" (Hinnant's algorithm).
fn civil(days: u64) -> String {
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

fn handle_one(chain: &Shared, req: &Value) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(|m| m.as_str());
    let params = match req.get("params") {
        Some(Value::Array(a)) => a.clone(),
        None | Some(Value::Null) => vec![],
        Some(v) => vec![v.clone()],
    };
    let res = match method {
        Some(m) => call(chain, m, &params),
        None => Err(RpcErr(-32600, "no method".into())),
    };
    let id = id?; // a notification has no id and gets no reply
    Some(match res {
        Ok(v) => json!({ "jsonrpc": "2.0", "id": id, "result": v }),
        Err(RpcErr(code, message)) => json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }),
    })
}

pub fn handle_body(chain: &Shared, body: &[u8]) -> Value {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Array(batch)) if !batch.is_empty() && batch.len() <= 50 => {
            Value::Array(batch.iter().filter_map(|r| handle_one(chain, r)).collect())
        }
        Ok(v @ Value::Object(_)) => handle_one(chain, &v).unwrap_or(Value::Null),
        Ok(_) => json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32600, "message": "invalid request" } }),
        Err(_) => json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32700, "message": "not JSON" } }),
    }
}

fn respond(s: &mut TcpStream, code: u16, reason: &str, body: &[u8]) {
    let head = format!("HTTP/1.1 {code} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: POST, GET, OPTIONS\r\nAccess-Control-Allow-Headers: content-type\r\nConnection: close\r\n\r\n", body.len());
    let _ = s.write_all(head.as_bytes()).and_then(|_| s.write_all(body));
}

/// Reads from the socket until one common deadline instead of a timeout per read.
pub(crate) struct Deadline {
    s: TcpStream,
    until: Instant,
}
impl Deadline {
    pub(crate) fn new(s: TcpStream, time: Duration) -> Self {
        Deadline { s, until: Instant::now() + time }
    }
}
impl Read for Deadline {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.s.set_read_timeout(Some(left))?;
        self.s.read(buf)
    }
}

fn serve_conn(chain: &Shared, mut s: TcpStream) {
    let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
    let mut r = BufReader::new(match s.try_clone() {
        Ok(c) => Deadline::new(c, REQUEST_TIME),
        Err(_) => return,
    });
    let mut line = String::new();
    if r.by_ref().take(2049).read_line(&mut line).is_err() || line.len() > 2048 {
        return;
    }
    let mut parts = line.split_whitespace();
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or("/"));
    let (mut len, mut seen) = (0usize, line.len());
    loop {
        let mut h = String::new();
        match r.by_ref().take(MAX_HEADER as u64 + 1).read_line(&mut h) {
            Ok(n) if n > 0 => {}
            _ => return,
        }
        seen += h.len();
        if seen > MAX_HEADER {
            return respond(&mut s, 431, "Request Header Fields Too Large", b"{}");
        }
        let t = h.trim_end();
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                len = v.trim().parse().unwrap_or(usize::MAX);
            }
        }
    }
    match (method, path) {
        ("OPTIONS", _) => respond(&mut s, 204, "No Content", b""),
        ("GET", "/health") => {
            let (height, time) = {
                let c = read(chain);
                (c.height(), c.head().timestamp_ms)
            };
            respond(&mut s, 200, "OK", json!({ "ok": true, "height": height, "headTimestamp": time }).to_string().as_bytes())
        }
        ("POST", "/") | ("POST", "/rpc") => {
            if len > MAX_BODY {
                return respond(&mut s, 413, "Payload Too Large", br#"{"error":"body too large"}"#);
            }
            let mut body = vec![0u8; len];
            if r.read_exact(&mut body).is_err() {
                return;
            }
            let out = handle_body(chain, &body);
            respond(&mut s, 200, "OK", out.to_string().as_bytes())
        }
        _ => respond(&mut s, 404, "Not Found", br#"{"error":"POST / with JSON-RPC 2.0"}"#),
    }
}

/// Runs the RPC server: a fixed thread pool behind a bounded queue, so load does not create threads.
pub fn serve(chain: Shared, addr: &str) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    let _ = STARTED.set(now_ms());
    let (tx, rx) = mpsc::sync_channel::<TcpStream>(256);
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..WORKERS {
        let (rx, chain) = (rx.clone(), chain.clone());
        thread::spawn(move || loop {
            let s = match rx.lock().unwrap().recv() {
                Ok(s) => s,
                Err(_) => return,
            };
            serve_conn(&chain, s);
        });
    }
    for s in listener.incoming().flatten() {
        if tx.try_send(s).is_err() { /* the queue is full: drop the connection */ }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn civil_dates() {
        assert_eq!(super::civil(0), "1970-01-01");
        assert_eq!(super::civil(20_807), "2026-12-20");
        assert_eq!(super::civil(11_016), "2000-02-29");
    }
}
