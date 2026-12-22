//! Following the network over RPC: for full nodes without a validator key, and for future validators until they join.
//! Downloads blocks from any RPC endpoint and checks everything itself: the certificate signed by the validators, every
//! signature, every balance and the state root. An endpoint can stay silent or lag behind, but it cannot make this node
//! accept a false block.

use crate::client;
use crate::codec::{from_hex, to_hex};
use crate::rpc::{self, Shared};
use crate::types::Block;
use serde_json::json;
use std::thread::sleep;
use std::time::{Duration, Instant};

/// Matches the limit of `abm_getRawBlocks`.
const BATCH: u64 = 100;
/// How far ahead of our clock a block may be dated. Validators allow each other 10 seconds; the rest is for clocks of
/// full nodes that are a little off.
const MAX_AHEAD_MS: u64 = 5 * 60 * 1000;

/// The endpoint keeps its queue in memory only and forgets it when it restarts. So everything that has not reached a
/// block is sent again from time to time, and right after a lost connection.
const RESEND: Duration = Duration::from_secs(30);
const RESEND_MAX: usize = 200;

pub fn run(chain: Shared, urls: Vec<String>) {
    let mut i = 0;
    let mut checked = false;
    let mut resend = Instant::now() + RESEND;
    loop {
        let url = &urls[i % urls.len()];
        match step(&chain, url, &mut checked, &mut resend) {
            Ok(0) => sleep(Duration::from_secs(1)),
            Ok(n) => {
                let h = rpc::read(&chain).height();
                if n > 1 || h.is_multiple_of(100) {
                    eprintln!("abium: verified up to block {h}");
                }
            }
            Err(e) => {
                eprintln!("abium: {url}: {e}");
                i += 1;
                checked = false;
                resend = Instant::now();
                sleep(Duration::from_secs(3));
            }
        }
    }
}

/// One exchange with the endpoint. Returns how many new blocks were verified and saved.
fn step(chain: &Shared, url: &str, checked: &mut bool, resend: &mut Instant) -> Result<usize, String> {
    let again = Instant::now() >= *resend;
    let (ours, from, relay) = {
        let mut c = rpc::write(chain);
        let mut relay = if again { c.mempool.waiting(RESEND_MAX) } else { vec![] };
        relay.extend(c.mempool.take_fresh());
        (to_hex(&c.meta(0).expect("genesis").hash), c.height() + 1, relay)
    };
    if !*checked {
        let theirs = client::call(url, "abm_status", json!([]))?;
        if theirs["genesisHash"].as_str() != Some(&ours) {
            return Err("this endpoint belongs to another network".into());
        }
        *checked = true;
    }
    for t in relay {
        if let Err(e) = client::call(url, "abm_sendTx", json!([to_hex(&t.encode())])) {
            // refused, or is nobody there? In the second case everything is sent again later
            client::call(url, "abm_height", json!([]))?;
            if !again {
                eprintln!("abium: transaction not relayed: {e}");
            }
        }
    }
    if again {
        *resend = Instant::now() + RESEND;
    }
    let list = client::call(url, "abm_getRawBlocks", json!([from, BATCH]))?;
    let list = list.as_array().ok_or("unexpected response")?;
    let mut blocks = Vec::with_capacity(list.len());
    for v in list {
        let raw = v.as_str().and_then(from_hex).ok_or("unexpected response")?;
        blocks.push(Block::decode(&raw).map_err(|e| e.to_string())?);
    }
    not_from_the_future(&mut blocks, rpc::now_ms())?;
    let mut c = rpc::write(chain);
    // a validator gets blocks from its peers as well: skip those that have arrived meanwhile
    let have = c.height();
    blocks.retain(|b| b.header.height > have);
    if !blocks.is_empty() {
        c.connect_batch(&blocks).map_err(|e| format!("rejected: {e}"))?;
    }
    Ok(blocks.len())
}

/// Keeps the blocks whose time has come. Locked coins and votes on the validators wait for the time in the blocks, so
/// validators acting together could end any waiting period by moving that time ahead. Nodes that follow do not go along:
/// they stop before such a block and say so.
fn not_from_the_future(blocks: &mut Vec<Block>, now: u64) -> Result<(), String> {
    let limit = now.saturating_add(MAX_AHEAD_MS);
    let Some(i) = blocks.iter().position(|b| b.header.timestamp_ms > limit) else { return Ok(()) };
    if i == 0 {
        let h = &blocks[0].header;
        let ahead = (h.timestamp_ms - now) / 1000;
        return Err(format!("block {} is dated {ahead} seconds ahead and is not accepted before its time. Check the clock of this computer; if it is right, the validators have moved the time of the chain", h.height));
    }
    blocks.truncate(i);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Keypair;
    use crate::types::{Header, BLOCK_VERSION};

    #[test]
    fn blocks_from_the_future_wait() {
        let now = 1_800_000_000_000;
        let block = |height, timestamp_ms| {
            let (proposer, root) = (Keypair::generate().public(), [0; 32]);
            let header = Header {
                version: BLOCK_VERSION,
                chain_id: 1,
                height,
                prev: root,
                timestamp_ms,
                tx_root: root,
                state_root: root,
                tx_count: 0,
                proposer,
            };
            Block { header, sig: [0; 64], txs: vec![], commit: vec![] }
        };
        let mut b = vec![block(1, now - 1), block(2, now + MAX_AHEAD_MS), block(3, now + MAX_AHEAD_MS + 1), block(4, now)];
        not_from_the_future(&mut b, now).unwrap();
        assert_eq!(b.len(), 2, "everything after a block from the future waits as well");
        let mut b = vec![block(3, now + 4 * 365 * 86_400_000)];
        assert!(not_from_the_future(&mut b, now).unwrap_err().contains("moved the time"));
        assert!(not_from_the_future(&mut b, now + 4 * 365 * 86_400_000).is_ok(), "its time has come");
        assert!(not_from_the_future(&mut vec![block(1, u64::MAX)], now).is_err());
        assert!(not_from_the_future(&mut vec![], now).is_ok());
    }
}
