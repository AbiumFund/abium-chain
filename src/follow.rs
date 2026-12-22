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
use std::time::Duration;

/// Matches the limit of `abm_getRawBlocks`.
const BATCH: u64 = 100;

pub fn run(chain: Shared, urls: Vec<String>) {
    let mut i = 0;
    let mut checked = false;
    loop {
        let url = &urls[i % urls.len()];
        match step(&chain, url, &mut checked) {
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
                sleep(Duration::from_secs(3));
            }
        }
    }
}

/// One exchange with the endpoint. Returns how many new blocks were verified and saved.
fn step(chain: &Shared, url: &str, checked: &mut bool) -> Result<usize, String> {
    let (ours, from, fresh) = {
        let mut c = rpc::write(chain);
        (to_hex(&c.meta(0).expect("genesis").hash), c.height() + 1, c.mempool.take_fresh())
    };
    if !*checked {
        let theirs = client::call(url, "abm_status", json!([]))?;
        if theirs["genesisHash"].as_str() != Some(&ours) {
            return Err("this endpoint belongs to another network".into());
        }
        *checked = true;
    }
    for t in fresh {
        if let Err(e) = client::call(url, "abm_sendTx", json!([to_hex(&t.encode())])) {
            eprintln!("abium: transaction not relayed: {e}");
        }
    }
    let list = client::call(url, "abm_getRawBlocks", json!([from, BATCH]))?;
    let list = list.as_array().ok_or("unexpected response")?;
    let mut blocks = Vec::with_capacity(list.len());
    for v in list {
        let raw = v.as_str().and_then(from_hex).ok_or("unexpected response")?;
        blocks.push(Block::decode(&raw).map_err(|e| e.to_string())?);
    }
    let mut c = rpc::write(chain);
    // a validator gets blocks from its peers as well: skip those that have arrived meanwhile
    let have = c.height();
    blocks.retain(|b| b.header.height > have);
    if !blocks.is_empty() {
        c.connect_batch(&blocks).map_err(|e| format!("rejected: {e}"))?;
    }
    Ok(blocks.len())
}
