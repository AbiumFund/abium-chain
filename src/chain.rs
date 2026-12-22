//! The Abium chain: genesis, checking and connecting blocks, block production by validators (Proof of Authority), indexes.

use crate::codec::to_hex;
use crate::crypto::{hash, Address, Hash, Keypair, PublicKey};
use crate::mempool::{Mempool, PoolError};
use crate::state::{State, TxError};
use crate::store::BlockFile;
use crate::types::{merkle_root, parse_abm, Block, CommitSig, Header, SignedTx};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::path::Path;

/// Genesis: network parameters and initial balances. Kept in genesis.json next to the data.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Genesis {
    pub chain_id: u32,
    pub name: String,
    pub symbol: String,
    pub timestamp_ms: u64,
    /// Blocks with transactions are produced at most once per block_time_ms.
    pub block_time_ms: u64,
    /// Interval of empty heartbeat blocks when there are no transactions.
    pub empty_block_ms: u64,
    pub max_block_txs: u32,
    /// Lowest fee in ABM, as a string, for example "0.0001".
    pub min_fee: String,
    /// Public keys of the validators (hex). They take turns producing blocks.
    pub validators: Vec<String>,
    pub alloc: Vec<Alloc>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Alloc { pub address: String, pub balance: String }

#[derive(Debug)]
pub enum ChainError { Tx(TxError), Pool(PoolError), Invalid(String), Io(std::io::Error) }
impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChainError::Tx(e) => write!(f, "{e}"),
            ChainError::Pool(e) => write!(f, "{}", match e {
                PoolError::Duplicate => "this transaction is already waiting",
                PoolError::Full => "the transaction queue is full, try again later",
                PoolError::SenderFull => "too many unconfirmed transactions from this address",
                PoolError::NonceTooLow => "nonce already used",
                PoolError::Unfunded => "not enough funds for this transfer and those already waiting",
                PoolError::NonceGap => "nonce gap: send the earlier transactions first",
            }),
            ChainError::Invalid(s) => write!(f, "invalid block: {s}"),
            ChainError::Io(e) => write!(f, "disk: {e}"),
        }
    }
}
impl From<std::io::Error> for ChainError { fn from(e: std::io::Error) -> Self { ChainError::Io(e) } }

/// Where a transaction is: the block and its position there.
#[derive(Clone, Copy, Debug)]
pub struct TxLoc { pub height: u64, pub index: u32 }

/// Short block facts kept in memory, so that lists and status need no disk reads.
#[derive(Clone, Debug)]
pub struct BlockMeta { pub hash: Hash, pub timestamp_ms: u64, pub tx_count: u32, pub proposer: PublicKey, pub fee: u128 }

pub struct Chain {
    pub genesis: Genesis,
    /// The floor from genesis: the fee never goes below it.
    pub min_fee: u128,
    /// Minimum fee of the next block, depends on load (see fee.rs).
    next_fee: u128,
    validators: Vec<PublicKey>,
    pub state: State,
    pub mempool: Mempool,
    store: BlockFile,
    metas: Vec<BlockMeta>,
    by_hash: HashMap<Hash, u64>,
    txs: HashMap<Hash, TxLoc>,
    by_address: HashMap<Address, Vec<TxLoc>>,
    /// History of NFTs. Number 0 is the whole work, 1 and up are single copies of an edition.
    by_nft: HashMap<(Hash, u32), Vec<TxLoc>>,
    /// Which copy a transaction is about: a new copy gets its number only in the block.
    copy_of: HashMap<Hash, u32>,
    new_copies: HashMap<Hash, u32>,
    total_txs: u64,
}

impl Genesis {
    /// Refuses parameters that would make the network unsafe or unable to work.
    pub fn check(&self) -> Result<(), String> {
        let keys = self.validator_keys()?;
        if keys.len() > 1000 { return Err("too many validators".into()); }
        for (i, k) in keys.iter().enumerate() {
            if !k.is_valid() { return Err(format!("invalid validator key {}", to_hex(&k.0))); }
            if keys[..i].contains(k) { return Err(format!("validator {} is listed twice", to_hex(&k.0))); }
        }
        if self.max_block_txs == 0 || self.max_block_txs > crate::types::MAX_BLOCK_TXS { return Err("max_block_txs is out of range".into()); }
        if self.block_time_ms == 0 || self.empty_block_ms < self.block_time_ms { return Err("invalid block interval".into()); }
        let mut total = 0u128;
        for a in &self.alloc { total = parse_abm(&a.balance).and_then(|v| total.checked_add(v)).ok_or("the initial supply is too large")?; }
        Ok(())
    }
    pub fn validator_keys(&self) -> Result<Vec<PublicKey>, String> {
        if self.validators.is_empty() { return Err("no validators in genesis".into()); }
        self.validators.iter().map(|v| {
            let b = crate::codec::from_hex(v).filter(|b| b.len() == 32).ok_or(format!("invalid validator key {v}"))?;
            Ok(PublicKey(b.try_into().unwrap()))
        }).collect()
    }
    pub fn initial_state(&self) -> Result<State, String> {
        let mut s = State::default();
        for a in &self.alloc {
            let addr = Address::parse(&a.address).map_err(|e| format!("{}: {e}", a.address))?;
            let v = parse_abm(&a.balance).ok_or(format!("invalid amount {}", a.balance))?;
            s.credit(addr, v).map_err(|e| e.to_string())?;
        }
        Ok(s)
    }
    /// Block 0 is unsigned. Its hash covers the whole genesis, so two networks cannot be confused.
    pub fn block(&self, state: &State) -> Block {
        let id = hash("genesis", serde_json::to_string(self).unwrap().as_bytes());
        let header = Header { chain_id: self.chain_id, height: 0, prev: id, timestamp_ms: self.timestamp_ms, tx_root: merkle_root(&[]),
            state_root: state.root(), tx_count: 0, proposer: PublicKey([0; 32]) };
        Block { header, sig: [0; 64], txs: vec![], commit: vec![] }
    }
}

impl Chain {
    /// Opens a chain from its data directory: reads every block, checks it again and executes it.
    pub fn open(dir: &Path, genesis: Genesis) -> Result<Self, ChainError> {
        genesis.check().map_err(ChainError::Invalid)?;
        let validators = genesis.validator_keys().map_err(ChainError::Invalid)?;
        let min_fee = parse_abm(&genesis.min_fee).ok_or_else(|| ChainError::Invalid("min_fee".into()))?;
        let state = genesis.initial_state().map_err(ChainError::Invalid)?;
        let store = BlockFile::open(&dir.join("blocks.dat"))?;
        let mut chain = Chain { genesis, min_fee, next_fee: min_fee, validators, state, mempool: Mempool::default(), store, metas: vec![], by_hash: HashMap::new(),
            txs: HashMap::new(), by_address: HashMap::new(), by_nft: HashMap::new(), copy_of: HashMap::new(), new_copies: HashMap::new(), total_txs: 0 };
        let g = chain.genesis.block(&chain.state);
        if chain.store.count() == 0 {
            chain.store.append(&g.encode())?;
            chain.index(&g);
        } else {
            let first = Block::decode(&chain.store.read(0)?.unwrap_or_default()).map_err(|e| ChainError::Invalid(e.to_string()))?;
            if first.hash() != g.hash() { return Err(ChainError::Invalid("block 0 on disk does not match genesis.json: this data belongs to another network".into())); }
            chain.index(&first);
            for i in 1..chain.store.count() {
                let b = Block::decode(&chain.store.read(i)?.unwrap_or_default()).map_err(|e| ChainError::Invalid(format!("block {i}: {e}")))?;
                chain.connect(&b, false)?;
            }
        }
        Ok(chain)
    }

    pub fn height(&self) -> u64 { self.metas.len() as u64 - 1 }
    pub fn head(&self) -> &BlockMeta { self.metas.last().unwrap() }
    pub fn meta(&self, h: u64) -> Option<&BlockMeta> { self.metas.get(h as usize) }
    pub fn validators(&self) -> &[PublicKey] { &self.validators }
    /// Minimum fee of the next block and the fee a wallet should offer.
    pub fn next_fee(&self) -> u128 { self.next_fee }
    pub fn suggested_fee(&self) -> u128 { crate::fee::suggested(self.next_fee, self.min_fee) }
    pub fn total_txs(&self) -> u64 { self.total_txs }
    /// Whose turn it is to propose at this height and round. Rounds above 0 are for when the previous proposer is silent.
    pub fn proposer_for_round(&self, height: u64, round: u32) -> PublicKey {
        self.validators[((height + round as u64) % self.validators.len() as u64) as usize]
    }
    pub fn proposer_for(&self, height: u64) -> PublicKey { self.proposer_for_round(height, 0) }

    pub fn block(&self, h: u64) -> Option<Block> {
        self.store.read(h as usize).ok().flatten().and_then(|b| Block::decode(&b).ok())
    }
    /// Encoded blocks starting at `from`: at most `count`, and no more than `bytes` in total except for the first one.
    pub fn raw_blocks(&self, from: u64, count: usize, bytes: usize) -> Vec<Vec<u8>> {
        let (mut out, mut size) = (Vec::new(), 0);
        for h in (from..=self.height()).take(count) {
            let Ok(Some(b)) = self.store.read(h as usize) else { break };
            size += b.len();
            if !out.is_empty() && size > bytes { break; }
            out.push(b);
        }
        out
    }
    pub fn block_by_hash(&self, hsh: &Hash) -> Option<Block> {
        self.by_hash.get(hsh).and_then(|h| self.block(*h))
    }
    pub fn tx(&self, id: &Hash) -> Option<(SignedTx, Option<TxLoc>)> {
        if let Some(loc) = self.txs.get(id) {
            let b = self.block(loc.height)?;
            return Some((b.txs[loc.index as usize].clone(), Some(*loc)));
        }
        self.mempool.get(id).map(|t| (t.clone(), None))
    }
    /// Latest transactions of an address, newest first.
    pub fn address_txs(&self, a: &Address, limit: usize, offset: usize) -> Vec<(SignedTx, TxLoc)> {
        let Some(list) = self.by_address.get(a) else { return vec![] };
        // neighbouring entries are often in the same block: read it from disk once
        let mut last: Option<Block> = None;
        list.iter().rev().skip(offset).take(limit).filter_map(|loc| {
            if last.as_ref().map(|b| b.header.height) != Some(loc.height) { last = self.block(loc.height); }
            last.as_ref().and_then(|b| b.txs.get(loc.index as usize)).map(|t| (t.clone(), *loc))
        }).collect()
    }
    /// Everything that happened to an NFT, newest first.
    pub fn nft_txs(&self, id: &Hash, serial: u32, limit: usize) -> Vec<(SignedTx, TxLoc)> {
        let Some(list) = self.by_nft.get(&(*id, serial)) else { return vec![] };
        list.iter().rev().take(limit).filter_map(|l| self.block(l.height).and_then(|b| b.txs.get(l.index as usize).cloned()).map(|t| (t, *l))).collect()
    }
    pub fn copy_of(&self, tx: &Hash) -> Option<u32> { self.copy_of.get(tx).copied() }
    pub fn address_tx_count(&self, a: &Address) -> usize { self.by_address.get(a).map_or(0, |l| l.len()) }

    /// Accepts a transaction into the queue.
    pub fn submit(&mut self, tx: SignedTx) -> Result<Hash, ChainError> {
        if tx.tx.memo.len() > crate::types::MEMO_MAX { return Err(ChainError::Invalid("the memo is too long".into())); }
        let base = self.state.get(&tx.tx.sender()).nonce;
        if tx.tx.nonce == base {
            self.state.check(&tx, self.genesis.chain_id, self.next_fee).map_err(ChainError::Tx)?;
        } else {
            if tx.tx.chain_id != self.genesis.chain_id { return Err(ChainError::Tx(TxError::WrongChain)); }
            if tx.tx.fee < self.next_fee { return Err(ChainError::Tx(TxError::FeeTooLow { min: self.next_fee })); }
            if !tx.verify_signature() { return Err(ChainError::Tx(TxError::BadSignature)); }
        }
        self.mempool.add(tx, &self.state).map_err(ChainError::Pool)
    }

    /// Builds the next block from the mempool without storing it. Consensus calls this on the proposing validator.
    /// Transactions that fail to execute are left out; `prune` removes them after the commit.
    pub fn build_block(&self, key: &Keypair, now_ms: u64) -> Block {
        let height = self.height() + 1;
        let ts = now_ms.max(self.head().timestamp_ms.saturating_add(1));
        let candidates = self.mempool.select(&self.state, self.genesis.max_block_txs as usize);
        let mut state = self.state.clone();
        let mut included = Vec::with_capacity(candidates.len());
        for t in candidates {
            // the signature was checked when the transaction entered the queue
            if state.apply_with(&t, self.genesis.chain_id, self.next_fee, key.address(), false).is_ok() { included.push(t); }
        }
        let header = Header {
            chain_id: self.genesis.chain_id, height, prev: self.head().hash, timestamp_ms: ts,
            tx_root: merkle_root(&included.iter().map(|t| t.id()).collect::<Vec<_>>()), state_root: state.root(),
            tx_count: included.len() as u32, proposer: key.public(),
        };
        let sig = Block::sign_header(&header, key);
        Block { header, sig, txs: included, commit: vec![] }
    }

    /// Produces a block as the only validator, without voting. For networks with one node.
    pub fn produce(&mut self, key: &Keypair, now_ms: u64) -> Result<Option<Block>, ChainError> {
        if self.validators.len() != 1 || self.proposer_for(self.height() + 1) != key.public() { return Ok(None); }
        let mut b = self.build_block(key, now_ms);
        // with one validator its own precommit is the commit certificate
        let v = crate::consensus::sign_vote(key, crate::consensus::Kind::Precommit, b.header.height, 0, Some(b.hash()));
        b.commit = vec![CommitSig { voter: v.voter, round: 0, sig: v.sig }];
        self.connect(&b, true)?;
        Ok(Some(b))
    }

    /// Checks a block fully against the current chain. Changes nothing, returns the state after the block.
    /// Who may propose in a given round is checked by consensus; here only that the proposer is a validator.
    pub fn validate(&self, b: &Block) -> Result<State, ChainError> {
        let h = &b.header;
        let bad = |s: &str| Err(ChainError::Invalid(format!("#{}: {s}", h.height)));
        if h.chain_id != self.genesis.chain_id { return bad("another network"); }
        if h.height != self.height() + 1 { return bad("not the next height"); }
        if h.prev != self.head().hash { return bad("does not extend the current chain"); }
        if h.timestamp_ms <= self.head().timestamp_ms { return bad("block time does not increase"); }
        if !self.validators.contains(&h.proposer) { return bad("proposed by someone who is not a validator"); }
        if !b.verify_signature() { return bad("wrong validator signature"); }
        if h.tx_count as usize != b.txs.len() || h.tx_count > self.genesis.max_block_txs { return bad("wrong number of transactions"); }
        if merkle_root(&b.txs.iter().map(|t| t.id()).collect::<Vec<_>>()) != h.tx_root { return bad("wrong tx_root"); }
        let mut state = self.state.clone();
        for t in &b.txs {
            state.apply(t, self.genesis.chain_id, self.next_fee, h.proposer.address()).map_err(|e| ChainError::Invalid(format!("#{}: transaction {}: {e}", h.height, to_hex(&t.id()))))?;
        }
        if state.root() != h.state_root { return bad("wrong state_root"); }
        Ok(state)
    }

    /// Connects a checked block. `persist` writes it to disk (not needed when reading from disk).
    /// Consensus checks the commit certificate before calling this; blocks read from disk are checked in `open`.
    pub fn connect(&mut self, b: &Block, persist: bool) -> Result<(), ChainError> {
        if !crate::consensus::verify_commit(&self.validators, b) {
            return Err(ChainError::Invalid(format!("#{}: invalid commit certificate", b.header.height)));
        }
        let state = self.validate(b)?;
        if persist { self.store.append(&b.encode())?; }
        self.attach(b, state);
        Ok(())
    }
    /// Connects downloaded blocks and waits for the disk once, at the end. Used by full nodes to catch up quickly.
    pub fn connect_batch(&mut self, blocks: &[Block]) -> Result<(), ChainError> {
        for b in blocks {
            if !crate::consensus::verify_commit(&self.validators, b) {
                return Err(ChainError::Invalid(format!("#{}: invalid commit certificate", b.header.height)));
            }
            let state = self.validate(b)?;
            self.store.write(&b.encode())?;
            self.attach(b, state);
        }
        Ok(self.store.sync()?)
    }
    fn attach(&mut self, b: &Block, state: State) {
        self.state = state;
        self.index(b);
        self.mempool.prune(&self.state);
    }

    fn index(&mut self, b: &Block) {
        let h = b.header.height;
        for (i, t) in b.txs.iter().enumerate() {
            let loc = TxLoc { height: h, index: i as u32 };
            self.txs.insert(t.id(), loc);
            let (from, to) = (t.tx.sender(), t.tx.to);
            self.by_address.entry(from).or_default().push(loc);
            if to != from { self.by_address.entry(to).or_default().push(loc); }
            if let Some(op) = &t.tx.nft {
                let id = op.id(&from);
                self.by_nft.entry((id, 0)).or_default().push(loc);
                let serial = if op.is_new_copy() { let n = self.new_copies.entry(id).or_default(); *n += 1; *n } else { op.serial().unwrap_or(0) };
                if serial > 0 {
                    self.by_nft.entry((id, serial)).or_default().push(loc);
                    self.copy_of.insert(t.id(), serial);
                }
            }
        }
        self.total_txs += b.txs.len() as u64;
        self.by_hash.insert(b.hash(), h);
        let elapsed = self.metas.last().map_or(0, |m| b.header.timestamp_ms.saturating_sub(m.timestamp_ms));
        self.metas.push(BlockMeta { hash: b.hash(), timestamp_ms: b.header.timestamp_ms, tx_count: b.header.tx_count, proposer: b.header.proposer, fee: self.next_fee });
        self.next_fee = crate::fee::next(self.next_fee, self.min_fee, b.header.tx_count, elapsed, self.genesis.block_time_ms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Transaction, UNIT};

    pub fn genesis_for(v: &Keypair, rich: &Address) -> Genesis {
        Genesis { chain_id: 7177, name: "Abium".into(), symbol: "ABM".into(), timestamp_ms: 1_700_000_000_000, block_time_ms: 1000, empty_block_ms: 30_000,
            max_block_txs: 5000, min_fee: "0.0001".into(), validators: vec![to_hex(&v.public().0)],
            alloc: vec![Alloc { address: rich.to_string(), balance: "1000000".into() }] }
    }
    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("abium-chain-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn produce_persist_replay() {
        let (v, alice, bob) = (Keypair::generate(), Keypair::generate(), Keypair::generate());
        let dir = tmp("replay");
        let g = genesis_for(&v, &alice.address());
        let fee = parse_abm("0.0001").unwrap();
        let root;
        {
            let mut c = Chain::open(&dir, g.clone()).unwrap();
            assert_eq!(c.height(), 0);
            for n in 0..3 {
                let t = Transaction { chain_id: 7177, nonce: n, from: alice.public(), to: bob.address(), amount: 10 * UNIT, fee, memo: vec![], timestamp_ms: 0, nft: None }.sign(&alice);
                c.submit(t).unwrap();
            }
            let b = c.produce(&v, g.timestamp_ms + 1000).unwrap().unwrap();
            assert_eq!(b.txs.len(), 3);
            assert_eq!(c.state.get(&bob.address()).balance, 30 * UNIT);
            assert_eq!(c.state.get(&v.address()).balance, 3 * fee);
            assert!(c.mempool.is_empty());
            c.produce(&v, g.timestamp_ms + 2000).unwrap().unwrap(); // an empty block
            assert_eq!(c.address_txs(&bob.address(), 10, 0).len(), 3);
            // a stranger cannot produce a block
            assert!(c.produce(&Keypair::generate(), g.timestamp_ms + 3000).unwrap().is_none());
            root = c.state.root();
        }
        // after a restart everything is rebuilt by checking every block on disk
        let c = Chain::open(&dir, g.clone()).unwrap();
        assert_eq!(c.height(), 2);
        assert_eq!(c.state.root(), root);
        assert_eq!(c.total_txs(), 3);
        // this data does not open with another genesis
        let mut other = g.clone(); other.chain_id = 1;
        assert!(Chain::open(&dir, other).is_err());
        std::fs::remove_dir_all(dir).ok();
    }

    /// Two buyers in one block: the item goes to one of them, the other pays nothing and does not block the queue.
    #[test]
    fn one_item_two_buyers() {
        use crate::nft::{item_id, NftOp};
        let (v, seller, x, y) = (Keypair::generate(), Keypair::generate(), Keypair::generate(), Keypair::generate());
        let dir = tmp("nft");
        let mut g = genesis_for(&v, &seller.address());
        for k in [&x, &y] { g.alloc.push(Alloc { address: k.address().to_string(), balance: "100".into() }); }
        let fee = parse_abm("0.0001").unwrap();
        let id = item_id(&seller.address(), &[7; 32]);
        let tx = |k: &Keypair, nonce, to: Address, amount, fee, nft| Transaction { chain_id: 7177, nonce, from: k.public(), to, amount, fee, memo: vec![], timestamp_ms: 0, nft }.sign(k);
        let root;
        {
            let mut c = Chain::open(&dir, g.clone()).unwrap();
            c.submit(tx(&seller, 0, seller.address(), 0, fee, Some(NftOp::Mint { content: [7; 32], name: "Hippo".into(), price: 10 * UNIT }))).unwrap();
            // not issued yet: a purchase is refused at once
            assert!(c.submit(tx(&x, 0, seller.address(), 10 * UNIT, fee, Some(NftOp::Buy { id }))).is_err());
            c.produce(&v, g.timestamp_ms + 1000).unwrap().unwrap();
            c.submit(tx(&x, 0, seller.address(), 10 * UNIT, fee * 3, Some(NftOp::Buy { id }))).unwrap();
            c.submit(tx(&y, 0, seller.address(), 10 * UNIT, fee * 2, Some(NftOp::Buy { id }))).unwrap();
            let b = c.produce(&v, g.timestamp_ms + 2000).unwrap().unwrap();
            assert_eq!(b.txs.len(), 1);
            assert_eq!(c.state.nfts().get(&id).unwrap().owner, x.address());
            assert_eq!(c.state.get(&x.address()).balance, 90 * UNIT - fee * 3);
            assert_eq!(c.state.get(&y.address()).balance, 100 * UNIT);
            assert!(c.mempool.is_empty());
            // y can go on with ordinary transfers
            c.submit(tx(&y, 0, seller.address(), UNIT, fee, None)).unwrap();
            assert_eq!(c.produce(&v, g.timestamp_ms + 3000).unwrap().unwrap().txs.len(), 1);
            assert_eq!(c.nft_txs(&id, 0, 10).iter().map(|(t, _)| t.tx.nft.as_ref().unwrap().kind()).collect::<Vec<_>>(), ["buy", "mint"]);
            root = c.state.root();
        }
        {
            let c = Chain::open(&dir, g.clone()).unwrap();
            assert_eq!(c.state.root(), root);
            assert_eq!(c.state.nfts().get(&id).unwrap().owner, x.address());
        }
        // an edition: both buyers in one block get a copy, each with its own number
        let id = item_id(&seller.address(), &[8; 32]);
        let root = {
            let mut c = Chain::open(&dir, g.clone()).unwrap();
            c.submit(tx(&seller, 1, seller.address(), 0, fee, Some(NftOp::Edition { content: [8; 32], name: "Hippo".into(), price: UNIT, supply: 300_000 }))).unwrap();
            c.produce(&v, g.timestamp_ms + 4000).unwrap().unwrap();
            c.submit(tx(&x, 1, seller.address(), UNIT, fee * 3, Some(NftOp::BuyCopy { id, serial: 0 }))).unwrap();
            c.submit(tx(&y, 1, seller.address(), UNIT, fee * 2, Some(NftOp::BuyCopy { id, serial: 0 }))).unwrap();
            assert_eq!(c.produce(&v, g.timestamp_ms + 5000).unwrap().unwrap().txs.len(), 2);
            c.submit(tx(&x, 2, y.address(), 0, fee, Some(NftOp::GiveCopy { id, serial: 1 }))).unwrap();
            c.produce(&v, g.timestamp_ms + 6000).unwrap().unwrap();
            c.state.root()
        };
        let c = Chain::open(&dir, g).unwrap();
        assert_eq!(c.state.root(), root);
        assert!(c.state.nfts().edition(&id).unwrap().copies().all(|(_, k)| k.owner == y.address()));
        let kinds = |n| c.nft_txs(&id, n, 10).iter().map(|(t, _)| (t.tx.nft.as_ref().unwrap().kind(), c.copy_of(&t.id()))).collect::<Vec<_>>();
        assert_eq!(kinds(0), [("give", Some(1)), ("buy", Some(2)), ("buy", Some(1)), ("edition", None)]);
        assert_eq!(kinds(1), [("give", Some(1)), ("buy", Some(1))]);
        assert_eq!(kinds(2), [("buy", Some(2))]);
        std::fs::remove_dir_all(dir).ok();
    }

    /// Load raises the fee, a cheap transfer waits in the queue and passes once the load drops; a restart gives the same result.
    #[test]
    fn fee_follows_load_and_replays() {
        let (v, alice, bob) = (Keypair::generate(), Keypair::generate(), Keypair::generate());
        let many: Vec<Keypair> = (0..200).map(|_| Keypair::generate()).collect();
        let dir = tmp("fee");
        let mut g = genesis_for(&v, &alice.address());
        g.alloc.extend(many.iter().map(|k| Alloc { address: k.address().to_string(), balance: "1000".into() }));
        let floor = parse_abm("0.0001").unwrap();
        let tx = |k: &Keypair, nonce, fee| Transaction { chain_id: 7177, nonce, from: k.public(), to: bob.address(), amount: UNIT, fee, memo: vec![], timestamp_ms: 0, nft: None }.sign(k);
        let mut c = Chain::open(&dir, g.clone()).unwrap();
        let mut ts = g.timestamp_ms;
        assert_eq!((c.next_fee(), c.suggested_fee()), (floor, floor));
        for n in 0..5u64 {
            for k in &many { c.submit(tx(k, n, UNIT / 100)).unwrap(); }
            if n == 0 { c.submit(tx(&alice, 0, floor)).unwrap(); } // calm network: the floor is enough
            ts += 1000;
            let before = c.next_fee();
            assert!(c.produce(&v, ts).unwrap().unwrap().txs.len() >= 200);
            assert!(c.next_fee() > before && c.next_fee() <= before + before / 8 + crate::fee::STEP);
        }
        let high = c.next_fee();
        assert!(high > floor * 17 / 10);
        // the old price is no longer accepted, the suggested one is
        assert!(matches!(c.submit(tx(&alice, 1, floor)), Err(ChainError::Tx(TxError::FeeTooLow { min })) if min == high));
        c.submit(tx(&alice, 1, high)).unwrap();
        // the price rose before the transfer got into a block: it waits instead of being lost
        for k in &many { c.submit(tx(k, 5, UNIT / 100)).unwrap(); }
        c.next_fee += crate::fee::STEP * 20;
        ts += 1000;
        let b = c.produce(&v, ts).unwrap().unwrap();
        assert!(b.txs.iter().all(|t| t.tx.sender() != alice.address()));
        assert_eq!(c.mempool.len(), 1);
        for _ in 0..60 { ts += 1000; c.produce(&v, ts).unwrap().unwrap(); }
        assert!(c.mempool.is_empty());
        assert_eq!(c.next_fee(), floor);
        assert_eq!(c.state.get(&alice.address()).nonce, 2);
        assert_eq!(c.state.total_supply(), g.initial_state().unwrap().total_supply());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn fee_is_the_same_after_restart() {
        let v = Keypair::generate();
        let many: Vec<Keypair> = (0..120).map(|_| Keypair::generate()).collect();
        let dir = tmp("fee2");
        let mut g = genesis_for(&v, &many[0].address());
        g.alloc = many.iter().map(|k| Alloc { address: k.address().to_string(), balance: "1000".into() }).collect();
        let (fee, metas);
        {
            let mut c = Chain::open(&dir, g.clone()).unwrap();
            for n in 0..4u64 {
                for k in &many { c.submit(Transaction { chain_id: 7177, nonce: n, from: k.public(), to: v.address(), amount: 1, fee: c.suggested_fee(), memo: vec![], timestamp_ms: 0, nft: None }.sign(k)).unwrap(); }
                assert_eq!(c.produce(&v, g.timestamp_ms + 1000 * (n + 1)).unwrap().unwrap().txs.len(), 120);
            }
            fee = c.next_fee(); metas = (0..=4).map(|h| c.meta(h).unwrap().fee).collect::<Vec<_>>();
        }
        let c = Chain::open(&dir, g).unwrap();
        assert_eq!(c.next_fee(), fee);
        assert_eq!((0..=4).map(|h| c.meta(h).unwrap().fee).collect::<Vec<_>>(), metas);
        assert!(fee > metas[1]);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn rejects_forged_blocks() {
        let (v, alice) = (Keypair::generate(), Keypair::generate());
        let dir = tmp("forged");
        let g = genesis_for(&v, &alice.address());
        let mut c = Chain::open(&dir, g.clone()).unwrap();
        let mut c2 = Chain::open(&tmp("forged2"), g.clone()).unwrap();
        let b = c2.produce(&v, g.timestamp_ms + 1000).unwrap().unwrap();
        // a changed state_root breaks the signature
        let mut x = b.clone(); x.header.state_root = [9; 32];
        assert!(c.connect(&x, true).is_err());
        // a block signed by someone who is not a validator
        let evil = Keypair::generate();
        let mut y = b.clone(); y.header.proposer = evil.public(); y.sig = Block::sign_header(&y.header, &evil);
        assert!(c.connect(&y, true).is_err());
        c.connect(&b, true).unwrap();
        assert!(c.connect(&b, true).is_err()); // the same block cannot be connected twice
        std::fs::remove_dir_all(dir).ok();
    }

    /// A full node takes a batch of genuine blocks, refuses a forged one and keeps everything after a restart.
    #[test]
    fn a_batch_is_verified_block_by_block() {
        let v = Keypair::generate();
        let g = genesis_for(&v, &Keypair::generate().address());
        let (da, db) = (tmp("batch-a"), tmp("batch-b"));
        let mut a = Chain::open(&da, g.clone()).unwrap();
        for i in 1..=5 { a.produce(&v, g.timestamp_ms + i * 1000).unwrap().unwrap(); }
        let mut blocks: Vec<Block> = a.raw_blocks(1, 100, 1 << 20).iter().map(|b| Block::decode(b).unwrap()).collect();
        assert_eq!(blocks.len(), 5);
        let genuine = blocks[3].clone();
        blocks[3].commit[0].sig[0] ^= 1;
        let mut b = Chain::open(&db, g.clone()).unwrap();
        assert!(b.connect_batch(&blocks).is_err());
        assert_eq!(b.height(), 3, "everything before the forged block is kept");
        b.connect_batch(&[genuine, blocks[4].clone()]).unwrap();
        drop(b);
        let b = Chain::open(&db, g).unwrap();
        assert_eq!((b.height(), b.head().hash), (5, a.head().hash));
        for d in [da, db] { std::fs::remove_dir_all(&d).ok(); }
    }
}
