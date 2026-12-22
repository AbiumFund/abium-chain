//! The Abium chain: genesis, checking and connecting blocks, block production by validators (Proof of Authority), indexes.

use crate::codec::to_hex;
use crate::crypto::{hash, Address, Hash, Keypair, PublicKey};
use crate::gov::Governance;
use crate::mempool::{Mempool, PoolError};
use crate::mining::{Mining, INTERVAL_MS, POOL};
use crate::state::{State, TxError};
use crate::store::BlockFile;
use crate::types::{merkle_root, parse_abm, Block, CommitSig, Header, SignedTx, BLOCK_VERSION, BLOCK_VERSION_SOLO};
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
    /// Public keys of the first validators (hex). They take turns producing blocks and vote on later changes, see gov.rs.
    pub validators: Vec<String>,
    pub alloc: Vec<Alloc>,
    /// How long a change of the validator set waits after the vote. Seven days if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub governance_delay_ms: Option<u64>,
    /// How often a reward for a proof of work is expected. Five minutes if absent; for test networks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mining_interval_ms: Option<u64>,
    /// Version of block 0. Mainnet began with 1, before validators could vote. The block itself commits to it.
    #[serde(default = "current_version", skip_serializing)]
    pub block_version: u8,
}
fn current_version() -> u8 {
    BLOCK_VERSION
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Alloc {
    pub address: String,
    pub balance: String,
}

#[derive(Debug)]
pub enum ChainError {
    Tx(TxError),
    Pool(PoolError),
    Invalid(String),
    Io(std::io::Error),
}
impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChainError::Tx(e) => write!(f, "{e}"),
            ChainError::Pool(e) => write!(
                f,
                "{}",
                match e {
                    PoolError::Duplicate => "this transaction is already waiting",
                    PoolError::Full => "the transaction queue is full, try again later",
                    PoolError::SenderFull => "too many unconfirmed transactions from this address",
                    PoolError::NonceTooLow => "nonce already used",
                    PoolError::Unfunded => "not enough funds for this transfer and those already waiting",
                    PoolError::NonceGap => "nonce gap: send the earlier transactions first",
                }
            ),
            ChainError::Invalid(s) => write!(f, "invalid block: {s}"),
            ChainError::Io(e) => write!(f, "disk: {e}"),
        }
    }
}
impl From<std::io::Error> for ChainError {
    fn from(e: std::io::Error) -> Self {
        ChainError::Io(e)
    }
}

/// Where a transaction is: the block and its position there.
#[derive(Clone, Copy, Debug)]
pub struct TxLoc {
    pub height: u64,
    pub index: u32,
}

/// Short block facts kept in memory, so that lists and status need no disk reads.
#[derive(Clone, Debug)]
pub struct BlockMeta {
    pub hash: Hash,
    pub timestamp_ms: u64,
    pub tx_count: u32,
    pub proposer: PublicKey,
    pub fee: u128,
    /// Transactions in all blocks up to and including this one.
    pub total: u64,
    pub version: u8,
}

pub struct Chain {
    pub genesis: Genesis,
    /// The floor from genesis: the fee never goes below it.
    pub min_fee: u128,
    /// Minimum fee of the next block, depends on load (see fee.rs).
    next_fee: u128,
    /// All ABM. Nothing creates or destroys any, so the sum from genesis holds for every block; `open` checks that.
    pub supply: u128,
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
    /// What a proof of work was paid.
    rewards: HashMap<Hash, u128>,
    /// Heights of blocks with transactions: lists skip the empty ones.
    busy: Vec<u64>,
}

impl Genesis {
    /// Refuses parameters that would make the network unsafe or unable to work.
    pub fn check(&self) -> Result<(), String> {
        let keys = self.validator_keys()?;
        if keys.len() > 1000 {
            return Err("too many validators".into());
        }
        for (i, k) in keys.iter().enumerate() {
            if !k.is_valid() {
                return Err(format!("invalid validator key {}", to_hex(&k.0)));
            }
            if keys[..i].contains(k) {
                return Err(format!("validator {} is listed twice", to_hex(&k.0)));
            }
        }
        if self.max_block_txs == 0 || self.max_block_txs > crate::types::MAX_BLOCK_TXS {
            return Err("max_block_txs is out of range".into());
        }
        if self.block_time_ms == 0 || self.empty_block_ms < self.block_time_ms {
            return Err("invalid block interval".into());
        }
        let mut total = 0u128;
        for a in &self.alloc {
            total = parse_abm(&a.balance).and_then(|v| total.checked_add(v)).ok_or("the initial supply is too large")?;
        }
        Ok(())
    }
    pub fn validator_keys(&self) -> Result<Vec<PublicKey>, String> {
        if self.validators.is_empty() {
            return Err("no validators in genesis".into());
        }
        self.validators
            .iter()
            .map(|v| {
                let b = crate::codec::from_hex(v).filter(|b| b.len() == 32).ok_or(format!("invalid validator key {v}"))?;
                Ok(PublicKey(b.try_into().unwrap()))
            })
            .collect()
    }
    pub fn initial_state(&self) -> Result<State, String> {
        let mut s = State::default();
        s.set_governance(Governance::new(self.validator_keys()?, self.governance_delay_ms.unwrap_or(crate::gov::DEFAULT_DELAY_MS)));
        s.set_mining(Mining::new(self.id(), self.mining_interval_ms.unwrap_or(INTERVAL_MS)));
        for a in &self.alloc {
            let addr = Address::parse(&a.address).map_err(|e| format!("{}: {e}", a.address))?;
            let v = parse_abm(&a.balance).ok_or(format!("invalid amount {}", a.balance))?;
            s.credit(addr, v).map_err(|e| e.to_string())?;
        }
        s.end_block(self.timestamp_ms);
        Ok(s)
    }
    /// The hash of all parameters and initial balances.
    fn id(&self) -> Hash {
        hash("genesis", serde_json::to_string(self).unwrap().as_bytes())
    }
    /// Block 0 is unsigned. Its hash covers the whole genesis, so two networks cannot be confused.
    pub fn block(&self, state: &State) -> Block {
        let id = self.id();
        let header = Header {
            version: self.block_version,
            chain_id: self.chain_id,
            height: 0,
            prev: id,
            timestamp_ms: self.timestamp_ms,
            tx_root: merkle_root(&[]),
            state_root: state.root(),
            tx_count: 0,
            proposer: PublicKey([0; 32]),
        };
        Block { header, sig: [0; 64], txs: vec![], commit: vec![] }
    }
}

impl Chain {
    /// Opens a chain from its data directory: reads every block, checks it again and executes it.
    pub fn open(dir: &Path, genesis: Genesis) -> Result<Self, ChainError> {
        genesis.check().map_err(ChainError::Invalid)?;
        let min_fee = parse_abm(&genesis.min_fee).ok_or_else(|| ChainError::Invalid("min_fee".into()))?;
        let state = genesis.initial_state().map_err(ChainError::Invalid)?;
        let store = BlockFile::open(&dir.join("blocks.dat"))?;
        let mut chain = Chain {
            genesis,
            min_fee,
            next_fee: min_fee,
            supply: state.total_supply(),
            state,
            mempool: Mempool::default(),
            store,
            metas: vec![],
            by_hash: HashMap::new(),
            txs: HashMap::new(),
            by_address: HashMap::new(),
            by_nft: HashMap::new(),
            copy_of: HashMap::new(),
            new_copies: HashMap::new(),
            rewards: HashMap::new(),
            busy: vec![],
        };
        let g = chain.genesis.block(&chain.state);
        if chain.store.count() == 0 {
            chain.store.append(&g.encode())?;
            chain.index(&g);
        } else {
            let first = Block::decode(&chain.store.read(0)?.unwrap_or_default()).map_err(|e| ChainError::Invalid(e.to_string()))?;
            if first.hash() != g.hash() {
                return Err(ChainError::Invalid("block 0 on disk does not match genesis.json: this data belongs to another network".into()));
            }
            chain.index(&first);
            for i in 1..chain.store.count() {
                let b = Block::decode(&chain.store.read(i)?.unwrap_or_default()).map_err(|e| ChainError::Invalid(format!("block {i}: {e}")))?;
                chain.connect(&b, false)?;
            }
        }
        if chain.state.total_supply() != chain.supply {
            return Err(ChainError::Invalid("the sum of all balances has changed".into()));
        }
        Ok(chain)
    }

    pub fn height(&self) -> u64 {
        self.metas.len() as u64 - 1
    }
    pub fn head(&self) -> &BlockMeta {
        self.metas.last().unwrap()
    }
    pub fn meta(&self, h: u64) -> Option<&BlockMeta> {
        self.metas.get(h as usize)
    }
    /// The validators that make the next block.
    pub fn validators(&self) -> &[PublicKey] {
        self.state.governance().validators()
    }
    /// Minimum fee of the next block and the fee a wallet should offer.
    pub fn next_fee(&self) -> u128 {
        self.next_fee
    }
    pub fn suggested_fee(&self) -> u128 {
        crate::fee::suggested(self.next_fee, self.min_fee)
    }
    pub fn total_txs(&self) -> u64 {
        self.metas.last().map_or(0, |m| m.total)
    }
    /// First height whose block is not older than `ms`. Block times only grow, so this is a binary search.
    pub fn first_since(&self, ms: u64) -> u64 {
        self.metas.partition_point(|m| m.timestamp_ms < ms) as u64
    }
    /// Transactions in the blocks `from..to`, without visiting them.
    pub fn txs_between(&self, from: u64, to: u64) -> u64 {
        let before = |h: u64| h.checked_sub(1).and_then(|i| self.meta(i.min(self.height()))).map_or(0, |m| m.total);
        before(to).saturating_sub(before(from))
    }
    /// The latest transactions of the network, newest first.
    pub fn recent_txs(&self, limit: usize) -> Vec<(SignedTx, TxLoc)> {
        let mut out = Vec::new();
        for h in self.busy.iter().rev() {
            let Some(b) = self.block(*h) else { break };
            out.extend(b.txs.iter().enumerate().rev().take(limit - out.len()).map(|(i, t)| (t.clone(), TxLoc { height: *h, index: i as u32 })));
            if out.len() >= limit {
                break;
            }
        }
        out
    }
    /// Whose turn it is to propose at this height and round. Rounds above 0 are for when the previous proposer is silent.
    pub fn proposer_for_round(&self, height: u64, round: u32) -> PublicKey {
        let v = self.validators();
        v[((height + round as u64) % v.len() as u64) as usize]
    }
    pub fn proposer_for(&self, height: u64) -> PublicKey {
        self.proposer_for_round(height, 0)
    }

    pub fn block(&self, h: u64) -> Option<Block> {
        self.store.read(h as usize).ok().flatten().and_then(|b| Block::decode(&b).ok())
    }
    /// Encoded blocks starting at `from`: at most `count`, and no more than `bytes` in total except for the first one.
    pub fn raw_blocks(&self, from: u64, count: usize, bytes: usize) -> Vec<Vec<u8>> {
        let (mut out, mut size) = (Vec::new(), 0);
        for h in (from..=self.height()).take(count) {
            let Ok(Some(b)) = self.store.read(h as usize) else { break };
            size += b.len();
            if !out.is_empty() && size > bytes {
                break;
            }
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
        list.iter()
            .rev()
            .skip(offset)
            .take(limit)
            .filter_map(|loc| {
                if last.as_ref().map(|b| b.header.height) != Some(loc.height) {
                    last = self.block(loc.height);
                }
                last.as_ref().and_then(|b| b.txs.get(loc.index as usize)).map(|t| (t.clone(), *loc))
            })
            .collect()
    }
    /// Everything that happened to an NFT, newest first.
    pub fn nft_txs(&self, id: &Hash, serial: u32, limit: usize) -> Vec<(SignedTx, TxLoc)> {
        let Some(list) = self.by_nft.get(&(*id, serial)) else { return vec![] };
        list.iter()
            .rev()
            .take(limit)
            .filter_map(|l| self.block(l.height).and_then(|b| b.txs.get(l.index as usize).cloned()).map(|t| (t, *l)))
            .collect()
    }
    pub fn copy_of(&self, tx: &Hash) -> Option<u32> {
        self.copy_of.get(tx).copied()
    }
    pub fn reward_of(&self, tx: &Hash) -> Option<u128> {
        self.rewards.get(tx).copied()
    }
    pub fn address_tx_count(&self, a: &Address) -> usize {
        self.by_address.get(a).map_or(0, |l| l.len())
    }

    /// Accepts a transaction into the queue.
    pub fn submit(&mut self, tx: SignedTx) -> Result<Hash, ChainError> {
        if !tx.verify_signature() {
            return Err(ChainError::Tx(TxError::BadSignature));
        }
        if tx.tx.mine.is_some() {
            self.check_proof(&tx)?;
            self.state.mining().check_work(&tx.tx, self.state.now()).map_err(ChainError::Tx)?;
        }
        self.submit_verified(tx)
    }
    /// Everything about a proof of work except the work itself: cheap, and it keeps junk from costing any.
    pub fn check_proof(&self, tx: &SignedTx) -> Result<(), ChainError> {
        self.state.check_with(tx, self.genesis.chain_id, self.next_fee, false).map_err(ChainError::Tx)
    }
    /// The same for a transaction whose signature and work have already been checked, so that nobody waits for that.
    pub fn submit_verified(&mut self, tx: SignedTx) -> Result<Hash, ChainError> {
        if tx.tx.memo.len() > crate::types::MEMO_MAX {
            return Err(ChainError::Invalid("the memo is too long".into()));
        }
        let base = self.state.get(&tx.tx.sender()).nonce;
        // a proof of work costs its sender nothing, so it may not wait behind others in the queue
        if tx.tx.nonce == base || tx.tx.mine.is_some() {
            self.state.check_with(&tx, self.genesis.chain_id, self.next_fee, false).map_err(ChainError::Tx)?;
        } else {
            if tx.tx.chain_id != self.genesis.chain_id {
                return Err(ChainError::Tx(TxError::WrongChain));
            }
            if tx.tx.fee < self.next_fee {
                return Err(ChainError::Tx(TxError::FeeTooLow { min: self.next_fee }));
            }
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
            if state.apply_with(&t, self.genesis.chain_id, self.next_fee, key.address(), false).is_ok() {
                included.push(t);
            }
        }
        state.end_block(ts);
        let header = Header {
            version: BLOCK_VERSION,
            chain_id: self.genesis.chain_id,
            height,
            prev: self.head().hash,
            timestamp_ms: ts,
            tx_root: merkle_root(&included.iter().map(|t| t.id()).collect::<Vec<_>>()),
            state_root: state.root(),
            tx_count: included.len() as u32,
            proposer: key.public(),
        };
        let sig = Block::sign_header(&header, key);
        Block { header, sig, txs: included, commit: vec![] }
    }

    /// Produces a block as the only validator, without voting. For networks with one node.
    pub fn produce(&mut self, key: &Keypair, now_ms: u64) -> Result<Option<Block>, ChainError> {
        if self.validators().len() != 1 || self.proposer_for(self.height() + 1) != key.public() {
            return Ok(None);
        }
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
        if h.chain_id != self.genesis.chain_id {
            return bad("another network");
        }
        if h.version < self.head().version {
            return bad("a block without votes after blocks with votes");
        }
        if h.height != self.height() + 1 {
            return bad("not the next height");
        }
        if h.prev != self.head().hash {
            return bad("does not extend the current chain");
        }
        if h.timestamp_ms <= self.head().timestamp_ms {
            return bad("block time does not increase");
        }
        if !self.validators().contains(&h.proposer) {
            return bad("proposed by someone who is not a validator");
        }
        if !b.verify_signature() {
            return bad("wrong validator signature");
        }
        if h.tx_count as usize != b.txs.len() || h.tx_count > self.genesis.max_block_txs {
            return bad("wrong number of transactions");
        }
        if merkle_root(&b.txs.iter().map(|t| t.id()).collect::<Vec<_>>()) != h.tx_root {
            return bad("wrong tx_root");
        }
        let mut state = self.state.clone();
        for t in &b.txs {
            state
                .apply(t, self.genesis.chain_id, self.next_fee, h.proposer.address())
                .map_err(|e| ChainError::Invalid(format!("#{}: transaction {}: {e}", h.height, to_hex(&t.id()))))?;
        }
        state.end_block(h.timestamp_ms);
        if state.root() != h.state_root {
            return bad("wrong state_root");
        }
        Ok(state)
    }

    /// Is the block backed by the validators? Blocks of version 1 carry no votes: the signature of the proposer decides
    /// (`validate` checks it), and that is enough only as long as there is a single validator.
    fn is_final(&self, b: &Block) -> bool {
        if b.header.version == BLOCK_VERSION_SOLO {
            return self.validators().len() == 1 && b.commit.is_empty();
        }
        crate::consensus::verify_commit(self.validators(), b)
    }

    /// Connects a checked block. `persist` writes it to disk (not needed when reading from disk).
    /// Consensus checks the commit certificate before calling this; blocks read from disk are checked in `open`.
    pub fn connect(&mut self, b: &Block, persist: bool) -> Result<(), ChainError> {
        if !self.is_final(b) {
            return Err(ChainError::Invalid(format!("#{}: invalid commit certificate", b.header.height)));
        }
        let state = self.validate(b)?;
        if persist {
            self.store.append(&b.encode())?;
        }
        self.attach(b, state);
        Ok(())
    }
    /// Connects downloaded blocks and waits for the disk once, at the end. Used by full nodes to catch up quickly.
    pub fn connect_batch(&mut self, blocks: &[Block]) -> Result<(), ChainError> {
        for b in blocks {
            if !self.is_final(b) {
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
            if to != from {
                self.by_address.entry(to).or_default().push(loc);
            }
            if t.tx.mine.is_some() {
                // the coins come from the pool, and there is one reward per block
                self.by_address.entry(POOL).or_default().push(loc);
                self.rewards.insert(t.id(), self.state.mining().last_reward());
            }
            if let Some(op) = t.tx.nft.as_ref().filter(|op| **op != crate::nft::NftOp::Seal) {
                let id = op.id(&from);
                self.by_nft.entry((id, 0)).or_default().push(loc);
                let serial = if op.is_new_copy() {
                    let n = self.new_copies.entry(id).or_default();
                    *n += 1;
                    *n
                } else {
                    op.serial().unwrap_or(0)
                };
                if serial > 0 {
                    self.by_nft.entry((id, serial)).or_default().push(loc);
                    self.copy_of.insert(t.id(), serial);
                }
            }
        }
        if !b.txs.is_empty() {
            self.busy.push(h);
        }
        self.by_hash.insert(b.hash(), h);
        let elapsed = self.metas.last().map_or(0, |m| b.header.timestamp_ms.saturating_sub(m.timestamp_ms));
        self.metas.push(BlockMeta {
            hash: b.hash(),
            timestamp_ms: b.header.timestamp_ms,
            tx_count: b.header.tx_count,
            proposer: b.header.proposer,
            fee: self.next_fee,
            total: self.total_txs() + b.txs.len() as u64,
            version: b.header.version,
        });
        self.next_fee = crate::fee::next(self.next_fee, self.min_fee, b.header.tx_count, elapsed, self.genesis.block_time_ms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Transaction, UNIT};

    pub fn genesis_for(v: &Keypair, rich: &Address) -> Genesis {
        Genesis {
            chain_id: 7177,
            name: "Abium".into(),
            symbol: "ABM".into(),
            timestamp_ms: 1_700_000_000_000,
            block_time_ms: 1000,
            empty_block_ms: 30_000,
            max_block_txs: 5000,
            min_fee: "0.0001".into(),
            validators: vec![to_hex(&v.public().0)],
            alloc: vec![Alloc { address: rich.to_string(), balance: "1000000".into() }],
            governance_delay_ms: None,
            mining_interval_ms: None,
            block_version: BLOCK_VERSION,
        }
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
                let t = Transaction {
                    chain_id: 7177,
                    nonce: n,
                    from: alice.public(),
                    to: bob.address(),
                    amount: 10 * UNIT,
                    fee,
                    memo: vec![],
                    timestamp_ms: 0,
                    nft: None,
                    gov: None,
                    lock: None,
                    mine: None,
                }
                .sign(&alice);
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
        let mut other = g.clone();
        other.chain_id = 1;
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
        for k in [&x, &y] {
            g.alloc.push(Alloc { address: k.address().to_string(), balance: "100".into() });
        }
        let fee = parse_abm("0.0001").unwrap();
        let id = item_id(&seller.address(), &[7; 32]);
        let tx = |k: &Keypair, nonce, to: Address, amount, fee, nft| {
            Transaction {
                chain_id: 7177,
                nonce,
                from: k.public(),
                to,
                amount,
                fee,
                memo: vec![],
                timestamp_ms: 0,
                nft,
                gov: None,
                lock: None,
                mine: None,
            }
            .sign(k)
        };
        let root;
        {
            let mut c = Chain::open(&dir, g.clone()).unwrap();
            c.submit(tx(&seller, 0, seller.address(), 0, fee, Some(NftOp::Mint { content: [7; 32], name: "Hippo".into(), price: 10 * UNIT })))
                .unwrap();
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
            c.submit(tx(
                &seller,
                1,
                seller.address(),
                0,
                fee,
                Some(NftOp::Edition { content: [8; 32], name: "Hippo".into(), price: UNIT, supply: 300_000 }),
            ))
            .unwrap();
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

    /// Two miners find a proof for the same round: one is paid, the other goes on. Junk never enters the queue, the
    /// pool gets a history, and a restart gives the same result.
    #[test]
    fn mining_through_queue_blocks_and_restart() {
        use crate::mining::{meets, Proof, Worker, SHARE};
        let (v, rich, x, y) = (Keypair::generate(), Keypair::generate(), Keypair::generate(), Keypair::generate());
        let (dir, cold) = (tmp("mine"), Address([8; 20]));
        let g = genesis_for(&v, &rich.address());
        let (t0, fee) = (g.timestamp_ms, parse_abm("0.0001").unwrap());
        let tx = |k: &Keypair, nonce, to, amount, fee, mine| {
            Transaction {
                chain_id: 7177,
                nonce,
                from: k.public(),
                to,
                amount,
                fee,
                memo: vec![],
                timestamp_ms: 0,
                nft: None,
                gov: None,
                lock: None,
                mine,
            }
            .sign(k)
        };
        let search = |c: &Chain, k: &Keypair, good: bool| {
            let (m, mut w) = (c.state.mining(), Worker::default());
            let mut all = (0..).map(|counter| Proof { seed: *m.seed(), counter });
            all.find(|p| meets(&w.output(p, &k.public(), &cold), m.difficulty(c.state.now())) == good)
        };
        let root = {
            let mut c = Chain::open(&dir, g.clone()).unwrap();
            let p = search(&c, &x, true);
            assert!(c.submit(tx(&x, 0, cold, 0, fee, p)).is_err(), "the pool is still empty");
            c.submit(tx(&rich, 0, POOL, 600 * UNIT, fee, None)).unwrap();
            c.produce(&v, t0 + 1000).unwrap().unwrap();
            // not enough work, or behind something else in the queue, where it could not be checked
            assert!(c.submit(tx(&x, 0, cold, 0, fee, search(&c, &x, false))).is_err());
            assert!(c.submit(tx(&x, 1, cold, 0, fee, p)).is_err());
            assert!(c.mempool.is_empty());
            let (first, second) = (tx(&x, 0, cold, 0, fee, p), tx(&y, 0, cold, 0, fee * 2, search(&c, &y, true)));
            c.submit(first.clone()).unwrap();
            c.submit(second.clone()).unwrap();
            assert_eq!(c.produce(&v, t0 + 2000).unwrap().unwrap().txs, vec![second.clone()]);
            assert!(c.mempool.is_empty() && c.tx(&first.id()).is_none(), "the round is over");
            let reward = 600 * UNIT / SHARE;
            assert_eq!((c.reward_of(&second.id()), c.state.get(&cold).balance), (Some(reward), reward - 2 * fee));
            let shown = crate::rpc::tx_json(&second, None, &c);
            assert_eq!((shown["from"].as_str(), shown["amount"].as_str()), (Some(&*POOL.to_string()), Some(&*(reward - 2 * fee).to_string())));
            c.submit(tx(&x, 0, cold, 0, fee, search(&c, &x, true))).unwrap();
            c.produce(&v, t0 + 3000).unwrap().unwrap();
            assert_eq!(c.address_tx_count(&POOL), 3);
            c.state.root()
        };
        let c = Chain::open(&dir, g).unwrap();
        assert_eq!((c.state.root(), c.state.mining().count(), c.address_tx_count(&POOL)), (root, 2, 3));
        std::fs::remove_dir_all(dir).ok();
    }

    /// Locked coins are out of reach in the queue and in blocks, are released by the time of the blocks, and a restart
    /// gives the same result.
    #[test]
    fn locks_through_queue_blocks_and_restart() {
        use crate::lock::Lock;
        let (v, a, b) = (Keypair::generate(), Keypair::generate(), Keypair::generate());
        let dir = tmp("lock");
        let g = genesis_for(&v, &a.address());
        let (t0, fee) = (g.timestamp_ms, parse_abm("0.0001").unwrap());
        let tx = |nonce, to, amount, lock| {
            Transaction {
                chain_id: 7177,
                nonce,
                from: a.public(),
                to,
                amount,
                fee,
                memo: vec![],
                timestamp_ms: 0,
                nft: None,
                gov: None,
                lock,
                mine: None,
            }
            .sign(&a)
        };
        let (total, me) = (Chain::open(&dir, g.clone()).unwrap().state.get(&a.address()).balance, a.address());
        let l = Lock { amount: total / 2, start: t0, cliff: t0 + 10_000, end: t0 + 20_000 };
        let locked;
        {
            let mut c = Chain::open(&dir, g.clone()).unwrap();
            c.submit(tx(0, me, 0, Some(l))).unwrap();
            // the queue already counts the lock that is still waiting, although each of the two could be paid alone
            assert!(matches!(c.submit(tx(1, b.address(), total / 2, None)), Err(ChainError::Pool(PoolError::Unfunded))));
            c.submit(tx(1, b.address(), total / 2 - 2 * fee, None)).unwrap();
            assert_eq!(c.produce(&v, t0 + 1000).unwrap().unwrap().txs.len(), 2);
            assert_eq!(c.state.available(&me), 0);
            assert_eq!(c.state.get(&me).balance, total / 2);
            assert!(c.submit(tx(2, b.address(), 1, None)).is_err(), "not even the fee can be paid");
            locked = c.state.root();
        }
        {
            let mut c = Chain::open(&dir, g.clone()).unwrap();
            assert_eq!((c.state.root(), c.state.available(&me)), (locked, 0));
            c.produce(&v, t0 + 15_000).unwrap().unwrap();
            assert_eq!(c.state.available(&me), total / 2 - total / 8, "three quarters of the term are over");
            c.submit(tx(2, b.address(), total / 5, None)).unwrap();
            // a block that spends more than is released is refused, whoever signs it
            let mut greedy = c.build_block(&v, t0 + 16_000);
            greedy.txs = vec![tx(2, b.address(), total / 2 - fee, None)];
            greedy.header.tx_root = merkle_root(&[greedy.txs[0].id()]);
            greedy.sig = v.sign(&greedy.header.hash());
            assert!(c.connect(&greedy, true).is_err());
            assert_eq!(c.produce(&v, t0 + 16_000).unwrap().unwrap().txs.len(), 1);
            c.produce(&v, t0 + 20_000).unwrap().unwrap();
            assert_eq!(c.state.available(&me), c.state.get(&me).balance);
        }
        let c = Chain::open(&dir, g).unwrap();
        assert_eq!(c.state.now(), t0 + 20_000);
        assert_eq!(c.state.total_supply(), c.supply);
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
        let tx = |k: &Keypair, nonce, fee| {
            Transaction {
                chain_id: 7177,
                nonce,
                from: k.public(),
                to: bob.address(),
                amount: UNIT,
                fee,
                memo: vec![],
                timestamp_ms: 0,
                nft: None,
                gov: None,
                lock: None,
                mine: None,
            }
            .sign(k)
        };
        let mut c = Chain::open(&dir, g.clone()).unwrap();
        let mut ts = g.timestamp_ms;
        assert_eq!((c.next_fee(), c.suggested_fee()), (floor, floor));
        for n in 0..5u64 {
            for k in &many {
                c.submit(tx(k, n, UNIT / 100)).unwrap();
            }
            if n == 0 {
                c.submit(tx(&alice, 0, floor)).unwrap();
            } // calm network: the floor is enough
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
        for k in &many {
            c.submit(tx(k, 5, UNIT / 100)).unwrap();
        }
        c.next_fee += crate::fee::STEP * 20;
        ts += 1000;
        let b = c.produce(&v, ts).unwrap().unwrap();
        assert!(b.txs.iter().all(|t| t.tx.sender() != alice.address()));
        assert_eq!(c.mempool.len(), 1);
        for _ in 0..60 {
            ts += 1000;
            c.produce(&v, ts).unwrap().unwrap();
        }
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
                for k in &many {
                    c.submit(
                        Transaction {
                            chain_id: 7177,
                            nonce: n,
                            from: k.public(),
                            to: v.address(),
                            amount: 1,
                            fee: c.suggested_fee(),
                            memo: vec![],
                            timestamp_ms: 0,
                            nft: None,
                            gov: None,
                            lock: None,
                            mine: None,
                        }
                        .sign(k),
                    )
                    .unwrap();
                }
                assert_eq!(c.produce(&v, g.timestamp_ms + 1000 * (n + 1)).unwrap().unwrap().txs.len(), 120);
            }
            fee = c.next_fee();
            metas = (0..=4).map(|h| c.meta(h).unwrap().fee).collect::<Vec<_>>();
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
        let mut x = b.clone();
        x.header.state_root = [9; 32];
        assert!(c.connect(&x, true).is_err());
        // a block signed by someone who is not a validator
        let evil = Keypair::generate();
        let mut y = b.clone();
        y.header.proposer = evil.public();
        y.sig = Block::sign_header(&y.header, &evil);
        assert!(c.connect(&y, true).is_err());
        c.connect(&b, true).unwrap();
        assert!(c.connect(&b, true).is_err()); // the same block cannot be connected twice
        std::fs::remove_dir_all(dir).ok();
    }

    /// A full node takes a batch of genuine blocks, refuses a forged one and keeps everything after a restart.
    /// A chain that began without votes, like mainnet, goes on with votes and cannot go back.
    #[test]
    fn blocks_without_votes_are_only_a_beginning() {
        let (v, alice, stranger) = (Keypair::generate(), Keypair::generate(), Keypair::generate());
        let mut g = genesis_for(&v, &alice.address());
        g.block_version = BLOCK_VERSION_SOLO;
        let dir = tmp("solo");
        let mut c = Chain::open(&dir, g.clone()).unwrap();
        let old = |c: &Chain, by: &Keypair, ts: u64| {
            let mut b = c.build_block(by, ts);
            b.header.version = BLOCK_VERSION_SOLO;
            b.sig = Block::sign_header(&b.header, by);
            b
        };
        for i in 1..=3 {
            let b = old(&c, &v, g.timestamp_ms + i * 1000);
            assert_eq!(Block::decode(&b.encode()).unwrap(), b);
            c.connect(&b, true).unwrap();
        }
        assert!(c.connect(&old(&c, &stranger, g.timestamp_ms + 4000), true).is_err());
        let last_old = old(&c, &v, g.timestamp_ms + 4000);
        c.produce(&v, g.timestamp_ms + 4000).unwrap().unwrap();
        assert_eq!(c.head().version, BLOCK_VERSION);
        assert!(c.connect(&old(&c, &v, g.timestamp_ms + 5000), true).is_err(), "went back to blocks without votes");
        assert!(c.connect(&last_old, true).is_err());
        let root = c.state.root();
        drop(c);
        let c = Chain::open(&dir, g.clone()).unwrap();
        assert_eq!((c.height(), c.state.root()), (4, root));
        drop(c);
        // block 0 commits to the version: the same data does not open as a chain that had votes from the start
        g.block_version = BLOCK_VERSION;
        assert!(Chain::open(&dir, g.clone()).is_err());
        // with several validators one signature is never enough
        g.block_version = BLOCK_VERSION_SOLO;
        g.validators.push(to_hex(&stranger.public().0));
        let mut two = Chain::open(&tmp("solo-two"), g.clone()).unwrap();
        assert!(two.connect(&old(&two, &v, g.timestamp_ms + 1000), true).is_err());
    }

    /// Statistics come from running totals. They must equal what a walk over all blocks gives.
    #[test]
    fn statistics_match_a_walk_over_the_blocks() {
        let (v, alice, bob) = (Keypair::generate(), Keypair::generate(), Keypair::generate());
        let g = genesis_for(&v, &alice.address());
        let mut c = Chain::open(&tmp("stats"), g.clone()).unwrap();
        let mut nonce = 0;
        for i in 1..=40u64 {
            for _ in 0..(i * 7 % 4) {
                c.submit(
                    Transaction {
                        chain_id: 7177,
                        nonce,
                        from: alice.public(),
                        to: bob.address(),
                        amount: 1,
                        fee: UNIT / 1000,
                        memo: vec![],
                        timestamp_ms: 0,
                        nft: None,
                        gov: None,
                        lock: None,
                        mine: None,
                    }
                    .sign(&alice),
                )
                .unwrap();
                nonce += 1;
            }
            c.produce(&v, g.timestamp_ms + i * i * 1000).unwrap().unwrap();
        }
        let walk = |from: u64, to: u64| (from..to).filter_map(|h| c.meta(h)).map(|m| m.tx_count as u64).sum::<u64>();
        assert!(nonce > 0 && c.total_txs() == nonce);
        for from in 0..=42 {
            for to in 0..=43 {
                assert_eq!(c.txs_between(from, to), walk(from, to), "{from}..{to}");
            }
        }
        for ms in (0..1_700_000).step_by(777).map(|x| g.timestamp_ms + x) {
            assert_eq!(c.first_since(ms), (0..=c.height()).find(|h| c.meta(*h).unwrap().timestamp_ms >= ms).unwrap_or(c.height() + 1));
        }
        for n in [1, 3, 10, 1000] {
            let all: Vec<Hash> = (0..=c.height()).rev().flat_map(|h| c.block(h).unwrap().txs.into_iter().rev().map(|t| t.id())).take(n).collect();
            assert_eq!(c.recent_txs(n).iter().map(|(t, _)| t.id()).collect::<Vec<_>>(), all);
        }
    }

    #[test]
    fn a_batch_is_verified_block_by_block() {
        let v = Keypair::generate();
        let g = genesis_for(&v, &Keypair::generate().address());
        let (da, db) = (tmp("batch-a"), tmp("batch-b"));
        let mut a = Chain::open(&da, g.clone()).unwrap();
        for i in 1..=5 {
            a.produce(&v, g.timestamp_ms + i * 1000).unwrap().unwrap();
        }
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
        for d in [da, db] {
            std::fs::remove_dir_all(&d).ok();
        }
    }
}
