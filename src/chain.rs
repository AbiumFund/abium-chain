use crate::codec::to_hex;
use crate::crypto::{hash, Address, Hash, Keypair, PublicKey};
use crate::mempool::{Mempool, PoolError};
use crate::state::{State, TxError};
use crate::store::BlockFile;
use crate::types::{merkle_root, parse_abm, Block, Header, SignedTx};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::path::Path;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Genesis {
    pub chain_id: u32,
    pub name: String,
    pub symbol: String,
    pub timestamp_ms: u64,
    pub block_time_ms: u64,
    pub empty_block_ms: u64,
    pub max_block_txs: u32,
    pub min_fee: String,
    pub validators: Vec<String>,
    pub alloc: Vec<Alloc>,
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
                    PoolError::Duplicate => "такая транзакция уже в очереди",
                    PoolError::Full => "очередь транзакций переполнена, попробуйте позже",
                    PoolError::SenderFull =>
                        "слишком много неподтверждённых транзакций от этого адреса",
                    PoolError::NonceTooLow => "nonce уже использован",
                    PoolError::NonceGap =>
                        "пропущен nonce: сначала отправьте предыдущие транзакции",
                }
            ),
            ChainError::Invalid(s) => write!(f, "неверный блок: {s}"),
            ChainError::Io(e) => write!(f, "диск: {e}"),
        }
    }
}
impl From<std::io::Error> for ChainError {
    fn from(e: std::io::Error) -> Self {
        ChainError::Io(e)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct TxLoc {
    pub height: u64,
    pub index: u32,
}

#[derive(Clone, Debug)]
pub struct BlockMeta {
    pub hash: Hash,
    pub timestamp_ms: u64,
    pub tx_count: u32,
    pub proposer: PublicKey,
    pub fee: u128,
}

pub struct Chain {
    pub genesis: Genesis,
    pub min_fee: u128,
    next_fee: u128,
    validators: Vec<PublicKey>,
    pub state: State,
    pub mempool: Mempool,
    store: BlockFile,
    metas: Vec<BlockMeta>,
    by_hash: HashMap<Hash, u64>,
    txs: HashMap<Hash, TxLoc>,
    by_address: HashMap<Address, Vec<TxLoc>>,
    by_nft: HashMap<(Hash, u32), Vec<TxLoc>>,
    copy_of: HashMap<Hash, u32>,
    new_copies: HashMap<Hash, u32>,
    total_txs: u64,
}

impl Genesis {
    pub fn validator_keys(&self) -> Result<Vec<PublicKey>, String> {
        if self.validators.is_empty() {
            return Err("в генезисе нет валидаторов".into());
        }
        self.validators
            .iter()
            .map(|v| {
                let b = crate::codec::from_hex(v)
                    .filter(|b| b.len() == 32)
                    .ok_or(format!("неверный ключ валидатора {v}"))?;
                Ok(PublicKey(b.try_into().unwrap()))
            })
            .collect()
    }
    pub fn initial_state(&self) -> Result<State, String> {
        let mut s = State::default();
        for a in &self.alloc {
            let addr = Address::parse(&a.address).map_err(|e| format!("{}: {e}", a.address))?;
            let v = parse_abm(&a.balance).ok_or(format!("неверная сумма {}", a.balance))?;
            s.credit(addr, v).map_err(|e| e.to_string())?;
        }
        Ok(s)
    }
    pub fn block(&self, state: &State) -> Block {
        let id = hash("genesis", serde_json::to_string(self).unwrap().as_bytes());
        let header = Header {
            chain_id: self.chain_id,
            height: 0,
            prev: id,
            timestamp_ms: self.timestamp_ms,
            tx_root: merkle_root(&[]),
            state_root: state.root(),
            tx_count: 0,
            proposer: PublicKey([0; 32]),
        };
        Block {
            header,
            sig: [0; 64],
            txs: vec![],
        }
    }
}

impl Chain {
    pub fn open(dir: &Path, genesis: Genesis) -> Result<Self, ChainError> {
        let validators = genesis.validator_keys().map_err(ChainError::Invalid)?;
        let min_fee =
            parse_abm(&genesis.min_fee).ok_or_else(|| ChainError::Invalid("min_fee".into()))?;
        let state = genesis.initial_state().map_err(ChainError::Invalid)?;
        let (store, records) = BlockFile::open(&dir.join("blocks.dat"))?;
        let mut chain = Chain {
            genesis,
            min_fee,
            next_fee: min_fee,
            validators,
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
            total_txs: 0,
        };
        let g = chain.genesis.block(&chain.state);
        if records.is_empty() {
            chain.store.append(&g.encode())?;
            chain.index(&g);
        } else {
            let first =
                Block::decode(&records[0]).map_err(|e| ChainError::Invalid(e.to_string()))?;
            if first.hash() != g.hash() {
                return Err(ChainError::Invalid(
                    "блок 0 на диске не совпадает с genesis.json — это данные другой сети".into(),
                ));
            }
            chain.index(&first);
            for (i, r) in records.iter().enumerate().skip(1) {
                let b =
                    Block::decode(r).map_err(|e| ChainError::Invalid(format!("блок {i}: {e}")))?;
                chain.connect(&b, false)?;
            }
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
    pub fn validators(&self) -> &[PublicKey] {
        &self.validators
    }
    pub fn next_fee(&self) -> u128 {
        self.next_fee
    }
    pub fn suggested_fee(&self) -> u128 {
        crate::fee::suggested(self.next_fee, self.min_fee)
    }
    pub fn total_txs(&self) -> u64 {
        self.total_txs
    }
    pub fn proposer_for(&self, height: u64) -> PublicKey {
        self.validators[(height % self.validators.len() as u64) as usize]
    }

    pub fn block(&self, h: u64) -> Option<Block> {
        self.store
            .read(h as usize)
            .ok()
            .flatten()
            .and_then(|b| Block::decode(&b).ok())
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
    pub fn address_txs(&self, a: &Address, limit: usize, offset: usize) -> Vec<(SignedTx, TxLoc)> {
        let Some(list) = self.by_address.get(a) else {
            return vec![];
        };
        let mut last: Option<Block> = None;
        list.iter()
            .rev()
            .skip(offset)
            .take(limit)
            .filter_map(|loc| {
                if last.as_ref().map(|b| b.header.height) != Some(loc.height) {
                    last = self.block(loc.height);
                }
                last.as_ref()
                    .and_then(|b| b.txs.get(loc.index as usize))
                    .map(|t| (t.clone(), *loc))
            })
            .collect()
    }
    pub fn nft_txs(&self, id: &Hash, serial: u32, limit: usize) -> Vec<(SignedTx, TxLoc)> {
        let Some(list) = self.by_nft.get(&(*id, serial)) else {
            return vec![];
        };
        list.iter()
            .rev()
            .take(limit)
            .filter_map(|l| {
                self.block(l.height)
                    .and_then(|b| b.txs.get(l.index as usize).cloned())
                    .map(|t| (t, *l))
            })
            .collect()
    }
    pub fn copy_of(&self, tx: &Hash) -> Option<u32> {
        self.copy_of.get(tx).copied()
    }
    pub fn address_tx_count(&self, a: &Address) -> usize {
        self.by_address.get(a).map_or(0, |l| l.len())
    }

    pub fn submit(&mut self, tx: SignedTx) -> Result<Hash, ChainError> {
        if tx.tx.memo.len() > crate::types::MEMO_MAX {
            return Err(ChainError::Invalid("слишком длинный комментарий".into()));
        }
        let base = self.state.get(&tx.tx.sender()).nonce;
        if tx.tx.nonce == base {
            self.state
                .check(&tx, self.genesis.chain_id, self.next_fee)
                .map_err(ChainError::Tx)?;
        } else {
            if tx.tx.chain_id != self.genesis.chain_id {
                return Err(ChainError::Tx(TxError::WrongChain));
            }
            if tx.tx.fee < self.next_fee {
                return Err(ChainError::Tx(TxError::FeeTooLow { min: self.next_fee }));
            }
            if !tx.verify_signature() {
                return Err(ChainError::Tx(TxError::BadSignature));
            }
        }
        self.mempool.add(tx, &self.state).map_err(ChainError::Pool)
    }

    pub fn produce(&mut self, key: &Keypair, now_ms: u64) -> Result<Option<Block>, ChainError> {
        let height = self.height() + 1;
        if self.proposer_for(height) != key.public() {
            return Ok(None);
        }
        let ts = now_ms.max(self.head().timestamp_ms + 1);
        let candidates = self
            .mempool
            .select(&self.state, self.genesis.max_block_txs as usize);
        let mut state = self.state.clone();
        let mut included = Vec::with_capacity(candidates.len());
        let mut waiting = std::collections::HashSet::new();
        for t in candidates {
            let from = t.tx.sender();
            if waiting.contains(&from) {
                continue;
            }
            match state.apply_with(
                &t,
                self.genesis.chain_id,
                self.next_fee,
                key.address(),
                false,
            ) {
                Ok(()) => included.push(t),
                Err(TxError::FeeTooLow { .. }) => {
                    waiting.insert(from);
                }
                Err(_) => self.mempool.evict(&t),
            }
        }
        let header = Header {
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
        let block = Block {
            header,
            sig,
            txs: included,
        };
        self.store.append(&block.encode())?;
        self.state = state;
        self.index(&block);
        self.mempool.prune(&self.state);
        Ok(Some(block))
    }

    pub fn connect(&mut self, b: &Block, persist: bool) -> Result<(), ChainError> {
        let h = &b.header;
        let bad = |s: &str| Err(ChainError::Invalid(format!("#{}: {s}", h.height)));
        if h.chain_id != self.genesis.chain_id {
            return bad("другая сеть");
        }
        if h.height != self.height() + 1 {
            return bad("не следующая высота");
        }
        if h.prev != self.head().hash {
            return bad("не продолжает текущую цепочку");
        }
        if h.timestamp_ms <= self.head().timestamp_ms {
            return bad("время блока не растёт");
        }
        if h.proposer != self.proposer_for(h.height) {
            return bad("выпущен не тем валидатором");
        }
        if !b.verify_signature() {
            return bad("подпись валидатора не сходится");
        }
        if h.tx_count as usize != b.txs.len() || h.tx_count > self.genesis.max_block_txs {
            return bad("неверное число транзакций");
        }
        if merkle_root(&b.txs.iter().map(|t| t.id()).collect::<Vec<_>>()) != h.tx_root {
            return bad("tx_root не сходится");
        }
        let mut state = self.state.clone();
        for t in &b.txs {
            state
                .apply(
                    t,
                    self.genesis.chain_id,
                    self.next_fee,
                    h.proposer.address(),
                )
                .map_err(|e| {
                    ChainError::Invalid(format!(
                        "#{}: транзакция {}: {e}",
                        h.height,
                        to_hex(&t.id())
                    ))
                })?;
        }
        if state.root() != h.state_root {
            return bad("state_root не сходится");
        }
        if persist {
            self.store.append(&b.encode())?;
        }
        self.state = state;
        self.index(b);
        self.mempool.prune(&self.state);
        Ok(())
    }

    fn index(&mut self, b: &Block) {
        let h = b.header.height;
        for (i, t) in b.txs.iter().enumerate() {
            let loc = TxLoc {
                height: h,
                index: i as u32,
            };
            self.txs.insert(t.id(), loc);
            let (from, to) = (t.tx.sender(), t.tx.to);
            self.by_address.entry(from).or_default().push(loc);
            if to != from {
                self.by_address.entry(to).or_default().push(loc);
            }
            if let Some(op) =
                t.tx.nft
                    .as_ref()
                    .filter(|op| **op != crate::nft::NftOp::Seal)
            {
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
        self.total_txs += b.txs.len() as u64;
        self.by_hash.insert(b.hash(), h);
        let elapsed = self
            .metas
            .last()
            .map_or(0, |m| b.header.timestamp_ms.saturating_sub(m.timestamp_ms));
        self.metas.push(BlockMeta {
            hash: b.hash(),
            timestamp_ms: b.header.timestamp_ms,
            tx_count: b.header.tx_count,
            proposer: b.header.proposer,
            fee: self.next_fee,
        });
        self.next_fee = crate::fee::next(
            self.next_fee,
            self.min_fee,
            b.header.tx_count,
            elapsed,
            self.genesis.block_time_ms,
        );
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
            alloc: vec![Alloc {
                address: rich.to_string(),
                balance: "1000000".into(),
            }],
        }
    }
    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("abium-chain-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn produce_persist_replay() {
        let (v, alice, bob) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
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
                }
                .sign(&alice);
                c.submit(t).unwrap();
            }
            let b = c.produce(&v, g.timestamp_ms + 1000).unwrap().unwrap();
            assert_eq!(b.txs.len(), 3);
            assert_eq!(c.state.get(&bob.address()).balance, 30 * UNIT);
            assert_eq!(c.state.get(&v.address()).balance, 3 * fee);
            assert!(c.mempool.is_empty());
            c.produce(&v, g.timestamp_ms + 2000).unwrap().unwrap();
            assert_eq!(c.address_txs(&bob.address(), 10, 0).len(), 3);
            assert!(c
                .produce(&Keypair::generate(), g.timestamp_ms + 3000)
                .unwrap()
                .is_none());
            root = c.state.root();
        }
        let c = Chain::open(&dir, g.clone()).unwrap();
        assert_eq!(c.height(), 2);
        assert_eq!(c.state.root(), root);
        assert_eq!(c.total_txs(), 3);
        let mut other = g.clone();
        other.chain_id = 1;
        assert!(Chain::open(&dir, other).is_err());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn one_item_two_buyers() {
        use crate::nft::{item_id, NftOp};
        let (v, seller, x, y) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let dir = tmp("nft");
        let mut g = genesis_for(&v, &seller.address());
        for k in [&x, &y] {
            g.alloc.push(Alloc {
                address: k.address().to_string(),
                balance: "100".into(),
            });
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
            }
            .sign(k)
        };
        let root;
        {
            let mut c = Chain::open(&dir, g.clone()).unwrap();
            c.submit(tx(
                &seller,
                0,
                seller.address(),
                0,
                fee,
                Some(NftOp::Mint {
                    content: [7; 32],
                    name: "Hippo".into(),
                    price: 10 * UNIT,
                }),
            ))
            .unwrap();
            assert!(c
                .submit(tx(
                    &x,
                    0,
                    seller.address(),
                    10 * UNIT,
                    fee,
                    Some(NftOp::Buy { id })
                ))
                .is_err());
            c.produce(&v, g.timestamp_ms + 1000).unwrap().unwrap();
            c.submit(tx(
                &x,
                0,
                seller.address(),
                10 * UNIT,
                fee * 3,
                Some(NftOp::Buy { id }),
            ))
            .unwrap();
            c.submit(tx(
                &y,
                0,
                seller.address(),
                10 * UNIT,
                fee * 2,
                Some(NftOp::Buy { id }),
            ))
            .unwrap();
            let b = c.produce(&v, g.timestamp_ms + 2000).unwrap().unwrap();
            assert_eq!(b.txs.len(), 1);
            assert_eq!(c.state.nfts().get(&id).unwrap().owner, x.address());
            assert_eq!(c.state.get(&x.address()).balance, 90 * UNIT - fee * 3);
            assert_eq!(c.state.get(&y.address()).balance, 100 * UNIT);
            assert!(c.mempool.is_empty());
            c.submit(tx(&y, 0, seller.address(), UNIT, fee, None))
                .unwrap();
            assert_eq!(
                c.produce(&v, g.timestamp_ms + 3000)
                    .unwrap()
                    .unwrap()
                    .txs
                    .len(),
                1
            );
            assert_eq!(
                c.nft_txs(&id, 0, 10)
                    .iter()
                    .map(|(t, _)| t.tx.nft.as_ref().unwrap().kind())
                    .collect::<Vec<_>>(),
                ["buy", "mint"]
            );
            root = c.state.root();
        }
        {
            let c = Chain::open(&dir, g.clone()).unwrap();
            assert_eq!(c.state.root(), root);
            assert_eq!(c.state.nfts().get(&id).unwrap().owner, x.address());
        }
        let id = item_id(&seller.address(), &[8; 32]);
        let root = {
            let mut c = Chain::open(&dir, g.clone()).unwrap();
            c.submit(tx(
                &seller,
                1,
                seller.address(),
                0,
                fee,
                Some(NftOp::Edition {
                    content: [8; 32],
                    name: "Hippo".into(),
                    price: UNIT,
                    supply: 300_000,
                }),
            ))
            .unwrap();
            c.produce(&v, g.timestamp_ms + 4000).unwrap().unwrap();
            c.submit(tx(
                &x,
                1,
                seller.address(),
                UNIT,
                fee * 3,
                Some(NftOp::BuyCopy { id, serial: 0 }),
            ))
            .unwrap();
            c.submit(tx(
                &y,
                1,
                seller.address(),
                UNIT,
                fee * 2,
                Some(NftOp::BuyCopy { id, serial: 0 }),
            ))
            .unwrap();
            assert_eq!(
                c.produce(&v, g.timestamp_ms + 5000)
                    .unwrap()
                    .unwrap()
                    .txs
                    .len(),
                2
            );
            c.submit(tx(
                &x,
                2,
                y.address(),
                0,
                fee,
                Some(NftOp::GiveCopy { id, serial: 1 }),
            ))
            .unwrap();
            c.produce(&v, g.timestamp_ms + 6000).unwrap().unwrap();
            c.state.root()
        };
        let c = Chain::open(&dir, g).unwrap();
        assert_eq!(c.state.root(), root);
        assert!(c
            .state
            .nfts()
            .edition(&id)
            .unwrap()
            .copies()
            .all(|(_, k)| k.owner == y.address()));
        let kinds = |n| {
            c.nft_txs(&id, n, 10)
                .iter()
                .map(|(t, _)| (t.tx.nft.as_ref().unwrap().kind(), c.copy_of(&t.id())))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            kinds(0),
            [
                ("give", Some(1)),
                ("buy", Some(2)),
                ("buy", Some(1)),
                ("edition", None)
            ]
        );
        assert_eq!(kinds(1), [("give", Some(1)), ("buy", Some(1))]);
        assert_eq!(kinds(2), [("buy", Some(2))]);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn fee_follows_load_and_replays() {
        let (v, alice, bob) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let many: Vec<Keypair> = (0..200).map(|_| Keypair::generate()).collect();
        let dir = tmp("fee");
        let mut g = genesis_for(&v, &alice.address());
        g.alloc.extend(many.iter().map(|k| Alloc {
            address: k.address().to_string(),
            balance: "1000".into(),
        }));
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
            }
            ts += 1000;
            let before = c.next_fee();
            assert!(c.produce(&v, ts).unwrap().unwrap().txs.len() >= 200);
            assert!(
                c.next_fee() > before && c.next_fee() <= before + before / 8 + crate::fee::STEP
            );
        }
        let high = c.next_fee();
        assert!(high > floor * 17 / 10);
        assert!(
            matches!(c.submit(tx(&alice, 1, floor)), Err(ChainError::Tx(TxError::FeeTooLow { min })) if min == high)
        );
        c.submit(tx(&alice, 1, high)).unwrap();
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
        assert_eq!(
            c.state.total_supply(),
            g.initial_state().unwrap().total_supply()
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn fee_is_the_same_after_restart() {
        let v = Keypair::generate();
        let many: Vec<Keypair> = (0..120).map(|_| Keypair::generate()).collect();
        let dir = tmp("fee2");
        let mut g = genesis_for(&v, &many[0].address());
        g.alloc = many
            .iter()
            .map(|k| Alloc {
                address: k.address().to_string(),
                balance: "1000".into(),
            })
            .collect();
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
                        }
                        .sign(k),
                    )
                    .unwrap();
                }
                assert_eq!(
                    c.produce(&v, g.timestamp_ms + 1000 * (n + 1))
                        .unwrap()
                        .unwrap()
                        .txs
                        .len(),
                    120
                );
            }
            fee = c.next_fee();
            metas = (0..=4).map(|h| c.meta(h).unwrap().fee).collect::<Vec<_>>();
        }
        let c = Chain::open(&dir, g).unwrap();
        assert_eq!(c.next_fee(), fee);
        assert_eq!(
            (0..=4).map(|h| c.meta(h).unwrap().fee).collect::<Vec<_>>(),
            metas
        );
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
        let mut x = b.clone();
        x.header.state_root = [9; 32];
        assert!(c.connect(&x, true).is_err());
        let evil = Keypair::generate();
        let mut y = b.clone();
        y.header.proposer = evil.public();
        y.sig = Block::sign_header(&y.header, &evil);
        assert!(c.connect(&y, true).is_err());
        c.connect(&b, true).unwrap();
        assert!(c.connect(&b, true).is_err());
        std::fs::remove_dir_all(dir).ok();
    }
}
