//! Цепочка Abium: генезис, проверка и подключение блоков, выпуск блоков валидатором (Proof of Authority), индексы.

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

/// Генезис: параметры сети и начальные балансы. Хранится в genesis.json рядом с данными.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Genesis {
    pub chain_id: u32,
    pub name: String,
    pub symbol: String,
    pub timestamp_ms: u64,
    /// Блок с транзакциями выпускается не чаще, чем раз в block_time_ms.
    pub block_time_ms: u64,
    /// Пустой блок «сердцебиения», если транзакций нет.
    pub empty_block_ms: u64,
    pub max_block_txs: u32,
    /// Минимальная комиссия, в ABM (строкой, например "0.0001").
    pub min_fee: String,
    /// Открытые ключи валидаторов (hex). Блоки выпускаются по кругу.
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
                PoolError::Duplicate => "такая транзакция уже в очереди",
                PoolError::Full => "очередь транзакций переполнена, попробуйте позже",
                PoolError::SenderFull => "слишком много неподтверждённых транзакций от этого адреса",
                PoolError::NonceTooLow => "nonce уже использован",
                PoolError::NonceGap => "пропущен nonce: сначала отправьте предыдущие транзакции",
            }),
            ChainError::Invalid(s) => write!(f, "неверный блок: {s}"),
            ChainError::Io(e) => write!(f, "диск: {e}"),
        }
    }
}
impl From<std::io::Error> for ChainError { fn from(e: std::io::Error) -> Self { ChainError::Io(e) } }

/// Где лежит транзакция: блок и номер в блоке.
#[derive(Clone, Copy, Debug)]
pub struct TxLoc { pub height: u64, pub index: u32 }

/// Краткие сведения о блоке, которые держим в памяти (для списков и статуса без чтения диска).
#[derive(Clone, Debug)]
pub struct BlockMeta { pub hash: Hash, pub timestamp_ms: u64, pub tx_count: u32, pub proposer: PublicKey }

pub struct Chain {
    pub genesis: Genesis,
    pub min_fee: u128,
    validators: Vec<PublicKey>,
    pub state: State,
    pub mempool: Mempool,
    store: BlockFile,
    metas: Vec<BlockMeta>,
    by_hash: HashMap<Hash, u64>,
    txs: HashMap<Hash, TxLoc>,
    by_address: HashMap<Address, Vec<TxLoc>>,
    total_txs: u64,
}

impl Genesis {
    pub fn validator_keys(&self) -> Result<Vec<PublicKey>, String> {
        if self.validators.is_empty() { return Err("в генезисе нет валидаторов".into()); }
        self.validators.iter().map(|v| {
            let b = crate::codec::from_hex(v).filter(|b| b.len() == 32).ok_or(format!("неверный ключ валидатора {v}"))?;
            Ok(PublicKey(b.try_into().unwrap()))
        }).collect()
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
    /// Блок 0: не подписан, его хеш зависит от всего генезиса — разные сети не перепутать.
    pub fn block(&self, state: &State) -> Block {
        let id = hash("genesis", serde_json::to_string(self).unwrap().as_bytes());
        let header = Header { chain_id: self.chain_id, height: 0, prev: id, timestamp_ms: self.timestamp_ms, tx_root: merkle_root(&[]),
            state_root: state.root(), tx_count: 0, proposer: PublicKey([0; 32]) };
        Block { header, sig: [0; 64], txs: vec![], commit: vec![] }
    }
}

impl Chain {
    /// Открыть цепочку из каталога данных: прочитать все блоки и заново проверить и исполнить каждый.
    pub fn open(dir: &Path, genesis: Genesis) -> Result<Self, ChainError> {
        let validators = genesis.validator_keys().map_err(ChainError::Invalid)?;
        let min_fee = parse_abm(&genesis.min_fee).ok_or_else(|| ChainError::Invalid("min_fee".into()))?;
        let state = genesis.initial_state().map_err(ChainError::Invalid)?;
        let (store, records) = BlockFile::open(&dir.join("blocks.dat"))?;
        let mut chain = Chain { genesis, min_fee, validators, state, mempool: Mempool::default(), store, metas: vec![], by_hash: HashMap::new(),
            txs: HashMap::new(), by_address: HashMap::new(), total_txs: 0 };
        let g = chain.genesis.block(&chain.state);
        if records.is_empty() {
            chain.store.append(&g.encode())?;
            chain.index(&g);
        } else {
            let first = Block::decode(&records[0]).map_err(|e| ChainError::Invalid(e.to_string()))?;
            if first.hash() != g.hash() { return Err(ChainError::Invalid("блок 0 на диске не совпадает с genesis.json — это данные другой сети".into())); }
            chain.index(&first);
            for (i, r) in records.iter().enumerate().skip(1) {
                let b = Block::decode(r).map_err(|e| ChainError::Invalid(format!("блок {i}: {e}")))?;
                chain.connect(&b, false)?;
            }
        }
        Ok(chain)
    }

    pub fn height(&self) -> u64 { self.metas.len() as u64 - 1 }
    pub fn head(&self) -> &BlockMeta { self.metas.last().unwrap() }
    pub fn meta(&self, h: u64) -> Option<&BlockMeta> { self.metas.get(h as usize) }
    pub fn validators(&self) -> &[PublicKey] { &self.validators }
    pub fn total_txs(&self) -> u64 { self.total_txs }
    /// Чей черёд предлагать блок на этой высоте в этом раунде (по кругу). Раунд > 0 — если предыдущий предложитель молчит.
    pub fn proposer_for_round(&self, height: u64, round: u32) -> PublicKey {
        self.validators[((height + round as u64) % self.validators.len() as u64) as usize]
    }
    pub fn proposer_for(&self, height: u64) -> PublicKey { self.proposer_for_round(height, 0) }

    pub fn block(&self, h: u64) -> Option<Block> {
        self.store.read(h as usize).ok().flatten().and_then(|b| Block::decode(&b).ok())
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
    /// Последние транзакции адреса (новые первыми).
    pub fn address_txs(&self, a: &Address, limit: usize, offset: usize) -> Vec<(SignedTx, TxLoc)> {
        let Some(list) = self.by_address.get(a) else { return vec![] };
        list.iter().rev().skip(offset).take(limit).filter_map(|loc| {
            let b = self.block(loc.height)?;
            Some((b.txs[loc.index as usize].clone(), *loc))
        }).collect()
    }
    pub fn address_tx_count(&self, a: &Address) -> usize { self.by_address.get(a).map_or(0, |l| l.len()) }

    /// Принять транзакцию в очередь.
    pub fn submit(&mut self, tx: SignedTx) -> Result<Hash, ChainError> {
        if tx.tx.memo.len() > crate::types::MEMO_MAX { return Err(ChainError::Invalid("слишком длинный комментарий".into())); }
        let base = self.state.get(&tx.tx.sender()).nonce;
        if tx.tx.nonce == base {
            self.state.check(&tx, self.genesis.chain_id, self.min_fee).map_err(ChainError::Tx)?;
        } else {
            if tx.tx.chain_id != self.genesis.chain_id { return Err(ChainError::Tx(TxError::WrongChain)); }
            if tx.tx.fee < self.min_fee { return Err(ChainError::Tx(TxError::FeeTooLow { min: self.min_fee })); }
            if !tx.verify_signature() { return Err(ChainError::Tx(TxError::BadSignature)); }
        }
        self.mempool.add(tx, &self.state).map_err(ChainError::Pool)
    }

    /// Собрать блок на следующую высоту из мемпула, без записи. Консенсус вызывает это у предлагающего валидатора.
    /// Транзакции, которые не проходят исполнение, в блок не попадают (их уберёт prune после коммита).
    pub fn build_block(&self, key: &Keypair, now_ms: u64) -> Block {
        let height = self.height() + 1;
        let ts = now_ms.max(self.head().timestamp_ms + 1);
        let candidates = self.mempool.select(&self.state, self.genesis.max_block_txs as usize);
        let mut state = self.state.clone();
        let mut included = Vec::with_capacity(candidates.len());
        for t in candidates {
            // подпись проверена при приёме в очередь (submit) — второй раз не проверяем
            if state.apply_with(&t, self.genesis.chain_id, self.min_fee, key.address(), false).is_ok() { included.push(t); }
        }
        let header = Header {
            chain_id: self.genesis.chain_id, height, prev: self.head().hash, timestamp_ms: ts,
            tx_root: merkle_root(&included.iter().map(|t| t.id()).collect::<Vec<_>>()), state_root: state.root(),
            tx_count: included.len() as u32, proposer: key.public(),
        };
        let sig = Block::sign_header(&header, key);
        Block { header, sig, txs: included, commit: vec![] }
    }

    /// Выпустить блок единственным валидатором сети (без голосования). Для сети из одной ноды.
    pub fn produce(&mut self, key: &Keypair, now_ms: u64) -> Result<Option<Block>, ChainError> {
        if self.validators.len() != 1 || self.proposer_for(self.height() + 1) != key.public() { return Ok(None); }
        let mut b = self.build_block(key, now_ms);
        // один валидатор — его предкоммит и есть сертификат коммита
        let v = crate::consensus::sign_vote(key, crate::consensus::Kind::Precommit, b.header.height, 0, Some(b.hash()));
        b.commit = vec![CommitSig { voter: v.voter, round: 0, sig: v.sig }];
        self.connect(&b, true)?;
        Ok(Some(b))
    }

    /// Полная проверка блока относительно текущей цепочки. Ничего не меняет; возвращает состояние после блока.
    /// Кто вправе предлагать блок в данном раунде, проверяет консенсус: здесь — только что он валидатор.
    pub fn validate(&self, b: &Block) -> Result<State, ChainError> {
        let h = &b.header;
        let bad = |s: &str| Err(ChainError::Invalid(format!("#{}: {s}", h.height)));
        if h.chain_id != self.genesis.chain_id { return bad("другая сеть"); }
        if h.height != self.height() + 1 { return bad("не следующая высота"); }
        if h.prev != self.head().hash { return bad("не продолжает текущую цепочку"); }
        if h.timestamp_ms <= self.head().timestamp_ms { return bad("время блока не растёт"); }
        if !self.validators.contains(&h.proposer) { return bad("предложил не валидатор"); }
        if !b.verify_signature() { return bad("подпись валидатора не сходится"); }
        if h.tx_count as usize != b.txs.len() || h.tx_count > self.genesis.max_block_txs { return bad("неверное число транзакций"); }
        if merkle_root(&b.txs.iter().map(|t| t.id()).collect::<Vec<_>>()) != h.tx_root { return bad("tx_root не сходится"); }
        let mut state = self.state.clone();
        for t in &b.txs {
            state.apply(t, self.genesis.chain_id, self.min_fee, h.proposer.address()).map_err(|e| ChainError::Invalid(format!("#{}: транзакция {}: {e}", h.height, to_hex(&t.id()))))?;
        }
        if state.root() != h.state_root { return bad("state_root не сходится"); }
        Ok(state)
    }

    /// Подключить проверенный блок. `persist` — записать на диск (при чтении с диска — нет).
    /// Сертификат коммита проверяет консенсус до вызова; при чтении с диска он уже был проверен при записи.
    pub fn connect(&mut self, b: &Block, persist: bool) -> Result<(), ChainError> {
        if !crate::consensus::verify_commit(&self.validators, b) {
            return Err(ChainError::Invalid(format!("#{}: сертификат коммита не сходится", b.header.height)));
        }
        let state = self.validate(b)?;
        if persist { self.store.append(&b.encode())?; }
        self.state = state;
        self.index(b);
        self.mempool.prune(&self.state);
        Ok(())
    }

    fn index(&mut self, b: &Block) {
        let h = b.header.height;
        for (i, t) in b.txs.iter().enumerate() {
            let loc = TxLoc { height: h, index: i as u32 };
            self.txs.insert(t.id(), loc);
            let (from, to) = (t.tx.sender(), t.tx.to);
            self.by_address.entry(from).or_default().push(loc);
            if to != from { self.by_address.entry(to).or_default().push(loc); }
        }
        self.total_txs += b.txs.len() as u64;
        self.by_hash.insert(b.hash(), h);
        self.metas.push(BlockMeta { hash: b.hash(), timestamp_ms: b.header.timestamp_ms, tx_count: b.header.tx_count, proposer: b.header.proposer });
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
                let t = Transaction { chain_id: 7177, nonce: n, from: alice.public(), to: bob.address(), amount: 10 * UNIT, fee, memo: vec![], timestamp_ms: 0 }.sign(&alice);
                c.submit(t).unwrap();
            }
            let b = c.produce(&v, g.timestamp_ms + 1000).unwrap().unwrap();
            assert_eq!(b.txs.len(), 3);
            assert_eq!(c.state.get(&bob.address()).balance, 30 * UNIT);
            assert_eq!(c.state.get(&v.address()).balance, 3 * fee);
            assert!(c.mempool.is_empty());
            c.produce(&v, g.timestamp_ms + 2000).unwrap().unwrap(); // пустой блок
            assert_eq!(c.address_txs(&bob.address(), 10, 0).len(), 3);
            // чужой валидатор блок не выпустит
            assert!(c.produce(&Keypair::generate(), g.timestamp_ms + 3000).unwrap().is_none());
            root = c.state.root();
        }
        // после перезапуска всё восстанавливается проверкой каждого блока с диска
        let c = Chain::open(&dir, g.clone()).unwrap();
        assert_eq!(c.height(), 2);
        assert_eq!(c.state.root(), root);
        assert_eq!(c.total_txs(), 3);
        // с чужим генезисом эти данные не откроются
        let mut other = g.clone(); other.chain_id = 1;
        assert!(Chain::open(&dir, other).is_err());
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
        // подменили state_root — подпись больше не сходится
        let mut x = b.clone(); x.header.state_root = [9; 32];
        assert!(c.connect(&x, true).is_err());
        // блок, подписанный не валидатором
        let evil = Keypair::generate();
        let mut y = b.clone(); y.header.proposer = evil.public(); y.sig = Block::sign_header(&y.header, &evil);
        assert!(c.connect(&y, true).is_err());
        c.connect(&b, true).unwrap();
        assert!(c.connect(&b, true).is_err()); // повторно тот же блок нельзя
        std::fs::remove_dir_all(dir).ok();
    }
}
