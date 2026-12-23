use crate::crypto::{Address, Hash};
use crate::state::State;
use crate::types::SignedTx;
use std::collections::{BTreeMap, BinaryHeap, HashMap};

pub const MAX_TOTAL: usize = 20_000;
pub const MAX_PER_SENDER: usize = 64;

#[derive(Default)]
pub struct Mempool {
    by_id: HashMap<Hash, SignedTx>,
    by_sender: HashMap<Address, BTreeMap<u64, Hash>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PoolError {
    Duplicate,
    Full,
    SenderFull,
    NonceTooLow,
    NonceGap,
}

impl Mempool {
    pub fn len(&self) -> usize {
        self.by_id.len()
    }
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
    pub fn get(&self, id: &Hash) -> Option<&SignedTx> {
        self.by_id.get(id)
    }
    pub fn pending_nonce(&self, a: &Address, state: &State) -> u64 {
        let base = state.get(a).nonce;
        self.by_sender
            .get(a)
            .and_then(|m| m.keys().next_back().map(|n| n + 1))
            .unwrap_or(base)
            .max(base)
    }

    pub fn add(&mut self, tx: SignedTx, state: &State) -> Result<Hash, PoolError> {
        let id = tx.id();
        if self.by_id.contains_key(&id) {
            return Err(PoolError::Duplicate);
        }
        let from = tx.tx.sender();
        let base = state.get(&from).nonce;
        if tx.tx.nonce < base {
            return Err(PoolError::NonceTooLow);
        }
        let next = self.pending_nonce(&from, state);
        let queue = self.by_sender.entry(from).or_default();
        if let Some(old) = queue.get(&tx.tx.nonce).copied() {
            if self.by_id[&old].tx.fee >= tx.tx.fee {
                return Err(PoolError::Duplicate);
            }
            self.by_id.remove(&old);
        } else {
            if tx.tx.nonce > next {
                return Err(PoolError::NonceGap);
            }
            if queue.len() >= MAX_PER_SENDER {
                return Err(PoolError::SenderFull);
            }
            if self.by_id.len() >= MAX_TOTAL {
                return Err(PoolError::Full);
            }
        }
        queue.insert(tx.tx.nonce, id);
        self.by_id.insert(id, tx);
        Ok(id)
    }

    pub fn select(&self, state: &State, limit: usize) -> Vec<SignedTx> {
        let mut heads: BinaryHeap<(u128, Address, u64)> = BinaryHeap::new();
        for (addr, q) in &self.by_sender {
            let n = state.get(addr).nonce;
            if let Some(id) = q.get(&n) {
                heads.push((self.by_id[id].tx.fee, *addr, n));
            }
        }
        let mut out = Vec::new();
        while let Some((_, addr, n)) = heads.pop() {
            if out.len() >= limit {
                break;
            }
            let q = &self.by_sender[&addr];
            out.push(self.by_id[&q[&n]].clone());
            if let Some(id) = q.get(&(n + 1)) {
                heads.push((self.by_id[id].tx.fee, addr, n + 1));
            }
        }
        out
    }

    pub fn prune(&mut self, state: &State) {
        let by_id = &mut self.by_id;
        self.by_sender.retain(|addr, q| {
            let n = state.get(addr).nonce;
            let stale: Vec<u64> = q.range(..n).map(|(k, _)| *k).collect();
            for k in stale {
                if let Some(id) = q.remove(&k) {
                    by_id.remove(&id);
                }
            }
            !q.is_empty()
        });
    }

    pub fn evict(&mut self, tx: &SignedTx) {
        let from = tx.tx.sender();
        if let Some(q) = self.by_sender.get_mut(&from) {
            let drop: Vec<u64> = q.range(tx.tx.nonce..).map(|(k, _)| *k).collect();
            for k in drop {
                if let Some(id) = q.remove(&k) {
                    self.by_id.remove(&id);
                }
            }
            if q.is_empty() {
                self.by_sender.remove(&from);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Keypair;
    use crate::types::{Transaction, UNIT};

    #[test]
    fn ordering_and_gaps() {
        let (a, b, to) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate().address(),
        );
        let mut s = State::default();
        s.credit(a.address(), 100 * UNIT).unwrap();
        s.credit(b.address(), 100 * UNIT).unwrap();
        let mk = |k: &Keypair, nonce, fee| {
            Transaction {
                chain_id: 1,
                nonce,
                from: k.public(),
                to,
                amount: 1,
                fee,
                memo: vec![],
                timestamp_ms: 0,
                nft: None,
            }
            .sign(k)
        };
        let mut p = Mempool::default();
        assert_eq!(p.add(mk(&a, 1, 5), &s), Err(PoolError::NonceGap));
        p.add(mk(&a, 0, 5), &s).unwrap();
        p.add(mk(&a, 1, 50), &s).unwrap();
        p.add(mk(&b, 0, 20), &s).unwrap();
        assert_eq!(p.add(mk(&b, 0, 20), &s), Err(PoolError::Duplicate));
        let sel = p.select(&s, 10);
        let order: Vec<(Address, u64)> = sel.iter().map(|t| (t.tx.sender(), t.tx.nonce)).collect();
        assert_eq!(
            order,
            vec![(b.address(), 0), (a.address(), 0), (a.address(), 1)]
        );
        p.add(mk(&b, 0, 99), &s).unwrap();
        assert_eq!(p.len(), 3);
    }
}
