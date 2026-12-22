//! Queue of unconfirmed transactions, ordered by sender and nonce. Blocks take the highest fees first.

use crate::crypto::{Address, Hash};
use crate::state::State;
use crate::types::SignedTx;
use std::collections::{BTreeMap, BinaryHeap, HashMap};

pub const MAX_TOTAL: usize = 20_000;
pub const MAX_PER_SENDER: usize = 64;

pub struct Mempool {
    by_id: HashMap<Hash, SignedTx>,
    by_sender: HashMap<Address, BTreeMap<u64, Hash>>,
    /// Accepted since the last `take_fresh`: the network layer relays these once.
    fresh: Vec<Hash>,
    cap: usize,
}

impl Default for Mempool {
    fn default() -> Self {
        Mempool { by_id: HashMap::new(), by_sender: HashMap::new(), fresh: Vec::new(), cap: MAX_TOTAL }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum PoolError {
    Duplicate,
    Full,
    SenderFull,
    NonceTooLow,
    NonceGap,
    Unfunded,
}

/// Everything the transfer takes from the sender.
fn cost(t: &SignedTx) -> u128 {
    t.tx.takes().unwrap_or(u128::MAX)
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
        self.by_sender.get(a).and_then(|m| m.keys().next_back().map(|n| n + 1)).unwrap_or(base).max(base)
    }
    /// Transactions accepted since the previous call that are still waiting.
    pub fn take_fresh(&mut self) -> Vec<SignedTx> {
        std::mem::take(&mut self.fresh).iter().filter_map(|id| self.by_id.get(id).cloned()).collect()
    }

    /// Up to `limit` waiting transactions, those of one sender in nonce order.
    pub fn waiting(&self, limit: usize) -> Vec<SignedTx> {
        self.by_sender.values().flat_map(|q| q.values()).take(limit).map(|id| self.by_id[id].clone()).collect()
    }

    /// Adds a transaction. The same nonce can be replaced only by a higher fee, and the sender must be able to pay
    /// for everything already queued: otherwise unpayable transactions could occupy the queue for free.
    pub fn add(&mut self, tx: SignedTx, state: &State) -> Result<Hash, PoolError> {
        let id = tx.id();
        if self.by_id.contains_key(&id) {
            return Err(PoolError::Duplicate);
        }
        let (from, nonce) = (tx.tx.sender(), tx.tx.nonce);
        let acc = state.get(&from);
        if nonce < acc.nonce {
            return Err(PoolError::NonceTooLow);
        }
        let queue = self.by_sender.get(&from);
        let old = queue.and_then(|q| q.get(&nonce)).copied();
        match old {
            Some(old) => {
                if self.by_id[&old].tx.fee >= tx.tx.fee {
                    return Err(PoolError::Duplicate);
                }
            }
            None => {
                if nonce > self.pending_nonce(&from, state) {
                    return Err(PoolError::NonceGap);
                }
                if queue.is_some_and(|q| q.len() >= MAX_PER_SENDER) {
                    return Err(PoolError::SenderFull);
                }
            }
        }
        let queued = queue.into_iter().flatten().filter(|(n, _)| **n != nonce).fold(0u128, |s, (_, id)| s.saturating_add(cost(&self.by_id[id])));
        if queued.saturating_add(cost(&tx)) > state.available(&from) {
            return Err(PoolError::Unfunded);
        }
        match old {
            Some(old) => {
                self.by_id.remove(&old);
            }
            None => {
                if self.by_id.len() >= self.cap {
                    self.make_room(&from, tx.tx.fee)?;
                }
            }
        }
        self.by_sender.entry(from).or_default().insert(nonce, id);
        self.by_id.insert(id, tx);
        if self.fresh.len() < MAX_TOTAL {
            self.fresh.push(id);
        }
        Ok(id)
    }

    /// The queue is full: drop the cheapest last transaction of another sender if the new one pays more.
    fn make_room(&mut self, from: &Address, fee: u128) -> Result<(), PoolError> {
        let victim = self
            .by_sender
            .iter()
            .filter(|(a, _)| *a != from)
            .filter_map(|(a, q)| q.iter().next_back().map(|(n, id)| (self.by_id[id].tx.fee, *a, *n, *id)))
            .min_by_key(|v| v.0);
        let Some((_, a, n, id)) = victim.filter(|v| v.0 < fee) else { return Err(PoolError::Full) };
        self.by_id.remove(&id);
        if let Some(q) = self.by_sender.get_mut(&a) {
            q.remove(&n);
            if q.is_empty() {
                self.by_sender.remove(&a);
            }
        }
        Ok(())
    }

    /// Up to `limit` transactions for a block: in nonce order for each sender, highest fee first between senders.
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

    /// After a block: drop included transactions, everything the sender can no longer pay for, and actions that have
    /// become impossible, for example when someone else has bought the NFT first.
    pub fn prune(&mut self, state: &State) {
        let by_id = &mut self.by_id;
        self.by_sender.retain(|addr, q| {
            let (acc, available) = (state.get(addr), state.available(addr));
            let mut spent = 0u128;
            let mut broke = false;
            q.retain(|n, id| {
                let keep = *n >= acc.nonce && !broke && (*n != acc.nonce || state.check_action(&by_id[id].tx).is_ok()) && {
                    spent = spent.saturating_add(cost(&by_id[id]));
                    spent <= available
                };
                if !keep {
                    broke |= *n >= acc.nonce;
                    by_id.remove(id);
                }
                keep
            });
            !q.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Keypair;
    use crate::types::{Transaction, UNIT};

    fn mk(k: &Keypair, nonce: u64, amount: u128, fee: u128) -> SignedTx {
        Transaction {
            chain_id: 1,
            nonce,
            from: k.public(),
            to: Address([9; 20]),
            amount,
            fee,
            memo: vec![],
            timestamp_ms: 0,
            nft: None,
            gov: None,
            lock: None,
            mine: None,
        }
        .sign(k)
    }

    #[test]
    fn ordering_and_gaps() {
        let (a, b) = (Keypair::generate(), Keypair::generate());
        let mut s = State::default();
        s.credit(a.address(), 100 * UNIT).unwrap();
        s.credit(b.address(), 100 * UNIT).unwrap();
        let mut p = Mempool::default();
        assert_eq!(p.add(mk(&a, 1, 1, 5), &s), Err(PoolError::NonceGap));
        p.add(mk(&a, 0, 1, 5), &s).unwrap();
        p.add(mk(&a, 1, 1, 50), &s).unwrap();
        p.add(mk(&b, 0, 1, 20), &s).unwrap();
        assert_eq!(p.add(mk(&b, 0, 1, 20), &s), Err(PoolError::Duplicate));
        // b pays more than the head of a, and a(1) can only follow a(0)
        let order: Vec<(Address, u64)> = p.select(&s, 10).iter().map(|t| (t.tx.sender(), t.tx.nonce)).collect();
        assert_eq!(order, vec![(b.address(), 0), (a.address(), 0), (a.address(), 1)]);
        p.add(mk(&b, 0, 1, 99), &s).unwrap(); // replaced by a higher fee
        assert_eq!((p.len(), p.take_fresh().len(), p.take_fresh().len()), (3, 3, 0));
        // relayed once, but still there for whoever has to relay them again
        assert_eq!((p.waiting(10).len(), p.waiting(2).len()), (3, 2));
    }

    #[test]
    fn unpayable_transactions_do_not_stay() {
        let a = Keypair::generate();
        let mut s = State::default();
        s.credit(a.address(), 100).unwrap();
        let mut p = Mempool::default();
        p.add(mk(&a, 0, 50, 10), &s).unwrap();
        assert_eq!(p.add(mk(&a, 1, 50, 10), &s), Err(PoolError::Unfunded));
        p.add(mk(&a, 1, 20, 10), &s).unwrap();
        // the replacement must also fit together with the rest of the queue
        assert_eq!(p.add(mk(&a, 0, 70, 11), &s), Err(PoolError::Unfunded));
        // the balance shrank: only the affordable beginning of the queue stays
        let mut poor = State::default();
        poor.credit(a.address(), 65).unwrap();
        p.prune(&poor);
        assert_eq!((p.len(), p.pending_nonce(&a.address(), &poor)), (1, 1));
        p.prune(&State::default());
        assert!(p.is_empty());
    }

    #[test]
    fn a_full_queue_still_accepts_higher_fees() {
        let ks: Vec<Keypair> = (0..4).map(|_| Keypair::generate()).collect();
        let mut s = State::default();
        for k in &ks {
            s.credit(k.address(), 1000).unwrap();
        }
        let mut p = Mempool { cap: 3, ..Mempool::default() };
        p.add(mk(&ks[0], 0, 1, 10), &s).unwrap();
        p.add(mk(&ks[0], 1, 1, 5), &s).unwrap();
        p.add(mk(&ks[1], 0, 1, 20), &s).unwrap();
        assert_eq!(p.add(mk(&ks[2], 0, 1, 5), &s), Err(PoolError::Full));
        p.add(mk(&ks[2], 0, 1, 6), &s).unwrap(); // pushes out nonce 1 of the first sender, not its nonce 0
        assert_eq!((p.len(), p.pending_nonce(&ks[0].address(), &s)), (3, 1));
    }
}
