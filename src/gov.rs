//! Who the validators are, and how that changes. There is no administrator key: validators are added and removed only
//! by votes of the validators themselves.
//!
//! A change needs votes of more than two thirds of the current validators, the same majority that makes a block final.
//! Once it has them, it waits for the delay of the network, seven days by default, so that everyone sees it coming. If
//! votes are withdrawn meanwhile and the majority is gone, the change is off. At most one change takes effect per block,
//! and the new set is in force from the next block on.

use crate::codec::{DecodeError, Reader, Writer};
use crate::consensus::quorum;
use crate::crypto::{hash, Hash, PublicKey};
use crate::state::TxError;
use crate::types::Transaction;
use std::collections::{BTreeMap, BTreeSet};

pub const DEFAULT_DELAY_MS: u64 = 7 * 24 * 3600 * 1000;
/// A proposal that has not found its majority by then is forgotten.
pub const EXPIRE_MS: u64 = 30 * 24 * 3600 * 1000;
pub const MAX_VALIDATORS: usize = 100;
/// Removing never leaves fewer than this: with four validators the network survives the loss of one, with three it does not.
pub const MIN_AFTER_REMOVAL: usize = 4;
/// How many proposals one validator can support at a time.
pub const MAX_OPEN_VOTES: usize = 10;

/// What a version 3 transaction does. The recipient is the sender, the amount is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GovOp {
    /// The validator that joins or leaves.
    pub key: PublicKey,
    /// true: to add it, false: to remove it.
    pub add: bool,
    /// true: take back an earlier vote for this change.
    pub withdraw: bool,
}

impl GovOp {
    pub fn write(&self, w: &mut Writer) {
        w.u8(match (self.withdraw, self.add) {
            (false, true) => 1,
            (false, false) => 2,
            (true, true) => 3,
            (true, false) => 4,
        })
        .fixed(&self.key.0);
    }
    pub fn read(r: &mut Reader) -> Result<Self, DecodeError> {
        let (withdraw, add) = match r.u8()? {
            1 => (false, true),
            2 => (false, false),
            3 => (true, true),
            4 => (true, false),
            _ => return Err(DecodeError("unknown governance action")),
        };
        Ok(GovOp { key: PublicKey(r.fixed()?), add, withdraw })
    }
    pub fn kind(&self) -> &'static str {
        match (self.withdraw, self.add) {
            (false, true) => "add",
            (false, false) => "remove",
            (true, true) => "withdraw-add",
            (true, false) => "withdraw-remove",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Proposal {
    /// Validators in favour. Only current ones: whoever leaves the set takes their votes along.
    pub votes: BTreeSet<[u8; 32]>,
    /// Time of the block with the first vote.
    pub opened: u64,
    /// When the change takes effect. Set as long as the majority stands.
    pub at: Option<u64>,
}

/// A change that has taken effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Change {
    pub key: PublicKey,
    pub add: bool,
}

#[derive(Clone, Default)]
pub struct Governance {
    validators: Vec<PublicKey>,
    delay_ms: u64,
    open: BTreeMap<([u8; 32], bool), Proposal>,
    /// There has been at least one vote. Until then the state root is the same as before governance existed.
    touched: bool,
}

const fn err(s: &'static str) -> TxError {
    TxError::Governance(s)
}

impl Governance {
    pub fn new(validators: Vec<PublicKey>, delay_ms: u64) -> Self {
        Governance { validators, delay_ms, ..Default::default() }
    }
    pub fn validators(&self) -> &[PublicKey] {
        &self.validators
    }
    pub fn delay_ms(&self) -> u64 {
        self.delay_ms
    }
    pub fn is_validator(&self, k: &PublicKey) -> bool {
        self.validators.contains(k)
    }
    pub fn needed(&self) -> usize {
        quorum(self.validators.len())
    }
    pub fn proposals(&self) -> impl Iterator<Item = (PublicKey, bool, &Proposal)> {
        self.open.iter().map(|((k, add), p)| (PublicKey(*k), *add, p))
    }
    /// Validators and those who are about to join: the keys that other validators accept connections from.
    pub fn expected(&self) -> Vec<PublicKey> {
        let soon = self.proposals().filter(|(_, add, p)| *add && p.at.is_some()).map(|(k, ..)| k);
        self.validators.iter().copied().chain(soon).collect()
    }

    /// Can this change be made to the current set at all?
    fn possible(&self, key: &PublicKey, add: bool) -> Result<(), TxError> {
        match (add, self.is_validator(key)) {
            (true, true) => Err(err("this key is already a validator")),
            (false, false) => Err(err("this key is not a validator")),
            (true, false) if self.validators.len() >= MAX_VALIDATORS => Err(err("the network has the largest number of validators")),
            (false, true) if self.validators.len() <= MIN_AFTER_REMOVAL => Err(err("too few validators would remain: add the replacement first")),
            _ => Ok(()),
        }
    }

    /// Checks the action of a transaction without changing anything. Transactions without an action always pass.
    pub fn check(&self, t: &Transaction) -> Result<(), TxError> {
        let Some(op) = &t.gov else { return Ok(()) };
        if t.nft.is_some() || t.to != t.sender() || t.amount != 0 || !t.memo.is_empty() {
            return Err(err("a governance vote cannot carry anything else"));
        }
        if !self.is_validator(&t.from) {
            return Err(err("only validators vote on the validator set"));
        }
        let voted = self.open.get(&(op.key.0, op.add)).is_some_and(|p| p.votes.contains(&t.from.0));
        if op.withdraw {
            return if voted { Ok(()) } else { Err(err("there is no such vote to withdraw")) };
        }
        if voted {
            return Err(err("this validator has already voted for this change"));
        }
        if op.add && !op.key.is_valid() {
            return Err(err("this is not a valid public key"));
        }
        self.possible(&op.key, op.add)?;
        if self.open.values().filter(|p| p.votes.contains(&t.from.0)).count() >= MAX_OPEN_VOTES {
            return Err(err("too many open votes of this validator"));
        }
        Ok(())
    }

    /// Records a vote that has passed `check`. Consequences follow in `end_block`.
    pub fn apply(&mut self, t: &Transaction) {
        let Some(op) = &t.gov else { return };
        self.touched = true;
        let id = (op.key.0, op.add);
        if op.withdraw {
            if let Some(p) = self.open.get_mut(&id) {
                p.votes.remove(&t.from.0);
            }
        } else {
            self.open.entry(id).or_default().votes.insert(t.from.0);
        }
    }

    /// Runs after the transactions of every block, with the block's time. Returns the change that has taken effect.
    pub fn end_block(&mut self, now: u64) -> Option<Change> {
        if self.open.is_empty() {
            return None;
        }
        for p in self.open.values_mut().filter(|p| p.opened == 0) {
            p.opened = now;
        }
        let need = self.needed();
        for p in self.open.values_mut().filter(|p| p.votes.len() < need) {
            p.at = None;
        }
        self.open.retain(|_, p| !p.votes.is_empty() && (p.at.is_some() || now < p.opened.saturating_add(EXPIRE_MS)));

        // the earliest change that is due; one per block, because the next one needs a majority of the new set
        let due = self.open.iter().filter_map(|(id, p)| p.at.filter(|at| *at <= now).map(|at| (at, *id))).min();
        let done = due.and_then(|(_, id)| {
            self.open.remove(&id);
            let change = Change { key: PublicKey(id.0), add: id.1 };
            // the set may have changed since the vote
            self.possible(&change.key, change.add).ok()?;
            if change.add {
                self.validators.push(change.key);
            } else {
                self.validators.retain(|v| *v != change.key);
                for p in self.open.values_mut() {
                    p.votes.remove(&change.key.0);
                }
                self.open.retain(|_, p| !p.votes.is_empty());
            }
            Some(change)
        });

        let (need, delay) = (self.needed(), self.delay_ms);
        for p in self.open.values_mut() {
            p.at = if p.votes.len() >= need { p.at.or(Some(now.saturating_add(delay))) } else { None };
        }
        done
    }

    /// Hash of the set and of everything that is being voted on. None as long as nobody has ever voted.
    pub fn root(&self) -> Option<Hash> {
        if !self.touched {
            return None;
        }
        let mut w = Writer::new();
        w.varint(self.validators.len() as u64);
        for v in &self.validators {
            w.fixed(&v.0);
        }
        w.varint(self.open.len() as u64);
        for ((key, add), p) in &self.open {
            w.fixed(key).u8(*add as u8).u64(p.opened).u64(p.at.unwrap_or(0)).varint(p.votes.len() as u64);
            for v in &p.votes {
                w.fixed(v);
            }
        }
        Some(hash("governance", &w.finish()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Address, Keypair};
    use crate::state::State;
    use crate::types::{SignedTx, UNIT};

    const DAY: u64 = 24 * 3600 * 1000;
    const WEEK: u64 = DEFAULT_DELAY_MS;
    struct World {
        s: State,
        now: u64,
    }
    impl World {
        fn new(keys: &[Keypair], others: &[&Keypair]) -> Self {
            let mut s = State::default();
            s.set_governance(Governance::new(keys.iter().map(|k| k.public()).collect(), WEEK));
            for k in keys.iter().chain(others.iter().copied()) {
                s.credit(k.address(), UNIT).unwrap();
            }
            World { s, now: 1000 }
        }
        fn tx(&self, k: &Keypair, op: GovOp) -> SignedTx {
            Transaction {
                chain_id: 1,
                nonce: self.s.get(&k.address()).nonce,
                from: k.public(),
                to: k.address(),
                amount: 0,
                fee: 10,
                memo: vec![],
                timestamp_ms: 0,
                nft: None,
                gov: Some(op),
                lock: None,
                mine: None,
            }
            .sign(k)
        }
        fn send(&mut self, t: &SignedTx) -> Result<(), TxError> {
            self.s.apply(t, 1, 10, Address([9; 20]))
        }
        fn vote(&mut self, k: &Keypair, key: PublicKey, add: bool) -> Result<(), TxError> {
            let t = self.tx(k, GovOp { key, add, withdraw: false });
            assert_eq!(SignedTx::decode(&t.encode()).unwrap(), t);
            self.send(&t)
        }
        fn withdraw(&mut self, k: &Keypair, key: PublicKey, add: bool) -> Result<(), TxError> {
            let t = self.tx(k, GovOp { key, add, withdraw: true });
            self.send(&t)
        }
        fn block(&mut self, after: u64) -> Option<Change> {
            self.now += after;
            self.s.end_block(self.now)
        }
        fn set(&self) -> Vec<PublicKey> {
            self.s.governance().validators().to_vec()
        }
        fn at(&self, key: PublicKey, add: bool) -> Option<u64> {
            self.s.governance().proposals().find(|p| (p.0, p.1) == (key, add)).and_then(|p| p.2.at)
        }
    }
    fn keys(n: usize) -> Vec<Keypair> {
        (0..n).map(|_| Keypair::generate()).collect()
    }

    #[test]
    fn a_validator_joins_after_two_thirds_and_a_week() {
        let (v, new, stranger) = (keys(4), Keypair::generate(), Keypair::generate());
        let mut w = World::new(&v, &[&new, &stranger]);
        // neither a stranger nor the candidate has a say
        for k in [&stranger, &new] {
            assert_eq!(w.vote(k, new.public(), true), Err(err("only validators vote on the validator set")));
        }
        let old = w.set();
        for (i, k) in v[..2].iter().enumerate() {
            w.vote(k, new.public(), true).unwrap();
            assert_eq!(w.block(1000), None);
            assert_eq!(w.at(new.public(), true), None, "{} of 4 is not a majority", i + 1);
        }
        assert_eq!(w.vote(&v[0], new.public(), true), Err(err("this validator has already voted for this change")));
        w.vote(&v[2], new.public(), true).unwrap();
        w.block(1000);
        assert_eq!(w.at(new.public(), true), Some(w.now + WEEK));
        assert!(w.s.governance().expected().contains(&new.public()));
        assert_eq!(w.block(WEEK - 1), None);
        assert_eq!(w.set(), old);
        assert_eq!(w.block(1), Some(Change { key: new.public(), add: true }));
        assert_eq!(w.set(), [old, vec![new.public()]].concat());
        // now it is one of them: it has a vote, and the majority counts it in
        assert_eq!(w.s.governance().needed(), 4);
        w.vote(&new, stranger.public(), true).unwrap();
        assert_eq!(w.vote(&new, new.public(), true), Err(err("this key is already a validator")));
    }

    #[test]
    fn no_single_validator_can_change_anything() {
        let v = keys(4);
        let mut w = World::new(&v, &[]);
        let fakes = keys(MAX_OPEN_VOTES + 1);
        for f in &fakes[..MAX_OPEN_VOTES] {
            w.vote(&v[0], f.public(), true).unwrap();
        }
        assert_eq!(w.vote(&v[0], fakes[MAX_OPEN_VOTES].public(), true), Err(err("too many open votes of this validator")));
        for _ in 0..40 {
            assert_eq!(w.block(DAY), None);
        }
        assert_eq!(w.set().len(), 4);
        assert_eq!(w.s.governance().proposals().count(), 0, "votes without a majority are forgotten after 30 days");
    }

    #[test]
    fn a_change_is_off_when_votes_are_withdrawn() {
        let (v, new) = (keys(4), Keypair::generate());
        let mut w = World::new(&v, &[]);
        for k in &v[..3] {
            w.vote(k, new.public(), true).unwrap();
        }
        w.block(1000);
        w.block(6 * DAY);
        w.withdraw(&v[1], new.public(), true).unwrap();
        assert_eq!(w.withdraw(&v[1], new.public(), true), Err(err("there is no such vote to withdraw")));
        assert_eq!(w.block(2 * DAY), None);
        // a new majority starts a new week
        w.vote(&v[3], new.public(), true).unwrap();
        assert_eq!(w.block(1000), None);
        assert_eq!(w.at(new.public(), true), Some(w.now + WEEK));
        // withdrawn in the very block that would have made the change
        w.withdraw(&v[3], new.public(), true).unwrap();
        assert_eq!(w.block(WEEK), None);
        assert_eq!(w.set().len(), 4);
    }

    #[test]
    fn a_validator_is_removed_with_its_votes_but_never_below_four() {
        let (v, a, b) = (keys(5), Keypair::generate(), Keypair::generate());
        let mut w = World::new(&v, &[]);
        let out = v[1].public();
        assert_eq!(w.vote(&v[0], a.public(), false), Err(err("this key is not a validator")));
        for i in [0, 2, 3, 4] {
            w.vote(&v[i], out, false).unwrap();
        }
        w.block(1000);
        // the one that leaves votes for somebody else meanwhile
        for i in [1, 0, 2] {
            w.vote(&v[i], a.public(), true).unwrap();
        }
        assert_eq!(w.block(WEEK), Some(Change { key: out, add: false }));
        assert_eq!(w.set(), [0, 2, 3, 4].map(|i| v[i].public()));
        assert_eq!(w.vote(&v[1], b.public(), true), Err(err("only validators vote on the validator set")));
        let left = w.s.governance().proposals().find(|p| p.0 == a.public()).unwrap().2.votes.len();
        assert_eq!(left, 2, "the vote of a removed validator still counts");
        assert_eq!(w.vote(&v[0], v[2].public(), false), Err(err("too few validators would remain: add the replacement first")));
    }

    #[test]
    fn two_removals_at_once_stop_at_four() {
        let v = keys(5);
        let mut w = World::new(&v, &[]);
        for k in &v[..4] {
            w.vote(k, v[4].public(), false).unwrap();
            w.vote(k, v[3].public(), false).unwrap();
        }
        w.block(1000);
        assert!(w.block(WEEK).is_some());
        for _ in 0..3 {
            assert_eq!(w.block(WEEK), None);
        }
        assert_eq!(w.set().len(), 4);
    }

    #[test]
    fn one_change_per_block_and_the_new_set_decides_on_the_next() {
        let (v, a, b) = (keys(4), Keypair::generate(), Keypair::generate());
        let mut w = World::new(&v, &[]);
        for k in &v[..3] {
            w.vote(k, a.public(), true).unwrap();
            w.vote(k, b.public(), true).unwrap();
        }
        w.block(1000);
        assert!(w.block(WEEK).is_some());
        // three votes are no longer more than two thirds of five
        for _ in 0..3 {
            assert_eq!(w.block(WEEK), None);
        }
        assert_eq!(w.set().len(), 5);
    }

    #[test]
    fn a_vote_carries_nothing_else_and_the_root_changes_only_with_the_first_vote() {
        let (v, new) = (keys(4), Keypair::generate());
        let mut w = World::new(&v, &[]);
        let before = w.s.root();
        w.block(1000);
        assert_eq!(w.s.root(), before);
        let op = GovOp { key: new.public(), add: true, withdraw: false };
        for change in [|t: &mut Transaction| t.amount = 1, |t: &mut Transaction| t.to = Address([1; 20]), |t: &mut Transaction| t.memo = vec![1]] {
            let mut t = w.tx(&v[0], op).tx;
            change(&mut t);
            assert!(w.send(&t.sign(&v[0])).is_err());
        }
        assert!(w.vote(&v[0], PublicKey([2; 32]), true).is_err() || PublicKey([2; 32]).is_valid());
        // the same transfer with and without governance: the root tells them apart
        let mut plain = World::new(&v, &[]);
        plain.s = w.s.clone();
        w.vote(&v[0], new.public(), true).unwrap();
        w.block(1000);
        let voted = w.s.root();
        w.withdraw(&v[0], new.public(), true).unwrap();
        w.block(1000);
        assert_ne!(w.s.root(), voted);
        assert!(w.s.governance().root().is_some() && plain.s.governance().root().is_none());
        assert!(GovOp::read(&mut Reader::new(&[5; 33])).is_err() && GovOp::read(&mut Reader::new(&[0; 33])).is_err());
    }
}
