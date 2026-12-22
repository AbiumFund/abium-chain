//! Network state: balances and nonces of accounts, locked coins, NFTs, mining, the validator set, and the rules for executing transactions.

use crate::codec::Writer;
use crate::crypto::{hash, Address, Hash};
use crate::gov::{Change, Governance};
use crate::lock::Locks;
use crate::mining::{Mining, POOL};
use crate::nft::Items;
use crate::types::{fmt_abm, merkle_root, SignedTx, Transaction};
use std::collections::HashMap;
use std::fmt;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Account {
    pub balance: u128,
    pub nonce: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxError {
    WrongChain,
    BadSignature,
    BadNonce { expected: u64, got: u64 },
    FeeTooLow { min: u128 },
    Insufficient { have: u128, need: u128 },
    Overflow,
    SelfTransfer,
    Nft(&'static str),
    Governance(&'static str),
    Lock(&'static str),
    Mining(&'static str),
}
impl fmt::Display for TxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TxError::WrongChain => write!(f, "this transaction is for another network (chain id)"),
            TxError::BadSignature => write!(f, "wrong signature"),
            TxError::BadNonce { expected, got } => write!(f, "wrong nonce: expected {expected}, got {got}"),
            TxError::FeeTooLow { min } => write!(f, "the fee is below the minimum ({} ABM)", fmt_abm(*min)),
            TxError::Insufficient { have, need } => write!(f, "not enough funds: {} ABM available, {} ABM needed", fmt_abm(*have), fmt_abm(*need)),
            TxError::Overflow => write!(f, "amount overflow"),
            TxError::SelfTransfer => write!(f, "transfer to the same address"),
            TxError::Nft(s) | TxError::Governance(s) | TxError::Lock(s) | TxError::Mining(s) => write!(f, "{s}"),
        }
    }
}

#[derive(Clone, Default)]
pub struct State {
    accounts: HashMap<Address, Account>,
    nfts: Items,
    gov: Governance,
    locks: Locks,
    mining: Mining,
    /// Time of the last block. Locks are measured by it, so every node gets the same answer.
    now: u64,
}

impl State {
    pub fn get(&self, a: &Address) -> Account {
        self.accounts.get(a).copied().unwrap_or_default()
    }
    pub fn credit(&mut self, a: Address, v: u128) -> Result<(), TxError> {
        let acc = self.accounts.entry(a).or_default();
        acc.balance = acc.balance.checked_add(v).ok_or(TxError::Overflow)?;
        Ok(())
    }
    /// What the address can spend now: the balance without the coins it has locked.
    pub fn available(&self, a: &Address) -> u128 {
        self.get(a).balance.saturating_sub(self.locks.held(a, self.now))
    }
    pub fn locks(&self) -> &Locks {
        &self.locks
    }
    pub fn mining(&self) -> &Mining {
        &self.mining
    }
    pub fn set_mining(&mut self, m: Mining) {
        self.mining = m;
    }
    pub fn now(&self) -> u64 {
        self.now
    }
    pub fn nfts(&self) -> &Items {
        &self.nfts
    }
    pub fn governance(&self) -> &Governance {
        &self.gov
    }
    pub fn set_governance(&mut self, g: Governance) {
        self.gov = g;
    }
    /// Closes a block after its transactions: changes of the validator set that are due take effect.
    pub fn end_block(&mut self, timestamp_ms: u64) -> Option<Change> {
        self.now = timestamp_ms;
        self.mining.end_block(timestamp_ms);
        self.gov.end_block(timestamp_ms)
    }
    /// Is the NFT action, the vote, the lock or the reward of this transaction still possible?
    pub fn check_action(&self, t: &Transaction) -> Result<(), TxError> {
        self.nfts
            .check(t)
            .and_then(|()| self.gov.check(t))
            .and_then(|()| self.locks.check(t, self.now))
            .and_then(|()| self.mining.check(t, self.get(&POOL).balance))
    }
    pub fn accounts(&self) -> usize {
        self.accounts.len()
    }
    pub fn total_supply(&self) -> u128 {
        self.accounts.values().map(|a| a.balance).sum()
    }

    /// Checks without changing the state: signature, network, nonce, fee, balance.
    pub fn check(&self, t: &SignedTx, chain_id: u32, min_fee: u128) -> Result<(), TxError> {
        self.check_with(t, chain_id, min_fee, true)
    }
    /// `verify_sig = false`: signature and proof of work were already checked when the transaction entered the queue.
    pub fn check_with(&self, t: &SignedTx, chain_id: u32, min_fee: u128, verify_sig: bool) -> Result<(), TxError> {
        if t.tx.chain_id != chain_id {
            return Err(TxError::WrongChain);
        }
        if t.tx.fee < min_fee {
            return Err(TxError::FeeTooLow { min: min_fee });
        }
        let from = t.tx.sender();
        if from == t.tx.to && t.tx.nft.is_none() && t.tx.gov.is_none() && t.tx.lock.is_none() && t.tx.mine.is_none() {
            return Err(TxError::SelfTransfer);
        }
        let acc = self.get(&from);
        if t.tx.nonce != acc.nonce {
            return Err(TxError::BadNonce { expected: acc.nonce, got: t.tx.nonce });
        }
        let need = t.tx.takes().ok_or(TxError::Overflow)?;
        let have = self.available(&from);
        if have < need {
            return Err(TxError::Insufficient { have, need });
        }
        self.check_action(&t.tx)?;
        if verify_sig && !t.verify_signature() {
            return Err(TxError::BadSignature);
        }
        if verify_sig {
            self.mining.check_work(&t.tx, self.now)?;
        }
        Ok(())
    }

    /// Executes a transfer: takes amount and fee, credits the recipient, gives the fee to the block's validator.
    pub fn apply(&mut self, t: &SignedTx, chain_id: u32, min_fee: u128, proposer: Address) -> Result<(), TxError> {
        self.apply_with(t, chain_id, min_fee, proposer, true)
    }
    pub fn apply_with(&mut self, t: &SignedTx, chain_id: u32, min_fee: u128, proposer: Address, verify_sig: bool) -> Result<(), TxError> {
        self.check_with(t, chain_id, min_fee, verify_sig)?;
        let from = t.tx.sender();
        if let Some(p) = &t.tx.mine {
            let reward = Mining::reward(self.get(&POOL).balance);
            self.accounts.entry(POOL).or_default().balance -= reward;
            self.accounts.entry(from).or_default().nonce += 1;
            // these coins were in the pool a moment ago, no balance can overflow
            self.credit(t.tx.to, reward - t.tx.fee)?;
            self.credit(proposer, t.tx.fee)?;
            self.mining.apply(p, reward);
            return Ok(());
        }
        let need = t.tx.amount + t.tx.fee;
        // check credits for overflow first and change afterwards, so the state is never half updated
        self.get(&t.tx.to).balance.checked_add(t.tx.amount).ok_or(TxError::Overflow)?;
        let acc = self.accounts.entry(from).or_default();
        acc.balance -= need;
        acc.nonce += 1;
        self.credit(t.tx.to, t.tx.amount)?;
        self.credit(proposer, t.tx.fee)?;
        self.nfts.apply(&t.tx);
        self.gov.apply(&t.tx);
        self.locks.apply(&t.tx, self.now);
        Ok(())
    }

    /// State root: a Merkle tree over accounts sorted by address. Empty accounts are not included.
    pub fn root(&self) -> Hash {
        let mut items: Vec<(&Address, &Account)> = self.accounts.iter().filter(|(_, a)| a.balance > 0 || a.nonce > 0).collect();
        items.sort_unstable_by(|a, b| a.0.cmp(b.0));
        let leaves: Vec<Hash> = items
            .iter()
            .map(|(addr, a)| {
                let mut w = Writer::new();
                w.fixed(&addr.0).u128(a.balance).u64(a.nonce);
                hash("account", &w.finish())
            })
            .collect();
        let accounts = merkle_root(&leaves);
        let pair = |domain, a: &Hash, b: &Hash| {
            let mut w = Writer::new();
            w.fixed(a).fixed(b);
            hash(domain, &w.finish())
        };
        // without NFTs, and before the first vote, the first lock and the first proof of work, the root is the same as before they existed
        let assets = if self.nfts.is_empty() { accounts } else { pair("state", &accounts, &self.nfts.root()) };
        let voted = self.gov.root().map_or(assets, |g| pair("state-gov", &assets, &g));
        let locked = self.locks.root().map_or(voted, |l| pair("state-lock", &voted, &l));
        self.mining.root().map_or(locked, |m| pair("state-mining", &locked, &m))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Keypair;
    use crate::types::{Transaction, UNIT};

    #[test]
    fn transfer_rules() {
        let (a, b, v) = (Keypair::generate(), Keypair::generate(), Keypair::generate());
        let mut s = State::default();
        s.credit(a.address(), 10 * UNIT).unwrap();
        let mk = |nonce, amount, fee| {
            Transaction {
                chain_id: 1,
                nonce,
                from: a.public(),
                to: b.address(),
                amount,
                fee,
                memo: vec![],
                timestamp_ms: 0,
                nft: None,
                gov: None,
                lock: None,
                mine: None,
            }
            .sign(&a)
        };
        let root0 = s.root();
        s.apply(&mk(0, 3 * UNIT, 10), 1, 10, v.address()).unwrap();
        assert_eq!(s.get(&a.address()), Account { balance: 7 * UNIT - 10, nonce: 1 });
        assert_eq!(s.get(&b.address()).balance, 3 * UNIT);
        assert_eq!(s.get(&v.address()).balance, 10);
        assert_ne!(s.root(), root0);
        assert_eq!(s.total_supply(), 10 * UNIT); // coins neither appear nor vanish
                                                 // repeating the same transaction gives a wrong nonce
        assert!(matches!(s.apply(&mk(0, UNIT, 10), 1, 10, v.address()), Err(TxError::BadNonce { .. })));
        assert!(matches!(s.apply(&mk(1, 100 * UNIT, 10), 1, 10, v.address()), Err(TxError::Insufficient { .. })));
        assert!(matches!(s.apply(&mk(1, UNIT, 1), 1, 10, v.address()), Err(TxError::FeeTooLow { .. })));
        assert!(matches!(s.apply(&mk(1, UNIT, 10), 2, 10, v.address()), Err(TxError::WrongChain)));
        let mut forged = mk(1, UNIT, 10);
        forged.tx.amount = 2 * UNIT;
        assert!(matches!(s.apply(&forged, 1, 10, v.address()), Err(TxError::BadSignature)));
        assert!(matches!(s.apply(&mk(1, u128::MAX, 10), 1, 10, v.address()), Err(TxError::Overflow)));
    }
}
