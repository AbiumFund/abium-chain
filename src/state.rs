use crate::codec::Writer;
use crate::crypto::{hash, Address, Hash};
use crate::nft::Items;
use crate::types::{fmt_abm, merkle_root, SignedTx};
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
}
impl fmt::Display for TxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TxError::WrongChain => write!(f, "транзакция для другой сети (chain id)"),
            TxError::BadSignature => write!(f, "подпись не сходится"),
            TxError::BadNonce { expected, got } => {
                write!(f, "неверный nonce: ожидается {expected}, получен {got}")
            }
            TxError::FeeTooLow { min } => {
                write!(f, "комиссия ниже минимальной ({} ABM)", fmt_abm(*min))
            }
            TxError::Insufficient { have, need } => write!(
                f,
                "недостаточно средств: есть {} ABM, нужно {} ABM",
                fmt_abm(*have),
                fmt_abm(*need)
            ),
            TxError::Overflow => write!(f, "переполнение суммы"),
            TxError::SelfTransfer => write!(f, "перевод самому себе"),
            TxError::Nft(s) => write!(f, "{s}"),
        }
    }
}

#[derive(Clone, Default)]
pub struct State {
    accounts: HashMap<Address, Account>,
    nfts: Items,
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
    pub fn nfts(&self) -> &Items {
        &self.nfts
    }
    pub fn accounts(&self) -> usize {
        self.accounts.len()
    }
    pub fn total_supply(&self) -> u128 {
        self.accounts.values().map(|a| a.balance).sum()
    }

    pub fn check(&self, t: &SignedTx, chain_id: u32, min_fee: u128) -> Result<(), TxError> {
        self.check_with(t, chain_id, min_fee, true)
    }
    pub fn check_with(
        &self,
        t: &SignedTx,
        chain_id: u32,
        min_fee: u128,
        verify_sig: bool,
    ) -> Result<(), TxError> {
        if t.tx.chain_id != chain_id {
            return Err(TxError::WrongChain);
        }
        if t.tx.fee < min_fee {
            return Err(TxError::FeeTooLow { min: min_fee });
        }
        let from = t.tx.sender();
        if from == t.tx.to && t.tx.nft.is_none() {
            return Err(TxError::SelfTransfer);
        }
        let acc = self.get(&from);
        if t.tx.nonce != acc.nonce {
            return Err(TxError::BadNonce {
                expected: acc.nonce,
                got: t.tx.nonce,
            });
        }
        let need = t.tx.amount.checked_add(t.tx.fee).ok_or(TxError::Overflow)?;
        if acc.balance < need {
            return Err(TxError::Insufficient {
                have: acc.balance,
                need,
            });
        }
        self.nfts.check(&t.tx)?;
        if verify_sig && !t.verify_signature() {
            return Err(TxError::BadSignature);
        }
        Ok(())
    }

    pub fn apply(
        &mut self,
        t: &SignedTx,
        chain_id: u32,
        min_fee: u128,
        proposer: Address,
    ) -> Result<(), TxError> {
        self.apply_with(t, chain_id, min_fee, proposer, true)
    }
    pub fn apply_with(
        &mut self,
        t: &SignedTx,
        chain_id: u32,
        min_fee: u128,
        proposer: Address,
        verify_sig: bool,
    ) -> Result<(), TxError> {
        self.check_with(t, chain_id, min_fee, verify_sig)?;
        let from = t.tx.sender();
        let need = t.tx.amount + t.tx.fee;
        self.get(&t.tx.to)
            .balance
            .checked_add(t.tx.amount)
            .ok_or(TxError::Overflow)?;
        let acc = self.accounts.entry(from).or_default();
        acc.balance -= need;
        acc.nonce += 1;
        self.credit(t.tx.to, t.tx.amount)?;
        self.credit(proposer, t.tx.fee)?;
        self.nfts.apply(&t.tx);
        Ok(())
    }

    pub fn root(&self) -> Hash {
        let mut items: Vec<(&Address, &Account)> = self
            .accounts
            .iter()
            .filter(|(_, a)| a.balance > 0 || a.nonce > 0)
            .collect();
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
        if self.nfts.is_empty() {
            return accounts;
        }
        let mut w = Writer::new();
        w.fixed(&accounts).fixed(&self.nfts.root());
        hash("state", &w.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Keypair;
    use crate::types::{Transaction, UNIT};

    #[test]
    fn transfer_rules() {
        let (a, b, v) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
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
            }
            .sign(&a)
        };
        let root0 = s.root();
        s.apply(&mk(0, 3 * UNIT, 10), 1, 10, v.address()).unwrap();
        assert_eq!(
            s.get(&a.address()),
            Account {
                balance: 7 * UNIT - 10,
                nonce: 1
            }
        );
        assert_eq!(s.get(&b.address()).balance, 3 * UNIT);
        assert_eq!(s.get(&v.address()).balance, 10);
        assert_ne!(s.root(), root0);
        assert_eq!(s.total_supply(), 10 * UNIT);
        assert!(matches!(
            s.apply(&mk(0, UNIT, 10), 1, 10, v.address()),
            Err(TxError::BadNonce { .. })
        ));
        assert!(matches!(
            s.apply(&mk(1, 100 * UNIT, 10), 1, 10, v.address()),
            Err(TxError::Insufficient { .. })
        ));
        assert!(matches!(
            s.apply(&mk(1, UNIT, 1), 1, 10, v.address()),
            Err(TxError::FeeTooLow { .. })
        ));
        assert!(matches!(
            s.apply(&mk(1, UNIT, 10), 2, 10, v.address()),
            Err(TxError::WrongChain)
        ));
        let mut forged = mk(1, UNIT, 10);
        forged.tx.amount = 2 * UNIT;
        assert!(matches!(
            s.apply(&forged, 1, 10, v.address()),
            Err(TxError::BadSignature)
        ));
        assert!(matches!(
            s.apply(&mk(1, u128::MAX, 10), 1, 10, v.address()),
            Err(TxError::Overflow)
        ));
    }
}
