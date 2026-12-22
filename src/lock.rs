//! Vesting: coins that their own owner has locked. They stay on the address and in the balance, but cannot be spent
//! before their time. Nothing happens until the cliff, then what has built up since the start is released at once, and
//! the rest follows evenly, with every block, until the end.
//!
//! A lock is final. There is no action that shortens or cancels it, not for the owner, not for the validators. Everybody
//! can lock only their own coins, so nobody can freeze somebody else's address.

use crate::codec::{DecodeError, Reader, Writer};
use crate::crypto::{hash, Address, Hash};
use crate::state::TxError;
use crate::types::{merkle_root, Transaction};
use std::collections::HashMap;

/// Locks of one address that have not run out.
pub const MAX_LOCKS: usize = 10;
/// Protects from a slip in a date: a lock cannot be taken back.
pub const MAX_TERM_MS: u64 = 20 * 366 * 24 * 3600 * 1000;

/// What a version 4 transaction does. The recipient is the sender, the amount of the transfer is 0. Times are Unix
/// milliseconds and are compared with the time of the last block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lock {
    pub amount: u128,
    pub start: u64,
    pub cliff: u64,
    pub end: u64,
}

impl Lock {
    pub fn write(&self, w: &mut Writer) {
        w.u8(1).u128(self.amount).u64(self.start).u64(self.cliff).u64(self.end);
    }
    pub fn read(r: &mut Reader) -> Result<Self, DecodeError> {
        if r.u8()? != 1 {
            return Err(DecodeError("unknown lock action"));
        }
        Ok(Lock { amount: r.u128()?, start: r.u64()?, cliff: r.u64()?, end: r.u64()? })
    }

    /// How much of it cannot be spent at this time, rounded up to a base unit.
    pub fn held(&self, now: u64) -> u128 {
        if now >= self.end {
            return 0;
        }
        if now < self.cliff {
            return self.amount;
        }
        // start <= cliff <= now < end. Split so that no amount can overflow: every factor of the second product is below 2^64
        let (term, left) = ((self.end - self.start) as u128, (self.end - now) as u128);
        self.amount / term * left + (self.amount % term * left).div_ceil(term)
    }
}

#[derive(Clone, Default)]
pub struct Locks(HashMap<Address, Vec<Lock>>);

const fn err(s: &'static str) -> TxError {
    TxError::Lock(s)
}

impl Locks {
    pub fn of(&self, a: &Address) -> &[Lock] {
        self.0.get(a).map_or(&[], |v| v)
    }
    pub fn held(&self, a: &Address, now: u64) -> u128 {
        self.of(a).iter().map(|l| l.held(now)).sum()
    }
    /// Every address with locks, sorted. Includes those that have run out.
    pub fn all(&self) -> Vec<(&Address, &[Lock])> {
        let mut v: Vec<_> = self.0.iter().map(|(a, l)| (a, l.as_slice())).collect();
        v.sort_unstable_by(|a, b| a.0.cmp(b.0));
        v
    }

    /// Checks the action without changing anything. That the coins are there is checked with the balance.
    pub fn check(&self, t: &Transaction, now: u64) -> Result<(), TxError> {
        let Some(l) = &t.lock else { return Ok(()) };
        if t.nft.is_some() || t.gov.is_some() || t.to != t.sender() || t.amount != 0 || !t.memo.is_empty() {
            return Err(err("a lock cannot carry anything else"));
        }
        if l.amount == 0 {
            return Err(err("nothing to lock"));
        }
        if l.start > l.cliff || l.cliff > l.end {
            return Err(err("the dates of the lock are not in order: start, cliff, end"));
        }
        if l.end <= now {
            return Err(err("the lock would already be over"));
        }
        if l.end - now > MAX_TERM_MS {
            return Err(err("a lock cannot last longer than 20 years"));
        }
        if self.of(&t.sender()).iter().filter(|l| l.end > now).count() >= MAX_LOCKS {
            return Err(err("this address has the largest number of locks"));
        }
        Ok(())
    }

    /// Records a lock that has passed `check`. Those of the address that have run out make room.
    pub fn apply(&mut self, t: &Transaction, now: u64) {
        let Some(l) = &t.lock else { return };
        let v = self.0.entry(t.sender()).or_default();
        v.retain(|l| l.end > now);
        v.push(*l);
    }

    /// None as long as nobody has ever locked anything.
    pub fn root(&self) -> Option<Hash> {
        if self.0.is_empty() {
            return None;
        }
        let leaf = |(a, locks): &(&Address, &[Lock])| {
            let mut w = Writer::new();
            w.fixed(&a.0).varint(locks.len() as u64);
            for l in *locks {
                w.u128(l.amount).u64(l.start).u64(l.cliff).u64(l.end);
            }
            hash("lock", &w.finish())
        };
        Some(merkle_root(&self.all().iter().map(leaf).collect::<Vec<_>>()))
    }
}

/// `2030-12-31` as the first moment of that day in UTC, or a number of milliseconds.
pub fn parse_time(s: &str) -> Option<u64> {
    if let Ok(ms) = s.parse() {
        return Some(ms);
    }
    let p: Vec<&str> = s.split('-').collect();
    let [y, m, d] = p.as_slice() else { return None };
    if y.len() != 4 || m.len() != 2 || d.len() != 2 || !p.concat().bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (y, m, d): (u64, u64, u64) = (y.parse().ok()?, m.parse().ok()?, d.parse().ok()?);
    if y < 1970 || !(1..=12).contains(&m) || d < 1 {
        return None;
    }
    // days since 1 March of the year 0, where leap days come last (Howard Hinnant, days_from_civil)
    let days = |y: u64, m: u64, d: u64| {
        let (y, m) = if m > 2 { (y, m - 3) } else { (y - 1, m + 9) };
        365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + d - 1
    };
    let next = if m == 12 { days(y + 1, 1, 1) } else { days(y, m + 1, 1) };
    (days(y, m, d) < next).then(|| (days(y, m, d) - 719_468) * 86_400_000)
}

/// The date of a moment, in UTC.
pub fn show_time(ms: u64) -> String {
    let z = ms / 86_400_000 + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    format!("{:04}-{m:02}-{d:02}", yoe + era * 400 + (m <= 2) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Keypair;
    use crate::state::State;
    use crate::types::{SignedTx, UNIT};

    const DAY: u64 = 86_400_000;
    const NOW: u64 = 1_800_000_000_000;
    const FEE: u128 = 10;

    fn tx(k: &Keypair, nonce: u64, to: Address, amount: u128, lock: Option<Lock>) -> SignedTx {
        Transaction {
            chain_id: 1,
            nonce,
            from: k.public(),
            to,
            amount,
            fee: FEE,
            memo: vec![],
            timestamp_ms: 0,
            nft: None,
            gov: None,
            lock,
            mine: None,
        }
        .sign(k)
    }
    fn state(k: &Keypair, abm: u128) -> State {
        let mut s = State::default();
        s.credit(k.address(), abm * UNIT).unwrap();
        s.end_block(NOW);
        s
    }

    #[test]
    fn schedule() {
        // four years, nothing in the first one: the terms promised for the team
        let l = Lock { amount: 3_150_000 * UNIT, start: NOW, cliff: NOW + 365 * DAY, end: NOW + 1460 * DAY };
        assert_eq!(l.held(0), l.amount);
        assert_eq!(l.held(l.cliff - 1), l.amount);
        assert_eq!(l.held(l.cliff), l.amount / 4 * 3);
        assert_eq!(l.held(NOW + 730 * DAY), l.amount / 2);
        assert!(l.held(l.end - 1) > 0);
        assert_eq!(l.held(l.end), 0);
        assert_eq!(l.held(u64::MAX), 0);
        let mut last = l.amount;
        for t in (l.start..l.end + DAY).step_by(12_345_678) {
            let h = l.held(t);
            assert!(h <= last, "a lock never grows");
            last = h;
        }
        // extremes do not overflow, and the remainder is rounded against the owner
        let huge = Lock { amount: u128::MAX, start: 0, cliff: 0, end: u64::MAX };
        assert_eq!(huge.held(0), u128::MAX);
        assert!(huge.held(u64::MAX - 1) > 0);
        assert_eq!(Lock { amount: 1, start: 0, cliff: 0, end: 1000 }.held(999), 1);
        // everything at once when the cliff is the end
        let once = Lock { amount: 5, start: 10, cliff: 20, end: 20 };
        assert_eq!((once.held(19), once.held(20)), (5, 0));
    }

    #[test]
    fn locked_coins_cannot_be_spent() {
        let (a, b, v) = (Keypair::generate(), Keypair::generate().address(), Keypair::generate().address());
        let mut s = state(&a, 100);
        let root = s.root();
        let l = Lock { amount: 80 * UNIT, start: NOW, cliff: NOW + 100 * DAY, end: NOW + 400 * DAY };
        s.apply(&tx(&a, 0, a.address(), 0, Some(l)), 1, FEE, v).unwrap();
        assert_ne!(s.root(), root);
        assert_eq!(s.get(&a.address()).balance, 100 * UNIT - FEE, "the coins stay where they are");
        assert_eq!(s.available(&a.address()), 20 * UNIT - FEE);
        assert_eq!(s.total_supply(), 100 * UNIT);

        let too_much = tx(&a, 1, b, 20 * UNIT, None);
        assert_eq!(s.apply(&too_much, 1, FEE, v), Err(TxError::Insufficient { have: 20 * UNIT - FEE, need: 20 * UNIT + FEE }));
        s.apply(&tx(&a, 1, b, 19 * UNIT, None), 1, FEE, v).unwrap();
        // the same coins cannot be locked twice
        assert!(matches!(s.apply(&tx(&a, 2, a.address(), 0, Some(Lock { amount: UNIT, ..l })), 1, FEE, v), Err(TxError::Insufficient { .. })));

        s.end_block(NOW + 100 * DAY - 1);
        assert!(s.available(&a.address()) < UNIT);
        s.end_block(NOW + 100 * DAY);
        assert_eq!(s.available(&a.address()), 21 * UNIT - 2 * FEE);
        s.apply(&tx(&a, 2, b, 20 * UNIT, None), 1, FEE, v).unwrap();
        s.end_block(NOW + 400 * DAY);
        assert_eq!(s.available(&a.address()), s.get(&a.address()).balance);
        // coins that arrive later are free
        s.credit(a.address(), UNIT).unwrap();
        assert_eq!(s.available(&a.address()), s.get(&a.address()).balance);
    }

    #[test]
    fn rules() {
        let (a, b, v) = (Keypair::generate(), Keypair::generate(), Keypair::generate().address());
        let mut s = state(&a, 100);
        let ok = Lock { amount: UNIT, start: NOW, cliff: NOW, end: NOW + DAY };
        let why = |s: &State, t: SignedTx| s.check(&t, 1, FEE).unwrap_err().to_string();
        let lock = |l| tx(&a, 0, a.address(), 0, Some(l));
        assert!(why(&s, lock(Lock { amount: 0, ..ok })).contains("nothing"));
        assert!(why(&s, lock(Lock { cliff: NOW - 1, ..ok })).contains("order"));
        assert!(why(&s, lock(Lock { cliff: NOW + 2 * DAY, ..ok })).contains("order"));
        assert!(why(&s, lock(Lock { start: 1, cliff: 1, end: NOW, ..ok })).contains("already be over"));
        assert!(why(&s, lock(Lock { end: NOW * 1000, ..ok })).contains("20 years"));
        // only the own address, and nothing else along with it
        assert!(why(&s, tx(&a, 0, b.address(), 0, Some(ok))).contains("anything else"));
        assert!(why(&s, tx(&a, 0, a.address(), 1, Some(ok))).contains("anything else"));
        // a start in the past is fine: the team can count from the launch of the network
        assert_eq!(s.check(&lock(Lock { start: NOW - 9 * DAY, ..ok }), 1, FEE), Ok(()));

        for n in 0..MAX_LOCKS as u64 {
            s.apply(&tx(&a, n, a.address(), 0, Some(ok)), 1, FEE, v).unwrap();
        }
        let next = tx(&a, MAX_LOCKS as u64, a.address(), 0, Some(Lock { end: NOW + 9 * DAY, ..ok }));
        assert!(why(&s, next.clone()).contains("largest number"));
        s.end_block(NOW + DAY);
        s.apply(&next, 1, FEE, v).unwrap();
        assert_eq!(s.locks().of(&a.address()).len(), 1, "locks that have run out are forgotten");
    }

    /// Random transfers and locks: coins neither appear nor vanish, and nobody ever has less than they have locked.
    #[test]
    fn random_locks_keep_the_books() {
        let (keys, v): (Vec<Keypair>, _) = ((0..4).map(|_| Keypair::generate()).collect(), Address([1; 20]));
        let mut s = State::default();
        keys.iter().for_each(|k| s.credit(k.address(), 1000).unwrap());
        let (mut x, mut now, mut done) = (88_172_645_463_325_252u64, NOW, [0; 2]);
        let mut below = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        s.end_block(now);
        for _ in 0..4000 {
            let (k, to) = (&keys[below(4) as usize], keys[below(4) as usize].address());
            let (start, amount) = (now - below(50), below(300) as u128);
            let cliff = start + below(60);
            let lock = (below(3) == 0).then_some(Lock { amount, start, cliff, end: cliff + below(60) });
            let t = Transaction {
                chain_id: 1,
                nonce: s.get(&k.address()).nonce,
                from: k.public(),
                to: if lock.is_some() { k.address() } else { to },
                amount: if lock.is_some() { 0 } else { amount },
                fee: 1,
                memo: vec![],
                timestamp_ms: 0,
                nft: None,
                gov: None,
                lock,
                mine: None,
            }
            .sign(k);
            done[lock.is_some() as usize] += s.apply_with(&t, 1, 1, v, false).is_ok() as u32;
            now += below(20);
            s.end_block(now);
            for k in &keys {
                assert!(s.get(&k.address()).balance >= s.locks().held(&k.address(), now));
                assert!(s.locks().of(&k.address()).len() <= MAX_LOCKS);
            }
            assert_eq!(s.total_supply(), 4000);
        }
        assert!(done[0] > 500 && done[1] > 200, "{done:?}");
    }

    #[test]
    fn dates() {
        assert_eq!(parse_time("1970-01-01"), Some(0));
        assert_eq!(parse_time("2026-12-23"), Some(1_797_984_000_000));
        assert_eq!(parse_time("2028-02-29"), Some(1_835_395_200_000));
        assert_eq!(parse_time("1800000000000"), Some(NOW));
        for bad in ["2027-02-29", "2027-13-01", "2027-00-10", "2027-04-31", "2027-1-1", "27-01-01", "2027-01", "", "-1", "+027-01-01", "2027-01-0a"] {
            assert_eq!(parse_time(bad), None, "{bad}");
        }
        for day in (0..40_000).step_by(17) {
            assert_eq!(parse_time(&show_time(day * DAY + 5)), Some(day * DAY));
        }
    }
}
