//! Mining: a pool of coins without a key, paid out for proofs of work.
//!
//! No coins are created. Somebody sends ABM to the address of the pool, and from then on only this module can move them:
//! nobody has a key for it. Whoever finds a proof first gets the 600,000th part of what is left in the pool. A proof is
//! expected every five minutes, so half of the pool is paid out in about four years, half of the rest in the next four,
//! and so on. The difficulty follows the computing power of all miners.
//!
//! A proof belongs to one address and one round and is useless to anyone else, a validator included. It decides who gets
//! coins, not which blocks are valid: blocks are final by the votes of the validators.
//!
//! The work is Argon2id with 16 MiB. That is slow on purpose: an ordinary computer can take part, and one check still
//! costs only a few milliseconds.

use crate::codec::{DecodeError, Reader, Writer};
use crate::crypto::{hash, Address, Hash, PublicKey};
use crate::state::TxError;
use crate::types::Transaction;
use argon2::{Algorithm, Argon2, Block, Params, Version};

/// Twenty letters instead of the hash of a public key. A key for it would have to be found by trying 2^160 of them.
pub const POOL: Address = Address(*b"abium mining rewards");
/// A proof pays the pool divided by this. Half of the pool is gone after ln 2 of that many proofs, about 3.95 years.
pub const SHARE: u128 = 600_000;
pub const INTERVAL_MS: u64 = 5 * 60 * 1000;
pub const MEMORY_KIB: u32 = if cfg!(test) { 64 } else { 16 * 1024 };
/// Attempts that one proof takes on average. The first rounds are easy and adjust within hours.
pub const START_DIFFICULTY: u64 = if cfg!(test) { 4 } else { 1_000 };
pub const MIN_DIFFICULTY: u64 = if cfg!(test) { 1 } else { 100 };
/// One proof moves the difficulty by a sixteenth of how far its time was off.
const WINDOW: u64 = 16;
/// After this many intervals without a proof the difficulty halves, and again with every further one: miners who leave
/// cannot leave the others with work they will never finish.
const PATIENCE: u64 = 6;

/// What a version 5 transaction carries. Its sender is any key, the recipient gets the reward, and the fee comes out of
/// the reward: a miner needs no coins and no key of the address that is paid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proof {
    pub seed: Hash,
    pub counter: u64,
}

impl Proof {
    pub fn write(&self, w: &mut Writer) {
        w.u8(1).fixed(&self.seed).u64(self.counter);
    }
    pub fn read(r: &mut Reader) -> Result<Self, DecodeError> {
        if r.u8()? != 1 {
            return Err(DecodeError("unknown mining action"));
        }
        Ok(Proof { seed: r.fixed()?, counter: r.u64()? })
    }
}

/// Computes proofs. Keeps its memory between attempts.
pub struct Worker {
    argon: Argon2<'static>,
    memory: Vec<Block>,
}

impl Default for Worker {
    fn default() -> Self {
        Self::with_memory(MEMORY_KIB)
    }
}

impl Worker {
    fn with_memory(kib: u32) -> Self {
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(kib, 1, 1, Some(32)).expect("valid parameters"));
        let memory = vec![Block::default(); argon.params().block_count()];
        Self { argon, memory }
    }
    pub fn output(&mut self, p: &Proof, from: &PublicKey, to: &Address) -> Hash {
        let mut w = Writer::new();
        w.fixed(&from.0).fixed(&to.0).u64(p.counter);
        let mut out = [0; 32];
        self.argon.hash_password_into_with_memory(&w.finish(), &p.seed, &mut out, &mut self.memory).expect("valid lengths");
        out
    }
}

/// The first 16 bytes as a number are small enough. On average one of `difficulty` outputs is.
pub fn meets(output: &Hash, difficulty: u64) -> bool {
    u128::from_be_bytes(output[..16].try_into().expect("16 bytes")) <= u128::MAX / difficulty.max(1) as u128
}

#[derive(Clone)]
pub struct Mining {
    interval_ms: u64,
    /// What the next proof has to be made for. Nobody knows it before the block with the previous proof exists.
    seed: Hash,
    difficulty: u64,
    /// Time of the block with the last proof, 0 before the first one.
    last_ms: u64,
    count: u64,
    paid: u128,
    /// Output and reward of the proof in the block that is being executed. There is at most one per block.
    found: Option<Hash>,
    last_reward: u128,
}

impl Default for Mining {
    fn default() -> Self {
        Self::new([0; 32], INTERVAL_MS)
    }
}

const fn err(s: &'static str) -> TxError {
    TxError::Mining(s)
}

impl Mining {
    /// `network` tells networks apart, so that work done for one of them is worth nothing on another.
    pub fn new(network: Hash, interval_ms: u64) -> Self {
        let seed = hash("mining-start", &network);
        Self { interval_ms: interval_ms.max(1), seed, difficulty: START_DIFFICULTY, last_ms: 0, count: 0, paid: 0, found: None, last_reward: 0 }
    }
    pub fn seed(&self) -> &Hash {
        &self.seed
    }
    pub fn interval_ms(&self) -> u64 {
        self.interval_ms
    }
    pub fn last_ms(&self) -> u64 {
        self.last_ms
    }
    pub fn count(&self) -> u64 {
        self.count
    }
    pub fn paid(&self) -> u128 {
        self.paid
    }
    /// What the latest proof was paid, with the fee.
    pub fn last_reward(&self) -> u128 {
        self.last_reward
    }
    pub fn reward(pool: u128) -> u128 {
        pool / SHARE
    }
    /// The difficulty at the time of the last block. Within a round it only ever falls, so a proof stays valid.
    pub fn difficulty(&self, now: u64) -> u64 {
        if self.last_ms == 0 {
            return self.difficulty;
        }
        let silent = now.saturating_sub(self.last_ms) / self.interval_ms;
        let halvings = (silent + 1).saturating_sub(PATIENCE).min(63);
        (self.difficulty >> halvings).max(MIN_DIFFICULTY)
    }

    /// Everything except the work, which costs milliseconds and is checked last, see `check_work`.
    pub fn check(&self, t: &Transaction, pool: u128) -> Result<(), TxError> {
        let Some(p) = &t.mine else { return Ok(()) };
        if t.nft.is_some() || t.gov.is_some() || t.lock.is_some() || t.amount != 0 || !t.memo.is_empty() {
            return Err(err("a proof of work cannot carry anything else"));
        }
        if t.to == POOL {
            return Err(err("the reward cannot go back to the pool"));
        }
        if self.found.is_some() {
            return Err(err("this block already pays a reward"));
        }
        if p.seed != self.seed {
            return Err(err("this proof of work is for another round"));
        }
        if Self::reward(pool) <= t.fee {
            return Err(err("the reward pool is empty"));
        }
        Ok(())
    }
    pub fn check_work(&self, t: &Transaction, now: u64) -> Result<(), TxError> {
        let Some(p) = &t.mine else { return Ok(()) };
        if !meets(&Worker::default().output(p, &t.from, &t.to), self.difficulty(now)) {
            return Err(err("not enough work"));
        }
        Ok(())
    }
    /// Records a proof that has passed the checks.
    pub fn apply(&mut self, p: &Proof, reward: u128) {
        // the counter stands for the output: it determines it, and the output is not computed again for this
        let mut w = Writer::new();
        w.fixed(&p.seed).u64(p.counter);
        self.found = Some(hash("mining-found", &w.finish()));
        self.last_reward = reward;
        self.paid += reward;
        self.count += 1;
    }
    /// After a block with a proof a new round begins. Its seed includes the time of the block, so that the finder cannot
    /// start on it before the others.
    pub fn end_block(&mut self, now: u64) {
        let Some(found) = self.found.take() else { return };
        let i = self.interval_ms as u128;
        let took = if self.last_ms == 0 { i } else { (now.saturating_sub(self.last_ms) as u128).min(i * PATIENCE as u128) };
        let window = WINDOW as u128 * i;
        // rounded up, so that a small difficulty can still grow
        let next = (self.difficulty(now) as u128 * window).div_ceil(window - i + took);
        self.difficulty = (next.min(u64::MAX as u128 / 2) as u64).max(MIN_DIFFICULTY);
        self.last_ms = now;
        let mut w = Writer::new();
        w.fixed(&self.seed).fixed(&found).u64(now);
        self.seed = hash("mining-seed", &w.finish());
    }

    /// None as long as nobody has ever found a proof.
    pub fn root(&self) -> Option<Hash> {
        if self.count == 0 {
            return None;
        }
        let mut w = Writer::new();
        w.fixed(&self.seed).u64(self.difficulty).u64(self.last_ms).u64(self.count).u128(self.paid);
        Some(hash("mining", &w.finish()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Keypair;
    use crate::state::State;
    use crate::types::{SignedTx, UNIT};

    const FEE: u128 = UNIT / 10_000;

    fn blank(k: &Keypair, nonce: u64, to: Address, amount: u128) -> Transaction {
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
            lock: None,
            mine: None,
        }
    }
    /// The first proof from `start` that is good enough, or the first that is not.
    fn search(s: &State, k: &Keypair, to: Address, good: bool) -> Proof {
        let (m, mut w) = (s.mining(), Worker::default());
        let all = (0..).map(|counter| Proof { seed: *m.seed(), counter });
        all.into_iter().find(|p| meets(&w.output(p, &k.public(), &to), m.difficulty(s.now())) == good).unwrap()
    }
    fn mine(s: &State, k: &Keypair, to: Address) -> SignedTx {
        Transaction { mine: Some(search(s, k, to, true)), ..blank(k, s.get(&k.address()).nonce, to, 0) }.sign(k)
    }
    fn funded(pool: u128) -> State {
        let mut s = State::default();
        s.credit(POOL, pool).unwrap();
        s.end_block(1000);
        s
    }

    #[test]
    fn a_proof_is_paid_from_the_pool_and_needs_no_coins() {
        let (worker, v, me) = (Keypair::generate(), Keypair::generate().address(), Address([8; 20]));
        let mut s = funded(6_000_000 * UNIT);
        let total = s.total_supply();
        assert!(s.root() == funded(6_000_000 * UNIT).root() && s.mining().root().is_none());
        let t = mine(&s, &worker, me);
        s.apply(&t, 1, FEE, v).unwrap();
        // the 600,000th part: 10 ABM, of which the validator gets the fee
        assert_eq!((s.get(&me).balance, s.get(&v).balance, s.get(&POOL).balance), (10 * UNIT - FEE, FEE, 5_999_990 * UNIT));
        assert_eq!((s.total_supply(), s.get(&worker.address()).nonce, s.mining().count()), (total, 1, 1));
        // one reward per block, and not twice for the same work
        let other = Keypair::generate();
        assert_eq!(s.apply(&mine(&s, &other, me), 1, FEE, v), Err(err("this block already pays a reward")));
        let old = Transaction { nonce: 1, ..t.tx.clone() }.sign(&worker);
        s.end_block(2000);
        assert_eq!(s.apply(&old, 1, FEE, v), Err(err("this proof of work is for another round")));
        // the next one is a little smaller
        s.apply(&mine(&s, &other, me), 1, FEE, v).unwrap();
        assert_eq!(s.mining().last_reward(), 5_999_990 * UNIT / SHARE);
        assert_eq!(s.total_supply(), total);
    }

    #[test]
    fn a_proof_cannot_be_stolen_or_forged() {
        let (k, thief, v, me) = (Keypair::generate(), Keypair::generate(), Keypair::generate().address(), Address([8; 20]));
        let mut s = funded(6_000_000 * UNIT);
        let weak = Transaction { mine: Some(search(&s, &k, me, false)), ..blank(&k, 0, me, 0) }.sign(&k);
        assert_eq!(s.apply(&weak, 1, FEE, v), Err(err("not enough work")));
        // the same work, with another recipient or another sender. With this difficulty some would pass by chance
        let t = mine(&s, &k, me);
        let out = |from: &Keypair, to| Worker::default().output(&t.tx.mine.unwrap(), &from.public(), &to);
        assert!(out(&k, me) != out(&k, thief.address()) && out(&k, me) != out(&thief, me));
        let mut redirected = t.clone();
        redirected.tx.to = thief.address();
        assert!(s.apply(&redirected, 1, FEE, v).is_err());
        let with = |f: fn(&mut Transaction)| {
            let mut x = t.tx.clone();
            f(&mut x);
            x.sign(&k)
        };
        assert_eq!(s.apply(&with(|x| x.amount = 1), 1, FEE, v), Err(err("a proof of work cannot carry anything else")));
        assert_eq!(s.apply(&with(|x| x.to = POOL), 1, FEE, v), Err(err("the reward cannot go back to the pool")));
        // the fee comes out of the reward and cannot be larger
        assert_eq!(s.apply(&with(|x| x.fee = 10 * UNIT), 1, FEE, v), Err(err("the reward pool is empty")));
        assert_eq!(funded(SHARE * FEE).apply(&t, 1, FEE, v), Err(err("the reward pool is empty")));
        assert!(funded(0).apply(&t, 1, FEE, v).is_err());
        s.apply(&t, 1, FEE, v).unwrap();
    }

    #[test]
    fn other_networks_have_other_seeds() {
        assert_ne!(Mining::new([1; 32], 1).seed(), Mining::new([2; 32], 1).seed());
    }

    /// Miners with a changing number of attempts per second. Random as real mining, but the same in every run.
    #[test]
    fn the_difficulty_follows_the_computing_power() {
        let mut m = Mining::new([1; 32], INTERVAL_MS);
        let (mut now, mut x) = (1_000u64, 7u64);
        let mut run = |m: &mut Mining, per_second: f64, proofs: u64| {
            let from = now;
            for n in 0..proofs {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                let u = ((x >> 11) as f64 + 1.0) / (1u64 << 53) as f64;
                // look again every 30 seconds, the difficulty may have fallen meanwhile
                let mut luck = -u.ln();
                loop {
                    let chance = per_second * 30.0 / m.difficulty(now) as f64;
                    if luck < chance {
                        now += ((luck / chance * 30_000.0) as u64).max(1);
                        break;
                    }
                    luck -= chance;
                    now += 30_000;
                }
                m.apply(&Proof { seed: *m.seed(), counter: n }, 0);
                m.end_block(now);
            }
            (now - from) as f64 / proofs as f64 / INTERVAL_MS as f64
        };
        run(&mut m, 1_000.0, 200); // from the start value up to 300,000
        let steady = run(&mut m, 1_000.0, 2_000);
        assert!((0.9..1.1).contains(&steady), "{steady}");
        run(&mut m, 100_000.0, 150);
        let faster = run(&mut m, 100_000.0, 2_000);
        assert!((0.9..1.1).contains(&faster), "{faster}");
        // almost everybody leaves: the next proof would take 200 days, but does not
        let first = run(&mut m, 1.7, 1);
        assert!(first < 40.0, "{first}");
        run(&mut m, 1.7, 150);
        let slower = run(&mut m, 1.7, 2_000);
        assert!((0.9..1.1).contains(&slower), "{slower}");
    }

    /// The pool halves about every four years and never runs dry.
    #[test]
    fn the_pool_halves_in_about_four_years() {
        let (mut pool, per_year) = (8_000_000 * UNIT, 365 * 24 * 12);
        let mut left = vec![];
        for year in 1..=12 {
            for _ in 0..per_year {
                pool -= Mining::reward(pool);
            }
            if year % 4 == 0 {
                left.push(pool / UNIT);
            }
        }
        assert_eq!(left, [3_969_503, 1_969_619, 977_301]);
    }

    /// The real amount of memory. Other miners must get the same.
    #[test]
    fn known_output() {
        let mut w = Worker::with_memory(16 * 1024);
        let out = w.output(&Proof { seed: [1; 32], counter: 7 }, &PublicKey([2; 32]), &Address([3; 20]));
        assert_eq!(crate::codec::to_hex(&out), "cb8c692ed18e93c33cd28138076bafd9871f9f4fbab31843445f51d8f31bd95a");
        assert_eq!(POOL.to_string(), "abm1e6k7lxdf52qqlvmaftml0wm6gxjr5t4mlv60pv");
        // the memory of the previous attempt has no influence
        assert_eq!(out, w.output(&Proof { seed: [1; 32], counter: 7 }, &PublicKey([2; 32]), &Address([3; 20])));
        assert!(meets(&[0; 32], u64::MAX) && meets(&[0xff; 32], 1) && !meets(&[0xff; 32], 2));
    }
}
