//! Abium consensus: Byzantine fault tolerant voting, similar to Tendermint.
//!
//! A block is final once more than two thirds of the validators voted for it (`quorum`).
//! A network of n validators survives f < n/3 broken or dishonest ones: one of 4, two of 7.
//! In round r the block is proposed by `Chain::proposer_for_round(height, r)`. If that validator is silent, a timeout
//! starts the next round with another proposer.
//!
//! Safety rests on locking: after a precommit for a block a validator does not vote for another block
//! until it sees a quorum of prevotes for that other block in a later round. Several votes of one validator
//! in one round never add up, so a single key cannot reach a quorum.
//!
//! This module is a pure state machine: messages and timeouts go in, actions come out
//! (what to broadcast, which timeout to start, which block is final). Network and clock live outside.

use crate::chain::Chain;
use crate::codec::{DecodeError, Reader, Writer};
use crate::crypto::{hash, Hash, Keypair, PublicKey};
use crate::guard::{SignGuard, PRECOMMIT, PREVOTE, PROPOSAL};
use crate::types::{Block, CommitSig};
use std::collections::{HashMap, HashSet};

/// Largest encoded message. A proposal carries a whole block, and a full block stays below 5 MB (see `MAX_BLOCK_TXS`).
pub const MAX_MSG: usize = 6 << 20;
/// A proposal whose time is further ahead of our clock than this gets no vote. Otherwise one validator could move the
/// time of the chain far into the future and stop it.
pub const MAX_DRIFT_MS: u64 = 10_000;
/// How far ahead of the current round messages are kept. Bounds the memory one validator can take.
const VOTE_ROUNDS_AHEAD: u32 = 1000;
const PROPOSAL_ROUNDS_AHEAD: u32 = 4;
/// The same limits for heights that have not started here yet.
const EARLY_HEIGHTS: u64 = 2;
const EARLY_VOTE_ROUNDS: u32 = 16;
const EARLY_PROPOSAL_ROUNDS: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Prevote,
    Precommit,
}

impl Kind {
    fn tag(self) -> u8 {
        match self {
            Kind::Prevote => 1,
            Kind::Precommit => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Step {
    Propose,
    Prevote,
    Precommit,
}

/// A validator's vote for a block (`Some`) or for nothing (`None`).
#[derive(Clone, Debug)]
pub struct Vote {
    pub kind: Kind,
    pub height: u64,
    pub round: u32,
    pub block: Option<Hash>,
    pub voter: PublicKey,
    pub sig: [u8; 64],
}

/// A block proposed for a round. `pol_round` is the round that already had a quorum of prevotes for this block:
/// it is proposed again when that round did not commit it. `proposer` signs the proposal and must match the schedule;
/// the block itself is signed by whoever built it, which can be another validator.
#[derive(Clone, Debug)]
pub struct Proposal {
    pub height: u64,
    pub round: u32,
    pub pol_round: Option<u32>,
    pub proposer: PublicKey,
    pub block: Block,
    pub sig: [u8; 64],
}

#[derive(Clone, Debug)]
pub enum Msg {
    Proposal(Proposal),
    Vote(Vote),
}

#[derive(Debug)]
pub enum Action {
    /// Send to all validators. Repeats are harmless.
    Broadcast(Msg),
    /// Start a timeout, then call `Engine::on_timeout` with the same fields.
    Timeout { height: u64, step: Step, round: u32 },
    /// The block is final and already contains its commit certificate.
    Decide(Block),
}

/// Quorum: strictly more than two thirds of the votes.
pub fn quorum(n: usize) -> usize {
    2 * n / 3 + 1
}

/// The smallest number of validators that is guaranteed to include an honest one.
pub fn one_honest(n: usize) -> usize {
    n - quorum(n) + 1
}

fn vote_hash(kind: Kind, height: u64, round: u32, block: Option<Hash>) -> Hash {
    let mut w = Writer::new();
    w.u8(kind.tag()).u64(height).u32(round);
    match block {
        Some(h) => {
            w.u8(1).fixed(&h);
        }
        None => {
            w.u8(0).fixed(&[0u8; 32]);
        }
    }
    hash("vote", &w.finish())
}

fn proposal_hash(height: u64, round: u32, pol_round: Option<u32>, block: &Hash) -> Hash {
    let mut w = Writer::new();
    w.u64(height).u32(round).u8(pol_round.is_some() as u8).u32(pol_round.unwrap_or(0)).fixed(block);
    hash("proposal", &w.finish())
}

pub fn sign_vote(key: &Keypair, kind: Kind, height: u64, round: u32, block: Option<Hash>) -> Vote {
    let sig = key.sign(&vote_hash(kind, height, round, block));
    Vote { kind, height, round, block, voter: key.public(), sig }
}

impl Vote {
    pub fn verify(&self) -> bool {
        self.voter.verify(&vote_hash(self.kind, self.height, self.round, self.block), &self.sig)
    }
}

impl Proposal {
    pub fn new(key: &Keypair, height: u64, round: u32, pol_round: Option<u32>, block: Block) -> Self {
        let sig = key.sign(&proposal_hash(height, round, pol_round, &block.hash()));
        Proposal { height, round, pol_round, proposer: key.public(), block, sig }
    }

    pub fn verify(&self) -> bool {
        self.block.header.height == self.height
            && self.proposer.verify(&proposal_hash(self.height, self.round, self.pol_round, &self.block.hash()), &self.sig)
    }
}

/// Checks a commit certificate: precommits of different validators for this block, all from one round, with valid
/// signatures and at least a quorum of them. One bad signature or repeated voter makes the certificate invalid.
pub fn verify_commit(validators: &[PublicKey], block: &Block) -> bool {
    let (h, x) = (block.header.height, block.hash());
    let Some(round) = block.commit.first().map(|c| c.round) else { return false };
    if block.commit.len() > validators.len() {
        return false;
    }
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    for c in &block.commit {
        // votes from different rounds must not add up: a validator may lawfully move to another block in between
        if c.round != round {
            return false;
        }
        if !validators.contains(&c.voter) {
            return false;
        }
        if !c.voter.verify(&vote_hash(Kind::Precommit, h, c.round, Some(x)), &c.sig) {
            return false;
        }
        if !seen.insert(c.voter.0) {
            return false;
        }
    }
    seen.len() >= quorum(validators.len())
}

/// A locked block with the prevotes for it, as kept by the sign guard.
fn encode_lock<'a>(block: &Block, polka: impl Iterator<Item = &'a Vote>) -> Vec<u8> {
    let votes: Vec<Vec<u8>> = polka.map(|v| Msg::Vote(v.clone()).encode()).collect();
    let mut w = Writer::new();
    w.bytes(&block.encode()).varint(votes.len() as u64);
    for v in &votes {
        w.bytes(v);
    }
    w.finish()
}

fn decode_lock(data: &[u8]) -> Result<(Block, Vec<Vote>), DecodeError> {
    let mut r = Reader::new(data);
    let block = Block::decode(r.bytes(MAX_MSG)?)?;
    let mut votes = Vec::new();
    for _ in 0..r.varint()?.min(1000) {
        if let Msg::Vote(v) = Msg::decode(r.bytes(1024)?)? {
            votes.push(v);
        }
    }
    r.end()?;
    Ok((block, votes))
}

pub fn msg_height(m: &Msg) -> u64 {
    match m {
        Msg::Proposal(p) => p.height,
        Msg::Vote(v) => v.height,
    }
}

pub struct Engine {
    key: Keypair,
    /// Our key belongs to the validators of this height. Otherwise we listen and check, but never sign.
    member: bool,
    pub height: u64,
    pub round: u32,
    pub step: Step,
    proposals: HashMap<u32, Proposal>,
    blocks: HashMap<Hash, Block>,
    /// Votes by round and kind. A dishonest validator may vote for several blocks: each vote counts for its own block only.
    votes: HashMap<(u32, Kind), HashMap<([u8; 32], Option<Hash>), Vote>>,
    locked: Option<(u32, Hash)>,
    valid: Option<(u32, Hash)>,
    sent: HashSet<(u32, Kind)>,
    timers: HashSet<(u32, Step)>,
    /// Messages for heights that have not started here: at most one per height, round, kind and validator.
    early: HashMap<(u64, u32, u8, [u8; 32]), Msg>,
    guard: SignGuard,
    decided: bool,
}

impl Engine {
    pub fn new(key: Keypair, guard: SignGuard) -> Self {
        Engine {
            key,
            member: false,
            guard,
            height: 0,
            round: 0,
            step: Step::Propose,
            proposals: HashMap::new(),
            blocks: HashMap::new(),
            votes: HashMap::new(),
            locked: None,
            valid: None,
            sent: HashSet::new(),
            timers: HashSet::new(),
            early: HashMap::new(),
            decided: false,
        }
    }

    /// Starts the height after the last final block of the chain.
    pub fn start_height(&mut self, chain: &Chain, now_ms: u64) -> Vec<Action> {
        self.height = chain.height() + 1;
        self.member = chain.validators().contains(&self.key.public());
        // after a restart: continue from the last signed round and keep the lock
        let (round, locked) = self.guard.resume(self.height);
        self.proposals.clear();
        self.blocks.clear();
        self.votes.clear();
        self.locked = locked;
        self.valid = None;
        self.sent.clear();
        self.timers.clear();
        self.decided = false;
        if let Some((lr, x)) = locked {
            self.restore_lock(lr, x);
        }
        let mut out = Vec::new();
        self.enter_round(chain, now_ms, round, &mut out);
        for (k, m) in std::mem::take(&mut self.early) {
            if k.0 == self.height {
                self.apply(chain, now_ms, m);
            } else if k.0 > self.height {
                self.early.insert(k, m);
            }
        }
        self.progress(chain, now_ms, &mut out);
        out
    }

    /// Brings back the locked block and the prevotes for it, so that it can be proposed again after a restart.
    fn restore_lock(&mut self, round: u32, x: Hash) {
        let Some((block, polka)) = self.guard.saved_lock(self.height, round).and_then(|b| decode_lock(b).ok()) else { return };
        if block.hash() != x {
            return;
        }
        let votes = self.votes.entry((round, Kind::Prevote)).or_default();
        for v in polka.into_iter().filter(|v| (v.kind, v.height, v.round, v.block) == (Kind::Prevote, block.header.height, round, Some(x))) {
            votes.insert((v.voter.0, v.block), v);
        }
        self.blocks.insert(x, block);
        self.valid = Some((round, x));
    }

    /// A message from a validator.
    pub fn handle(&mut self, chain: &Chain, now_ms: u64, msg: Msg) -> Vec<Action> {
        let mut out = Vec::new();
        let h = msg_height(&msg);
        if h > self.height {
            self.keep_early(chain, msg);
            return out;
        }
        if h < self.height || self.decided {
            return out;
        }
        self.apply(chain, now_ms, msg);
        self.progress(chain, now_ms, &mut out);
        out
    }

    /// Keeps a message for a height we have not started. Only genuine messages from validators are stored.
    fn keep_early(&mut self, chain: &Chain, msg: Msg) {
        let h = msg_height(&msg);
        if h > chain.height() + EARLY_HEIGHTS {
            return;
        }
        let key = match &msg {
            Msg::Vote(v) if v.round <= EARLY_VOTE_ROUNDS && chain.validators().contains(&v.voter) => (h, v.round, v.kind.tag(), v.voter.0),
            Msg::Proposal(p) if p.round <= EARLY_PROPOSAL_ROUNDS && p.proposer == chain.proposer_for_round(h, p.round) => {
                (h, p.round, 0, p.proposer.0)
            }
            _ => return,
        };
        let genuine = !self.early.contains_key(&key)
            && match &msg {
                Msg::Vote(v) => v.verify(),
                Msg::Proposal(p) => p.verify(),
            };
        if genuine {
            self.early.insert(key, msg);
        }
    }

    /// Enough validators are already working on the next height that at least one of them is honest.
    pub fn others_started(&self, chain: &Chain) -> bool {
        let next = chain.height() + 1;
        let who: HashSet<[u8; 32]> = self.early.keys().filter(|k| k.0 == next).map(|k| k.3).collect();
        who.len() >= one_honest(chain.validators().len())
    }

    /// What this validator says right now, to be repeated while the height is not decided: messages can be lost.
    /// Includes the prevotes that prove a block carried over from an earlier round, whoever cast them.
    pub fn current_messages(&self) -> Vec<Msg> {
        if self.decided {
            return vec![];
        }
        let me = self.key.public();
        let mut out = Vec::new();
        out.extend(self.proposals.get(&self.round).filter(|p| p.proposer == me).cloned().map(Msg::Proposal));
        if let Some((vr, x)) = self.valid {
            let polka = self.votes.get(&(vr, Kind::Prevote)).into_iter().flat_map(|m| m.values());
            out.extend(polka.filter(|v| v.block == Some(x)).cloned().map(Msg::Vote));
        }
        for kind in [Kind::Prevote, Kind::Precommit] {
            let mine = self.votes.get(&(self.round, kind)).into_iter().flat_map(|m| m.values()).find(|v| v.voter == me);
            out.extend(mine.cloned().map(Msg::Vote));
        }
        out
    }

    /// A timeout started earlier through `Action::Timeout` has fired. Outdated ones are ignored.
    pub fn on_timeout(&mut self, chain: &Chain, now_ms: u64, height: u64, step: Step, round: u32) -> Vec<Action> {
        let mut out = Vec::new();
        if self.decided || height != self.height || round != self.round {
            return out;
        }
        match step {
            Step::Propose if self.step == Step::Propose => {
                self.cast(Kind::Prevote, None, &mut out);
                self.step = Step::Prevote;
            }
            Step::Prevote if self.step == Step::Prevote => {
                self.cast(Kind::Precommit, None, &mut out);
                self.step = Step::Precommit;
            }
            Step::Precommit => self.enter_round(chain, now_ms, round + 1, &mut out),
            _ => {}
        }
        self.progress(chain, now_ms, &mut out);
        out
    }

    fn apply(&mut self, chain: &Chain, now_ms: u64, msg: Msg) {
        match msg {
            Msg::Proposal(p) => self.on_proposal(chain, now_ms, p),
            Msg::Vote(v) => self.on_vote(chain, v),
        }
    }

    fn on_proposal(&mut self, chain: &Chain, now_ms: u64, p: Proposal) {
        if self.proposals.contains_key(&p.round) || p.round > self.round.saturating_add(PROPOSAL_ROUNDS_AHEAD) {
            return; // the first proposal of a round wins
        }
        if p.block.header.timestamp_ms > now_ms.saturating_add(MAX_DRIFT_MS) {
            return;
        }
        if p.proposer != chain.proposer_for_round(self.height, p.round) || !p.verify() {
            return;
        }
        if chain.validate(&p.block).is_err() {
            return;
        }
        self.blocks.insert(p.block.hash(), p.block.clone());
        self.proposals.insert(p.round, p);
    }

    fn on_vote(&mut self, chain: &Chain, v: Vote) {
        if v.round > self.round.saturating_add(VOTE_ROUNDS_AHEAD) || !chain.validators().contains(&v.voter) {
            return;
        }
        let key = (v.voter.0, v.block);
        if let Some(have) = self.votes.get(&(v.round, v.kind)) {
            // A second, different vote is kept only for a block we know. Without it, two honest validators that were told
            // different things could never prove their locks to each other, and the network would stop.
            let second = have.keys().any(|k| k.0 == key.0) && !v.block.is_some_and(|x| self.blocks.contains_key(&x));
            if second || have.contains_key(&key) {
                return;
            }
        }
        if !v.verify() {
            return;
        }
        self.votes.entry((v.round, v.kind)).or_default().insert(key, v);
    }

    fn cast(&mut self, kind: Kind, block: Option<Hash>, out: &mut Vec<Action>) {
        if !self.sent.insert((self.round, kind)) {
            return;
        }
        let stage = if kind == Kind::Prevote { PREVOTE } else { PRECOMMIT };
        if self.member && self.guard.allow(self.height, self.round, stage, self.locked) {
            let v = sign_vote(&self.key, kind, self.height, self.round, block);
            self.votes.entry((self.round, kind)).or_default().insert((v.voter.0, v.block), v.clone());
            out.push(Action::Broadcast(Msg::Vote(v)));
        }
        // our own precommit starts a timeout too: if all votes are lost, the round must still change
        if kind == Kind::Precommit && self.timers.insert((self.round, Step::Precommit)) {
            out.push(Action::Timeout { height: self.height, step: Step::Precommit, round: self.round });
        }
    }

    fn enter_round(&mut self, chain: &Chain, now_ms: u64, r: u32, out: &mut Vec<Action>) {
        self.round = r;
        self.step = Step::Propose;
        if chain.proposer_for_round(self.height, r) == self.key.public() && self.guard.allow(self.height, r, PROPOSAL, self.locked) {
            // if an earlier round had a quorum of prevotes for a block, propose the same block with that proof
            let p = match self.valid.and_then(|(vr, x)| self.blocks.get(&x).map(|b| (vr, b.clone()))) {
                Some((vr, block)) => Proposal::new(&self.key, self.height, r, Some(vr), block),
                None => Proposal::new(&self.key, self.height, r, None, chain.build_block(&self.key, now_ms)),
            };
            self.blocks.insert(p.block.hash(), p.block.clone());
            self.proposals.insert(r, p.clone());
            out.push(Action::Broadcast(Msg::Proposal(p)));
        }
        if self.timers.insert((r, Step::Propose)) {
            out.push(Action::Timeout { height: self.height, step: Step::Propose, round: r });
        }
    }

    fn count(&self, round: u32, kind: Kind, block: Option<Hash>) -> usize {
        self.votes.get(&(round, kind)).map_or(0, |m| m.values().filter(|v| v.block == block).count())
    }

    #[cfg(test)]
    fn count_any(&self, round: u32, kind: Kind) -> usize {
        self.votes.get(&(round, kind)).map_or(0, |m| m.keys().map(|k| k.0).collect::<HashSet<_>>().len())
    }

    /// The block with a quorum of prevotes in `round`, if we have the block itself.
    fn polka(&self, round: u32, q: usize) -> Option<Hash> {
        let map = self.votes.get(&(round, Kind::Prevote))?;
        let mut by: HashMap<Hash, usize> = HashMap::new();
        for v in map.values() {
            if let Some(x) = v.block {
                *by.entry(x).or_default() += 1;
            }
        }
        by.into_iter().find(|(x, n)| *n >= q && self.blocks.contains_key(x)).map(|(x, _)| x)
    }

    /// A block with a quorum of precommits in any round is final. The block itself is needed: without it we wait.
    fn try_decide(&self, q: usize) -> Option<Block> {
        for ((round, kind), map) in &self.votes {
            if *kind != Kind::Precommit {
                continue;
            }
            let mut by: HashMap<Hash, Vec<&Vote>> = HashMap::new();
            for v in map.values() {
                if let Some(x) = v.block {
                    by.entry(x).or_default().push(v);
                }
            }
            for (x, vs) in by {
                if vs.len() < q {
                    continue;
                }
                if let Some(block) = self.blocks.get(&x) {
                    let mut b = block.clone();
                    b.commit = vs.iter().map(|v| CommitSig { voter: v.voter, round: *round, sig: v.sig }).collect();
                    return Some(b);
                }
            }
        }
        None
    }

    /// If enough validators vote in a later round that at least one of them is honest, go there without waiting.
    fn skip_round(&self, enough: usize) -> Option<u32> {
        let mut rounds: Vec<u32> = self.votes.keys().map(|(r, _)| *r).filter(|&r| r > self.round).collect();
        rounds.sort_unstable();
        rounds.dedup();
        rounds.into_iter().find(|&r| {
            let mut voters: HashSet<[u8; 32]> = HashSet::new();
            for kind in [Kind::Prevote, Kind::Precommit] {
                if let Some(m) = self.votes.get(&(r, kind)) {
                    voters.extend(m.keys().map(|k| k.0));
                }
            }
            voters.len() >= enough
        })
    }

    fn progress(&mut self, chain: &Chain, now_ms: u64, out: &mut Vec<Action>) {
        let q = quorum(chain.validators().len());
        loop {
            if let Some(block) = self.try_decide(q) {
                self.decided = true;
                out.push(Action::Decide(block));
                return;
            }
            if let Some(r) = self.skip_round(one_honest(chain.validators().len())) {
                self.enter_round(chain, now_ms, r, out);
                continue;
            }
            let mut changed = false;

            // The latest block that a quorum has prevoted for is the one to propose next. Votes may arrive late.
            let from = self.valid.map_or(0, |(vr, _)| vr + 1);
            if let Some(v) = (from..=self.round).rev().find_map(|r| Some((r, self.polka(r, q)?))) {
                self.valid = Some(v);
            }

            // there is a proposal: vote for it unless that contradicts our lock
            if self.step == Step::Propose {
                if let Some((x, pol)) = self.proposals.get(&self.round).map(|p| (p.block.hash(), p.pol_round)) {
                    let vote: Option<Option<Hash>> = match pol {
                        None => Some(if self.locked.is_none_or(|(_, l)| l == x) { Some(x) } else { None }),
                        Some(vr) if vr < self.round => {
                            if self.count(vr, Kind::Prevote, Some(x)) >= q {
                                let ok = self.locked.is_none_or(|(lr, l)| lr <= vr || l == x);
                                Some(if ok { Some(x) } else { None })
                            } else {
                                None // no quorum of prevotes from that round yet: wait
                            }
                        }
                        Some(_) => Some(None),
                    };
                    if let Some(v) = vote {
                        self.cast(Kind::Prevote, v, out);
                        self.step = Step::Prevote;
                        changed = true;
                    }
                }
            }

            if self.step == Step::Prevote {
                if let Some(x) = self.polka(self.round, q) {
                    let polka = self.votes[&(self.round, Kind::Prevote)].values().filter(|v| v.block == Some(x));
                    if self.guard.save_lock(self.height, self.round, encode_lock(&self.blocks[&x], polka)) {
                        self.locked = Some((self.round, x));
                        self.cast(Kind::Precommit, Some(x), out);
                    } else {
                        self.cast(Kind::Precommit, None, out);
                    }
                    self.step = Step::Precommit;
                    changed = true;
                } else if self.count(self.round, Kind::Prevote, None) >= q {
                    self.cast(Kind::Precommit, None, out);
                    self.step = Step::Precommit;
                    changed = true;
                }
            }

            // votes can be lost, so waiting for prevotes is always limited in time
            if self.step == Step::Prevote && self.timers.insert((self.round, Step::Prevote)) {
                out.push(Action::Timeout { height: self.height, step: Step::Prevote, round: self.round });
            }

            if !changed {
                return;
            }
        }
    }
}

impl Msg {
    /// Binary form of a message, used between nodes.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        match self {
            Msg::Vote(v) => {
                w.u8(1).u8(v.kind.tag()).u64(v.height).u32(v.round);
                match v.block {
                    Some(h) => {
                        w.u8(1).fixed(&h);
                    }
                    None => {
                        w.u8(0);
                    }
                }
                w.fixed(&v.voter.0).fixed(&v.sig);
            }
            Msg::Proposal(p) => {
                w.u8(2).u64(p.height).u32(p.round);
                match p.pol_round {
                    Some(r) => {
                        w.u8(1).u32(r);
                    }
                    None => {
                        w.u8(0);
                    }
                }
                w.fixed(&p.proposer.0).bytes(&p.block.encode()).fixed(&p.sig);
            }
        }
        w.finish()
    }

    pub fn decode(data: &[u8]) -> Result<Msg, DecodeError> {
        let mut r = Reader::new(data);
        let msg = match r.u8()? {
            1 => {
                let kind = match r.u8()? {
                    1 => Kind::Prevote,
                    2 => Kind::Precommit,
                    _ => return Err(DecodeError("vote kind")),
                };
                let height = r.u64()?;
                let round = r.u32()?;
                let block = match r.u8()? {
                    0 => None,
                    1 => Some(r.fixed::<32>()?),
                    _ => return Err(DecodeError("block flag in a vote")),
                };
                let voter = PublicKey(r.fixed::<32>()?);
                let sig = r.fixed::<64>()?;
                Msg::Vote(Vote { kind, height, round, block, voter, sig })
            }
            2 => {
                let height = r.u64()?;
                let round = r.u32()?;
                let pol_round = match r.u8()? {
                    0 => None,
                    1 => Some(r.u32()?),
                    _ => return Err(DecodeError("round flag in a proposal")),
                };
                let proposer = PublicKey(r.fixed::<32>()?);
                let block = Block::decode(r.bytes(MAX_MSG)?)?;
                let sig = r.fixed::<64>()?;
                Msg::Proposal(Proposal { height, round, pol_round, proposer, block, sig })
            }
            _ => return Err(DecodeError("consensus message kind")),
        };
        r.end()?;
        Ok(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::{Alloc, Genesis};
    use crate::codec::to_hex;
    use crate::crypto::Address;
    use crate::types::Header;
    use crate::types::{parse_abm, SignedTx, Transaction, UNIT};
    use std::collections::VecDeque;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);
    /// Time is shared by all nodes in the tests; blocks get ts = max(NOW, head + 1).
    const NOW: u64 = 1_700_000_001_000;

    fn genesis(validators: &[PublicKey], rich: &Address) -> Genesis {
        Genesis {
            chain_id: 7177,
            name: "Abium".into(),
            symbol: "ABM".into(),
            timestamp_ms: 1_700_000_000_000,
            block_time_ms: 1000,
            empty_block_ms: 30_000,
            max_block_txs: 5000,
            min_fee: "0.0001".into(),
            validators: validators.iter().map(|p| to_hex(&p.0)).collect(),
            alloc: vec![Alloc { address: rich.to_string(), balance: "1000000".into() }],
            governance_delay_ms: None,
            mining_interval_ms: None,
            block_version: crate::types::BLOCK_VERSION,
        }
    }

    fn tmp(name: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!("abium-cons-{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn keys(n: usize) -> Vec<Keypair> {
        (0..n).map(|_| Keypair::generate()).collect()
    }

    fn transfer(from: &Keypair, to: Address, nonce: u64) -> SignedTx {
        Transaction {
            chain_id: 7177,
            nonce,
            from: from.public(),
            to,
            amount: 10 * UNIT,
            fee: parse_abm("0.0001").unwrap(),
            memo: vec![],
            timestamp_ms: 0,
            nft: None,
            gov: None,
            lock: None,
            mine: None,
        }
        .sign(from)
    }

    struct Node {
        chain: Chain,
        engine: Engine,
        up: bool,
        dir: PathBuf,
    }

    /// A network in memory. Messages arrive before timeouts: a timeout means time has passed and votes are missing.
    struct Net {
        nodes: Vec<Node>,
        msgs: VecDeque<(usize, Msg)>,
        timers: VecDeque<(usize, u64, Step, u32)>,
        drop_msg: Option<fn(&Msg) -> bool>,
    }

    impl Net {
        fn new(name: &str, keys: Vec<Keypair>, rich: &Address) -> Self {
            let pubs: Vec<PublicKey> = keys.iter().map(|k| k.public()).collect();
            Self::with_genesis(name, keys, genesis(&pubs, rich))
        }

        fn with_genesis(name: &str, keys: Vec<Keypair>, g: Genesis) -> Self {
            let nodes = keys
                .into_iter()
                .enumerate()
                .map(|(i, k)| {
                    let dir = tmp(&format!("{name}-{i}"));
                    Node { chain: Chain::open(&dir, g.clone()).unwrap(), engine: Engine::new(k, SignGuard::memory()), up: true, dir }
                })
                .collect();
            Net { nodes, msgs: VecDeque::new(), timers: VecDeque::new(), drop_msg: None }
        }

        fn submit_all(&mut self, t: SignedTx) {
            for n in &mut self.nodes {
                n.chain.submit(t.clone()).unwrap();
            }
        }

        fn start(&mut self) {
            for i in 0..self.nodes.len() {
                if !self.nodes[i].up {
                    continue;
                }
                let n = &mut self.nodes[i];
                let acts = n.engine.start_height(&n.chain, NOW);
                self.apply(i, acts);
            }
        }

        fn apply(&mut self, i: usize, acts: Vec<Action>) {
            for a in acts {
                match a {
                    Action::Broadcast(m) => {
                        for j in 0..self.nodes.len() {
                            self.msgs.push_back((j, m.clone()));
                        }
                    }
                    Action::Timeout { height, step, round } => self.timers.push_back((i, height, step, round)),
                    Action::Decide(b) => {
                        let vals = self.nodes[i].chain.validators().to_vec();
                        assert!(verify_commit(&vals, &b), "invalid commit certificate");
                        self.nodes[i].chain.connect(&b, true).expect("a final block did not connect");
                        let n = &mut self.nodes[i];
                        let acts = n.engine.start_height(&n.chain, NOW);
                        self.apply(i, acts);
                    }
                }
            }
        }

        /// Processes events until every live node reaches `target` or no events are left.
        fn run(&mut self, target: u64, max_steps: usize) -> usize {
            let mut steps = 0;
            while steps < max_steps {
                if self.nodes.iter().all(|n| !n.up || n.chain.height() >= target) {
                    break;
                }
                if let Some((i, m)) = self.msgs.pop_front() {
                    steps += 1;
                    if !self.nodes[i].up || self.drop_msg.is_some_and(|f| f(&m)) {
                        continue;
                    }
                    let n = &mut self.nodes[i];
                    let acts = n.engine.handle(&n.chain, NOW, m);
                    self.apply(i, acts);
                } else if let Some((i, h, step, round)) = self.timers.pop_front() {
                    steps += 1;
                    if !self.nodes[i].up {
                        continue;
                    }
                    let n = &mut self.nodes[i];
                    let acts = n.engine.on_timeout(&n.chain, NOW, h, step, round);
                    self.apply(i, acts);
                } else {
                    break;
                }
            }
            steps
        }

        fn heights(&self) -> Vec<u64> {
            self.nodes.iter().map(|n| n.chain.height()).collect()
        }
    }

    impl Drop for Net {
        fn drop(&mut self) {
            for n in &self.nodes {
                let _ = std::fs::remove_dir_all(&n.dir);
            }
        }
    }

    fn drop_round0_precommits(m: &Msg) -> bool {
        matches!(m, Msg::Vote(v) if v.kind == Kind::Precommit && v.round == 0)
    }

    #[test]
    fn four_validators_agree_and_finalize() {
        let alice = Keypair::generate();
        let bob = Keypair::generate().address();
        let mut net = Net::new("happy", keys(4), &alice.address());
        net.submit_all(transfer(&alice, bob, 0));
        net.start();
        let steps = net.run(3, 200_000);
        let low = *net.heights().iter().min().unwrap();
        assert!(low >= 3, "heights {:?} after {steps} steps", net.heights());
        let h0 = net.nodes[0].chain.block(low).unwrap().hash();
        for n in &net.nodes {
            assert_eq!(n.chain.block(low).unwrap().hash(), h0, "nodes disagree at height {low}");
            assert_eq!(n.chain.state.get(&bob).balance, 10 * UNIT);
        }
    }

    #[test]
    fn one_silent_validator_does_not_stop_the_network() {
        let alice = Keypair::generate();
        let mut net = Net::new("one-down", keys(4), &alice.address());
        net.nodes[3].up = false;
        net.start();
        net.run(3, 400_000);
        assert!(net.heights()[..3].iter().all(|&h| h >= 3), "heights {:?}", net.heights());
        assert_eq!(net.nodes[3].chain.height(), 0);
    }

    fn vote_on_chain(net: &mut Net, by: &Keypair, key: PublicKey, add: bool) {
        let nonce = net.nodes[0].chain.mempool.pending_nonce(&by.address(), &net.nodes[0].chain.state);
        let t = Transaction {
            chain_id: 7177,
            nonce,
            from: by.public(),
            to: by.address(),
            amount: 0,
            fee: parse_abm("0.0001").unwrap(),
            memo: vec![],
            timestamp_ms: 0,
            nft: None,
            gov: Some(crate::gov::GovOp { key, add, withdraw: false }),
            lock: None,
            mine: None,
        }
        .sign(by);
        net.submit_all(t);
    }

    /// Four validators vote a fifth in, it takes part, and then they vote one of the first four out.
    #[test]
    fn validators_replace_one_of_them_without_an_administrator() {
        let all = keys(5);
        let copies: Vec<Keypair> = all.iter().map(|k| k.duplicate()).collect();
        let alice = Keypair::generate();
        let mut g = genesis(&all[..4].iter().map(|k| k.public()).collect::<Vec<_>>(), &alice.address());
        for k in &all {
            g.alloc.push(Alloc { address: k.address().to_string(), balance: "1".into() });
        }
        g.governance_delay_ms = Some(3); // the simulation adds a millisecond per block
        let mut net = Net::with_genesis("governance", copies, g.clone());
        let (new, old) = (all[4].public(), all[0].public());
        for k in &all[..3] {
            vote_on_chain(&mut net, k, new, true);
        }
        net.start();
        net.run(1, 100_000);
        assert_eq!(net.nodes[0].chain.validators().len(), 4, "the change did not wait");
        net.run(10, 600_000);
        assert!(net.heights().iter().all(|&h| h >= 10), "heights {:?}", net.heights());
        for n in &net.nodes {
            assert_eq!(n.chain.validators().last(), Some(&new));
        }
        // the newcomer signs and proposes
        let (seen, made) = (1..=10)
            .filter_map(|h| net.nodes[1].chain.block(h))
            .fold((false, false), |(s, m), b| (s || b.commit.iter().any(|c| c.voter == new), m || b.header.proposer == new));
        assert!(seen && made, "the new validator does not take part: signed {seen}, proposed {made}");

        for k in &all[1..5] {
            vote_on_chain(&mut net, k, old, false);
        }
        net.run(20, 2_000_000);
        assert!(net.heights().iter().all(|&h| h >= 20), "heights {:?}", net.heights());
        let last = net.nodes[1].chain.block(20).unwrap();
        for n in &net.nodes {
            assert_eq!(n.chain.validators().len(), 4);
            assert!(!n.chain.validators().contains(&old));
            assert_eq!(n.chain.block(20).unwrap().hash(), last.hash());
        }
        assert!(last.commit.iter().all(|c| c.voter != old), "a removed validator still signs");
        // a node that reads the blocks from disk arrives at the same validators and the same state
        let (set, root) = (net.nodes[2].chain.validators().to_vec(), net.nodes[2].chain.state.root());
        let copy = tmp("governance-replay");
        std::fs::create_dir_all(&copy).unwrap();
        std::fs::copy(net.nodes[2].dir.join("blocks.dat"), copy.join("blocks.dat")).unwrap();
        let again = Chain::open(&copy, g).unwrap();
        assert_eq!((again.validators().to_vec(), again.state.root()), (set, root));
        std::fs::remove_dir_all(copy).unwrap();
    }

    /// A network can start with one validator that votes, and grow.
    #[test]
    fn one_validator_reaches_agreement_with_itself() {
        let alice = Keypair::generate();
        let mut net = Net::new("solo", keys(1), &alice.address());
        let n = &mut net.nodes[0];
        for h in 1..=3 {
            let acts = n.engine.start_height(&n.chain, NOW);
            let block = acts.into_iter().find_map(|a| if let Action::Decide(b) = a { Some(b) } else { None }).expect("no decision");
            n.chain.connect(&block, true).unwrap();
            assert_eq!(n.chain.height(), h);
        }
    }

    #[test]
    fn two_silent_validators_halt_without_forking() {
        let alice = Keypair::generate();
        let mut net = Net::new("two-down", keys(4), &alice.address());
        net.nodes[2].up = false;
        net.nodes[3].up = false;
        net.start();
        net.run(1, 50_000);
        // the quorum of four is three: two live validators cannot finalize anything
        assert!(net.heights()[..2].iter().all(|&h| h == 0), "heights {:?}", net.heights());
    }

    #[test]
    fn locked_block_is_carried_into_next_round() {
        let ks = keys(4);
        let pubs: Vec<PublicKey> = ks.iter().map(|k| k.public()).collect();
        let alice = Keypair::generate();
        let mut net = Net::new("lock", ks, &alice.address());
        // round 0 loses precommits but delivers prevotes: everyone locks on the block of round 0
        net.drop_msg = Some(drop_round0_precommits);
        net.start();
        net.run(1, 400_000);
        assert!(net.heights().iter().all(|&h| h >= 1), "heights {:?}", net.heights());
        let b = net.nodes[0].chain.block(1).unwrap();
        assert!(b.commit.iter().all(|c| c.round == 1), "the commit must be in round 1");
        assert_eq!(b.header.proposer, pubs[1], "the block was proposed in round 0 and carried into round 1");
        assert!(verify_commit(&pubs, &b));
    }

    #[test]
    fn messages_roundtrip_and_keep_signatures() {
        let k = Keypair::generate();
        let v = sign_vote(&k, Kind::Precommit, 7, 2, Some([9; 32]));
        match Msg::decode(&Msg::Vote(v).encode()).expect("decode a vote") {
            Msg::Vote(b) => assert!(b.verify() && b.round == 2 && b.block == Some([9; 32])),
            _ => panic!("wrong message kind"),
        }
        let blk = Block {
            header: Header {
                version: crate::types::BLOCK_VERSION,
                chain_id: 1,
                height: 7,
                prev: [0; 32],
                timestamp_ms: 5,
                tx_root: [0; 32],
                state_root: [0; 32],
                tx_count: 0,
                proposer: k.public(),
            },
            sig: [0; 64],
            txs: vec![],
            commit: vec![],
        };
        let p = Proposal::new(&k, 7, 2, Some(1), blk);
        match Msg::decode(&Msg::Proposal(p).encode()).expect("decode a proposal") {
            Msg::Proposal(b) => assert!(b.verify() && b.pol_round == Some(1) && b.block.header.height == 7),
            _ => panic!("wrong message kind"),
        }
        assert!(Msg::decode(&[7]).is_err());
    }

    #[test]
    fn equivocating_validator_counts_once() {
        let ks = keys(4);
        let pubs: Vec<PublicKey> = ks.iter().map(|k| k.public()).collect();
        let dir = tmp("equiv");
        let chain = Chain::open(&dir, genesis(&pubs, &Keypair::generate().address())).unwrap();
        let mut e = Engine::new(Keypair::generate(), SignGuard::memory());
        e.start_height(&chain, NOW);
        e.handle(&chain, NOW, Msg::Vote(sign_vote(&ks[1], Kind::Prevote, 1, 0, Some([1; 32]))));
        e.handle(&chain, NOW, Msg::Vote(sign_vote(&ks[1], Kind::Prevote, 1, 0, Some([2; 32]))));
        assert_eq!(e.count_any(0, Kind::Prevote), 1, "a double vote was counted twice");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn proposal_from_wrong_proposer_is_ignored() {
        let ks = keys(4);
        let pubs: Vec<PublicKey> = ks.iter().map(|k| k.public()).collect();
        let dir = tmp("wrongprop");
        let chain = Chain::open(&dir, genesis(&pubs, &Keypair::generate().address())).unwrap();
        let mut e = Engine::new(Keypair::generate(), SignGuard::memory());
        e.start_height(&chain, NOW);
        // round 0 of height 1 belongs to ks[1]: a proposal from anyone else is dropped
        let blk = chain.build_block(&ks[2], NOW);
        e.handle(&chain, NOW, Msg::Proposal(Proposal::new(&ks[2], 1, 0, None, blk)));
        assert!(e.proposals.is_empty(), "accepted a proposal out of turn");
        let blk = chain.build_block(&ks[1], NOW);
        e.handle(&chain, NOW, Msg::Proposal(Proposal::new(&ks[1], 1, 0, None, blk)));
        assert_eq!(e.proposals.len(), 1, "refused a correct proposal");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn commit_needs_two_thirds_of_valid_signatures() {
        let ks = keys(4);
        let pubs: Vec<PublicKey> = ks.iter().map(|k| k.public()).collect();
        let dir = tmp("commit");
        let chain = Chain::open(&dir, genesis(&pubs, &Keypair::generate().address())).unwrap();
        let blk = chain.build_block(&ks[1], NOW);
        let x = blk.hash();
        let sig_of = |k: &Keypair| {
            let v = sign_vote(k, Kind::Precommit, 1, 0, Some(x));
            CommitSig { voter: v.voter, round: 0, sig: v.sig }
        };
        let mut b = blk.clone();
        b.commit = vec![sig_of(&ks[0]), sig_of(&ks[1])];
        assert!(!verify_commit(&pubs, &b), "two votes of four must not commit");
        b.commit.push(sig_of(&ks[2]));
        assert!(verify_commit(&pubs, &b), "three votes of four must commit");
        b.commit[2].sig[0] ^= 1;
        assert!(!verify_commit(&pubs, &b), "accepted a damaged signature");
        b.commit[2].sig[0] ^= 1;
        b.commit.push(sig_of(&ks[0]));
        assert!(!verify_commit(&pubs, &b), "accepted a repeated vote");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn votes_from_different_rounds_do_not_make_a_certificate() {
        let ks = keys(4);
        let pubs: Vec<PublicKey> = ks.iter().map(|k| k.public()).collect();
        let dir = tmp("mixed");
        let chain = Chain::open(&dir, genesis(&pubs, &Keypair::generate().address())).unwrap();
        let mut b = chain.build_block(&ks[1], NOW);
        let x = b.hash();
        let sig = |k: &Keypair, round| CommitSig { voter: k.public(), round, sig: sign_vote(k, Kind::Precommit, 1, round, Some(x)).sig };
        b.commit = vec![sig(&ks[0], 0), sig(&ks[1], 0), sig(&ks[2], 1)];
        assert!(!verify_commit(&pubs, &b), "votes from rounds 0 and 1 were added up");
        b.commit[2] = sig(&ks[2], 0);
        assert!(verify_commit(&pubs, &b));
        b.commit.clear();
        assert!(!verify_commit(&pubs, &b));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_block_from_the_far_future_gets_no_vote() {
        let ks = keys(4);
        let pubs: Vec<PublicKey> = ks.iter().map(|k| k.public()).collect();
        let dir = tmp("future");
        let chain = Chain::open(&dir, genesis(&pubs, &Keypair::generate().address())).unwrap();
        let mut e = Engine::new(ks[0].duplicate(), SignGuard::memory());
        e.start_height(&chain, NOW);
        for ts in [NOW + MAX_DRIFT_MS + 1, u64::MAX] {
            let p = Proposal::new(&ks[1], 1, 0, None, chain.build_block(&ks[1], ts));
            assert!(e.handle(&chain, NOW, Msg::Proposal(p)).is_empty() && e.proposals.is_empty());
        }
        let p = Proposal::new(&ks[1], 1, 0, None, chain.build_block(&ks[1], NOW + MAX_DRIFT_MS));
        assert!(!e.handle(&chain, NOW, Msg::Proposal(p)).is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn early_messages_are_bounded_and_checked() {
        let ks = keys(4);
        let pubs: Vec<PublicKey> = ks.iter().map(|k| k.public()).collect();
        let dir = tmp("early");
        let chain = Chain::open(&dir, genesis(&pubs, &Keypair::generate().address())).unwrap();
        let mut e = Engine::new(ks[0].duplicate(), SignGuard::memory());
        let send = |e: &mut Engine, k: &Keypair, h, r| {
            e.handle(&chain, NOW, Msg::Vote(sign_vote(k, Kind::Prevote, h, r, None)));
        };
        for h in 1..200 {
            for r in 0..50 {
                send(&mut e, &ks[1], h, r);
            }
        }
        send(&mut e, &Keypair::generate(), 1, 0);
        assert_eq!(e.early.len() as u64, EARLY_HEIGHTS * (EARLY_VOTE_ROUNDS as u64 + 1));
        assert!(!e.others_started(&chain), "one validator alone cannot start a height");
        send(&mut e, &ks[2], 1, 0);
        assert!(e.others_started(&chain));
        std::fs::remove_dir_all(&dir).ok();
    }

    // ---------- Simulation: losses, restarts and a dishonest validator ----------

    struct Rng(u64);
    impl Rng {
        fn next(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) % n
        }
    }

    /// Validators keep restarting during this time.
    const UNSTABLE_MS: u64 = 120_000;

    enum Ev {
        Msg(usize, Msg),
        Timer(usize, u32, u64, Step, u32),
        Resend(usize),
        Restart(usize),
    }

    struct Sim {
        rng: Rng,
        now: u64,
        seq: u64,
        queue: std::collections::BTreeMap<(u64, u64), Ev>,
        nodes: Vec<Node>,
        life: Vec<u32>,
        evil: Option<usize>,
        evil_key: Keypair,
        /// Blocks seen by the dishonest validator, by height, and rounds it has already attacked.
        seen: HashMap<u64, Vec<Hash>>,
        attacked: HashSet<(u64, u32)>,
        ledger: Vec<Block>,
        keep_guard: bool,
        fork: bool,
    }

    impl Sim {
        fn new(seed: u64, evil: Option<usize>, keep_guard: bool) -> Self {
            let ks = keys(4);
            let pubs: Vec<PublicKey> = ks.iter().map(|k| k.public()).collect();
            let g = genesis(&pubs, &Keypair::generate().address());
            let evil_key = ks[evil.unwrap_or(0)].duplicate();
            let nodes = ks
                .into_iter()
                .map(|k| {
                    let dir = tmp("sim");
                    Node { chain: Chain::open(&dir, g.clone()).unwrap(), engine: Engine::new(k, SignGuard::memory()), up: true, dir }
                })
                .collect();
            Sim {
                rng: Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1),
                now: NOW,
                seq: 0,
                queue: Default::default(),
                nodes,
                life: vec![0; 4],
                evil,
                evil_key,
                seen: HashMap::new(),
                attacked: HashSet::new(),
                ledger: vec![],
                keep_guard,
                fork: false,
            }
        }

        fn at(&mut self, delay: u64, e: Ev) {
            self.seq += 1;
            self.queue.insert((self.now + delay, self.seq), e);
        }

        fn post(&mut self, to: usize, m: Msg) {
            if self.rng.next(100) >= 20 {
                let d = 5 + self.rng.next(400);
                self.at(d, Ev::Msg(to, m));
            }
        }

        fn act(&mut self, i: usize, acts: Vec<Action>) {
            for a in acts {
                match a {
                    Action::Broadcast(m) => (0..4).filter(|j| *j != i).for_each(|j| self.post(j, m.clone())),
                    Action::Timeout { height, step, round } => {
                        self.at(1000 + 500 * (round as u64).min(58), Ev::Timer(i, self.life[i], height, step, round))
                    }
                    Action::Decide(b) => {
                        let h = b.header.height as usize;
                        match self.ledger.get(h - 1) {
                            Some(x) if x.hash() != b.hash() => {
                                self.fork = true;
                                return;
                            }
                            Some(_) => {}
                            None => self.ledger.push(b.clone()),
                        }
                        self.nodes[i].chain.connect(&b, false).expect("a final block did not connect");
                        self.start(i);
                    }
                }
            }
        }

        fn start(&mut self, i: usize) {
            let n = &mut self.nodes[i];
            let acts = n.engine.start_height(&n.chain, self.now);
            self.act(i, acts);
        }

        /// Votes for different blocks towards different validators, and two blocks at once when it is its turn to propose.
        fn attack(&mut self, m: &Msg) {
            let (h, r) = match m {
                Msg::Proposal(p) => (p.height, p.round),
                Msg::Vote(v) => (v.height, v.round),
            };
            let e = self.evil.unwrap();
            while self.nodes[e].chain.height() + 1 < h && self.nodes[e].chain.height() < self.ledger.len() as u64 {
                let b = self.ledger[self.nodes[e].chain.height() as usize].clone();
                self.nodes[e].chain.connect(&b, false).unwrap();
            }
            if let Msg::Proposal(p) = m {
                let s = self.seen.entry(h).or_default();
                if !s.contains(&p.block.hash()) {
                    s.push(p.block.hash());
                }
            }
            if self.nodes[e].chain.height() + 1 == h
                && self.attacked.insert((h, r))
                && self.nodes[e].chain.proposer_for_round(h, r) == self.evil_key.public()
            {
                for half in 0..2u64 {
                    let b = self.nodes[e].chain.build_block(&self.evil_key, self.now + half);
                    self.seen.entry(h).or_default().push(b.hash());
                    let p = Msg::Proposal(Proposal::new(&self.evil_key, h, r, None, b));
                    (0..4).filter(|j| *j != e && (*j as u64) % 2 == half).for_each(|j| self.post(j, p.clone()));
                }
            }
            for j in (0..4).filter(|j| *j != e) {
                for kind in [Kind::Prevote, Kind::Precommit] {
                    let known = self.seen.get(&h).cloned().unwrap_or_default();
                    let pick = self.rng.next(known.len() as u64 + 1) as usize;
                    let v = sign_vote(&self.evil_key, kind, h, r, known.get(pick).copied());
                    self.post(j, Msg::Vote(v));
                }
            }
        }

        /// Runs until every honest validator reaches `target`. Returns the time it took, or `None` if two blocks became final at one height.
        fn run(&mut self, target: u64) -> Option<u64> {
            for i in 0..4 {
                if self.evil != Some(i) {
                    self.start(i);
                    let (a, b) = (self.rng.next(3000), self.rng.next(9000));
                    self.at(a, Ev::Resend(i));
                    self.at(b, Ev::Restart(i));
                }
            }
            while (0..4).any(|i| self.evil != Some(i) && self.nodes[i].chain.height() < target) {
                let ((t, _), e) = self.queue.pop_first().expect("events never run out");
                self.now = t;
                assert!(t < NOW + 1_800_000, "the network stopped at {:?}", self.nodes.iter().map(|n| n.chain.height()).collect::<Vec<_>>());
                match e {
                    Ev::Msg(i, m) if self.evil == Some(i) => self.attack(&m),
                    Ev::Msg(i, m) => {
                        // a node that is behind downloads final blocks
                        if msg_height(&m) > self.nodes[i].chain.height() + 1 && self.rng.next(2) == 0 {
                            while let Some(b) = self.ledger.get(self.nodes[i].chain.height() as usize) {
                                self.nodes[i].chain.connect(b, false).unwrap();
                            }
                            self.start(i);
                        }
                        let n = &mut self.nodes[i];
                        let acts = n.engine.handle(&n.chain, t, m);
                        self.act(i, acts);
                    }
                    Ev::Timer(i, life, h, step, r) if life == self.life[i] => {
                        let n = &mut self.nodes[i];
                        let acts = n.engine.on_timeout(&n.chain, t, h, step, r);
                        self.act(i, acts);
                    }
                    Ev::Timer(..) => {}
                    Ev::Resend(i) => {
                        let acts = self.nodes[i].engine.current_messages().into_iter().map(Action::Broadcast).collect();
                        self.act(i, acts);
                        self.at(3000, Ev::Resend(i));
                    }
                    Ev::Restart(i) => {
                        let e = &mut self.nodes[i].engine;
                        let guard = if self.keep_guard { std::mem::replace(&mut e.guard, SignGuard::memory()) } else { SignGuard::memory() };
                        *e = Engine::new(e.key.duplicate(), guard);
                        self.life[i] += 1;
                        self.start(i);
                        let next = 500 + self.rng.next(12_000);
                        if t + next < NOW + UNSTABLE_MS {
                            self.at(next, Ev::Restart(i));
                        }
                    }
                }
                if self.fork {
                    return None;
                }
            }
            Some(self.now - NOW)
        }
    }

    impl Drop for Sim {
        fn drop(&mut self) {
            for n in &self.nodes {
                let _ = std::fs::remove_dir_all(&n.dir);
            }
        }
    }

    /// 20 % of messages are lost, validators restart every few seconds and, in most runs, one of the four is dishonest.
    /// The network must never finalize two blocks at one height and must keep going.
    #[test]
    fn no_fork_and_no_halt_under_losses_restarts_and_a_dishonest_validator() {
        for seed in 1..=200u64 {
            let evil = [None, Some(0), Some(1), Some(2), Some(3)][seed as usize % 5];
            assert!(Sim::new(seed, evil, true).run(8).is_some(), "fork with seed {seed}, dishonest {evil:?}");
        }
    }

    /// The same runs without the double-sign record do fork now and then, so the simulation is able to notice a fork.
    /// Takes about a minute: `cargo test --release -- --ignored`.
    #[test]
    #[ignore]
    fn the_simulation_detects_forks_when_protection_is_off() {
        assert!((1..=4000u64).any(|s| Sim::new(s, Some(s as usize % 4), false).run(8).is_none()));
    }
}
