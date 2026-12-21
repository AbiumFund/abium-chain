//! Консенсус Abium: византийски отказоустойчивое голосование (Tendermint-подобная схема).
//!
//! Блок финален, когда за него проголосовали валидаторы с весом не меньше 2/3 + 1 (`quorum`).
//! Сеть из n валидаторов переживает f < n/3 неисправных или злонамеренных: при n = 4 — один, при n = 7 — два.
//! Предлагает блок в раунде r валидатор `Chain::proposer_for_round(height, r)`; если он молчит, по таймауту
//! начинается следующий раунд с другим предлагающим.
//!
//! Безопасность держится на блокировке: проголосовав предкоммитом за блок, валидатор не голосует за другой блок,
//! пока не увидит кворум предголосов за новый блок в более позднем раунде. Второй голос того же валидатора
//! в том же раунде отбрасывается, поэтому один ключ не может набрать кворум сам.
//!
//! Модуль — чистая машина состояний: сообщения и срабатывания таймаутов на входе, действия на выходе
//! (что разослать, какой таймаут взвести, какой блок финален). Сеть и часы — снаружи.

use crate::chain::Chain;
use crate::codec::{DecodeError, Reader, Writer};
use crate::crypto::{hash, Hash, Keypair, PublicKey};
use crate::types::{Block, CommitSig};
use std::collections::{HashMap, HashSet};

/// Сколько сообщений на будущие высоты держать в памяти (защита от переполнения мусором).
const FUTURE_MAX: usize = 4096;
/// Предел размера одного закодированного сообщения (блок целиком входит в предложение).
pub const MAX_MSG: usize = 32 << 20;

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

/// Голос валидатора за блок (`Some`) или «ничего» (`None`).
#[derive(Clone, Debug)]
pub struct Vote {
    pub kind: Kind,
    pub height: u64,
    pub round: u32,
    pub block: Option<Hash>,
    pub voter: PublicKey,
    pub sig: [u8; 64],
}

/// Предложение блока на раунд. `pol_round` — раунд, где уже был кворум предголосов за этот блок;
/// его предлагают заново, когда прошлый раунд не довёл блок до коммита. `proposer` подписывает предложение
/// и должен совпадать с расписанием; сам блок подписан тем, кто его собрал, и это может быть другой валидатор.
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
    /// Разослать всем валидаторам, включая себя (повторы безвредны).
    Broadcast(Msg),
    /// Взвести таймаут; через него вызвать `Engine::on_timeout` с теми же полями.
    Timeout { height: u64, step: Step, round: u32 },
    /// Блок финален; сертификат коммита уже вложен в блок.
    Decide(Block),
}

/// Кворум: строго больше двух третей голосов.
pub fn quorum(n: usize) -> usize {
    2 * n / 3 + 1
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
    w.u64(height)
        .u32(round)
        .u8(pol_round.is_some() as u8)
        .u32(pol_round.unwrap_or(0))
        .fixed(block);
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

/// Проверка сертификата коммита: предкоммиты разных валидаторов за этот блок, подписи верны,
/// и их число не меньше кворума. Ошибка в любой подписи или повтор голоса делают сертификат недействительным.
pub fn verify_commit(validators: &[PublicKey], block: &Block) -> bool {
    let (h, x) = (block.header.height, block.hash());
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    for c in &block.commit {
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

pub fn msg_height(m: &Msg) -> u64 {
    match m {
        Msg::Proposal(p) => p.height,
        Msg::Vote(v) => v.height,
    }
}

pub struct Engine {
    key: Keypair,
    pub height: u64,
    pub round: u32,
    pub step: Step,
    proposals: HashMap<u32, Proposal>,
    blocks: HashMap<Hash, Block>,
    votes: HashMap<(u32, Kind), HashMap<[u8; 32], Vote>>,
    locked: Option<(u32, Hash)>,
    valid: Option<(u32, Hash)>,
    sent: HashSet<(u32, Kind)>,
    timers: HashSet<(u32, Step)>,
    future: Vec<Msg>,
    decided: bool,
}

impl Engine {
    pub fn new(key: Keypair) -> Self {
        Engine {
            key,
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
            future: Vec::new(),
            decided: false,
        }
    }

    /// Начать высоту, следующую за последним финальным блоком цепочки.
    pub fn start_height(&mut self, chain: &Chain, now_ms: u64) -> Vec<Action> {
        self.height = chain.height() + 1;
        self.round = 0;
        self.step = Step::Propose;
        self.proposals.clear();
        self.blocks.clear();
        self.votes.clear();
        self.locked = None;
        self.valid = None;
        self.sent.clear();
        self.timers.clear();
        self.decided = false;
        let mut out = Vec::new();
        self.enter_round(chain, now_ms, 0, &mut out);
        for m in std::mem::take(&mut self.future) {
            let h = msg_height(&m);
            if h == self.height {
                self.apply(chain, m);
            } else if h > self.height {
                self.future.push(m);
            }
        }
        self.progress(chain, now_ms, &mut out);
        out
    }

    /// Входящее сообщение от валидатора (в том числе от себя).
    pub fn handle(&mut self, chain: &Chain, now_ms: u64, msg: Msg) -> Vec<Action> {
        let mut out = Vec::new();
        let h = msg_height(&msg);
        if h > self.height {
            if self.future.len() < FUTURE_MAX {
                self.future.push(msg);
            }
            return out;
        }
        if h < self.height || self.decided {
            return out;
        }
        self.apply(chain, msg);
        self.progress(chain, now_ms, &mut out);
        out
    }

    /// Сработал таймаут, взведённый ранее через `Action::Timeout`. Устаревшие срабатывания игнорируются.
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

    fn apply(&mut self, chain: &Chain, msg: Msg) {
        match msg {
            Msg::Proposal(p) => self.on_proposal(chain, p),
            Msg::Vote(v) => self.on_vote(chain, v),
        }
    }

    fn on_proposal(&mut self, chain: &Chain, p: Proposal) {
        if self.proposals.contains_key(&p.round) {
            return; // первое предложение раунда побеждает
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
        if !chain.validators().contains(&v.voter) || !v.verify() {
            return;
        }
        // второй голос того же валидатора в том же раунде и виде отбрасывается: он не удваивает вес
        self.votes.entry((v.round, v.kind)).or_default().entry(v.voter.0).or_insert(v);
    }

    fn cast(&mut self, kind: Kind, block: Option<Hash>, out: &mut Vec<Action>) {
        if !self.sent.insert((self.round, kind)) {
            return;
        }
        let v = sign_vote(&self.key, kind, self.height, self.round, block);
        self.votes.entry((self.round, kind)).or_default().insert(v.voter.0, v.clone());
        out.push(Action::Broadcast(Msg::Vote(v)));
        // свой предкоммит тоже взводит таймаут: иначе при потере всех голосов раунд не сменился бы никогда
        if kind == Kind::Precommit && self.timers.insert((self.round, Step::Precommit)) {
            out.push(Action::Timeout { height: self.height, step: Step::Precommit, round: self.round });
        }
    }

    fn enter_round(&mut self, chain: &Chain, now_ms: u64, r: u32, out: &mut Vec<Action>) {
        self.round = r;
        self.step = Step::Propose;
        if chain.proposer_for_round(self.height, r) == self.key.public() {
            // если в прошлом раунде уже был кворум предголосов за блок, предлагаем его же — с этим доказательством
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
        self.votes
            .get(&(round, kind))
            .map_or(0, |m| m.values().filter(|v| v.block == block).count())
    }

    fn count_any(&self, round: u32, kind: Kind) -> usize {
        self.votes.get(&(round, kind)).map_or(0, |m| m.len())
    }

    /// Блок, за который в этом раунде есть кворум предголосов и который у нас уже есть.
    fn polka(&self, q: usize) -> Option<Hash> {
        let map = self.votes.get(&(self.round, Kind::Prevote))?;
        let mut by: HashMap<Hash, usize> = HashMap::new();
        for v in map.values() {
            if let Some(x) = v.block {
                *by.entry(x).or_default() += 1;
            }
        }
        by.into_iter()
            .find(|(x, n)| *n >= q && self.blocks.contains_key(x))
            .map(|(x, _)| x)
    }

    /// Блок с кворумом предкоммитов в любом раунде — финален. Нужен сам блок: без него ждём.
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
                    b.commit = vs
                        .iter()
                        .map(|v| CommitSig { voter: v.voter, round: *round, sig: v.sig })
                        .collect();
                    return Some(b);
                }
            }
        }
        None
    }

    /// Если кворум валидаторов голосует в более позднем раунде, переходим туда сразу, не дожидаясь таймаутов.
    fn skip_round(&self, q: usize) -> Option<u32> {
        let mut rounds: Vec<u32> = self.votes.keys().map(|(r, _)| *r).filter(|&r| r > self.round).collect();
        rounds.sort_unstable();
        rounds.dedup();
        rounds.into_iter().find(|&r| {
            let mut voters: HashSet<[u8; 32]> = HashSet::new();
            for kind in [Kind::Prevote, Kind::Precommit] {
                if let Some(m) = self.votes.get(&(r, kind)) {
                    voters.extend(m.keys().copied());
                }
            }
            voters.len() >= q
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
            if let Some(r) = self.skip_round(q) {
                self.enter_round(chain, now_ms, r, out);
                continue;
            }
            let mut changed = false;

            // предложение есть: голосуем за него, если это не противоречит прошлой блокировке
            if self.step == Step::Propose {
                if let Some((x, pol)) = self.proposals.get(&self.round).map(|p| (p.block.hash(), p.pol_round)) {
                    let vote: Option<Option<Hash>> = match pol {
                        None => Some(if self.locked.map_or(true, |(_, l)| l == x) { Some(x) } else { None }),
                        Some(vr) if vr < self.round => {
                            if self.count(vr, Kind::Prevote, Some(x)) >= q {
                                let ok = self.locked.map_or(true, |(lr, l)| lr <= vr || l == x);
                                Some(if ok { Some(x) } else { None })
                            } else {
                                None // кворума предголосов за блок в прошлом раунде ещё нет: ждём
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
                if let Some(x) = self.polka(q) {
                    self.locked = Some((self.round, x));
                    self.valid = Some((self.round, x));
                    self.cast(Kind::Precommit, Some(x), out);
                    self.step = Step::Precommit;
                    changed = true;
                } else if self.count(self.round, Kind::Prevote, None) >= q {
                    self.cast(Kind::Precommit, None, out);
                    self.step = Step::Precommit;
                    changed = true;
                }
            }

            // кворум голосов есть, но ни за один блок не набрался — взводим таймаут, чтобы раунд не завис
            if self.step == Step::Prevote
                && self.count_any(self.round, Kind::Prevote) >= q
                && self.timers.insert((self.round, Step::Prevote))
            {
                out.push(Action::Timeout { height: self.height, step: Step::Prevote, round: self.round });
            }

            if !changed {
                return;
            }
        }
    }
}

impl Msg {
    /// Бинарный вид сообщения: по нему ноды обмениваются голосами и предложениями.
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
                    _ => return Err(DecodeError("вид голоса")),
                };
                let height = r.u64()?;
                let round = r.u32()?;
                let block = match r.u8()? {
                    0 => None,
                    1 => Some(r.fixed::<32>()?),
                    _ => return Err(DecodeError("флаг блока в голосе")),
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
                    _ => return Err(DecodeError("флаг раунда в предложении")),
                };
                let proposer = PublicKey(r.fixed::<32>()?);
                let block = Block::decode(r.bytes(MAX_MSG)?)?;
                let sig = r.fixed::<64>()?;
                Msg::Proposal(Proposal { height, round, pol_round, proposer, block, sig })
            }
            _ => return Err(DecodeError("вид сообщения консенсуса")),
        };
        r.end()?;
        Ok(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::{Alloc, Genesis};
    use crate::types::Header;
    use crate::codec::to_hex;
    use crate::crypto::Address;
    use crate::types::{parse_abm, SignedTx, Transaction, UNIT};
    use std::collections::VecDeque;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);
    /// Время в тестах общее для всех нод; блоки получают ts = max(NOW, head + 1).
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
        }
        .sign(from)
    }

    struct Node {
        chain: Chain,
        engine: Engine,
        up: bool,
        dir: PathBuf,
    }

    /// Сеть в памяти. Сообщения доставляются раньше таймаутов: таймаут означает «прошло время, а голосов нет».
    struct Net {
        nodes: Vec<Node>,
        msgs: VecDeque<(usize, Msg)>,
        timers: VecDeque<(usize, u64, Step, u32)>,
        drop_msg: Option<fn(&Msg) -> bool>,
    }

    impl Net {
        fn new(name: &str, keys: Vec<Keypair>, rich: &Address) -> Self {
            let pubs: Vec<PublicKey> = keys.iter().map(|k| k.public()).collect();
            let g = genesis(&pubs, rich);
            let nodes = keys
                .into_iter()
                .enumerate()
                .map(|(i, k)| {
                    let dir = tmp(&format!("{name}-{i}"));
                    Node { chain: Chain::open(&dir, g.clone()).unwrap(), engine: Engine::new(k), up: true, dir }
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
                        assert!(verify_commit(&vals, &b), "сертификат коммита не сходится");
                        self.nodes[i].chain.connect(&b, true).expect("финальный блок не подключился");
                        let n = &mut self.nodes[i];
                        let acts = n.engine.start_height(&n.chain, NOW);
                        self.apply(i, acts);
                    }
                }
            }
        }

        /// Крутить события, пока все живые ноды не дойдут до высоты `target` или не кончатся события.
        fn run(&mut self, target: u64, max_steps: usize) -> usize {
            let mut steps = 0;
            while steps < max_steps {
                if self.nodes.iter().all(|n| !n.up || n.chain.height() >= target) {
                    break;
                }
                if let Some((i, m)) = self.msgs.pop_front() {
                    steps += 1;
                    if !self.nodes[i].up || self.drop_msg.map_or(false, |f| f(&m)) {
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
        assert!(low >= 3, "высоты {:?} за {steps} шагов", net.heights());
        let h0 = net.nodes[0].chain.block(low).unwrap().hash();
        for n in &net.nodes {
            assert_eq!(n.chain.block(low).unwrap().hash(), h0, "ноды разошлись на высоте {low}");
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
        assert!(net.heights()[..3].iter().all(|&h| h >= 3), "высоты {:?}", net.heights());
        assert_eq!(net.nodes[3].chain.height(), 0);
    }

    #[test]
    fn two_silent_validators_halt_without_forking() {
        let alice = Keypair::generate();
        let mut net = Net::new("two-down", keys(4), &alice.address());
        net.nodes[2].up = false;
        net.nodes[3].up = false;
        net.start();
        net.run(1, 50_000);
        // из четырёх кворум — три; двое живых не могут финализировать ни один блок
        assert!(net.heights()[..2].iter().all(|&h| h == 0), "высоты {:?}", net.heights());
    }

    #[test]
    fn locked_block_is_carried_into_next_round() {
        let ks = keys(4);
        let pubs: Vec<PublicKey> = ks.iter().map(|k| k.public()).collect();
        let alice = Keypair::generate();
        let mut net = Net::new("lock", ks, &alice.address());
        // в раунде 0 предкоммиты теряются, предголоса доходят: все заблокируются на блоке раунда 0
        net.drop_msg = Some(drop_round0_precommits);
        net.start();
        net.run(1, 400_000);
        assert!(net.heights().iter().all(|&h| h >= 1), "высоты {:?}", net.heights());
        let b = net.nodes[0].chain.block(1).unwrap();
        assert!(b.commit.iter().all(|c| c.round == 1), "коммит должен быть в раунде 1");
        assert_eq!(b.header.proposer, pubs[1], "блок предложен в раунде 0 и перенесён в раунд 1");
        assert!(verify_commit(&pubs, &b));
    }

    #[test]
    fn messages_roundtrip_and_keep_signatures() {
        let k = Keypair::generate();
        let v = sign_vote(&k, Kind::Precommit, 7, 2, Some([9; 32]));
        match Msg::decode(&Msg::Vote(v).encode()).ok().expect("разбор голоса") {
            Msg::Vote(b) => assert!(b.verify() && b.round == 2 && b.block == Some([9; 32])),
            _ => panic!("не тот вид сообщения"),
        }
        let blk = Block {
            header: Header { chain_id: 1, height: 7, prev: [0; 32], timestamp_ms: 5, tx_root: [0; 32], state_root: [0; 32], tx_count: 0, proposer: k.public() },
            sig: [0; 64],
            txs: vec![],
            commit: vec![],
        };
        let p = Proposal::new(&k, 7, 2, Some(1), blk);
        match Msg::decode(&Msg::Proposal(p).encode()).ok().expect("разбор предложения") {
            Msg::Proposal(b) => assert!(b.verify() && b.pol_round == Some(1) && b.block.header.height == 7),
            _ => panic!("не тот вид сообщения"),
        }
        assert!(Msg::decode(&[7]).is_err());
    }

    #[test]
    fn equivocating_validator_counts_once() {
        let ks = keys(4);
        let pubs: Vec<PublicKey> = ks.iter().map(|k| k.public()).collect();
        let dir = tmp("equiv");
        let chain = Chain::open(&dir, genesis(&pubs, &Keypair::generate().address())).unwrap();
        let mut e = Engine::new(Keypair::generate());
        e.start_height(&chain, NOW);
        e.handle(&chain, NOW, Msg::Vote(sign_vote(&ks[1], Kind::Prevote, 1, 0, Some([1; 32]))));
        e.handle(&chain, NOW, Msg::Vote(sign_vote(&ks[1], Kind::Prevote, 1, 0, Some([2; 32]))));
        assert_eq!(e.count_any(0, Kind::Prevote), 1, "двойной голос засчитан дважды");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn proposal_from_wrong_proposer_is_ignored() {
        let ks = keys(4);
        let pubs: Vec<PublicKey> = ks.iter().map(|k| k.public()).collect();
        let dir = tmp("wrongprop");
        let chain = Chain::open(&dir, genesis(&pubs, &Keypair::generate().address())).unwrap();
        let mut e = Engine::new(Keypair::generate());
        e.start_height(&chain, NOW);
        // на высоте 1 раунд 0 — очередь ks[1]; чужое предложение отбрасывается, своё принимается
        let blk = chain.build_block(&ks[2], NOW);
        e.handle(&chain, NOW, Msg::Proposal(Proposal::new(&ks[2], 1, 0, None, blk)));
        assert!(e.proposals.is_empty(), "предложение не от очередного валидатора принято");
        let blk = chain.build_block(&ks[1], NOW);
        e.handle(&chain, NOW, Msg::Proposal(Proposal::new(&ks[1], 1, 0, None, blk)));
        assert_eq!(e.proposals.len(), 1, "правильное предложение не принято");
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
        assert!(!verify_commit(&pubs, &b), "два голоса из четырёх не должны давать коммит");
        b.commit.push(sig_of(&ks[2]));
        assert!(verify_commit(&pubs, &b), "три голоса из четырёх должны давать коммит");
        b.commit[2].sig[0] ^= 1;
        assert!(!verify_commit(&pubs, &b), "испорченная подпись принята");
        b.commit[2].sig[0] ^= 1;
        b.commit.push(sig_of(&ks[0]));
        assert!(!verify_commit(&pubs, &b), "повтор голоса принят");
        std::fs::remove_dir_all(&dir).ok();
    }
}
