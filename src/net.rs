//! Network between validators: length-prefixed frames over TCP carrying consensus messages, transactions and blocks.
//!
//! One thread owns the consensus engine and the chain and handles events from a common queue. Connections and timers
//! live in their own threads and only post events.
//!
//! Only validators listed in the genesis can connect. Both sides prove that they hold a validator key by signing fresh
//! random values, so a stranger cannot send anything beyond the handshake. The traffic itself is not encrypted: it
//! contains only public data, and every vote, proposal, block and transaction carries its own signature.
//!
//! All queues are bounded. Messages may be lost, so a validator repeats its current votes until the height is decided.

use crate::chain::{Chain, ChainError};
use crate::codec::{DecodeError, Reader, Writer};
use crate::consensus::{msg_height, Action, Engine, Msg, Step, MAX_MSG};
use crate::crypto::{hash, Hash, Keypair, PublicKey};
use crate::guard::SignGuard;
use crate::rpc::{self, now_ms, Deadline, Shared};
use crate::types::{Block, SignedTx, MAX_TX_BYTES};
use rand_core::{OsRng, RngCore};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TryRecvError};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

/// Base timeout of a step and its growth per round: if a proposer is silent, rounds get longer.
const TIMEOUT_BASE_MS: u64 = 1000;
const TIMEOUT_STEP_MS: u64 = 500;
const TIMEOUT_MAX_MS: u64 = 30_000;
/// Blocks and bytes in one catch-up answer. The first block is always sent, whatever its size.
const SYNC_BATCH: usize = 100;
const SYNC_BYTES: usize = 2 << 20;
const SYNC_EVERY_MS: u64 = 500;
/// A peer gets at most one catch-up answer per this interval.
const SERVE_EVERY_MS: u64 = 50;
/// While a height is not decided, current votes are sent again after this interval.
const RESEND_MS: u64 = 3000;
const MAX_FRAME: usize = MAX_MSG + (1 << 20);
const TICK: Duration = Duration::from_millis(100);
/// Few slots on purpose: each may hold a whole block.
const EVENT_QUEUE: usize = 16;
const PEER_QUEUE: usize = 64;

const MAGIC: &[u8; 8] = b"ABIUM/1\n";
const GREETING: usize = 8 + 32 + 32 + 32;
const HANDSHAKE_TIME: Duration = Duration::from_secs(5);
/// Connections that have not proved a validator key yet: in total and from one address.
const PENDING_MAX: usize = 64;
const PENDING_PER_IP: usize = 8;

/// Everything validators send to each other.
pub enum Wire {
    Consensus(Msg),
    Tx(SignedTx),
    /// Request for blocks starting at `from`, sent by a node that is behind.
    GetBlocks {
        from: u64,
    },
    Blocks(Vec<Block>),
}

impl Wire {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        match self {
            Wire::Consensus(m) => {
                w.u8(1).bytes(&m.encode());
            }
            Wire::Tx(t) => {
                w.u8(2).bytes(&t.encode());
            }
            Wire::GetBlocks { from } => {
                w.u8(3).u64(*from);
            }
            Wire::Blocks(bs) => {
                w.u8(4).varint(bs.len() as u64);
                for b in bs {
                    w.bytes(&b.encode());
                }
            }
        }
        w.finish()
    }

    pub fn decode(data: &[u8]) -> Result<Wire, DecodeError> {
        let mut r = Reader::new(data);
        let wire = match r.u8()? {
            1 => Wire::Consensus(Msg::decode(r.bytes(MAX_MSG)?)?),
            2 => Wire::Tx(SignedTx::decode(r.bytes(MAX_TX_BYTES)?)?),
            3 => Wire::GetBlocks { from: r.u64()? },
            4 => {
                let n = r.varint()? as usize;
                if n > SYNC_BATCH {
                    return Err(DecodeError("too many blocks in one message"));
                }
                let mut bs = Vec::with_capacity(n);
                for _ in 0..n {
                    bs.push(Block::decode(r.bytes(MAX_MSG)?)?);
                }
                Wire::Blocks(bs)
            }
            _ => return Err(DecodeError("unknown network message")),
        };
        r.end()?;
        Ok(wire)
    }
}

enum Event {
    /// A validator is reachable: a good moment to ask it for missing blocks.
    Connected(PublicKey),
    Wire(PublicKey, Wire),
    Timeout {
        height: u64,
        step: Step,
        round: u32,
    },
}

// ---------- Handshake ----------

/// Who we are and whom we talk to.
struct Identity {
    key: Keypair,
    genesis: Hash,
    /// The validators and those who are about to join. Follows the chain.
    expected: RwLock<Vec<PublicKey>>,
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Both keys and both random values are signed, so a proof cannot be replayed or passed on to another validator.
fn proof(role: u8, genesis: &Hash, dialer: (&PublicKey, &[u8; 32]), listener: (&PublicKey, &[u8; 32])) -> Hash {
    let mut w = Writer::new();
    w.u8(role).fixed(genesis).fixed(&dialer.0 .0).fixed(dialer.1).fixed(&listener.0 .0).fixed(listener.1);
    hash("p2p-auth", &w.finish())
}
const DIALER: u8 = 1;
const LISTENER: u8 = 2;

impl Identity {
    fn greeting(&self) -> ([u8; 32], Vec<u8>) {
        let mut nonce = [0u8; 32];
        OsRng.fill_bytes(&mut nonce);
        let mut w = Writer::new();
        w.fixed(MAGIC).fixed(&self.genesis).fixed(&self.key.public().0).fixed(&nonce);
        (nonce, w.finish())
    }

    fn read_greeting(&self, r: &mut impl Read) -> io::Result<(PublicKey, [u8; 32])> {
        let mut b = [0u8; GREETING];
        r.read_exact(&mut b)?;
        if &b[..8] != MAGIC {
            return Err(invalid("not an Abium node"));
        }
        if b[8..40] != self.genesis {
            return Err(invalid("another network"));
        }
        let peer = PublicKey(b[40..72].try_into().unwrap());
        if peer == self.key.public() || !self.expected.read().unwrap().contains(&peer) {
            return Err(invalid("not a validator of this network"));
        }
        Ok((peer, b[72..].try_into().unwrap()))
    }

    fn check(&self, r: &mut impl Read, peer: &PublicKey, msg: &Hash) -> io::Result<()> {
        let mut sig = [0u8; 64];
        r.read_exact(&mut sig)?;
        if peer.verify(msg, &sig) {
            Ok(())
        } else {
            Err(invalid("the peer did not prove its key"))
        }
    }

    /// Listener side: greeting, then the proof of the dialer, then our proof.
    fn accept(&self, s: &mut TcpStream) -> io::Result<PublicKey> {
        s.set_write_timeout(Some(HANDSHAKE_TIME))?;
        let mut r = Deadline::new(s.try_clone()?, HANDSHAKE_TIME);
        let (nonce, hello) = self.greeting();
        s.write_all(&hello)?;
        let (peer, theirs) = self.read_greeting(&mut r)?;
        let me = self.key.public();
        self.check(&mut r, &peer, &proof(DIALER, &self.genesis, (&peer, &theirs), (&me, &nonce)))?;
        s.write_all(&self.key.sign(&proof(LISTENER, &self.genesis, (&peer, &theirs), (&me, &nonce))))?;
        s.set_read_timeout(None)?;
        Ok(peer)
    }

    /// Dialer side.
    fn dial(&self, addr: &str) -> io::Result<(TcpStream, PublicKey)> {
        let to = addr.to_socket_addrs()?.next().ok_or_else(|| invalid("the address does not resolve"))?;
        let mut s = TcpStream::connect_timeout(&to, HANDSHAKE_TIME)?;
        s.set_nodelay(true).ok();
        s.set_write_timeout(Some(Duration::from_secs(10)))?;
        let mut r = Deadline::new(s.try_clone()?, HANDSHAKE_TIME);
        let (peer, theirs) = self.read_greeting(&mut r)?;
        let (nonce, mut hello) = self.greeting();
        let me = self.key.public();
        hello.extend_from_slice(&self.key.sign(&proof(DIALER, &self.genesis, (&me, &nonce), (&peer, &theirs))));
        s.write_all(&hello)?;
        self.check(&mut r, &peer, &proof(LISTENER, &self.genesis, (&me, &nonce), (&peer, &theirs)))?;
        Ok((s, peer))
    }
}

// ---------- Connections ----------

fn write_frame(s: &mut TcpStream, payload: &[u8]) -> io::Result<()> {
    s.write_all(&(payload.len() as u32).to_be_bytes())?;
    s.write_all(payload)?;
    s.flush()
}

fn read_frame(s: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len)?;
    let n = u32::from_be_bytes(len) as usize;
    if n > MAX_FRAME {
        return Err(invalid("frame too large"));
    }
    // memory grows with the data that really arrives, not with the announced length
    let mut buf = Vec::new();
    s.take(n as u64).read_to_end(&mut buf)?;
    if buf.len() == n {
        Ok(buf)
    } else {
        Err(io::ErrorKind::UnexpectedEof.into())
    }
}

/// Outgoing link to one configured address. `peer` is known while the link is up.
struct Link {
    queue: SyncSender<Arc<Vec<u8>>>,
    peer: Arc<Mutex<Option<PublicKey>>>,
}

struct Outbox {
    links: Vec<Link>,
}

impl Outbox {
    /// A slow peer loses messages instead of slowing everyone down: votes are repeated and blocks are synced later.
    fn broadcast(&self, w: &Wire) {
        let bytes = Arc::new(w.encode());
        for l in &self.links {
            let _ = l.queue.try_send(bytes.clone());
        }
    }

    fn send_to(&self, to: &PublicKey, w: &Wire) -> bool {
        match self.links.iter().find(|l| l.peer.lock().unwrap().as_ref() == Some(to)) {
            Some(l) => l.queue.try_send(Arc::new(w.encode())).is_ok(),
            None => false,
        }
    }
}

fn spawn_link(addr: String, id: Arc<Identity>, events: SyncSender<Event>) -> Link {
    let (queue, rx) = sync_channel::<Arc<Vec<u8>>>(PEER_QUEUE);
    let peer = Arc::new(Mutex::new(None));
    let slot = peer.clone();
    thread::spawn(move || link_loop(&addr, &id, &rx, &slot, &events));
    Link { queue, peer }
}

fn link_loop(addr: &str, id: &Identity, rx: &Receiver<Arc<Vec<u8>>>, slot: &Mutex<Option<PublicKey>>, events: &SyncSender<Event>) {
    let mut wait = Duration::from_millis(300);
    loop {
        let (mut s, peer) = match id.dial(addr) {
            Ok(x) => x,
            Err(_) => {
                // nothing is stored for an absent peer: it will catch up from blocks
                let until = Instant::now() + wait;
                loop {
                    match rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
                        Ok(_) => {}
                        Err(RecvTimeoutError::Timeout) => break,
                        Err(RecvTimeoutError::Disconnected) => return,
                    }
                }
                wait = (wait * 2).min(Duration::from_secs(5));
                continue;
            }
        };
        wait = Duration::from_millis(300);
        // drop what was queued while connecting
        loop {
            match rx.try_recv() {
                Ok(_) => {}
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return,
            }
        }
        eprintln!("abium: connected to validator {} at {addr}", peer.address());
        *slot.lock().unwrap() = Some(peer);
        if events.send(Event::Connected(peer)).is_err() {
            return;
        }
        loop {
            match rx.recv() {
                Ok(frame) => {
                    if write_frame(&mut s, &frame).is_err() {
                        break;
                    }
                }
                Err(_) => return,
            }
        }
        *slot.lock().unwrap() = None;
        eprintln!("abium: lost connection to validator {} at {addr}", peer.address());
    }
}

fn accept_loop(listener: TcpListener, id: Arc<Identity>, events: SyncSender<Event>) {
    let pending: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::default();
    let live: Arc<Mutex<HashMap<[u8; 32], TcpStream>>> = Arc::default();
    for mut s in listener.incoming().flatten() {
        let Ok(ip) = s.peer_addr().map(|a| a.ip()) else { continue };
        {
            let mut p = pending.lock().unwrap();
            if p.values().sum::<usize>() >= PENDING_MAX || p.get(&ip).is_some_and(|n| *n >= PENDING_PER_IP) {
                continue;
            }
            *p.entry(ip).or_default() += 1;
        }
        let (id, events, pending, live) = (id.clone(), events.clone(), pending.clone(), live.clone());
        thread::spawn(move || {
            let peer = id.accept(&mut s);
            {
                let mut p = pending.lock().unwrap();
                if let Some(n) = p.get_mut(&ip) {
                    *n -= 1;
                    if *n == 0 {
                        p.remove(&ip);
                    }
                }
            }
            let Ok(peer) = peer else { return };
            // one incoming connection per validator: a new one replaces the old one
            if let Ok(copy) = s.try_clone() {
                if let Some(old) = live.lock().unwrap().insert(peer.0, copy) {
                    let _ = old.shutdown(Shutdown::Both);
                }
            }
            while let Ok(frame) = read_frame(&mut s) {
                let Ok(w) = Wire::decode(&frame) else { break };
                if events.send(Event::Wire(peer, w)).is_err() {
                    break;
                }
            }
            let _ = s.shutdown(Shutdown::Both);
        });
    }
}

fn schedule(events: &SyncSender<Event>, height: u64, step: Step, round: u32) {
    let events = events.clone();
    let wait = Duration::from_millis((TIMEOUT_BASE_MS + TIMEOUT_STEP_MS * round as u64).min(TIMEOUT_MAX_MS));
    thread::spawn(move || {
        thread::sleep(wait);
        let _ = events.send(Event::Timeout { height, step, round });
    });
}

// ---------- Node ----------

/// Time for the next block: there are transactions and the block interval has passed, or the empty block is due.
fn ready(ch: &Chain, now: u64) -> bool {
    let since = now.saturating_sub(ch.head().timestamp_ms);
    (!ch.mempool.is_empty() && since >= ch.genesis.block_time_ms) || since >= ch.genesis.empty_block_ms
}

fn apply(acts: Vec<Action>, ch: &mut Chain, outbox: &Outbox, events: &SyncSender<Event>, started: &mut bool) {
    for a in acts {
        match a {
            Action::Broadcast(m) => outbox.broadcast(&Wire::Consensus(m)),
            Action::Timeout { height, step, round } => schedule(events, height, step, round),
            Action::Decide(b) => {
                let (h, n) = (b.header.height, b.txs.len());
                let round = b.commit.first().map_or(0, |c| c.round);
                match ch.connect(&b, true) {
                    Ok(()) => eprintln!("abium: block #{h}, {n} transactions, round {round}"),
                    Err(ChainError::Io(e)) => {
                        eprintln!("abium: cannot write block #{h}: {e}; stopping");
                        std::process::exit(1);
                    }
                    Err(e) => eprintln!("abium: block #{h} was not connected: {e}"),
                }
                *started = false;
            }
        }
    }
}

/// Blocks from `from` for a node that is behind, limited by count and size.
fn blocks_from(ch: &Chain, from: u64) -> Vec<Block> {
    ch.raw_blocks(from, SYNC_BATCH, SYNC_BYTES).iter().filter_map(|b| Block::decode(b).ok()).collect()
}

/// Runs a validator: listens on `listen`, connects to `peers` and takes part in consensus while the process lives.
pub fn run(chain: Shared, key: Keypair, guard: SignGuard, listen: &str, peers: Vec<String>) -> Result<(), String> {
    let listener = TcpListener::bind(listen).map_err(|e| format!("{listen}: {e}"))?;
    let id = {
        let ch = rpc::read(&chain);
        Arc::new(Identity {
            key: key.duplicate(),
            genesis: ch.meta(0).expect("genesis").hash,
            expected: RwLock::new(ch.state.governance().expected()),
        })
    };
    let (events, inbox) = sync_channel::<Event>(EVENT_QUEUE);
    {
        let (id, events) = (id.clone(), events.clone());
        thread::spawn(move || accept_loop(listener, id, events));
    }
    let outbox = Outbox { links: peers.into_iter().map(|a| spawn_link(a, id.clone(), events.clone())).collect() };
    let mut eng = Engine::new(key, guard);
    let mut started = false;
    let mut last_sync = 0u64;
    let mut resend_at = 0u64;
    let mut served: HashMap<[u8; 32], u64> = HashMap::new();
    let mut seen = 0u64;

    loop {
        let event = match inbox.recv_timeout(TICK) {
            Ok(e) => Some(e),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        };
        let now = now_ms();
        let mut ch = rpc::write(&chain);
        if ch.height() != seen {
            seen = ch.height();
            // the set of validators may have changed, and blocks may have come from elsewhere (--follow)
            let expected = ch.state.governance().expected();
            if *id.expected.read().unwrap() != expected {
                eprintln!("abium: validators: {}, about to join: {}", ch.validators().len(), expected.len() - ch.validators().len());
                *id.expected.write().unwrap() = expected;
            }
            started &= eng.height == seen + 1;
        }
        match event {
            Some(Event::Connected(peer)) => {
                outbox.send_to(&peer, &Wire::GetBlocks { from: ch.height() + 1 });
            }
            Some(Event::Wire(peer, Wire::Consensus(m))) => {
                if msg_height(&m) > ch.height() + 1 && now.saturating_sub(last_sync) >= SYNC_EVERY_MS {
                    last_sync = now;
                    let ask = Wire::GetBlocks { from: ch.height() + 1 };
                    if !outbox.send_to(&peer, &ask) {
                        outbox.broadcast(&ask);
                    }
                }
                let acts = eng.handle(&ch, now, m);
                apply(acts, &mut ch, &outbox, &events, &mut started);
            }
            Some(Event::Wire(_, Wire::Tx(t))) => {
                let _ = ch.submit(t);
            }
            Some(Event::Wire(peer, Wire::GetBlocks { from })) => {
                let last = served.entry(peer.0).or_default();
                if now.saturating_sub(*last) >= SERVE_EVERY_MS {
                    *last = now;
                    let bs = blocks_from(&ch, from);
                    if !bs.is_empty() {
                        outbox.send_to(&peer, &Wire::Blocks(bs));
                    }
                }
            }
            Some(Event::Wire(peer, Wire::Blocks(bs))) => {
                let mut added = false;
                for b in bs {
                    if b.header.height != ch.height() + 1 {
                        continue;
                    }
                    match ch.connect(&b, true) {
                        Ok(()) => added = true,
                        Err(e) => {
                            eprintln!("abium: rejected a block from {}: {e}", peer.address());
                            break;
                        }
                    }
                }
                if added {
                    started = false;
                    outbox.send_to(&peer, &Wire::GetBlocks { from: ch.height() + 1 });
                }
            }
            Some(Event::Timeout { height, step, round }) if started => {
                let acts = eng.on_timeout(&ch, now, height, step, round);
                apply(acts, &mut ch, &outbox, &events, &mut started);
            }
            _ => {}
        }

        // start the next height when it is due, or when others have already started it
        let mut limit = 0;
        while !started && limit < 1000 && (ready(&ch, now) || eng.others_started(&ch)) {
            limit += 1;
            let acts = eng.start_height(&ch, now);
            started = true;
            resend_at = now + RESEND_MS;
            apply(acts, &mut ch, &outbox, &events, &mut started);
        }

        if started && now >= resend_at {
            resend_at = now + RESEND_MS;
            for m in eng.current_messages() {
                outbox.broadcast(&Wire::Consensus(m));
            }
        }

        // each accepted transaction, from RPC or from a peer, is relayed once
        for t in ch.mempool.take_fresh() {
            outbox.broadcast(&Wire::Tx(t));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::{sign_vote, Kind};

    #[test]
    fn wire_roundtrip() {
        let k = Keypair::generate();
        let v = sign_vote(&k, Kind::Prevote, 3, 1, None);
        match Wire::decode(&Wire::Consensus(Msg::Vote(v)).encode()).expect("decodes") {
            Wire::Consensus(Msg::Vote(b)) => assert!(b.verify() && b.height == 3 && b.round == 1),
            _ => panic!("wrong message"),
        }
        match Wire::decode(&Wire::GetBlocks { from: 5 }.encode()).expect("decodes") {
            Wire::GetBlocks { from } => assert_eq!(from, 5),
            _ => panic!("wrong message"),
        }
        assert!(Wire::decode(&[9]).is_err());
        assert!(Wire::decode(&[3, 0, 0]).is_err(), "a truncated message was accepted");
    }

    fn identity(key: &Keypair, all: &[PublicKey]) -> Arc<Identity> {
        Arc::new(Identity { key: key.duplicate(), genesis: [3; 32], expected: RwLock::new(all.to_vec()) })
    }

    /// Runs both sides of the handshake over a real socket.
    fn shake(dialer: Arc<Identity>, listener: Arc<Identity>) -> (io::Result<PublicKey>, io::Result<PublicKey>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let t = thread::spawn(move || listener.accept(&mut l.accept().unwrap().0));
        let d = dialer.dial(&addr).map(|(_, p)| p);
        (d, t.join().unwrap())
    }

    #[test]
    fn only_validators_pass_the_handshake() {
        let (a, b, stranger) = (Keypair::generate(), Keypair::generate(), Keypair::generate());
        let set = [a.public(), b.public()];
        let (d, l) = shake(identity(&a, &set), identity(&b, &set));
        assert_eq!((d.unwrap(), l.unwrap()), (b.public(), a.public()));
        // a stranger that lists itself as a validator is still unknown to the other side
        let wide = [a.public(), b.public(), stranger.public()];
        assert!(shake(identity(&stranger, &wide), identity(&b, &set)).1.is_err());
        assert!(shake(identity(&a, &set), identity(&stranger, &wide)).0.is_err());
        // claiming the key of a validator without holding it does not help
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let id = identity(&b, &set);
        let t = thread::spawn(move || id.accept(&mut l.accept().unwrap().0));
        let mut s = TcpStream::connect(addr).unwrap();
        let mut hello = [0u8; GREETING];
        s.read_exact(&mut hello).unwrap();
        let theirs: [u8; 32] = hello[72..].try_into().unwrap();
        let mut w = Writer::new();
        w.fixed(MAGIC).fixed(&[3; 32]).fixed(&a.public().0).fixed(&[1; 32]);
        w.fixed(&stranger.sign(&proof(DIALER, &[3; 32], (&a.public(), &[1; 32]), (&b.public(), &theirs))));
        s.write_all(&w.finish()).unwrap();
        assert!(t.join().unwrap().is_err());
        // another network
        let other = Arc::new(Identity { key: a.duplicate(), genesis: [4; 32], expected: RwLock::new(set.to_vec()) });
        assert!(shake(other, identity(&b, &set)).0.is_err());
    }

    #[test]
    fn oversized_and_short_frames_are_refused() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let t = thread::spawn(move || {
            let read = |l: &TcpListener| read_frame(&mut l.accept().unwrap().0);
            (read(&l).is_err(), read(&l).is_err(), read(&l).unwrap())
        });
        TcpStream::connect(addr).unwrap().write_all(&u32::MAX.to_be_bytes()).unwrap();
        TcpStream::connect(addr).unwrap().write_all(&[0, 0, 0, 9, 1, 2]).unwrap();
        write_frame(&mut TcpStream::connect(addr).unwrap(), b"abium").unwrap();
        assert_eq!(t.join().unwrap(), (true, true, b"abium".to_vec()));
    }
}
