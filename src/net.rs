//! Сеть Abium между нодами: TCP с кадрами по длине, рассылка сообщений консенсуса, транзакций и блоков для догонки.
//!
//! Один поток ноды владеет движком консенсуса и цепочкой и обрабатывает события из общей очереди.
//! Соединения и таймеры работают в своих потоках и только присылают события. Блоки для догонки проверяются
//! сертификатом коммита, поэтому соседу не нужно доверять: подменённый блок не подключится.
//!
//! Пока соединения не зашифрованы и не аутентифицированы по ключам нод. Голоса и предложения подписаны
//! валидаторами, так что подмена сообщений видна, но трафик читаем, а от флуда защиты нет.

use crate::chain::Chain;
use crate::codec::{DecodeError, Reader, Writer};
use crate::consensus::{msg_height, Action, Engine, Msg, Step, MAX_MSG};
use crate::crypto::{Hash, Keypair};
use crate::rpc::{now_ms, Shared};
use crate::types::{Block, SignedTx};
use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::thread;
use std::time::Duration;

/// Базовый таймаут шага и его рост за каждый раунд: если предложитель молчит, раунды становятся длиннее.
const TIMEOUT_BASE_MS: u64 = 1000;
const TIMEOUT_STEP_MS: u64 = 500;
/// Сколько блоков отдаём за один ответ на запрос догонки.
const SYNC_BATCH: usize = 100;
/// Минимальный промежуток между запросами догонки.
const SYNC_EVERY_MS: u64 = 500;
/// Максимальный размер кадра на проводе.
const MAX_FRAME: usize = 64 << 20;
const TICK: Duration = Duration::from_millis(100);

/// Всё, что ноды шлют друг другу.
pub enum Wire {
    Consensus(Msg),
    Tx(SignedTx),
    /// Запрос блоков начиная с высоты `from` — для догонки отставшей ноды.
    GetBlocks { from: u64 },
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
            2 => Wire::Tx(SignedTx::decode(r.bytes(MAX_MSG)?)?),
            3 => Wire::GetBlocks { from: r.u64()? },
            4 => {
                let n = r.varint()? as usize;
                if n > SYNC_BATCH {
                    return Err(DecodeError("слишком много блоков в ответе"));
                }
                let mut bs = Vec::with_capacity(n);
                for _ in 0..n {
                    bs.push(Block::decode(r.bytes(MAX_MSG)?)?);
                }
                Wire::Blocks(bs)
            }
            _ => return Err(DecodeError("неизвестный вид сообщения сети")),
        };
        r.end()?;
        Ok(wire)
    }
}

enum Event {
    Wire(Wire),
    Timeout { height: u64, step: Step, round: u32 },
}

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
        return Err(io::Error::new(io::ErrorKind::InvalidData, "кадр слишком большой"));
    }
    let mut buf = vec![0u8; n];
    s.read_exact(&mut buf)?;
    Ok(buf)
}

/// Исходящие каналы: по одному потоку на соседа, который держит соединение и переподключается.
/// Пока сосед недоступен, кадры копятся в очереди и уходят, когда он вернётся.
struct Outbox {
    peers: Vec<Sender<Vec<u8>>>,
}

impl Outbox {
    fn send(&self, w: &Wire) {
        let bytes = w.encode();
        for p in &self.peers {
            let _ = p.send(bytes.clone());
        }
    }
}

fn spawn_outbound(addr: String) -> Sender<Vec<u8>> {
    let (tx, rx) = channel::<Vec<u8>>();
    thread::spawn(move || {
        let mut conn: Option<TcpStream> = None;
        for frame in rx {
            loop {
                if conn.is_none() {
                    match TcpStream::connect(&addr) {
                        Ok(s) => {
                            s.set_nodelay(true).ok();
                            conn = Some(s);
                        }
                        Err(_) => {
                            thread::sleep(Duration::from_millis(300));
                            continue;
                        }
                    }
                }
                let s = conn.as_mut().expect("соединение есть");
                if write_frame(s, &frame).is_ok() {
                    break;
                }
                conn = None;
            }
        }
    });
    tx
}

fn accept_loop(listener: TcpListener, events: Sender<Event>) {
    for stream in listener.incoming().flatten() {
        let events = events.clone();
        thread::spawn(move || read_loop(stream, events));
    }
}

fn read_loop(mut s: TcpStream, events: Sender<Event>) {
    while let Ok(frame) = read_frame(&mut s) {
        let Ok(w) = Wire::decode(&frame) else { return };
        if events.send(Event::Wire(w)).is_err() {
            return;
        }
    }
}

fn schedule(events: &Sender<Event>, height: u64, step: Step, round: u32) {
    let events = events.clone();
    let wait = Duration::from_millis(TIMEOUT_BASE_MS + TIMEOUT_STEP_MS * round as u64);
    thread::spawn(move || {
        thread::sleep(wait);
        let _ = events.send(Event::Timeout { height, step, round });
    });
}

/// Пора выпускать следующий блок: в мемпуле есть транзакции и прошёл блок-тайм, либо вышло время пустого блока.
fn ready(ch: &Chain, now: u64) -> bool {
    let since = now.saturating_sub(ch.head().timestamp_ms);
    (!ch.mempool.is_empty() && since >= ch.genesis.block_time_ms) || since >= ch.genesis.empty_block_ms
}

fn apply(acts: Vec<Action>, ch: &mut Chain, outbox: &Outbox, events: &Sender<Event>, started: &mut bool) {
    for a in acts {
        match a {
            Action::Broadcast(m) => outbox.send(&Wire::Consensus(m)),
            Action::Timeout { height, step, round } => schedule(events, height, step, round),
            Action::Decide(b) => {
                let (h, n) = (b.header.height, b.txs.len());
                let round = b.commit.first().map_or(0, |c| c.round);
                match ch.connect(&b, true) {
                    Ok(()) => eprintln!("abium: блок #{h} · {n} тр. · раунд {round}"),
                    Err(e) => eprintln!("abium: блок #{h} не подключился: {e}"),
                }
                *started = false;
            }
        }
    }
}

/// Запустить ноду сети: слушать `listen`, соединиться с `peers` и участвовать в консенсусе, пока процесс жив.
pub fn run(chain: Shared, key: Keypair, listen: &str, peers: Vec<String>) -> Result<(), String> {
    let listener = TcpListener::bind(listen).map_err(|e| format!("{listen}: {e}"))?;
    let (events, inbox) = channel::<Event>();
    {
        let events = events.clone();
        thread::spawn(move || accept_loop(listener, events));
    }
    let outbox = Outbox { peers: peers.into_iter().map(spawn_outbound).collect() };
    let mut eng = Engine::new(key);
    let mut started = false;
    let mut sent_tx: HashSet<Hash> = HashSet::new();
    let mut last_sync = 0u64;

    loop {
        let event = match inbox.recv_timeout(TICK) {
            Ok(e) => Some(e),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        };
        let now = now_ms();
        let mut ch = chain.lock().unwrap();
        match event {
            Some(Event::Wire(Wire::Consensus(m))) => {
                let h = msg_height(&m);
                if h > ch.height() + 1 && now.saturating_sub(last_sync) >= SYNC_EVERY_MS {
                    last_sync = now;
                    outbox.send(&Wire::GetBlocks { from: ch.height() + 1 });
                }
                let acts = eng.handle(&ch, now, m);
                apply(acts, &mut ch, &outbox, &events, &mut started);
            }
            Some(Event::Wire(Wire::Tx(t))) => {
                let _ = ch.submit(t);
            }
            Some(Event::Wire(Wire::GetBlocks { from })) => {
                let mut bs = Vec::new();
                let mut h = from;
                while h <= ch.height() && bs.len() < SYNC_BATCH {
                    if let Some(b) = ch.block(h) {
                        bs.push(b);
                    }
                    h += 1;
                }
                if !bs.is_empty() {
                    outbox.send(&Wire::Blocks(bs));
                }
            }
            Some(Event::Wire(Wire::Blocks(bs))) => {
                let mut added = false;
                for b in bs {
                    if b.header.height != ch.height() + 1 {
                        continue;
                    }
                    if ch.connect(&b, true).is_err() {
                        break;
                    }
                    added = true;
                }
                if added {
                    started = false;
                }
            }
            Some(Event::Timeout { height, step, round }) if started => {
                let acts = eng.on_timeout(&ch, now, height, step, round);
                apply(acts, &mut ch, &outbox, &events, &mut started);
            }
            _ => {}
        }

        // начинаем высоту, когда пора; если она сразу финализировалась, сразу начинаем следующую
        let mut guard = 0;
        while !started && ready(&ch, now) && guard < 1000 {
            guard += 1;
            let acts = eng.start_height(&ch, now);
            started = true;
            apply(acts, &mut ch, &outbox, &events, &mut started);
        }

        // транзакции из RPC и от соседей рассылаем каждому соседу один раз
        for t in ch.mempool.txs() {
            if sent_tx.insert(t.id()) {
                outbox.send(&Wire::Tx(t.clone()));
            }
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
        match Wire::decode(&Wire::Consensus(Msg::Vote(v)).encode()).ok().expect("разбор") {
            Wire::Consensus(Msg::Vote(b)) => assert!(b.verify() && b.height == 3 && b.round == 1),
            _ => panic!("не тот вид сообщения"),
        }
        match Wire::decode(&Wire::GetBlocks { from: 5 }.encode()).ok().expect("разбор") {
            Wire::GetBlocks { from } => assert_eq!(from, 5),
            _ => panic!("не тот вид сообщения"),
        }
        assert!(Wire::decode(&[9]).is_err());
        assert!(Wire::decode(&[3, 0, 0]).is_err(), "обрезанное сообщение принято");
    }
}
