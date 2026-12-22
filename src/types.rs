//! Transactions and blocks of the Abium network.

use crate::codec::{DecodeError, Reader, Writer};
use crate::crypto::{hash, Address, Hash, Keypair, PublicKey};
use crate::gov::GovOp;
use crate::lock::Lock;
use crate::mining::Proof;
use crate::nft::NftOp;

/// 1 ABM = 10^18 base units.
pub const DECIMALS: u32 = 18;
pub const UNIT: u128 = 10u128.pow(DECIMALS);
pub const MEMO_MAX: usize = 256;
/// Largest encoded transfer: fixed fields, memo with its length, signature.
pub const MAX_TX_BYTES: usize = 1 + 4 + 8 + 32 + 20 + 16 + 16 + 2 + MEMO_MAX + 8 + 64;
/// Consensus limit for the number of transfers in one block. Keeps the largest block below 5 MB.
pub const MAX_BLOCK_TXS: u32 = 10_000;
pub const TX_VERSION: u8 = 1;
/// Transactions with an NFT action: the same fields, no memo, the action at the end.
pub const TX_VERSION_NFT: u8 = 2;
/// Votes of validators on the validator set, in the same form.
pub const TX_VERSION_GOV: u8 = 3;
/// Coins that the sender locks until later, in the same form.
pub const TX_VERSION_LOCK: u8 = 4;
/// Proofs of work for the reward pool, in the same form.
pub const TX_VERSION_MINE: u8 = 5;
pub const BLOCK_VERSION: u8 = 2;
/// The first blocks of mainnet: made by its only validator, whose signature on the block is all there is. No votes.
pub const BLOCK_VERSION_SOLO: u8 = 1;

/// A transfer of ABM, signed by the sender. The sender's address follows from the public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    pub chain_id: u32,
    pub nonce: u64,
    pub from: PublicKey,
    pub to: Address,
    pub amount: u128,
    pub fee: u128,
    pub memo: Vec<u8>,
    pub timestamp_ms: u64,
    pub nft: Option<NftOp>,
    pub gov: Option<GovOp>,
    pub lock: Option<Lock>,
    pub mine: Option<Proof>,
}

impl Transaction {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(if self.mine.is_some() {
            TX_VERSION_MINE
        } else if self.lock.is_some() {
            TX_VERSION_LOCK
        } else if self.gov.is_some() {
            TX_VERSION_GOV
        } else if self.nft.is_some() {
            TX_VERSION_NFT
        } else {
            TX_VERSION
        })
        .u32(self.chain_id)
        .u64(self.nonce)
        .fixed(&self.from.0)
        .fixed(&self.to.0)
        .u128(self.amount)
        .u128(self.fee)
        .bytes(&self.memo)
        .u64(self.timestamp_ms);
        if let Some(op) = &self.nft {
            op.write(&mut w);
        }
        if let Some(op) = &self.gov {
            op.write(&mut w);
        }
        if let Some(op) = &self.lock {
            op.write(&mut w);
        }
        if let Some(op) = &self.mine {
            op.write(&mut w);
        }
        w.finish()
    }
    pub fn sender(&self) -> Address {
        self.from.address()
    }
    /// Everything the sender can no longer spend afterwards: amount, fee and coins that are being locked. A proof of work
    /// takes nothing, its fee comes out of the reward.
    pub fn takes(&self) -> Option<u128> {
        if self.mine.is_some() {
            return Some(0);
        }
        self.amount.checked_add(self.fee)?.checked_add(self.lock.map_or(0, |l| l.amount))
    }
    pub fn sign(self, key: &Keypair) -> SignedTx {
        let sig = key.sign(&hash("tx-sign", &self.signing_bytes()));
        SignedTx { tx: self, sig }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedTx {
    pub tx: Transaction,
    pub sig: [u8; 64],
}

impl SignedTx {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = self.tx.signing_bytes();
        b.extend_from_slice(&self.sig);
        b
    }
    pub fn decode(data: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(data);
        let tx = Self::read(&mut r)?;
        r.end()?;
        Ok(tx)
    }
    pub fn read(r: &mut Reader) -> Result<Self, DecodeError> {
        let version = r.u8()?;
        if !(TX_VERSION..=TX_VERSION_MINE).contains(&version) {
            return Err(DecodeError("unknown transaction version"));
        }
        let tx = Transaction {
            chain_id: r.u32()?,
            nonce: r.u64()?,
            from: PublicKey(r.fixed()?),
            to: Address(r.fixed()?),
            amount: r.u128()?,
            fee: r.u128()?,
            memo: r.bytes(if version == TX_VERSION { MEMO_MAX } else { 0 })?.to_vec(),
            timestamp_ms: r.u64()?,
            nft: if version == TX_VERSION_NFT { Some(NftOp::read(r)?) } else { None },
            gov: if version == TX_VERSION_GOV { Some(GovOp::read(r)?) } else { None },
            lock: if version == TX_VERSION_LOCK { Some(Lock::read(r)?) } else { None },
            mine: if version == TX_VERSION_MINE { Some(Proof::read(r)?) } else { None },
        };
        Ok(SignedTx { tx, sig: r.fixed()? })
    }
    /// Transaction id: the hash of the whole signed record.
    pub fn id(&self) -> Hash {
        hash("tx", &self.encode())
    }
    pub fn verify_signature(&self) -> bool {
        self.tx.from.verify(&hash("tx-sign", &self.tx.signing_bytes()), &self.sig)
    }
}

/// Block header, signed by the validator that built the block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub version: u8,
    pub chain_id: u32,
    pub height: u64,
    pub prev: Hash,
    pub timestamp_ms: u64,
    pub tx_root: Hash,
    pub state_root: Hash,
    pub tx_count: u32,
    pub proposer: PublicKey,
}

impl Header {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(self.version)
            .u32(self.chain_id)
            .u64(self.height)
            .fixed(&self.prev)
            .u64(self.timestamp_ms)
            .fixed(&self.tx_root)
            .fixed(&self.state_root)
            .u32(self.tx_count)
            .fixed(&self.proposer.0);
        w.finish()
    }
    fn read(r: &mut Reader) -> Result<Self, DecodeError> {
        let version = r.u8()?;
        if version != BLOCK_VERSION && version != BLOCK_VERSION_SOLO {
            return Err(DecodeError("unknown block version"));
        }
        Ok(Header {
            version,
            chain_id: r.u32()?,
            height: r.u64()?,
            prev: r.fixed()?,
            timestamp_ms: r.u64()?,
            tx_root: r.fixed()?,
            state_root: r.fixed()?,
            tx_count: r.u32()?,
            proposer: PublicKey(r.fixed()?),
        })
    }
    pub fn hash(&self) -> Hash {
        hash("block", &self.encode())
    }
}

/// A validator's precommit for a block in `round`. A set of them is the commit certificate: the block is final with
/// more than two thirds of the validators. It is not part of the block hash and does not change the block's id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitSig {
    pub voter: PublicKey,
    pub round: u32,
    pub sig: [u8; 64],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub header: Header,
    pub sig: [u8; 64],
    pub txs: Vec<SignedTx>,
    pub commit: Vec<CommitSig>,
}

impl Block {
    pub fn hash(&self) -> Hash {
        self.header.hash()
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.fixed(&self.header.encode()).fixed(&self.sig).varint(self.txs.len() as u64);
        for t in &self.txs {
            w.bytes(&t.encode());
        }
        if self.header.version != BLOCK_VERSION_SOLO {
            w.varint(self.commit.len() as u64);
            for c in &self.commit {
                w.fixed(&c.voter.0).u32(c.round).fixed(&c.sig);
            }
        }
        w.finish()
    }
    pub fn decode(data: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(data);
        let header = Header::read(&mut r)?;
        let sig = r.fixed()?;
        let n = r.varint()? as usize;
        if n != header.tx_count as usize {
            return Err(DecodeError("the number of transactions does not match the header"));
        }
        let mut txs = Vec::with_capacity(n.min(1024));
        for _ in 0..n {
            txs.push(SignedTx::decode(r.bytes(MAX_TX_BYTES)?)?);
        }
        let m = if header.version == BLOCK_VERSION_SOLO { 0 } else { r.varint()? as usize };
        if m > 1000 {
            return Err(DecodeError("too many commit signatures"));
        }
        let mut commit = Vec::with_capacity(m.min(1024));
        for _ in 0..m {
            commit.push(CommitSig { voter: PublicKey(r.fixed()?), round: r.u32()?, sig: r.fixed()? });
        }
        r.end()?;
        Ok(Block { header, sig, txs, commit })
    }
    pub fn verify_signature(&self) -> bool {
        self.header.proposer.verify(&hash("block-sign", &self.header.encode()), &self.sig)
    }
    pub fn sign_header(header: &Header, key: &Keypair) -> [u8; 64] {
        key.sign(&hash("block-sign", &header.encode()))
    }
}

/// Merkle root (BLAKE3, separate domains for leaves and nodes; an odd node moves up unchanged).
pub fn merkle_root(leaves: &[Hash]) -> Hash {
    if leaves.is_empty() {
        return hash("merkle-empty", &[]);
    }
    let mut level: Vec<Hash> = leaves.iter().map(|l| hash("merkle-leaf", l)).collect();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|p| {
                if p.len() == 2 {
                    let mut b = [0u8; 64];
                    b[..32].copy_from_slice(&p[0]);
                    b[32..].copy_from_slice(&p[1]);
                    hash("merkle-node", &b)
                } else {
                    p[0]
                }
            })
            .collect();
    }
    level[0]
}

/// Amount in ABM as text: "1.5", without losing precision.
pub fn fmt_abm(units: u128) -> String {
    let whole = units / UNIT;
    let frac = units % UNIT;
    if frac == 0 {
        return whole.to_string();
    }
    let f = format!("{:018}", frac);
    format!("{whole}.{}", f.trim_end_matches('0'))
}

/// "1.5" to base units. At most 18 digits after the point.
pub fn parse_abm(s: &str) -> Option<u128> {
    let s = s.trim();
    let (w, f) = s.split_once('.').unwrap_or((s, ""));
    if w.is_empty() && f.is_empty() {
        return None;
    }
    if f.len() > DECIMALS as usize || !w.bytes().all(|c| c.is_ascii_digit()) || !f.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let whole: u128 = if w.is_empty() { 0 } else { w.parse().ok()? };
    let frac: u128 = if f.is_empty() { 0 } else { format!("{f:0<18}").parse().ok()? };
    whole.checked_mul(UNIT)?.checked_add(frac)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tx(k: &Keypair) -> SignedTx {
        Transaction {
            chain_id: 7177,
            nonce: 0,
            from: k.public(),
            to: Keypair::generate().address(),
            amount: 5 * UNIT,
            fee: 1000,
            memo: b"hi".to_vec(),
            timestamp_ms: 1,
            nft: None,
            gov: None,
            lock: None,
            mine: None,
        }
        .sign(k)
    }
    #[test]
    fn tx_roundtrip_and_signature() {
        let k = Keypair::generate();
        let t = tx(&k);
        assert!(t.verify_signature());
        let d = SignedTx::decode(&t.encode()).unwrap();
        assert_eq!(d, t);
        assert_eq!(d.id(), t.id());
        let mut forged = t.clone();
        forged.tx.amount += 1;
        assert!(!forged.verify_signature());
    }
    #[test]
    fn block_roundtrip() {
        let k = Keypair::generate();
        let txs = vec![tx(&k), tx(&k)];
        let header = Header {
            version: BLOCK_VERSION,
            chain_id: 7177,
            height: 1,
            prev: [0; 32],
            timestamp_ms: 5,
            tx_root: merkle_root(&txs.iter().map(|t| t.id()).collect::<Vec<_>>()),
            state_root: [1; 32],
            tx_count: 2,
            proposer: k.public(),
        };
        let sig = Block::sign_header(&header, &k);
        let b = Block { header, sig, txs, commit: vec![] };
        assert!(b.verify_signature());
        assert_eq!(Block::decode(&b.encode()).unwrap(), b);
    }
    #[test]
    fn amounts() {
        assert_eq!(parse_abm("1.5"), Some(UNIT + UNIT / 2));
        assert_eq!(fmt_abm(UNIT + UNIT / 2), "1.5");
        assert_eq!(fmt_abm(3 * UNIT), "3");
        assert_eq!(parse_abm("0.000000000000000001"), Some(1));
        assert!(parse_abm("1.0000000000000000001").is_none());
        assert!(parse_abm("-1").is_none());
    }
    #[test]
    fn merkle_differs_by_order() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        assert_ne!(merkle_root(&[a, b]), merkle_root(&[b, a]));
        assert_ne!(merkle_root(&[a]), a);
    }
}
