//! Криптография Abium: подписи Ed25519, хеш BLAKE3 с разделением доменов, адреса формата abm1…
//! Сами алгоритмы — из проверенных библиотек (ed25519-dalek, blake3): писать криптографию с нуля небезопасно.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;
use std::fmt;
use zeroize::Zeroize;

pub type Hash = [u8; 32];

/// BLAKE3 с доменом: хеши разных сущностей (транзакция, блок, лист дерева) никогда не совпадут.
pub fn hash(domain: &str, data: &[u8]) -> Hash {
    let mut h = blake3::Hasher::new_derive_key(&format!("abium/v1/{domain}"));
    h.update(data);
    *h.finalize().as_bytes()
}

// ---------- Адрес ----------

/// Адрес — 20 байт хеша открытого ключа. Текстом: `abm1` + base32 (свой алфавит без 1/b/i/o) + 6 символов контрольной суммы.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Address(pub [u8; 20]);

const PREFIX: &str = "abm1";
const CHECK_LEN: usize = 6;

/// 32 символа без похожих: нет 1, b, i, o
const B32: &[u8; 32] = b"023456789acdefghjklmnpqrstuvwxyz";

fn b32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | b as u32; bits += 8;
        while bits >= 5 { bits -= 5; out.push(B32[((acc >> bits) & 31) as usize] as char); }
    }
    if bits > 0 { out.push(B32[((acc << (5 - bits)) & 31) as usize] as char); }
    out
}
fn b32_decode(s: &str, len: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(len);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = B32.iter().position(|&x| x == c)? as u32;
        acc = (acc << 5) | v; bits += 5;
        if bits >= 8 { bits -= 8; out.push(((acc >> bits) & 0xff) as u8); }
    }
    // хвостовые биты должны быть нулями (каноничность)
    if bits > 0 && (acc & ((1 << bits) - 1)) != 0 { return None; }
    (out.len() == len).then_some(out)
}
fn checksum(payload: &[u8]) -> String { b32_encode(&hash("address-check", payload)[..4])[..CHECK_LEN].to_string() }

impl Address {
    pub fn from_public(pk: &PublicKey) -> Self {
        let h = hash("address", &pk.0);
        let mut a = [0u8; 20];
        a.copy_from_slice(&h[..20]);
        Address(a)
    }
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        let body = s.trim().strip_prefix(PREFIX).ok_or("адрес должен начинаться с abm1")?;
        if body.len() != 32 + CHECK_LEN { return Err("неверная длина адреса"); }
        let (data, check) = body.split_at(32);
        let bytes = b32_decode(data, 20).ok_or("недопустимые символы в адресе")?;
        if checksum(&bytes) != check { return Err("контрольная сумма адреса не сходится — опечатка?"); }
        let mut a = [0u8; 20];
        a.copy_from_slice(&bytes);
        Ok(Address(a))
    }
}
impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{PREFIX}{}{}", b32_encode(&self.0), checksum(&self.0)) }
}
impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(self, f) }
}

// ---------- Ключи ----------

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKey(pub [u8; 32]);
impl PublicKey {
    pub fn address(&self) -> Address { Address::from_public(self) }
    pub fn verify(&self, msg: &[u8], sig: &[u8; 64]) -> bool {
        let Ok(vk) = VerifyingKey::from_bytes(&self.0) else { return false };
        // verify_strict: отвергает слабые ключи и неканоничные подписи (нет подделки через malleability)
        vk.verify_strict(msg, &Signature::from_bytes(sig)).is_ok()
    }
}
impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", crate::codec::to_hex(&self.0)) }
}

pub struct Keypair { sk: SigningKey }
impl Keypair {
    pub fn generate() -> Self { Self { sk: SigningKey::generate(&mut OsRng) } }
    pub fn from_secret(secret: &[u8; 32]) -> Self { Self { sk: SigningKey::from_bytes(secret) } }
    pub fn secret(&self) -> [u8; 32] { self.sk.to_bytes() }
    pub fn public(&self) -> PublicKey { PublicKey(self.sk.verifying_key().to_bytes()) }
    pub fn address(&self) -> Address { self.public().address() }
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] { self.sk.sign(msg).to_bytes() }
}
impl Drop for Keypair {
    fn drop(&mut self) { let mut b = self.sk.to_bytes(); b.zeroize(); }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn address_roundtrip_and_checksum() {
        let k = Keypair::generate();
        let a = k.address();
        let s = a.to_string();
        assert!(s.starts_with("abm1"));
        assert_eq!(s.len(), 4 + 32 + 6);
        assert_eq!(Address::parse(&s).unwrap(), a);
        // одна опечатка — адрес не принимается
        let mut bad: Vec<char> = s.chars().collect();
        bad[10] = if bad[10] == '2' { '3' } else { '2' };
        assert!(Address::parse(&bad.into_iter().collect::<String>()).is_err());
        assert!(Address::parse("0x1234").is_err());
    }
    #[test]
    fn sign_verify() {
        let k = Keypair::generate();
        let sig = k.sign(b"abium");
        assert!(k.public().verify(b"abium", &sig));
        assert!(!k.public().verify(b"abiun", &sig));
        assert!(!Keypair::generate().public().verify(b"abium", &sig));
    }
    #[test]
    fn domains_differ() { assert_ne!(hash("tx", b"x"), hash("block", b"x")); }
}

// ---------- Постквантовая часть: ML-DSA-65 (FIPS 204) ----------
// Гибрид: транзакция подписана и Ed25519, и ML-DSA-65. Подделка требует взлома ОБОИХ алгоритмов.
// Ключ ML-DSA выводится из того же секрета кошелька через BLAKE3 с отдельным доменом, поэтому фраза восстановления
// открывает оба ключа. Полная проверка на этапе 2: ML-DSA проверяется детерминированно (ctx = домен).
pub mod pq {
    use ml_dsa::{MlDsa65, SigningKey as MlSk, VerifyingKey as MlVk};
    pub const PQ_CTX: &[u8] = b"abium/v1/tx-sign-pq";

    pub fn seed_from_secret(secret: &[u8; 32]) -> [u8; 32] {
        super::hash("pq-seed", secret)
    }
    pub fn keypair_from_secret(secret: &[u8; 32]) -> MlSk<MlDsa65> {
        MlSk::<MlDsa65>::from_seed(&seed_from_secret(secret).into())
    }
    pub fn sign(sk: &MlSk<MlDsa65>, msg: &[u8]) -> Vec<u8> {
        sk.expanded_key().sign_deterministic(msg, PQ_CTX).expect("контекст короче 255 байт").encode().to_vec()
    }
    pub fn verify(vk: &MlVk<MlDsa65>, msg: &[u8], sig_bytes: &[u8]) -> bool {
        let Ok(enc) = sig_bytes.try_into() else { return false };
        let Some(sig) = ml_dsa::Signature::<MlDsa65>::decode(&enc) else { return false };
        vk.verify_with_context(msg, PQ_CTX, &sig)
    }
}

#[cfg(test)]
mod pq_tests {
    use super::pq;
    #[test]
    fn hybrid_pq_roundtrip() {
        let secret = [7u8; 32];
        let sk = pq::keypair_from_secret(&secret);
        use ml_dsa::signature::Keypair as _;
        let vk = sk.verifying_key();
        let sig = pq::sign(&sk, b"abium-tx");
        assert_eq!(sig.len(), 3309, "ML-DSA-65: подпись 3309 байт");
        assert!(pq::verify(&vk, b"abium-tx", &sig));
        assert!(!pq::verify(&vk, b"abium-txx", &sig));
        let mut bad = sig.clone();
        bad[100] ^= 1;
        assert!(!pq::verify(&vk, b"abium-tx", &bad));
        assert_eq!(pq::sign(&pq::keypair_from_secret(&secret), b"x"), pq::sign(&sk, b"x"), "детерминированно из фразы");
    }
}
