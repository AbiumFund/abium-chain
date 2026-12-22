//! Key file: the Ed25519 secret encrypted with a password (Argon2id, ChaCha20-Poly1305). It is never on disk in the clear.

use crate::codec::{from_hex, to_hex};
use crate::crypto::Keypair;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::path::Path;
use zeroize::Zeroize;

#[derive(Serialize, Deserialize)]
pub struct KeyFile {
    pub version: u32,
    pub address: String,
    pub public_key: String,
    pub kdf: String,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

fn derive(pass: &[u8], salt: &[u8], m: u32, t: u32, p: u32) -> Result<[u8; 32], String> {
    let params = Params::new(m, t, p, Some(32)).map_err(|e| e.to_string())?;
    let mut out = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into(pass, salt, &mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

pub fn encrypt(key: &Keypair, pass: &[u8]) -> Result<KeyFile, String> {
    if pass.len() < 12 {
        return Err("the key password needs at least 12 characters".into());
    }
    let (m, t, p) = (64 * 1024, 3, 1); // 64 MB of memory make guessing expensive
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let mut k = derive(pass, &salt, m, t, p)?;
    let mut secret = key.secret();
    let ct = ChaCha20Poly1305::new((&k).into()).encrypt(Nonce::from_slice(&nonce), secret.as_slice()).map_err(|_| "encryption failed".to_string())?;
    k.zeroize();
    secret.zeroize();
    Ok(KeyFile {
        version: 1,
        address: key.address().to_string(),
        public_key: to_hex(&key.public().0),
        kdf: "argon2id".into(),
        m_cost: m,
        t_cost: t,
        p_cost: p,
        salt: to_hex(&salt),
        nonce: to_hex(&nonce),
        ciphertext: to_hex(&ct),
    })
}

pub fn decrypt(f: &KeyFile, pass: &[u8]) -> Result<Keypair, String> {
    if f.version != 1 || f.kdf != "argon2id" {
        return Err("unknown key file format".into());
    }
    let bad = || "damaged key file".to_string();
    let salt = from_hex(&f.salt).ok_or_else(bad)?;
    let nonce = from_hex(&f.nonce).filter(|n| n.len() == 12).ok_or_else(bad)?;
    let ct = from_hex(&f.ciphertext).ok_or_else(bad)?;
    let mut k = derive(pass, &salt, f.m_cost, f.t_cost, f.p_cost)?;
    let plain = ChaCha20Poly1305::new((&k).into()).decrypt(Nonce::from_slice(&nonce), ct.as_slice());
    k.zeroize();
    let mut plain = plain.map_err(|_| "wrong key password".to_string())?;
    let secret: [u8; 32] = plain.as_slice().try_into().map_err(|_| bad())?;
    plain.zeroize();
    let kp = Keypair::from_secret(&secret);
    if kp.address().to_string() != f.address {
        return Err("the address in the file does not match the key".into());
    }
    Ok(kp)
}

pub fn save(path: &Path, f: &KeyFile) -> Result<(), String> {
    if path.exists() {
        return Err(format!("{} already exists, the key will not be overwritten", path.display()));
    }
    let json = serde_json::to_string_pretty(f).unwrap();
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(|e| e.to_string())?;
        file.write_all(json.as_bytes()).map_err(|e| e.to_string())?;
    }
    #[cfg(not(unix))]
    std::fs::write(path, json).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn load(path: &Path) -> Result<KeyFile, String> {
    let s = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&s).map_err(|e| format!("{}: {e}", path.display()))
}

/// Password: from a file (--pass-file), from the systemd credential abium-chain-keypass, or from ABIUM_CHAIN_PASS_FILE.
pub fn read_pass(pass_file: Option<&str>) -> Result<Vec<u8>, String> {
    let path = pass_file
        .map(String::from)
        .or_else(|| std::env::var("CREDENTIALS_DIRECTORY").ok().map(|d| format!("{d}/abium-chain-keypass")).filter(|p| Path::new(p).exists()))
        .or_else(|| std::env::var("ABIUM_CHAIN_PASS_FILE").ok())
        .ok_or("the key password is needed: --pass-file <file>")?;
    let mut s = std::fs::read(&path).map_err(|e| format!("{path}: {e}"))?;
    while s.last().is_some_and(|c| *c == b'\n' || *c == b'\r') {
        s.pop();
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip_and_wrong_pass() {
        let k = Keypair::generate();
        let f = encrypt(&k, b"correct horse battery").unwrap();
        assert_eq!(decrypt(&f, b"correct horse battery").unwrap().address(), k.address());
        assert!(decrypt(&f, b"wrong password!!").is_err());
        assert!(encrypt(&k, b"short").is_err());
    }
}
