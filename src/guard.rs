//! Double-sign protection.
//!
//! A validator that signs two different votes for the same height and round can break finality. The engine alone
//! only remembers its votes in memory, so a crash or a restart would make it forget them. This module keeps the last
//! signed position and the current lock on disk: the record is written and synced *before* a signature is released,
//! and anything at or below the recorded position is never signed again.
//!
//! The locked block itself is saved too, with the votes that justify the lock. If every validator restarted and only the
//! hash survived, nobody could propose that block again and the network would stop.

use crate::codec::{from_hex, to_hex};
use crate::crypto::Hash;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const PROPOSAL: u8 = 1;
pub const PREVOTE: u8 = 2;
pub const PRECOMMIT: u8 = 3;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Record {
    height: u64,
    round: u32,
    stage: u8,
    /// Round and hash of the block this validator is locked on at `height`.
    locked: Option<(u32, String)>,
}

pub struct SignGuard {
    path: Option<PathBuf>,
    last: Record,
    /// Height, round and encoded content of the current lock.
    lock: Option<(u64, u32, Vec<u8>)>,
}

impl SignGuard {
    /// Keeps the record in memory only. For tests and simulations.
    pub fn memory() -> Self {
        SignGuard { path: None, last: Record::default(), lock: None }
    }

    /// Opens the record next to the chain data. A damaged file is an error: starting from scratch would be unsafe.
    pub fn open(path: &Path) -> Result<Self, String> {
        let last = match fs::read(path) {
            Ok(b) => {
                let r: Record = serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", path.display()))?;
                if r.locked.as_ref().is_some_and(|(_, h)| parse(h).is_none()) {
                    return Err(format!("{}: damaged lock record", path.display()));
                }
                r
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Record::default(),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        // a missing or unfinished lock file only slows the validator down, the record above is what keeps it safe
        let lock = fs::read(lock_path(path))
            .ok()
            .filter(|b| b.len() > 12)
            .map(|b| (u64::from_be_bytes(b[..8].try_into().unwrap()), u32::from_be_bytes(b[8..12].try_into().unwrap()), b[12..].to_vec()));
        Ok(SignGuard { path: Some(path.to_path_buf()), last, lock })
    }

    /// Where to continue at `height`: the round to start from and the lock to restore.
    pub fn resume(&self, height: u64) -> (u32, Option<(u32, Hash)>) {
        if self.last.height != height {
            return (0, None);
        }
        let round = if self.last.stage >= PRECOMMIT { self.last.round.saturating_add(1) } else { self.last.round };
        (round, self.last.locked.as_ref().and_then(|(r, h)| Some((*r, parse(h)?))))
    }

    /// Saves the block and the votes behind a new lock. Must succeed before the precommit is signed.
    pub fn save_lock(&mut self, height: u64, round: u32, content: Vec<u8>) -> bool {
        if let Some(p) = &self.path {
            let mut b = Vec::with_capacity(12 + content.len());
            b.extend_from_slice(&height.to_be_bytes());
            b.extend_from_slice(&round.to_be_bytes());
            b.extend_from_slice(&content);
            if let Err(e) = write_synced(&lock_path(p), &b) {
                eprintln!("abium: cannot save the locked block: {e}; not signing");
                return false;
            }
        }
        self.lock = Some((height, round, content));
        true
    }

    /// Content saved with the lock of `height` and `round`.
    pub fn saved_lock(&self, height: u64, round: u32) -> Option<&[u8]> {
        self.lock.as_ref().filter(|l| (l.0, l.1) == (height, round)).map(|l| l.2.as_slice())
    }

    /// Records the intention to sign. `false` means the signature must not be made.
    pub fn allow(&mut self, height: u64, round: u32, stage: u8, locked: Option<(u32, Hash)>) -> bool {
        if (height, round, stage) <= (self.last.height, self.last.round, self.last.stage) {
            return false;
        }
        let next = Record { height, round, stage, locked: locked.map(|(r, h)| (r, to_hex(&h))) };
        if let Some(p) = &self.path {
            if let Err(e) = write_synced(p, &serde_json::to_vec(&next).expect("record serializes")) {
                eprintln!("abium: cannot save {}: {e}; not signing", p.display());
                return false;
            }
        }
        self.last = next;
        true
    }
}

fn lock_path(record: &Path) -> PathBuf {
    record.with_file_name("sign-lock.bin")
}

fn parse(h: &str) -> Option<Hash> {
    from_hex(h)?.try_into().ok()
}

fn write_synced(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = File::create(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => File::open(d)?.sync_all(),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_signs_the_same_position_twice_even_after_a_restart() {
        let dir = std::env::temp_dir().join(format!("abium-guard-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("sign-state.json");
        let _ = fs::remove_file(&p);
        let mut g = SignGuard::open(&p).unwrap();
        assert!(g.allow(5, 0, PREVOTE, None));
        assert!(!g.allow(5, 0, PREVOTE, None) && !g.allow(5, 0, PROPOSAL, None) && !g.allow(4, 9, PRECOMMIT, None));
        assert!(g.save_lock(5, 2, b"block".to_vec()));
        assert!(g.allow(5, 2, PRECOMMIT, Some((2, [7; 32]))));

        let mut g = SignGuard::open(&p).unwrap();
        assert_eq!(g.resume(5), (3, Some((2, [7; 32]))));
        assert_eq!((g.saved_lock(5, 2), g.saved_lock(5, 1)), (Some(&b"block"[..]), None));
        assert_eq!(g.resume(6), (0, None));
        assert!(!g.allow(5, 2, PRECOMMIT, None) && !g.allow(5, 1, PREVOTE, None));
        assert!(g.allow(5, 3, PREVOTE, Some((2, [7; 32]))));

        fs::write(&p, b"{\"height\":5").unwrap();
        assert!(SignGuard::open(&p).is_err(), "a damaged record must stop the validator");
        fs::remove_dir_all(dir).ok();
    }
}
