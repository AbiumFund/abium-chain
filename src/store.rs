//! Block storage: one append-only file. Record = [length u32][8 bytes of BLAKE3][block].
//! After a power failure an unfinished tail is cut off; damage in the middle is an error and the data stays untouched.

use crate::crypto::hash;
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub struct BlockFile {
    file: File,
    path: PathBuf,
    offsets: Vec<(u64, u32)>,
    len: u64,
}

const MAX_RECORD: u32 = 64 << 20;

fn check(data: &[u8]) -> [u8; 8] {
    hash("store-record", data)[..8].try_into().unwrap()
}

impl BlockFile {
    /// Opens or creates the file and checks every record.
    pub fn open(path: &Path) -> io::Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut file = OpenOptions::new().read(true).append(true).create(true).open(path)?;
        // two nodes on the same data would corrupt it, and two validators would sign against each other
        file.try_lock().map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, format!("{} is used by another node", path.display())))?;
        let total = file.metadata()?.len();
        file.seek(SeekFrom::Start(0))?;
        let mut r = BufReader::with_capacity(1 << 20, &file);
        let (mut pos, mut offsets) = (0u64, Vec::new());
        while total - pos >= 12 {
            // a shorter rest is an unfinished header
            let mut head = [0u8; 12];
            r.read_exact(&mut head)?;
            let n = u32::from_be_bytes(head[..4].try_into().unwrap());
            if n > MAX_RECORD {
                return Err(io::Error::new(io::ErrorKind::InvalidData, format!("damaged record at offset {pos}")));
            }
            let end = pos + 12 + n as u64;
            if end > total {
                break;
            } // unfinished body
            let mut body = vec![0u8; n as usize];
            r.read_exact(&mut body)?;
            if check(&body) != head[4..] {
                if end == total {
                    break;
                } // the last record was damaged by a crash: cut it off
                return Err(io::Error::new(io::ErrorKind::InvalidData, format!("checksum mismatch at offset {pos}")));
            }
            offsets.push((pos + 12, n));
            pos = end;
        }
        if pos < total {
            eprintln!("abium: cutting off an unfinished tail of the block file ({} bytes)", total - pos);
            file.set_len(pos)?;
            file.sync_all()?;
        }
        Ok(Self { file, path: path.to_path_buf(), offsets, len: pos })
    }

    pub fn count(&self) -> usize {
        self.offsets.len()
    }

    /// Adds a block that is on disk before this returns.
    pub fn append(&mut self, body: &[u8]) -> io::Result<()> {
        let before = self.len;
        self.write(body)?;
        if let Err(e) = self.sync() {
            self.offsets.pop();
            self.len = before;
            let _ = self.file.set_len(before);
            return Err(e);
        }
        Ok(())
    }
    /// Adds a block without waiting for the disk. For blocks that can be downloaded again; call `sync` after a batch.
    pub fn write(&mut self, body: &[u8]) -> io::Result<()> {
        if body.len() > MAX_RECORD as usize {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "the block is too large"));
        }
        let mut rec = Vec::with_capacity(12 + body.len());
        rec.extend_from_slice(&(body.len() as u32).to_be_bytes());
        rec.extend_from_slice(&check(body));
        rec.extend_from_slice(body);
        self.file.seek(SeekFrom::Start(self.len))?;
        // a failed write leaves no trace
        if let Err(e) = self.file.write_all(&rec) {
            let _ = self.file.set_len(self.len);
            return Err(e);
        }
        self.offsets.push((self.len + 12, body.len() as u32));
        self.len += rec.len() as u64;
        Ok(())
    }
    pub fn sync(&self) -> io::Result<()> {
        self.file.sync_data()
    }

    pub fn read(&self, index: usize) -> io::Result<Option<Vec<u8>>> {
        let Some(&(off, n)) = self.offsets.get(index) else { return Ok(None) };
        let mut f = File::open(&self.path)?;
        f.seek(SeekFrom::Start(off))?;
        let mut buf = vec![0u8; n as usize];
        f.read_exact(&mut buf)?;
        Ok(Some(buf))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn append_reopen_and_torn_tail() {
        let dir = std::env::temp_dir().join(format!("abium-store-{}", std::process::id()));
        let p = dir.join("blocks.dat");
        let _ = std::fs::remove_file(&p);
        {
            let mut s = BlockFile::open(&p).unwrap();
            assert_eq!(s.count(), 0);
            assert!(BlockFile::open(&p).is_err(), "the same file was opened twice");
            s.append(b"one").unwrap();
            s.append(b"two").unwrap();
            assert_eq!(s.read(1).unwrap().unwrap(), b"two");
        }
        // simulated crash: half a record was written
        {
            let mut f = OpenOptions::new().append(true).open(&p).unwrap();
            f.write_all(&[0, 0, 0, 9, 1, 2]).unwrap();
        }
        let s = BlockFile::open(&p).unwrap();
        assert_eq!(s.count(), 2);
        assert_eq!((s.read(0).unwrap().unwrap(), s.read(1).unwrap().unwrap()), (b"one".to_vec(), b"two".to_vec()));
        std::fs::remove_dir_all(dir).ok();
    }
}
