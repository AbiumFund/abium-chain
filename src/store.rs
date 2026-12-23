use crate::crypto::hash;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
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
    pub fn open(path: &Path) -> io::Result<(Self, Vec<Vec<u8>>)> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(path)?;
        let total = file.metadata()?.len();
        file.seek(SeekFrom::Start(0))?;
        let mut all = Vec::new();
        file.read_to_end(&mut all)?;
        let (mut pos, mut offsets, mut records) = (0usize, Vec::new(), Vec::new());
        while pos < all.len() {
            if all.len() - pos < 12 {
                break;
            }
            let n = u32::from_be_bytes(all[pos..pos + 4].try_into().unwrap());
            if n > MAX_RECORD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("повреждённая запись на смещении {pos}"),
                ));
            }
            let end = pos + 12 + n as usize;
            if end > all.len() {
                break;
            }
            let body = &all[pos + 12..end];
            if check(body) != all[pos + 4..pos + 12] {
                if end == all.len() {
                    break;
                }
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("контрольная сумма не сходится на смещении {pos}"),
                ));
            }
            offsets.push((pos as u64 + 12, n));
            records.push(body.to_vec());
            pos = end;
        }
        if (pos as u64) < total {
            eprintln!(
                "abium: отрезаю недописанный хвост файла блоков ({} байт)",
                total - pos as u64
            );
            file.set_len(pos as u64)?;
            file.sync_all()?;
        }
        Ok((
            Self {
                file,
                path: path.to_path_buf(),
                offsets,
                len: pos as u64,
            },
            records,
        ))
    }

    pub fn count(&self) -> usize {
        self.offsets.len()
    }

    pub fn append(&mut self, data: &[u8]) -> io::Result<()> {
        let mut rec = Vec::with_capacity(12 + data.len());
        rec.extend_from_slice(&(data.len() as u32).to_be_bytes());
        rec.extend_from_slice(&check(data));
        rec.extend_from_slice(data);
        self.file.write_all(&rec)?;
        self.file.sync_data()?;
        self.offsets.push((self.len + 12, data.len() as u32));
        self.len += rec.len() as u64;
        Ok(())
    }

    pub fn read(&self, index: usize) -> io::Result<Option<Vec<u8>>> {
        let Some(&(off, n)) = self.offsets.get(index) else {
            return Ok(None);
        };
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
            let (mut s, r) = BlockFile::open(&p).unwrap();
            assert!(r.is_empty());
            s.append(b"one").unwrap();
            s.append(b"two").unwrap();
            assert_eq!(s.read(1).unwrap().unwrap(), b"two");
        }
        {
            let mut f = OpenOptions::new().append(true).open(&p).unwrap();
            f.write_all(&[0, 0, 0, 9, 1, 2]).unwrap();
        }
        let (s, r) = BlockFile::open(&p).unwrap();
        assert_eq!(r, vec![b"one".to_vec(), b"two".to_vec()]);
        assert_eq!(s.count(), 2);
        std::fs::remove_dir_all(dir).ok();
    }
}
