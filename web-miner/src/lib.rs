//! The work of `abium mine` for web pages. The same Argon2id with the same parameters as in ../src/mining.rs, so a proof
//! that is found here is a proof for the node. It knows no keys and has no access to the network: the page passes in
//! numbers and gets numbers back.

use argon2::{Algorithm, Argon2, Block, Params, Version};

pub const MEMORY_KIB: u32 = 16 * 1024;
/// Most attempts of one call. The page gets the first four bytes of each output, to draw them.
pub const BATCH: usize = 64;
/// Public key of the signer (32), address that is paid (20), counter (8, big endian), seed (32), limit (16, big endian).
pub const INPUT: usize = 108;

pub struct Miner {
    argon: Argon2<'static>,
    memory: Vec<Block>,
    pub input: [u8; INPUT],
    pub seen: [u32; BATCH],
}

impl Default for Miner {
    fn default() -> Self {
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(MEMORY_KIB, 1, 1, Some(32)).expect("valid parameters"));
        let memory = vec![Block::default(); argon.params().block_count()];
        Self { argon, memory, input: [0; INPUT], seen: [0; BATCH] }
    }
}

impl Miner {
    pub fn output(&mut self, counter: u64) -> [u8; 32] {
        self.input[52..60].copy_from_slice(&counter.to_be_bytes());
        let mut out = [0; 32];
        self.argon.hash_password_into_with_memory(&self.input[..60], &self.input[60..92], &mut out, &mut self.memory).expect("valid lengths");
        out
    }
    /// Tries counters from `start` on. Returns the position of the first good one, or -1.
    pub fn search(&mut self, start: u64, attempts: usize) -> i32 {
        let limit: [u8; 16] = self.input[92..].try_into().expect("16 bytes");
        for i in 0..attempts.min(BATCH) {
            let out = self.output(start.wrapping_add(i as u64));
            self.seen[i] = u32::from_be_bytes([out[0], out[1], out[2], out[3]]);
            // big endian numbers of the same length compare like their bytes
            if out[..16] <= limit[..] {
                return i as i32;
            }
        }
        -1
    }
}

#[cfg(target_arch = "wasm32")]
mod exports {
    use super::Miner;

    /// One for each instance of the module. The page starts one instance per worker.
    #[no_mangle]
    pub extern "C" fn create() -> *mut Miner {
        Box::into_raw(Box::default())
    }
    #[no_mangle]
    pub extern "C" fn input(m: &mut Miner) -> *mut u8 {
        m.input.as_mut_ptr()
    }
    #[no_mangle]
    pub extern "C" fn seen(m: &Miner) -> *const u32 {
        m.seen.as_ptr()
    }
    #[no_mangle]
    pub extern "C" fn search(m: &mut Miner, start: u64, attempts: u32) -> i32 {
        m.search(start, attempts as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
    }

    /// The reward in block 15370 of the testnet, paid to abm19rc6uw45gy70h43n8c5v9u97g2tdkdwwxhyj4a.
    #[test]
    fn finds_a_proof_that_the_testnet_has_accepted() {
        let mut m = Miner::default();
        m.input[..32].copy_from_slice(&hex::<32>("ac5c0656afe6d4f0015ec03da0cd700475df005b5620b54411d2912b811b26ab"));
        m.input[32..52].copy_from_slice(&hex::<20>("45d45d7064778c078c543a89b469067072b8af9c"));
        m.input[60..92].copy_from_slice(&hex::<32>("0331bbe282c900a1b5f91fcfef0863414cf44359c9eea477a338ef3a0269f8fc"));
        // harder than needed: the difficulty was below 210 at that time
        m.input[92..].copy_from_slice(&(u128::MAX / 210).to_be_bytes());
        assert_eq!(m.search(281474976711219 - 2, 8), 2);
    }

    #[test]
    fn the_limit_is_exact() {
        let mut m = Miner::default();
        let out = m.output(7);
        m.input[92..].copy_from_slice(&out[..16]);
        assert_eq!((m.search(7, 1), m.seen[0].to_be_bytes()), (0, hex_head(&out)));
        let less = (u128::from_be_bytes(out[..16].try_into().unwrap()) - 1).to_be_bytes();
        m.input[92..].copy_from_slice(&less);
        assert_eq!(m.search(7, 1), -1);
    }
    fn hex_head(out: &[u8; 32]) -> [u8; 4] {
        out[..4].try_into().unwrap()
    }
}
