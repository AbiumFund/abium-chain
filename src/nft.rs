use crate::codec::{DecodeError, Reader, Writer};
use crate::crypto::{hash, Address, Hash};
use crate::state::TxError;
use crate::types::{merkle_root, Transaction};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub const NAME_MAX: usize = 64;
pub const SUPPLY_MAX: u32 = 1_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NftOp {
    Mint {
        content: Hash,
        name: String,
        price: u128,
    },
    List {
        id: Hash,
        price: u128,
    },
    Buy {
        id: Hash,
    },
    Give {
        id: Hash,
    },
    Edition {
        content: Hash,
        name: String,
        price: u128,
        supply: u32,
    },
    ListCopy {
        id: Hash,
        serial: u32,
        price: u128,
    },
    BuyCopy {
        id: Hash,
        serial: u32,
    },
    GiveCopy {
        id: Hash,
        serial: u32,
    },
    Seal,
}

impl NftOp {
    pub fn write(&self, w: &mut Writer) {
        match self {
            NftOp::Mint {
                content,
                name,
                price,
            } => {
                w.u8(1).fixed(content).bytes(name.as_bytes()).u128(*price);
            }
            NftOp::List { id, price } => {
                w.u8(2).fixed(id).u128(*price);
            }
            NftOp::Buy { id } => {
                w.u8(3).fixed(id);
            }
            NftOp::Give { id } => {
                w.u8(4).fixed(id);
            }
            NftOp::Edition {
                content,
                name,
                price,
                supply,
            } => {
                w.u8(5)
                    .fixed(content)
                    .bytes(name.as_bytes())
                    .u128(*price)
                    .u32(*supply);
            }
            NftOp::ListCopy { id, serial, price } => {
                w.u8(6).fixed(id).u32(*serial).u128(*price);
            }
            NftOp::BuyCopy { id, serial } => {
                w.u8(7).fixed(id).u32(*serial);
            }
            NftOp::GiveCopy { id, serial } => {
                w.u8(8).fixed(id).u32(*serial);
            }
            NftOp::Seal => {
                w.u8(9);
            }
        }
    }
    pub fn read(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(match r.u8()? {
            k @ (1 | 5) => {
                let content = r.fixed()?;
                let name = String::from_utf8(r.bytes(NAME_MAX)?.to_vec())
                    .map_err(|_| DecodeError("the item name is not UTF-8"))?;
                let price = r.u128()?;
                if k == 1 {
                    NftOp::Mint {
                        content,
                        name,
                        price,
                    }
                } else {
                    NftOp::Edition {
                        content,
                        name,
                        price,
                        supply: r.u32()?,
                    }
                }
            }
            2 => NftOp::List {
                id: r.fixed()?,
                price: r.u128()?,
            },
            3 => NftOp::Buy { id: r.fixed()? },
            4 => NftOp::Give { id: r.fixed()? },
            6 => NftOp::ListCopy {
                id: r.fixed()?,
                serial: r.u32()?,
                price: r.u128()?,
            },
            7 => NftOp::BuyCopy {
                id: r.fixed()?,
                serial: r.u32()?,
            },
            8 => NftOp::GiveCopy {
                id: r.fixed()?,
                serial: r.u32()?,
            },
            9 => NftOp::Seal,
            _ => return Err(DecodeError("unknown NFT action")),
        })
    }
    pub fn kind(&self) -> &'static str {
        match self {
            NftOp::Mint { .. } => "mint",
            NftOp::Edition { .. } => "edition",
            NftOp::List { .. } | NftOp::ListCopy { .. } => "list",
            NftOp::Buy { .. } | NftOp::BuyCopy { .. } => "buy",
            NftOp::Give { .. } | NftOp::GiveCopy { .. } => "give",
            NftOp::Seal => "seal",
        }
    }
    pub fn id(&self, sender: &Address) -> Hash {
        match self {
            NftOp::Mint { content, .. } | NftOp::Edition { content, .. } => {
                item_id(sender, content)
            }
            NftOp::List { id, .. } | NftOp::Buy { id } | NftOp::Give { id } => *id,
            NftOp::ListCopy { id, .. } | NftOp::BuyCopy { id, .. } | NftOp::GiveCopy { id, .. } => {
                *id
            }
            NftOp::Seal => [0; 32],
        }
    }
    pub fn serial(&self) -> Option<u32> {
        match self {
            NftOp::ListCopy { serial, .. }
            | NftOp::BuyCopy { serial, .. }
            | NftOp::GiveCopy { serial, .. } => Some(*serial),
            _ => None,
        }
    }
    pub fn is_new_copy(&self) -> bool {
        matches!(
            self,
            NftOp::BuyCopy { serial: 0, .. } | NftOp::GiveCopy { serial: 0, .. }
        )
    }
}

pub fn item_id(creator: &Address, content: &Hash) -> Hash {
    let mut w = Writer::new();
    w.fixed(&creator.0).fixed(content);
    hash("nft-id", &w.finish())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub creator: Address,
    pub owner: Address,
    pub content: Hash,
    pub name: String,
    pub price: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Copy {
    pub owner: Address,
    pub price: u128,
}

const CHUNK: usize = 256;
#[derive(Clone)]
struct Chunk {
    copies: Vec<Copy>,
    hash: Hash,
}
impl Chunk {
    fn rehash(&mut self) {
        let mut w = Writer::new();
        for c in &self.copies {
            w.fixed(&c.owner.0).u128(c.price);
        }
        self.hash = hash("nft-copies", &w.finish());
    }
}

#[derive(Clone)]
pub struct Edition {
    pub creator: Address,
    pub content: Hash,
    pub name: String,
    pub price: u128,
    pub supply: u32,
    chunks: Vec<Arc<Chunk>>,
}

impl Edition {
    pub fn sold(&self) -> u32 {
        self.chunks.last().map_or(0, |c| {
            ((self.chunks.len() - 1) * CHUNK + c.copies.len()) as u32
        })
    }
    pub fn copy(&self, serial: u32) -> Option<&Copy> {
        let i = (serial as usize).checked_sub(1)?;
        self.chunks.get(i / CHUNK)?.copies.get(i % CHUNK)
    }
    pub fn copies(&self) -> impl Iterator<Item = (u32, &Copy)> {
        self.chunks
            .iter()
            .flat_map(|c| c.copies.iter())
            .zip(1u32..)
            .map(|(c, n)| (n, c))
    }

    fn add(&mut self, owner: Address) {
        if self.chunks.last().is_none_or(|c| c.copies.len() == CHUNK) {
            self.chunks.push(Arc::new(Chunk {
                copies: vec![],
                hash: [0; 32],
            }));
        }
        if let Some(c) = self.chunks.last_mut() {
            let c = Arc::make_mut(c);
            c.copies.push(Copy { owner, price: 0 });
            c.rehash();
        }
    }
    fn set(&mut self, serial: u32, to: Copy) {
        let i = serial as usize - 1;
        let c = Arc::make_mut(&mut self.chunks[i / CHUNK]);
        c.copies[i % CHUNK] = to;
        c.rehash();
    }
    fn root(&self, id: &Hash) -> Hash {
        let mut w = Writer::new();
        w.fixed(id)
            .fixed(&self.creator.0)
            .fixed(&self.content)
            .bytes(self.name.as_bytes())
            .u128(self.price)
            .u32(self.supply)
            .u32(self.sold());
        w.fixed(&merkle_root(
            &self.chunks.iter().map(|c| c.hash).collect::<Vec<_>>(),
        ));
        hash("nft-edition", &w.finish())
    }
}

#[derive(Clone, Default)]
pub struct Items {
    single: BTreeMap<Hash, Item>,
    editions: BTreeMap<Hash, Edition>,
    sealed: BTreeSet<Address>,
}

const fn err(s: &'static str) -> TxError {
    TxError::Nft(s)
}

impl Items {
    pub fn len(&self) -> usize {
        self.single.len() + self.editions.len()
    }
    pub fn is_empty(&self) -> bool {
        self.single.is_empty() && self.editions.is_empty()
    }
    pub fn get(&self, id: &Hash) -> Option<&Item> {
        self.single.get(id)
    }
    pub fn edition(&self, id: &Hash) -> Option<&Edition> {
        self.editions.get(id)
    }
    pub fn iter(&self) -> impl Iterator<Item = (&Hash, &Item)> {
        self.single.iter()
    }
    pub fn editions(&self) -> impl Iterator<Item = (&Hash, &Edition)> {
        self.editions.iter()
    }
    pub fn is_sealed(&self, creator: &Address) -> bool {
        self.sealed.contains(creator)
    }
    pub fn name(&self, id: &Hash) -> Option<&str> {
        self.get(id)
            .map(|i| i.name.as_str())
            .or_else(|| self.edition(id).map(|e| e.name.as_str()))
    }

    pub fn check(&self, t: &Transaction) -> Result<(), TxError> {
        let Some(op) = &t.nft else { return Ok(()) };
        let me = t.sender();
        let item = |id: &Hash| self.single.get(id).ok_or(err("this NFT does not exist"));
        let edition = |id: &Hash| self.editions.get(id).ok_or(err("this NFT does not exist"));
        let copy = |id: &Hash, n: u32| edition(id)?.copy(n).ok_or(err("this copy does not exist"));
        let open = || {
            if self.is_sealed(&me) {
                Err(err(
                    "this creator is sealed: nothing can be changed any more",
                ))
            } else {
                Ok(())
            }
        };
        let left = |e: &Edition| {
            if e.sold() < e.supply {
                Ok(())
            } else {
                Err(err("all copies of this NFT are sold"))
            }
        };
        let quiet = || {
            if t.to != me || t.amount != 0 {
                Err(err("this NFT action cannot carry a payment"))
            } else {
                Ok(())
            }
        };
        match op {
            NftOp::Mint { name, .. } | NftOp::Edition { name, .. } => {
                quiet()?;
                open()?;
                if name.trim().is_empty()
                    || name.trim() != name
                    || name.chars().any(char::is_control)
                {
                    return Err(err("invalid NFT name"));
                }
                let id = op.id(&me);
                if self.editions.contains_key(&id) {
                    return Err(err("this NFT has already been issued"));
                }
                match (op, self.single.get(&id)) {
                    (NftOp::Edition { supply, .. }, _) if !(1..=SUPPLY_MAX).contains(supply) => {
                        return Err(err("an edition has from 1 to 1000000 copies"))
                    }
                    (NftOp::Edition { .. }, Some(i)) if i.owner != me => {
                        return Err(err("this NFT is already sold as a single item"))
                    }
                    (NftOp::Mint { .. }, Some(_)) => {
                        return Err(err("this NFT has already been issued"))
                    }
                    _ => {}
                }
            }
            NftOp::List { id, .. } => {
                quiet()?;
                if item(id)?.owner != me {
                    return Err(err("this NFT belongs to someone else"));
                }
            }
            NftOp::Buy { id } => {
                let i = item(id)?;
                if i.owner == me {
                    return Err(err("this NFT is already yours"));
                }
                if i.price == 0 {
                    return Err(err("this NFT is not for sale"));
                }
                if i.owner != t.to || i.price != t.amount {
                    return Err(err("the owner or the price of this NFT has changed"));
                }
            }
            NftOp::Give { id } => {
                if t.amount != 0 {
                    return Err(err("this NFT action cannot carry a payment"));
                }
                if item(id)?.owner != me {
                    return Err(err("this NFT belongs to someone else"));
                }
                if t.to == me {
                    return Err(err("this NFT is already yours"));
                }
            }
            NftOp::ListCopy { id, serial, .. } => {
                quiet()?;
                if (if *serial == 0 {
                    edition(id)?.creator
                } else {
                    copy(id, *serial)?.owner
                }) != me
                {
                    return Err(err("this NFT belongs to someone else"));
                }
                if *serial == 0 {
                    open()?;
                }
            }
            NftOp::BuyCopy { id, serial } => {
                let (seller, price) = if *serial == 0 {
                    let e = edition(id)?;
                    left(e)?;
                    (e.creator, e.price)
                } else {
                    let c = copy(id, *serial)?;
                    (c.owner, c.price)
                };
                if seller == me {
                    return Err(err("this NFT is already yours"));
                }
                if price == 0 {
                    return Err(err("this NFT is not for sale"));
                }
                if seller != t.to || price != t.amount {
                    return Err(err("the owner or the price of this NFT has changed"));
                }
            }
            NftOp::GiveCopy { id, serial } => {
                if t.amount != 0 {
                    return Err(err("this NFT action cannot carry a payment"));
                }
                if *serial == 0 {
                    let e = edition(id)?;
                    if e.creator != me {
                        return Err(err("this NFT belongs to someone else"));
                    }
                    open()?;
                    left(e)?;
                } else {
                    if copy(id, *serial)?.owner != me {
                        return Err(err("this NFT belongs to someone else"));
                    }
                    if t.to == me {
                        return Err(err("this NFT is already yours"));
                    }
                }
            }
            NftOp::Seal => {
                quiet()?;
                open()?;
                if !self.editions.values().any(|e| e.creator == me) {
                    return Err(err("this address has not issued an edition"));
                }
            }
        }
        Ok(())
    }

    pub fn apply(&mut self, t: &Transaction) {
        let Some(op) = &t.nft else { return };
        let me = t.sender();
        let id = op.id(&me);
        match op {
            NftOp::Mint {
                content,
                name,
                price,
            } => {
                self.single.insert(
                    id,
                    Item {
                        creator: me,
                        owner: me,
                        content: *content,
                        name: name.clone(),
                        price: *price,
                    },
                );
            }
            NftOp::List { price, .. } => {
                if let Some(i) = self.single.get_mut(&id) {
                    i.price = *price;
                }
            }
            NftOp::Buy { .. } => {
                if let Some(i) = self.single.get_mut(&id) {
                    i.owner = me;
                    i.price = 0;
                }
            }
            NftOp::Give { .. } => {
                if let Some(i) = self.single.get_mut(&id) {
                    i.owner = t.to;
                    i.price = 0;
                }
            }
            NftOp::Edition {
                content,
                name,
                price,
                supply,
            } => {
                self.single.remove(&id);
                self.editions.insert(
                    id,
                    Edition {
                        creator: me,
                        content: *content,
                        name: name.clone(),
                        price: *price,
                        supply: *supply,
                        chunks: vec![],
                    },
                );
            }
            NftOp::ListCopy { serial, price, .. } => {
                if let Some(e) = self.editions.get_mut(&id) {
                    if *serial == 0 {
                        e.price = *price
                    } else {
                        e.set(
                            *serial,
                            Copy {
                                owner: me,
                                price: *price,
                            },
                        )
                    }
                }
            }
            NftOp::BuyCopy { serial, .. } => {
                if let Some(e) = self.editions.get_mut(&id) {
                    if *serial == 0 {
                        e.add(me)
                    } else {
                        e.set(
                            *serial,
                            Copy {
                                owner: me,
                                price: 0,
                            },
                        )
                    }
                }
            }
            NftOp::GiveCopy { serial, .. } => {
                if let Some(e) = self.editions.get_mut(&id) {
                    if *serial == 0 {
                        e.add(t.to)
                    } else {
                        e.set(
                            *serial,
                            Copy {
                                owner: t.to,
                                price: 0,
                            },
                        )
                    }
                }
            }
            NftOp::Seal => {
                self.sealed.insert(me);
            }
        }
    }

    pub fn root(&self) -> Hash {
        let single = merkle_root(
            &self
                .single
                .iter()
                .map(|(id, i)| {
                    let mut w = Writer::new();
                    w.fixed(id)
                        .fixed(&i.creator.0)
                        .fixed(&i.owner.0)
                        .fixed(&i.content)
                        .bytes(i.name.as_bytes())
                        .u128(i.price);
                    hash("nft", &w.finish())
                })
                .collect::<Vec<_>>(),
        );
        if self.editions.is_empty() {
            return single;
        }
        let mut w = Writer::new();
        w.fixed(&single).fixed(&merkle_root(
            &self
                .editions
                .iter()
                .map(|(id, e)| e.root(id))
                .collect::<Vec<_>>(),
        ));
        let all = hash("nfts", &w.finish());
        if self.sealed.is_empty() {
            return all;
        }
        let mut w = Writer::new();
        w.fixed(&all).fixed(&merkle_root(
            &self
                .sealed
                .iter()
                .map(|a| hash("nft-sealed", &a.0))
                .collect::<Vec<_>>(),
        ));
        hash("nfts-sealed", &w.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Keypair;
    use crate::state::State;
    use crate::types::{SignedTx, UNIT};

    struct World {
        s: State,
        v: Address,
    }
    impl World {
        fn new(rich: &[&Keypair]) -> Self {
            let mut s = State::default();
            for k in rich {
                s.credit(k.address(), 100 * UNIT).unwrap();
            }
            World {
                s,
                v: Keypair::generate().address(),
            }
        }
        fn tx(&self, k: &Keypair, to: Address, amount: u128, op: NftOp) -> SignedTx {
            Transaction {
                chain_id: 1,
                nonce: self.s.get(&k.address()).nonce,
                from: k.public(),
                to,
                amount,
                fee: 10,
                memo: vec![],
                timestamp_ms: 0,
                nft: Some(op),
            }
            .sign(k)
        }
        fn run(
            &mut self,
            k: &Keypair,
            to: Address,
            amount: u128,
            op: NftOp,
        ) -> Result<(), TxError> {
            let t = self.tx(k, to, amount, op);
            assert_eq!(SignedTx::decode(&t.encode()).unwrap(), t);
            self.s.apply(&t, 1, 10, self.v)
        }
    }
    fn mint(c: u8, price: u128) -> NftOp {
        NftOp::Mint {
            content: [c; 32],
            name: format!("Hippo {c}"),
            price,
        }
    }

    #[test]
    fn life_of_an_item() {
        let (a, b, c) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut w = World::new(&[&a, &b, &c]);
        let supply = w.s.total_supply();
        let plain = w.s.root();
        w.run(&a, a.address(), 0, mint(1, 5 * UNIT)).unwrap();
        let id = item_id(&a.address(), &[1; 32]);
        assert_ne!(w.s.root(), plain);
        assert_eq!(
            w.s.nfts().get(&id).unwrap(),
            &Item {
                creator: a.address(),
                owner: a.address(),
                content: [1; 32],
                name: "Hippo 1".into(),
                price: 5 * UNIT
            }
        );
        assert_eq!(
            w.run(&a, a.address(), 0, mint(1, 0)),
            Err(err("this NFT has already been issued"))
        );

        w.run(&b, a.address(), 5 * UNIT, NftOp::Buy { id }).unwrap();
        assert_eq!(w.s.get(&a.address()).balance, 105 * UNIT - 10);
        assert_eq!(w.s.get(&b.address()).balance, 95 * UNIT - 10);
        assert_eq!(w.s.nfts().get(&id).unwrap().owner, b.address());
        assert_eq!(w.s.nfts().get(&id).unwrap().price, 0);

        assert_eq!(
            w.run(&a, a.address(), 0, NftOp::List { id, price: 1 }),
            Err(err("this NFT belongs to someone else"))
        );
        assert_eq!(
            w.run(&a, c.address(), 0, NftOp::Give { id }),
            Err(err("this NFT belongs to someone else"))
        );
        w.run(
            &b,
            b.address(),
            0,
            NftOp::List {
                id,
                price: 9 * UNIT,
            },
        )
        .unwrap();
        w.run(&c, b.address(), 9 * UNIT, NftOp::Buy { id }).unwrap();
        w.run(&c, a.address(), 0, NftOp::Give { id }).unwrap();
        let i = w.s.nfts().get(&id).unwrap();
        assert_eq!((i.owner, i.creator, i.price), (a.address(), a.address(), 0));
        assert_eq!(w.s.total_supply(), supply);
    }

    #[test]
    fn a_failed_purchase_takes_nothing() {
        let (a, b, c) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut w = World::new(&[&a, &b, &c]);
        w.run(&a, a.address(), 0, mint(1, 5 * UNIT)).unwrap();
        w.run(&a, a.address(), 0, mint(2, 500 * UNIT)).unwrap();
        w.run(&a, a.address(), 0, mint(3, 0)).unwrap();
        let id = |c: u8| item_id(&a.address(), &[c; 32]);
        let late = w.tx(&c, a.address(), 5 * UNIT, NftOp::Buy { id: id(1) });
        w.run(&b, a.address(), 5 * UNIT, NftOp::Buy { id: id(1) })
            .unwrap();
        let (root, before) = (w.s.root(), w.s.get(&c.address()));
        let v = w.v;
        assert_eq!(
            w.s.apply(&late, 1, 10, v),
            Err(err("this NFT is not for sale"))
        );
        w.run(
            &b,
            b.address(),
            0,
            NftOp::List {
                id: id(1),
                price: 5 * UNIT,
            },
        )
        .unwrap();
        assert_eq!(
            w.s.apply(&late, 1, 10, v),
            Err(err("the owner or the price of this NFT has changed"))
        );
        assert_eq!(w.s.get(&c.address()), before);
        assert_ne!(w.s.root(), root);

        assert!(matches!(
            w.run(&c, a.address(), 500 * UNIT, NftOp::Buy { id: id(2) }),
            Err(TxError::Insufficient { .. })
        ));
        assert_eq!(
            w.run(&c, a.address(), UNIT, NftOp::Buy { id: id(2) }),
            Err(err("the owner or the price of this NFT has changed"))
        );
        assert_eq!(
            w.run(&c, a.address(), 0, NftOp::Buy { id: id(3) }),
            Err(err("this NFT is not for sale"))
        );
        assert_eq!(
            w.run(&c, a.address(), UNIT, NftOp::Buy { id: [9; 32] }),
            Err(err("this NFT does not exist"))
        );
        assert_eq!(
            w.run(&a, a.address(), 0, NftOp::Buy { id: id(3) }),
            Err(err("this NFT is already yours"))
        );
        assert_eq!(w.s.get(&c.address()), before);
    }

    #[test]
    fn strict_encoding() {
        let (a, b) = (Keypair::generate(), Keypair::generate());
        let mut w = World::new(&[&a, &b]);
        assert!(w.run(&a, a.address(), 5, mint(1, 0)).is_err());
        assert!(w.run(&a, b.address(), 0, mint(1, 0)).is_err());
        for name in ["", " ", " x", "a\nb"] {
            assert_eq!(
                w.run(
                    &a,
                    a.address(),
                    0,
                    NftOp::Mint {
                        content: [1; 32],
                        name: name.into(),
                        price: 0
                    }
                ),
                Err(err("invalid NFT name"))
            );
        }
        w.run(&a, a.address(), 0, mint(1, 0)).unwrap();
        let id = item_id(&a.address(), &[1; 32]);
        assert!(w.run(&a, b.address(), 7, NftOp::Give { id }).is_err());
        assert_eq!(
            w.run(&a, a.address(), 0, NftOp::Give { id }),
            Err(err("this NFT is already yours"))
        );
        let mut t = w.tx(&a, b.address(), 0, NftOp::Give { id });
        assert!(t.verify_signature());
        t.tx.nft = Some(NftOp::Buy { id });
        assert!(!t.verify_signature());
        let long = w.tx(
            &a,
            a.address(),
            0,
            NftOp::Mint {
                content: [1; 32],
                name: "x".repeat(NAME_MAX + 1),
                price: 0,
            },
        );
        assert!(SignedTx::decode(&long.encode()).is_err());
        let mut raw = w.tx(&a, b.address(), 0, NftOp::Give { id }).encode();
        let at = raw.len() - 64 - 33;
        assert_eq!(raw[at], 4);
        raw[at] = 9;
        assert!(SignedTx::decode(&raw).is_err());
        let max = w
            .tx(
                &a,
                a.address(),
                0,
                NftOp::Mint {
                    content: [1; 32],
                    name: "x".repeat(NAME_MAX),
                    price: u128::MAX,
                },
            )
            .encode();
        assert!(max.len() <= 427);
    }

    fn edition(c: u8, price: u128, supply: u32) -> NftOp {
        NftOp::Edition {
            content: [c; 32],
            name: format!("Hippo {c}"),
            price,
            supply,
        }
    }

    #[test]
    fn life_of_an_edition() {
        let (a, b, c) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut w = World::new(&[&a, &b, &c]);
        let supply = w.s.total_supply();
        let id = item_id(&a.address(), &[1; 32]);
        w.run(&a, a.address(), 0, edition(1, 5 * UNIT, 3)).unwrap();
        w.run(&b, a.address(), 5 * UNIT, NftOp::BuyCopy { id, serial: 0 })
            .unwrap();
        w.run(&c, a.address(), 5 * UNIT, NftOp::BuyCopy { id, serial: 0 })
            .unwrap();
        assert_eq!(w.s.get(&a.address()).balance, 110 * UNIT - 10);
        let e = w.s.nfts().edition(&id).unwrap();
        assert_eq!(
            (e.sold(), e.copy(1).unwrap().owner, e.copy(2).unwrap().owner),
            (2, b.address(), c.address())
        );
        assert!(e.copy(0).is_none() && e.copy(3).is_none());

        assert_eq!(
            w.run(
                &a,
                a.address(),
                0,
                NftOp::ListCopy {
                    id,
                    serial: 1,
                    price: 1
                }
            ),
            Err(err("this NFT belongs to someone else"))
        );
        assert_eq!(
            w.run(&c, b.address(), UNIT, NftOp::BuyCopy { id, serial: 1 }),
            Err(err("this NFT is not for sale"))
        );
        w.run(
            &b,
            b.address(),
            0,
            NftOp::ListCopy {
                id,
                serial: 1,
                price: 9 * UNIT,
            },
        )
        .unwrap();
        assert_eq!(
            w.run(&c, a.address(), 9 * UNIT, NftOp::BuyCopy { id, serial: 1 }),
            Err(err("the owner or the price of this NFT has changed"))
        );
        w.run(&c, b.address(), 9 * UNIT, NftOp::BuyCopy { id, serial: 1 })
            .unwrap();
        assert_eq!(
            *w.s.nfts().edition(&id).unwrap().copy(1).unwrap(),
            Copy {
                owner: c.address(),
                price: 0
            }
        );
        w.run(&c, b.address(), 0, NftOp::GiveCopy { id, serial: 2 })
            .unwrap();
        assert_eq!(
            w.run(&c, b.address(), 0, NftOp::GiveCopy { id, serial: 2 }),
            Err(err("this NFT belongs to someone else"))
        );

        assert_eq!(
            w.run(
                &b,
                b.address(),
                0,
                NftOp::ListCopy {
                    id,
                    serial: 0,
                    price: 1
                }
            ),
            Err(err("this NFT belongs to someone else"))
        );
        assert_eq!(
            w.run(&b, c.address(), 0, NftOp::GiveCopy { id, serial: 0 }),
            Err(err("this NFT belongs to someone else"))
        );
        assert_eq!(
            w.run(&a, a.address(), 5 * UNIT, NftOp::BuyCopy { id, serial: 0 }),
            Err(err("this NFT is already yours"))
        );
        w.run(
            &a,
            a.address(),
            0,
            NftOp::ListCopy {
                id,
                serial: 0,
                price: 0,
            },
        )
        .unwrap();
        assert_eq!(
            w.run(&b, a.address(), 5 * UNIT, NftOp::BuyCopy { id, serial: 0 }),
            Err(err("this NFT is not for sale"))
        );
        w.run(&a, a.address(), 0, NftOp::GiveCopy { id, serial: 0 })
            .unwrap();

        w.run(
            &a,
            a.address(),
            0,
            NftOp::ListCopy {
                id,
                serial: 0,
                price: UNIT,
            },
        )
        .unwrap();
        assert_eq!(
            w.run(&b, a.address(), UNIT, NftOp::BuyCopy { id, serial: 0 }),
            Err(err("all copies of this NFT are sold"))
        );
        assert_eq!(
            w.run(&a, b.address(), 0, NftOp::GiveCopy { id, serial: 0 }),
            Err(err("all copies of this NFT are sold"))
        );
        assert_eq!(
            w.run(&a, a.address(), 0, edition(1, 1, 500)),
            Err(err("this NFT has already been issued"))
        );
        assert_eq!(
            w.run(&a, a.address(), 0, mint(1, 1)),
            Err(err("this NFT has already been issued"))
        );
        assert_eq!(
            w.s.nfts()
                .edition(&id)
                .unwrap()
                .copies()
                .map(|(n, c)| (n, c.owner))
                .collect::<Vec<_>>(),
            [(1, c.address()), (2, b.address()), (3, a.address())]
        );
        assert_eq!(w.s.total_supply(), supply);

        assert_eq!(
            w.run(&b, a.address(), UNIT, NftOp::Buy { id }),
            Err(err("this NFT does not exist"))
        );
        w.run(&a, a.address(), 0, mint(2, UNIT)).unwrap();
        assert_eq!(
            w.run(
                &b,
                a.address(),
                UNIT,
                NftOp::BuyCopy {
                    id: item_id(&a.address(), &[2; 32]),
                    serial: 0
                }
            ),
            Err(err("this NFT does not exist"))
        );
        for n in [0, SUPPLY_MAX + 1] {
            assert!(w.run(&a, a.address(), 0, edition(3, 1, n)).is_err());
        }
        assert!(w.run(&a, a.address(), 1, edition(3, 1, 5)).is_err());
    }

    #[test]
    fn a_sealed_creator_has_no_power_left() {
        let (a, b, c) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut w = World::new(&[&a, &b, &c]);
        let id = item_id(&a.address(), &[1; 32]);
        assert_eq!(
            w.run(&a, a.address(), 0, NftOp::Seal),
            Err(err("this address has not issued an edition"))
        );
        w.run(&a, a.address(), 0, edition(1, 5 * UNIT, 3)).unwrap();
        w.run(&a, a.address(), 0, NftOp::GiveCopy { id, serial: 0 })
            .unwrap();
        assert!(
            w.run(&a, b.address(), 0, NftOp::Seal).is_err()
                && w.run(&a, a.address(), 1, NftOp::Seal).is_err()
        );
        let before = w.s.root();
        w.run(&a, a.address(), 0, NftOp::Seal).unwrap();
        assert!(w.s.nfts().is_sealed(&a.address()) && !w.s.nfts().is_sealed(&b.address()));
        assert_ne!(w.s.root(), before);

        let no = Err(err(
            "this creator is sealed: nothing can be changed any more",
        ));
        assert_eq!(w.run(&a, a.address(), 0, edition(2, 1, 5)), no);
        assert_eq!(w.run(&a, a.address(), 0, mint(3, 1)), no);
        for price in [0, 1, 500 * UNIT] {
            assert_eq!(
                w.run(
                    &a,
                    a.address(),
                    0,
                    NftOp::ListCopy {
                        id,
                        serial: 0,
                        price
                    }
                ),
                no
            );
        }
        assert_eq!(
            w.run(&a, b.address(), 0, NftOp::GiveCopy { id, serial: 0 }),
            no
        );
        assert_eq!(w.run(&a, a.address(), 0, NftOp::Seal), no);

        w.run(&b, a.address(), 5 * UNIT, NftOp::BuyCopy { id, serial: 0 })
            .unwrap();
        w.run(
            &b,
            b.address(),
            0,
            NftOp::ListCopy {
                id,
                serial: 2,
                price: 9 * UNIT,
            },
        )
        .unwrap();
        w.run(&c, b.address(), 9 * UNIT, NftOp::BuyCopy { id, serial: 2 })
            .unwrap();
        w.run(
            &a,
            a.address(),
            0,
            NftOp::ListCopy {
                id,
                serial: 1,
                price: UNIT,
            },
        )
        .unwrap();
        w.run(&a, c.address(), 0, NftOp::GiveCopy { id, serial: 1 })
            .unwrap();
        w.run(&b, b.address(), 0, edition(1, 1, 5)).unwrap();
        assert_eq!(w.s.nfts().edition(&id).unwrap().price, 5 * UNIT);
    }

    #[test]
    fn single_becomes_edition() {
        let (a, b) = (Keypair::generate(), Keypair::generate());
        let mut w = World::new(&[&a, &b]);
        for c in [1, 2] {
            w.run(&a, a.address(), 0, mint(c, 5 * UNIT)).unwrap();
        }
        let id = |c: u8| item_id(&a.address(), &[c; 32]);
        w.run(&b, a.address(), 5 * UNIT, NftOp::Buy { id: id(2) })
            .unwrap();
        let before = w.s.root();
        w.run(&a, a.address(), 0, edition(1, UNIT, 300)).unwrap();
        assert_ne!(w.s.root(), before);
        assert_eq!(
            (
                w.s.nfts().len(),
                w.s.nfts().get(&id(1)),
                w.s.nfts().edition(&id(1)).unwrap().sold()
            ),
            (2, None, 0)
        );
        assert_eq!(
            w.run(&a, a.address(), 0, edition(2, UNIT, 300)),
            Err(err("this NFT is already sold as a single item"))
        );
        assert_eq!(
            w.run(&b, a.address(), 5 * UNIT, NftOp::Buy { id: id(1) }),
            Err(err("this NFT does not exist"))
        );
    }

    #[test]
    fn large_edition() {
        let (a, x) = (Address([1; 20]), Address([2; 20]));
        let mut e = Edition {
            creator: a,
            content: [1; 32],
            name: "Hippo".into(),
            price: 1,
            supply: SUPPLY_MAX,
            chunks: vec![],
        };
        for _ in 0..CHUNK * 3 + 7 {
            e.add(a);
        }
        assert_eq!(
            (e.sold() as usize, e.copies().count(), e.chunks.len()),
            (CHUNK * 3 + 7, CHUNK * 3 + 7, 4)
        );
        let (old, root) = (e.clone(), e.root(&[0; 32]));
        for n in [1, CHUNK as u32, CHUNK as u32 + 1, e.sold()] {
            e.set(n, Copy { owner: x, price: 5 });
            assert_eq!(*e.copy(n).unwrap(), Copy { owner: x, price: 5 });
        }
        assert_ne!(e.root(&[0; 32]), root);
        assert_eq!(
            (old.root(&[0; 32]), old.copies().all(|(_, c)| c.owner == a)),
            (root, true)
        );
        for c in &e.chunks {
            let mut d = (**c).clone();
            d.rehash();
            assert_eq!(d.hash, c.hash);
        }
        for n in [1, CHUNK as u32, CHUNK as u32 + 1, e.sold()] {
            e.set(n, Copy { owner: a, price: 0 });
        }
        assert_eq!(e.root(&[0; 32]), root);
    }

    #[test]
    fn root_without_items_is_unchanged() {
        let mut s = State::default();
        s.credit(Address([7; 20]), 5).unwrap();
        let mut w = Writer::new();
        w.fixed(&[7u8; 20]).u128(5).u64(0);
        assert_eq!(s.root(), merkle_root(&[hash("account", &w.finish())]));
    }
}
