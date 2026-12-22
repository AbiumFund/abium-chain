//! NFTs: unique items with exactly one owner, kept in the network state next to the balances.
//!
//! An item's id is the hash of its creator and its content, so a creator cannot issue the same picture twice.
//! A purchase is one transaction: the ABM and the item change hands together or not at all. The buyer signs both the
//! seller and the price, so if either has changed meanwhile, the purchase fails and nothing is taken.

use crate::codec::{DecodeError, Reader, Writer};
use crate::crypto::{hash, Address, Hash};
use crate::state::TxError;
use crate::types::{merkle_root, Transaction};
use std::collections::BTreeMap;

pub const NAME_MAX: usize = 64;

/// What a version 2 transaction does. `to` and `amount` of the transaction are fixed by the action, see `Items::check`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NftOp {
    /// Issue a new item. `content` is the BLAKE3 hash of the picture file, `price` 0 means not for sale.
    Mint { content: Hash, name: String, price: u128 },
    /// Set the price of your own item. 0 takes it off sale.
    List { id: Hash, price: u128 },
    /// Pay the owner (`to`) exactly the price (`amount`) and become the owner.
    Buy { id: Hash },
    /// Give your own item to `to` for free.
    Give { id: Hash },
}

impl NftOp {
    pub fn write(&self, w: &mut Writer) {
        match self {
            NftOp::Mint { content, name, price } => { w.u8(1).fixed(content).bytes(name.as_bytes()).u128(*price); }
            NftOp::List { id, price } => { w.u8(2).fixed(id).u128(*price); }
            NftOp::Buy { id } => { w.u8(3).fixed(id); }
            NftOp::Give { id } => { w.u8(4).fixed(id); }
        }
    }
    pub fn read(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(match r.u8()? {
            1 => {
                let content = r.fixed()?;
                let name = String::from_utf8(r.bytes(NAME_MAX)?.to_vec()).map_err(|_| DecodeError("the item name is not UTF-8"))?;
                NftOp::Mint { content, name, price: r.u128()? }
            }
            2 => NftOp::List { id: r.fixed()?, price: r.u128()? },
            3 => NftOp::Buy { id: r.fixed()? },
            4 => NftOp::Give { id: r.fixed()? },
            _ => return Err(DecodeError("unknown NFT action")),
        })
    }
    pub fn kind(&self) -> &'static str {
        match self { NftOp::Mint { .. } => "mint", NftOp::List { .. } => "list", NftOp::Buy { .. } => "buy", NftOp::Give { .. } => "give" }
    }
    /// The item this action is about.
    pub fn id(&self, sender: &Address) -> Hash {
        match self {
            NftOp::Mint { content, .. } => item_id(sender, content),
            NftOp::List { id, .. } | NftOp::Buy { id } | NftOp::Give { id } => *id,
        }
    }
}

pub fn item_id(creator: &Address, content: &Hash) -> Hash {
    let mut w = Writer::new();
    w.fixed(&creator.0).fixed(content);
    hash("nft-id", &w.finish())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item { pub creator: Address, pub owner: Address, pub content: Hash, pub name: String, pub price: u128 }

/// Every item of the network, ordered by id.
#[derive(Clone, Default)]
pub struct Items(BTreeMap<Hash, Item>);

const fn err(s: &'static str) -> TxError { TxError::Nft(s) }

impl Items {
    pub fn len(&self) -> usize { self.0.len() }
    pub fn is_empty(&self) -> bool { self.0.is_empty() }
    pub fn get(&self, id: &Hash) -> Option<&Item> { self.0.get(id) }
    pub fn iter(&self) -> impl Iterator<Item = (&Hash, &Item)> { self.0.iter() }

    /// Checks the action of a transaction without changing anything. Transactions without an action always pass.
    pub fn check(&self, t: &Transaction) -> Result<(), TxError> {
        let Some(op) = &t.nft else { return Ok(()) };
        let me = t.sender();
        let item = |id: &Hash| self.0.get(id).ok_or(err("this NFT does not exist"));
        // an action that pays nobody names the sender as recipient and moves no ABM: one action has one encoding
        let quiet = || if t.to != me || t.amount != 0 { Err(err("this NFT action cannot carry a payment")) } else { Ok(()) };
        match op {
            NftOp::Mint { name, .. } => {
                quiet()?;
                if name.trim().is_empty() || name.trim() != name || name.chars().any(char::is_control) { return Err(err("invalid NFT name")); }
                if self.0.contains_key(&op.id(&me)) { return Err(err("this NFT has already been issued")); }
            }
            NftOp::List { id, .. } => {
                quiet()?;
                if item(id)?.owner != me { return Err(err("this NFT belongs to someone else")); }
            }
            NftOp::Buy { id } => {
                let i = item(id)?;
                if i.owner == me { return Err(err("this NFT is already yours")); }
                if i.price == 0 { return Err(err("this NFT is not for sale")); }
                if i.owner != t.to || i.price != t.amount { return Err(err("the owner or the price of this NFT has changed")); }
            }
            NftOp::Give { id } => {
                if t.amount != 0 { return Err(err("this NFT action cannot carry a payment")); }
                if item(id)?.owner != me { return Err(err("this NFT belongs to someone else")); }
                if t.to == me { return Err(err("this NFT is already yours")); }
            }
        }
        Ok(())
    }

    /// Executes an action that has passed `check`. The payment itself is an ordinary transfer done by the state.
    pub fn apply(&mut self, t: &Transaction) {
        let Some(op) = &t.nft else { return };
        let me = t.sender();
        let id = op.id(&me);
        match op {
            NftOp::Mint { content, name, price } => { self.0.insert(id, Item { creator: me, owner: me, content: *content, name: name.clone(), price: *price }); }
            NftOp::List { price, .. } => if let Some(i) = self.0.get_mut(&id) { i.price = *price; },
            // a new owner decides for themselves whether to sell
            NftOp::Buy { .. } => if let Some(i) = self.0.get_mut(&id) { i.owner = me; i.price = 0; },
            NftOp::Give { .. } => if let Some(i) = self.0.get_mut(&id) { i.owner = t.to; i.price = 0; },
        }
    }

    pub fn root(&self) -> Hash {
        merkle_root(&self.0.iter().map(|(id, i)| {
            let mut w = Writer::new();
            w.fixed(id).fixed(&i.creator.0).fixed(&i.owner.0).fixed(&i.content).bytes(i.name.as_bytes()).u128(i.price);
            hash("nft", &w.finish())
        }).collect::<Vec<_>>())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Keypair;
    use crate::state::State;
    use crate::types::{SignedTx, UNIT};

    struct World { s: State, v: Address }
    impl World {
        fn new(rich: &[&Keypair]) -> Self {
            let mut s = State::default();
            for k in rich { s.credit(k.address(), 100 * UNIT).unwrap(); }
            World { s, v: Keypair::generate().address() }
        }
        fn tx(&self, k: &Keypair, to: Address, amount: u128, op: NftOp) -> SignedTx {
            Transaction { chain_id: 1, nonce: self.s.get(&k.address()).nonce, from: k.public(), to, amount, fee: 10, memo: vec![], timestamp_ms: 0, nft: Some(op) }.sign(k)
        }
        fn run(&mut self, k: &Keypair, to: Address, amount: u128, op: NftOp) -> Result<(), TxError> {
            let t = self.tx(k, to, amount, op);
            // whatever happens, a transaction survives encoding unchanged
            assert_eq!(SignedTx::decode(&t.encode()).unwrap(), t);
            self.s.apply(&t, 1, 10, self.v)
        }
    }
    fn mint(c: u8, price: u128) -> NftOp { NftOp::Mint { content: [c; 32], name: format!("Hippo {c}"), price } }

    #[test]
    fn life_of_an_item() {
        let (a, b, c) = (Keypair::generate(), Keypair::generate(), Keypair::generate());
        let mut w = World::new(&[&a, &b, &c]);
        let supply = w.s.total_supply();
        let plain = w.s.root();
        w.run(&a, a.address(), 0, mint(1, 5 * UNIT)).unwrap();
        let id = item_id(&a.address(), &[1; 32]);
        assert_ne!(w.s.root(), plain);
        assert_eq!(w.s.nfts().get(&id).unwrap(), &Item { creator: a.address(), owner: a.address(), content: [1; 32], name: "Hippo 1".into(), price: 5 * UNIT });
        // the same picture cannot be issued again by the same creator
        assert_eq!(w.run(&a, a.address(), 0, mint(1, 0)), Err(err("this NFT has already been issued")));

        // the ABM and the item change hands together
        w.run(&b, a.address(), 5 * UNIT, NftOp::Buy { id }).unwrap();
        assert_eq!(w.s.get(&a.address()).balance, 105 * UNIT - 10);
        assert_eq!(w.s.get(&b.address()).balance, 95 * UNIT - 10);
        assert_eq!(w.s.nfts().get(&id).unwrap().owner, b.address());
        assert_eq!(w.s.nfts().get(&id).unwrap().price, 0);

        // the previous owner has no power over it, a new price is set by the new owner
        assert_eq!(w.run(&a, a.address(), 0, NftOp::List { id, price: 1 }), Err(err("this NFT belongs to someone else")));
        assert_eq!(w.run(&a, c.address(), 0, NftOp::Give { id }), Err(err("this NFT belongs to someone else")));
        w.run(&b, b.address(), 0, NftOp::List { id, price: 9 * UNIT }).unwrap();
        w.run(&c, b.address(), 9 * UNIT, NftOp::Buy { id }).unwrap();
        w.run(&c, a.address(), 0, NftOp::Give { id }).unwrap();
        let i = w.s.nfts().get(&id).unwrap();
        assert_eq!((i.owner, i.creator, i.price), (a.address(), a.address(), 0));
        assert_eq!(w.s.total_supply(), supply); // coins neither appear nor vanish
    }

    #[test]
    fn a_failed_purchase_takes_nothing() {
        let (a, b, c) = (Keypair::generate(), Keypair::generate(), Keypair::generate());
        let mut w = World::new(&[&a, &b, &c]);
        w.run(&a, a.address(), 0, mint(1, 5 * UNIT)).unwrap();
        w.run(&a, a.address(), 0, mint(2, 500 * UNIT)).unwrap();
        w.run(&a, a.address(), 0, mint(3, 0)).unwrap();
        let id = |c: u8| item_id(&a.address(), &[c; 32]);
        // b and c want the same item: the second one is signed for the old owner
        let late = w.tx(&c, a.address(), 5 * UNIT, NftOp::Buy { id: id(1) });
        w.run(&b, a.address(), 5 * UNIT, NftOp::Buy { id: id(1) }).unwrap();
        let (root, before) = (w.s.root(), w.s.get(&c.address()));
        let v = w.v;
        assert_eq!(w.s.apply(&late, 1, 10, v), Err(err("this NFT is not for sale")));
        w.run(&b, b.address(), 0, NftOp::List { id: id(1), price: 5 * UNIT }).unwrap();
        assert_eq!(w.s.apply(&late, 1, 10, v), Err(err("the owner or the price of this NFT has changed")));
        assert_eq!(w.s.get(&c.address()), before);
        assert_ne!(w.s.root(), root); // only because b has listed it again

        assert!(matches!(w.run(&c, a.address(), 500 * UNIT, NftOp::Buy { id: id(2) }), Err(TxError::Insufficient { .. })));
        assert_eq!(w.run(&c, a.address(), UNIT, NftOp::Buy { id: id(2) }), Err(err("the owner or the price of this NFT has changed")));
        assert_eq!(w.run(&c, a.address(), 0, NftOp::Buy { id: id(3) }), Err(err("this NFT is not for sale")));
        assert_eq!(w.run(&c, a.address(), UNIT, NftOp::Buy { id: [9; 32] }), Err(err("this NFT does not exist")));
        assert_eq!(w.run(&a, a.address(), 0, NftOp::Buy { id: id(3) }), Err(err("this NFT is already yours")));
        assert_eq!(w.s.get(&c.address()), before);
    }

    #[test]
    fn strict_encoding() {
        let (a, b) = (Keypair::generate(), Keypair::generate());
        let mut w = World::new(&[&a, &b]);
        // no hidden payments, no odd names
        assert!(w.run(&a, a.address(), 5, mint(1, 0)).is_err());
        assert!(w.run(&a, b.address(), 0, mint(1, 0)).is_err());
        for name in ["", " ", " x", "a\nb"] {
            assert_eq!(w.run(&a, a.address(), 0, NftOp::Mint { content: [1; 32], name: name.into(), price: 0 }), Err(err("invalid NFT name")));
        }
        w.run(&a, a.address(), 0, mint(1, 0)).unwrap();
        let id = item_id(&a.address(), &[1; 32]);
        assert!(w.run(&a, b.address(), 7, NftOp::Give { id }).is_err());
        assert_eq!(w.run(&a, a.address(), 0, NftOp::Give { id }), Err(err("this NFT is already yours")));
        // the signature covers the action
        let mut t = w.tx(&a, b.address(), 0, NftOp::Give { id });
        assert!(t.verify_signature());
        t.tx.nft = Some(NftOp::Buy { id });
        assert!(!t.verify_signature());
        // a long name and an unknown action are refused when reading
        let long = w.tx(&a, a.address(), 0, NftOp::Mint { content: [1; 32], name: "x".repeat(NAME_MAX + 1), price: 0 });
        assert!(SignedTx::decode(&long.encode()).is_err());
        let mut raw = w.tx(&a, b.address(), 0, NftOp::Give { id }).encode();
        let at = raw.len() - 64 - 33;
        assert_eq!(raw[at], 4);
        raw[at] = 5;
        assert!(SignedTx::decode(&raw).is_err());
        // the longest NFT transaction fits into the general limit
        let max = w.tx(&a, a.address(), 0, NftOp::Mint { content: [1; 32], name: "x".repeat(NAME_MAX), price: u128::MAX }).encode();
        assert!(max.len() <= 427);
    }

    /// Networks without NFTs keep their state root: blocks made by older versions stay valid.
    #[test]
    fn root_without_items_is_unchanged() {
        let mut s = State::default();
        s.credit(Address([7; 20]), 5).unwrap();
        let mut w = Writer::new();
        w.fixed(&[7u8; 20]).u128(5).u64(0);
        assert_eq!(s.root(), merkle_root(&[hash("account", &w.finish())]));
    }
}
