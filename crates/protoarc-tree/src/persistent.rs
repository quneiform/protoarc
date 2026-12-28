// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unhashed persistent copy-on-write collections (`PersistentMap<K, V>` and `PersistentVec<T>`)
//! for `ProtoArc[compiled, persistent]`.
//!
//! Structural sharing via ordinary `Arc` references — **ZERO cryptographic hashing**:
//! - `clone()` is `O(1)` (single atomic refcount increment).
//! - `insert` / `remove` on `PersistentMap` copies only the `O(log_16 N)` path (`<= 3` small
//!   bitmap-compressed nodes at `N = 4,096`) using a fast non-cryptographic hash for routing.
//! - `push` / `set` on `PersistentVec` copies only the touched 16-element `Arc` chunk.

use std::borrow::Borrow;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hash};
use std::sync::{Arc, OnceLock};

const BITS: u32 = 4;
const WIDTH: usize = 1 << BITS; // 16
const MASK: u64 = (WIDTH as u64) - 1;

#[inline]
fn fast_hash<K: Hash + ?Sized>(k: &K) -> u64 {
    static STATE: OnceLock<RandomState> = OnceLock::new();
    STATE.get_or_init(RandomState::new).hash_one(k)
}

#[derive(Debug, Clone)]
enum Node<K, V> {
    Leaf {
        hash: u64,
        entries: Vec<(K, V)>,
    },
    Branch {
        bitmap: u16,
        children: Vec<Arc<Node<K, V>>>,
    },
}

impl<K: Eq + Clone, V: Clone> Node<K, V> {
    fn get<Q: Eq + ?Sized>(&self, hash: u64, shift: u32, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
    {
        match self {
            Node::Leaf { hash: h, entries } => {
                if *h != hash {
                    return None;
                }
                entries
                    .iter()
                    .find(|(k, _)| k.borrow() == key)
                    .map(|(_, v)| v)
            }
            Node::Branch { bitmap, children } => {
                let bit = 1u16 << ((hash >> shift) & MASK);
                if bitmap & bit == 0 {
                    return None;
                }
                let idx = (bitmap & (bit - 1)).count_ones() as usize;
                children[idx].get(hash, shift + BITS, key)
            }
        }
    }

    /// Returns `true` if a new key was inserted (`false` if an existing key was updated).
    fn insert(&mut self, hash: u64, shift: u32, key: K, val: V) -> bool {
        match self {
            Node::Leaf { hash: h, entries } => {
                if *h == hash {
                    for (k, v) in entries.iter_mut() {
                        if *k == key {
                            *v = val;
                            return false;
                        }
                    }
                    entries.push((key, val));
                    return true;
                }
                // Split leaf into a branch node.
                let old_h = *h;
                let old_entries = std::mem::take(entries);
                let old_leaf = Arc::new(Node::Leaf {
                    hash: old_h,
                    entries: old_entries,
                });
                let old_bit = 1u16 << ((old_h >> shift) & MASK);
                *self = Node::Branch {
                    bitmap: old_bit,
                    children: vec![old_leaf],
                };
                self.insert(hash, shift, key, val)
            }
            Node::Branch { bitmap, children } => {
                let bit = 1u16 << ((hash >> shift) & MASK);
                let idx = (*bitmap & (bit - 1)).count_ones() as usize;
                if *bitmap & bit == 0 {
                    *bitmap |= bit;
                    children.insert(
                        idx,
                        Arc::new(Node::Leaf {
                            hash,
                            entries: vec![(key, val)],
                        }),
                    );
                    true
                } else {
                    Arc::make_mut(&mut children[idx]).insert(hash, shift + BITS, key, val)
                }
            }
        }
    }

    /// Returns `(removed_value, node_is_now_empty)`.
    fn remove<Q: Eq + ?Sized>(&mut self, hash: u64, shift: u32, key: &Q) -> (Option<V>, bool)
    where
        K: Borrow<Q>,
    {
        match self {
            Node::Leaf { hash: h, entries } => {
                if *h != hash {
                    return (None, false);
                }
                if let Some(pos) = entries.iter().position(|(k, _)| k.borrow() == key) {
                    let (_, v) = entries.swap_remove(pos);
                    (Some(v), entries.is_empty())
                } else {
                    (None, false)
                }
            }
            Node::Branch { bitmap, children } => {
                let bit = 1u16 << ((hash >> shift) & MASK);
                if *bitmap & bit == 0 {
                    return (None, false);
                }
                let idx = (*bitmap & (bit - 1)).count_ones() as usize;
                let (removed, child_empty) =
                    Arc::make_mut(&mut children[idx]).remove(hash, shift + BITS, key);
                if child_empty {
                    *bitmap &= !bit;
                    children.remove(idx);
                }
                (removed, children.is_empty())
            }
        }
    }

    fn collect_iter<'a>(&'a self, out: &mut Vec<(&'a K, &'a V)>) {
        match self {
            Node::Leaf { entries, .. } => {
                for (k, v) in entries {
                    out.push((k, v));
                }
            }
            Node::Branch { children, .. } => {
                for c in children {
                    c.collect_iter(out);
                }
            }
        }
    }
}

/// Unhashed radix-16 persistent copy-on-write map (`O(1)` clone, `O(log_16 N)` insert/remove/get).
#[derive(Debug)]
pub struct PersistentMap<K, V> {
    root: Option<Arc<Node<K, V>>>,
    len: usize,
}

impl<K, V> Clone for PersistentMap<K, V> {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            root: self.root.clone(),
            len: self.len,
        }
    }
}

impl<K, V> Default for PersistentMap<K, V> {
    fn default() -> Self {
        Self { root: None, len: 0 }
    }
}

impl<K: Eq + Hash + Clone, V: Clone> PersistentMap<K, V> {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn clear(&mut self) {
        self.root = None;
        self.len = 0;
    }

    pub fn get<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
    {
        let root = self.root.as_ref()?;
        root.get(fast_hash(key), 0, key)
    }

    pub fn contains_key<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
    {
        self.get(key).is_some()
    }

    pub fn insert(&mut self, key: K, val: V) {
        let h = fast_hash(&key);
        match self.root.as_mut() {
            None => {
                self.root = Some(Arc::new(Node::Leaf {
                    hash: h,
                    entries: vec![(key, val)],
                }));
                self.len = 1;
            }
            Some(root_arc) => {
                if Arc::make_mut(root_arc).insert(h, 0, key, val) {
                    self.len += 1;
                }
            }
        }
    }

    pub fn remove<Q: Hash + Eq + ?Sized>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
    {
        let root_arc = self.root.as_mut()?;
        let (removed, empty) = Arc::make_mut(root_arc).remove(fast_hash(key), 0, key);
        if removed.is_some() {
            self.len -= 1;
        }
        if empty {
            self.root = None;
        }
        removed
    }

    pub fn iter(&self) -> std::vec::IntoIter<(&K, &V)> {
        let mut out = Vec::with_capacity(self.len);
        if let Some(ref r) = self.root {
            r.collect_iter(&mut out);
        }
        out.into_iter()
    }
}

impl<K: Eq + Hash + Clone, V: PartialEq + Clone> PartialEq for PersistentMap<K, V> {
    fn eq(&self, other: &Self) -> bool {
        if self.len != other.len {
            return false;
        }
        if let (Some(a), Some(b)) = (&self.root, &other.root)
            && Arc::ptr_eq(a, b)
        {
            return true;
        }
        self.iter().all(|(k, v)| other.get(k) == Some(v))
    }
}

impl<K: Eq + Hash + Clone, V: Eq + Clone> Eq for PersistentMap<K, V> {}

/// Chunked persistent copy-on-write vector (`O(1)` clone, 16-element `Arc` chunks).
#[derive(Debug)]
pub struct PersistentVec<T> {
    chunks: Vec<Arc<Vec<T>>>,
    len: usize,
}

impl<T> Clone for PersistentVec<T> {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            chunks: self.chunks.clone(),
            len: self.len,
        }
    }
}

impl<T> Default for PersistentVec<T> {
    fn default() -> Self {
        Self {
            chunks: Vec::new(),
            len: 0,
        }
    }
}

impl<T: Clone> PersistentVec<T> {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn clear(&mut self) {
        self.chunks.clear();
        self.len = 0;
    }

    pub fn get(&self, idx: usize) -> Option<&T> {
        if idx >= self.len {
            return None;
        }
        Some(&self.chunks[idx / WIDTH][idx % WIDTH])
    }

    pub fn push(&mut self, val: T) {
        if self.len.is_multiple_of(WIDTH) {
            let mut chunk = Vec::with_capacity(WIDTH);
            chunk.push(val);
            self.chunks.push(Arc::new(chunk));
        } else {
            let last = self.chunks.last_mut().unwrap();
            Arc::make_mut(last).push(val);
        }
        self.len += 1;
    }

    pub fn set(&mut self, idx: usize, val: T) -> bool {
        if idx >= self.len {
            return false;
        }
        Arc::make_mut(&mut self.chunks[idx / WIDTH])[idx % WIDTH] = val;
        true
    }

    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.chunks.iter().flat_map(|c| c.iter())
    }

    pub fn to_vec(&self) -> Vec<T> {
        self.iter().cloned().collect()
    }
}

impl<T: Clone> From<Vec<T>> for PersistentVec<T> {
    fn from(v: Vec<T>) -> Self {
        let mut out = Self::new();
        for item in v {
            out.push(item);
        }
        out
    }
}

impl<T: PartialEq + Clone> PartialEq for PersistentVec<T> {
    fn eq(&self, other: &Self) -> bool {
        if self.len != other.len {
            return false;
        }
        self.chunks
            .iter()
            .zip(other.chunks.iter())
            .all(|(a, b)| Arc::ptr_eq(a, b) || a == b)
    }
}

impl<T: Eq + Clone> Eq for PersistentVec<T> {}
