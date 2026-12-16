// Compiled by run.sh in a disposable checkout with both map implementations.
use protoarc_tree::{legacy_map::MerkleMap as Original, *};
use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Instant;

static LIVE: AtomicUsize = AtomicUsize::new(0);
struct Meter;
#[global_allocator]
static METER: Meter = Meter;
// Delegate every allocation to System with the original layout. Count requested bytes only.
unsafe impl GlobalAlloc for Meter {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            LIVE.fetch_add(l.size(), Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size(), Relaxed);
        unsafe { System.dealloc(p, l) }
    }
}
fn key(a: usize, s: usize) -> MapKey {
    MapKey::String(format!("0x{:040x}:slot_{s:02}", a + 1))
}
fn value(bytes: Vec<u8>) -> FieldValue {
    FieldValue::Bytes(bytes.into())
}
fn main() {
    let input: Vec<_> = (0..1024)
        .map(|i| {
            let (a, s) = (i / 4, i % 4);
            (
                key(a, s),
                value((0..64).map(|j| (a * 29 + s * 13 + j) as u8).collect()),
            )
        })
        .collect();
    let old = Original::from_entries(input.clone()).unwrap();
    let new = MerkleMap::from_entries(input).unwrap();
    let sha = Sha256Alg::new();
    let alt = Blake3Alg::new();
    assert_eq!(old.tree_hash(), new.tree_hash());
    assert_eq!(old.root_hash(&alt).unwrap(), new.root_hash(&alt).unwrap());
    println!("updates,hash,round,layout,ns_per_fork,live_bytes");
    for u in [1usize, 8] {
        let batches: Vec<Vec<_>> = (0..64usize)
            .map(|p| {
                (0..u)
                    .map(|j| {
                        let a = (3 * p + j) % 256;
                        let mut v = vec![0; 64];
                        v[..8].copy_from_slice(&(p as u64 + 1).to_le_bytes());
                        v[8..16].copy_from_slice(&(a as u64).to_le_bytes());
                        (key(a, j % 4), Some(value(v)))
                    })
                    .collect()
            })
            .collect();
        for batch in &batches {
            let a = old.fork_batch(batch).unwrap();
            let b = new.fork_batch(batch).unwrap();
            assert_eq!(a.tree_hash(), b.tree_hash());
            assert_eq!(a.root_hash(&alt).unwrap(), b.root_hash(&alt).unwrap());
            for (k, v) in batch {
                assert_eq!(b.get(k), v.as_ref());
                let proof = a.prove_inclusion(k, &sha).unwrap();
                assert_eq!(proof, b.prove_inclusion(k, &sha).unwrap());
                assert!(verify_keyed_map_inclusion(b.tree_hash(), &proof));
                let absent = key(9999, 0);
                let gap = b.prove_absence(&absent, &sha).unwrap();
                assert_eq!(gap, a.prove_absence(&absent, &sha).unwrap());
                assert!(verify_keyed_map_absence(a.tree_hash(), &gap));
                let witness = a.witness_update(k, None, &sha).unwrap();
                assert_eq!(witness, b.witness_update(k, None, &sha).unwrap());
                assert_eq!(
                    verify_and_update_keyed_map(a.tree_hash(), &witness).unwrap(),
                    b.remove(k).tree_hash()
                );
            }
        }
        for hash in [true, false] {
            for round in 0..=32 {
                macro_rules! time {
                    ($map:ident) => {{
                        let start = LIVE.load(Relaxed);
                        let timer = Instant::now();
                        let mut forks = Vec::with_capacity(64);
                        for batch in &batches {
                            let f = $map.fork_batch(black_box(batch)).unwrap();
                            if hash {
                                black_box(f.tree_hash());
                            }
                            forks.push(f);
                        }
                        let ns = timer.elapsed().as_nanos();
                        let live = LIVE.load(Relaxed) - start;
                        black_box(&forks);
                        drop(forks);
                        if round > 0 {
                            println!(
                                "{u},{hash},{round},{},{:.3},{live}",
                                stringify!($map),
                                ns as f64 / 64.0
                            );
                        }
                    }};
                }
                if round % 2 == 0 {
                    time!(old);
                    time!(new);
                } else {
                    time!(new);
                    time!(old);
                }
            }
        }
    }
    // Remove, reinsert and update duplicate keys across a long-lived lineage.
    let (mut a, mut b) = (old, new);
    for i in 0..512 {
        let k = key(i % 310, i % 4);
        let other = key((7 * i) % 300, 3);
        let batch = [
            (k.clone(), None),
            (other, Some(value(vec![i as u8; 300]))),
            (k, (i % 3 == 0).then(|| value(vec![3; 64]))),
        ];
        a = a.fork_batch(&batch).unwrap();
        b = b.fork_batch(&batch).unwrap();
        assert_eq!(a.tree_hash(), b.tree_hash());
        assert_eq!(a.root_hash(&alt).unwrap(), b.root_hash(&alt).unwrap());
    }
}
