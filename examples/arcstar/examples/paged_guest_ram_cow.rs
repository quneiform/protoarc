// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Copy-on-write guest RAM snapshots with foreign `#[repr(C)]` kernel structs and sub-page
//! selective disclosure.
//!
//! Writes a real `#[repr(C)]` `GuestPcb` into a 256 KiB guest RAM image alongside a same-page
//! kernel TLS secret (`page 17 [64..96]`), loads the raw image via `Pages::build_from_bytes_chunked`
//! (64 pages x 4 KiB, 256 B Merkle chunks), forks 32 speculative snapshots via typed `patch_field`,
//! decodes the final PCB into `protoarc-codegen`'s typed `ProcessControlBlockMerkle`, verifies a
//! no-std inclusion proof against the guest RAM root, and audits 0 B leakage of the same-page secret.
//!
//! Run:
//!   cargo run -p protoarc-arcstar-examples --example paged_guest_ram_cow

use std::mem::size_of;
use std::sync::Arc;

use protoarc::layout::{LayoutScheme, patch_field, view as layout_view};
use protoarc::view::Pages;
use protoarc::{
    ByteRange, CountingBlockStore, ExposureTracker, FieldPath, FieldValue, MemStore, PathStep,
    ProtoArc, RedactionMode, RegionMask, Scalar, Sha256Alg, rule,
};
use protoarc_arcstar_examples::pool;
use protoarc_arcstar_examples::protoarc_compiled_merkle::ProcessControlBlockMerkle;

#[repr(C)]
struct GuestPcb {
    pid: u32,
    uid: u32,
    tick_count: u64,
    cr3_root: u64,
}

fn foreign_guest_ram_snapshot(page_size: usize, num_pages: usize, pcb_page: usize) -> Vec<u8> {
    let mut ram = vec![0u8; page_size * num_pages];
    let page_base = pcb_page * page_size;
    // Kernel TLS secret at offset 64..96 of page 17 (chunk 0).
    ram[page_base + 64..page_base + 96].fill(0xEE);
    // Actual #[repr(C)] GuestPcb written at offset 256 of the SAME page (chunk 1).
    let pcb = GuestPcb {
        pid: 42,
        uid: 1000,
        tick_count: 1,
        cr3_root: 0x0001_0000,
    };
    // SAFETY: `GuestPcb` has no padding bytes (4 + 4 + 8 + 8 = 24 B) and all fields are initialized.
    let pcb_bytes = unsafe {
        std::slice::from_raw_parts(
            (&pcb as *const GuestPcb).cast::<u8>(),
            size_of::<GuestPcb>(),
        )
    };
    ram[page_base + 256..page_base + 256 + pcb_bytes.len()].copy_from_slice(pcb_bytes);
    ram
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    assert!(cfg!(target_endian = "little") && size_of::<GuestPcb>() == 24);

    let pool = pool();
    let desc = pool
        .message_by_name("example.guest.ProcessControlBlock")
        .unwrap();
    let scheme = LayoutScheme::x86_64();

    const PAGE_SIZE: usize = 4096;
    const CHUNK_SIZE: usize = 256;
    const NUM_PAGES: usize = 64;
    const PCB_PAGE: usize = 17;
    let total_ram = (NUM_PAGES * PAGE_SIZE) as u64;
    let pcb_addr = (PCB_PAGE * PAGE_SIZE + 256) as u64;

    // 1. Load a raw foreign 256 KiB guest RAM dump into chunked Radix-16 Pages in one call.
    let raw_ram = foreign_guest_ram_snapshot(PAGE_SIZE, NUM_PAGES, PCB_PAGE);
    let ram_base = Pages::build_from_bytes_chunked(1, PAGE_SIZE, CHUNK_SIZE, &raw_ram)?;

    let store = CountingBlockStore::new(MemStore::new());
    ram_base.dehydrate(&store)?;
    let base_blocks = store.counters().puts;

    // 2. Fork 32 speculative snapshots updating ONLY `tick_count` via typed `patch_field`.
    let tick_field = FieldPath::fields(&[3]);
    let page0_path = FieldPath::new(vec![PathStep::key(1, 0u64)]);
    let page0_ptr = match ram_base.get(&page0_path)?.unwrap() {
        FieldValue::Bytes(b) => b.as_ptr(),
        _ => unreachable!(),
    };
    let base_pages = Pages::new(&ram_base, 1, PAGE_SIZE as u64, total_ram);

    let mut latest = ram_base.clone();
    for step in 2..=33u64 {
        let patch = patch_field(
            &scheme,
            pool,
            desc,
            &base_pages,
            pcb_addr,
            &tick_field,
            &FieldValue::Scalar(Scalar::Uint64(step)),
        )?;
        let next = ram_base.fork_patch(&patch)?;
        match next.get(&page0_path)?.unwrap() {
            FieldValue::Bytes(b) => assert_eq!(b.as_ptr(), page0_ptr),
            _ => unreachable!(),
        }
        next.dehydrate(&store)?;
        latest = next;
    }
    let blocks_per_fork = (store.counters().puts - base_blocks) / 32;

    // 3. Re-read ProcessControlBlock from snapshot #32 into `protoarc-codegen`'s typed struct,
    //    prove `tick_count` in no-std, and audit 0 B leakage of the same-page secret.
    let latest_pages = Pages::new(&latest, 1, PAGE_SIZE as u64, total_ram);
    let latest_view = layout_view(&scheme, pool, desc, &latest_pages, pcb_addr)?.outcome?;
    let typed_pcb =
        ProcessControlBlockMerkle::from_arc(ProtoArc::from_node(Arc::new(latest_view.node)))?;
    let flat_pcb = typed_pcb.to_flat();
    assert_eq!(
        (flat_pcb.pid, flat_pcb.uid, flat_pcb.tick_count),
        (42, 1000, 33)
    );

    let sha = Sha256Alg::new();
    let latest_root = latest.root_hash(&sha)?;
    let latest_tick = &latest_view.parts[&tick_field];
    let proofs = latest_tick.carrier.prove_in(&latest, &sha)?;
    assert_eq!(proofs.len(), 1);
    assert!(rule::verify_field_byte_range_proof(
        latest_root,
        &proofs[0],
        latest.root().chunk_config(),
        RedactionMode::None,
    ));

    let same_page_secret = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::key(1, PCB_PAGE as u64).with_byte_range(ByteRange::bounded(64, 96)),
    ]));
    let audit = ExposureTracker::new().audit_byte_range_proofs(
        "verifier",
        &latest_tick.carrier.to_region_mask(),
        &latest_tick.read.to_region_mask(),
        &proofs,
        &same_page_secret,
        None,
    );
    assert_eq!(audit.carrier_bytes, 8);
    assert_eq!(audit.opened_bytes, CHUNK_SIZE as u64);
    assert_eq!(audit.collateral_sensitive_bytes, 0);

    println!(
        "256 KiB foreign guest RAM (64 x 4 KiB pages, {CHUNK_SIZE} B chunks): {base_blocks} initial blocks"
    );
    println!(
        "32 COW snapshots (typed patch_field on tick_count): 63/64 pages pointer-shared, ~{blocks_per_fork} new blocks per fork"
    );
    println!(
        "Typed decode pid={} uid={} tick_count={}; no-std proof verified (carrier = {} B, opened = {} B / {} B [1/16 page], same-page secret collateral = {} B)",
        flat_pcb.pid,
        flat_pcb.uid,
        flat_pcb.tick_count,
        audit.carrier_bytes,
        audit.opened_bytes,
        total_ram,
        audit.collateral_sensitive_bytes
    );
    Ok(())
}
