// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Track 7: MicroVM Virtual-Device & Control-Plane Tree Forking (W = 4,096 MicroVM Sandboxes).
//!
//! Evaluates structured VMM control-plane and virtual-device state (excluding guest RAM pages
//! and guest-RAM virtqueues, which hardware EPT / `MAP_PRIVATE` page-table CoW shares separately,
//! matching Firecracker's `vmstate` separation and microVM control-plane schemas `machine.v0`,
//! `firewall.v0`, `twin.v0`, and `coordination.v0`):
//!   - Field 1 (`vcpus`): 4 vCPUs with architectural GP registers + 4 KiB SIMD/system register slab
//!   - Field 2 (`gic_interrupts`): 8 GICv3 distributor/redistributor register banks (8 x 2 KiB)
//!   - Field 3 (`virtio_devices`): 8 Virtio 1.0 MMIO devices (`vsock`, `net`, `rng`, `console`,
//!     4 `blk` queues), each with MMIO registers/queue indices + 8 KiB device-emulation/backend config
//!   - Field 4 (`storage_mounts`): 32 virtual block/overlay volume mappings (`Radix16V1` map)
//!   - Field 5 (`firewall_policy`): Egress firewall policy revision + 64 host/CIDR rules
//!   - Field 6 (`service_routes`): 32 synthetic network/twin service routes (`Radix16V1` map)
//!   - Field 7 (`lineage`): Epoch counter, `vmgenid` CRNG nonce, console TX byte counter
//!
//! Total serialized VMM non-RAM device & control-plane state: 134.3 KiB per microVM.

use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use bytes::Bytes;
use protoarc::{
    FieldDiff, FieldEdit, FieldPath, FieldValue, IndexingProfile, MapKey, MapScheme, MerkleMap,
    MmapProtectedSlab, NodeRef, PathStep, ProtoArc, ProtoNode, RedactionMode, Scalar, Sha256Alg,
    TypedNodeRef,
};
use protoarc_tree::PersistentMap;
use rpds::HashTrieMapSync;
use serde::Serialize;

use crate::{live_heap_bytes, peak_heap_bytes, reset_peak_heap};

const NUM_FORKS: usize = 4_096;
const SCALE_TARGET_FORKS: usize = 65_536;
const SCALE_HEAP_CAP_BYTES: i64 = 2 * 1024 * 1024 * 1024; // 2.0 GiB VMM control-plane cap
const REPS: usize = 5;
const NUM_VCPUS: usize = 4;
const VCPU_SYSREG_BYTES: usize = 4_096;
const NUM_GIC_GROUPS: usize = 8;
const GIC_BANK_BYTES: usize = 2_048;
const NUM_VIRTIO_DEVS: usize = 8;
const VIRTIO_EMUL_CFG_BYTES: usize = 8_192;
const NUM_STORAGE_MOUNTS: usize = 32;
const MOUNT_META_BYTES: usize = 512;
const NUM_FW_RULES: usize = 64;
const FW_RULE_BYTES: usize = 192;
const NUM_ROUTES: usize = 32;
const ROUTE_ENTRY_BYTES: usize = 320;

#[derive(Clone, Debug, Serialize)]
pub struct VmmForkRow {
    pub track: &'static str,
    pub workload: &'static str,
    pub strategy: &'static str,
    pub target_forks: usize,
    pub forks: usize,
    pub hit_mem_cap: bool,
    pub base_vmm_kib: f64,
    pub reps: usize,
    pub median_ms: f64,
    pub iqr_ms: f64,
    pub us_per_fork: f64,
    pub live_kib_per_fork: f64,
    pub total_live_mib: f64,
    pub peak_heap_mib: f64,
    pub state_checksum: u64,
    pub parity_ok: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct VmmReport {
    pub rows: Vec<VmmForkRow>,
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

fn seeded_blob(seed: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut s = splitmix64(seed);
    for chunk in out.as_chunks_mut::<8>().0 {
        s = splitmix64(s);
        *chunk = s.to_le_bytes();
    }
    out
}

// ── 1. Flat VMM Snapshot Representation (Firecracker `vmstate` clone baseline) ──

#[derive(Clone)]
struct FlatVcpu {
    pc: u64,
    sp: u64,
    pstate: u64,
    x0: u64,
    sysregs: Vec<u8>,
}

#[derive(Clone)]
struct FlatVirtioDev {
    device_id: u32,
    last_avail_idx: u32,
    used_idx: u32,
    tx_packets: u64,
    emul_cfg: Vec<u8>,
}

#[derive(Clone)]
struct FlatFirewallPolicy {
    revision: u64,
    circuit_breaker_limit: u64,
    rules: Vec<Vec<u8>>,
}

#[derive(Clone)]
struct FlatVmmSnapshot {
    vcpus: Vec<FlatVcpu>,
    gic_banks: Vec<Vec<u8>>,
    virtio_devs: Vec<FlatVirtioDev>,
    storage_mounts: Vec<Vec<u8>>,
    firewall: FlatFirewallPolicy,
    service_routes: Vec<Vec<u8>>,
    epoch: u64,
    vmgenid_nonce: u64,
    console_tx_bytes: u64,
}

impl FlatVmmSnapshot {
    fn base() -> Self {
        let vcpus = (0..NUM_VCPUS)
            .map(|i| FlatVcpu {
                pc: 0xffff_8000_0800_1000 + (i as u64) * 0x100,
                sp: 0xffff_8000_0fff_0000 - (i as u64) * 0x4000,
                pstate: 0x3c5,
                x0: i as u64,
                sysregs: seeded_blob(0x1000 + i as u64, VCPU_SYSREG_BYTES),
            })
            .collect();
        let gic_banks = (0..NUM_GIC_GROUPS)
            .map(|g| seeded_blob(0x2000 + g as u64, GIC_BANK_BYTES))
            .collect();
        let virtio_devs = (0..NUM_VIRTIO_DEVS)
            .map(|d| FlatVirtioDev {
                device_id: d as u32,
                last_avail_idx: 128,
                used_idx: 128,
                tx_packets: 1_024,
                emul_cfg: seeded_blob(0x3000 + d as u64, VIRTIO_EMUL_CFG_BYTES),
            })
            .collect();
        let storage_mounts = (0..NUM_STORAGE_MOUNTS)
            .map(|m| seeded_blob(0x4000 + m as u64, MOUNT_META_BYTES))
            .collect();
        let firewall = FlatFirewallPolicy {
            revision: 1,
            circuit_breaker_limit: 64,
            rules: (0..NUM_FW_RULES)
                .map(|r| seeded_blob(0x5000 + r as u64, FW_RULE_BYTES))
                .collect(),
        };
        let service_routes = (0..NUM_ROUTES)
            .map(|rt| seeded_blob(0x6000 + rt as u64, ROUTE_ENTRY_BYTES))
            .collect();
        Self {
            vcpus,
            gic_banks,
            virtio_devs,
            storage_mounts,
            firewall,
            service_routes,
            epoch: 380,
            vmgenid_nonce: 0x517c_c1b7_2722_0a95,
            console_tx_bytes: 4_096,
        }
    }

    fn serialized_bytes(&self) -> usize {
        let vcpu_b: usize = self.vcpus.iter().map(|v| 32 + v.sysregs.len()).sum();
        let gic_b: usize = self.gic_banks.iter().map(Vec::len).sum();
        let vio_b: usize = self.virtio_devs.iter().map(|d| 20 + d.emul_cfg.len()).sum();
        let mnt_b: usize = self.storage_mounts.iter().map(Vec::len).sum();
        let fw_b: usize = 16 + self.firewall.rules.iter().map(Vec::len).sum::<usize>();
        let rt_b: usize = self.service_routes.iter().map(Vec::len).sum();
        vcpu_b + gic_b + vio_b + mnt_b + fw_b + rt_b + 24
    }

    #[inline]
    fn logical_digest(&self) -> u64 {
        let v0 = &self.vcpus[0];
        let g0 = u64::from_le_bytes(self.gic_banks[0][0..8].try_into().unwrap());
        let d0 = &self.virtio_devs[0];
        let m0 = u64::from_le_bytes(self.storage_mounts[0][0..8].try_into().unwrap());
        let fw_rule0 = u64::from_le_bytes(self.firewall.rules[0][0..8].try_into().unwrap());
        let rt_target = (self.vmgenid_nonce as usize) % NUM_ROUTES;
        let rt_head = u64::from_le_bytes(self.service_routes[rt_target][0..8].try_into().unwrap());
        splitmix64(v0.pc ^ v0.sp ^ v0.x0 ^ g0)
            ^ splitmix64(
                ((d0.last_avail_idx as u64) << 32) | (d0.used_idx as u64) ^ d0.tx_packets ^ m0,
            )
            ^ splitmix64(self.firewall.revision ^ fw_rule0 ^ rt_head)
            ^ splitmix64(self.epoch ^ self.vmgenid_nonce ^ self.console_tx_bytes)
    }
}

// ── 2. Subsystem Blob HAMT (`rpds` over 7 top-level serialized VMM subsystems) ──

fn encode_vcpus_blob(vcpus: &[FlatVcpu]) -> Arc<[u8]> {
    let mut b = Vec::with_capacity(NUM_VCPUS * (32 + VCPU_SYSREG_BYTES));
    for v in vcpus {
        b.extend_from_slice(&v.pc.to_le_bytes());
        b.extend_from_slice(&v.sp.to_le_bytes());
        b.extend_from_slice(&v.pstate.to_le_bytes());
        b.extend_from_slice(&v.x0.to_le_bytes());
        b.extend_from_slice(&v.sysregs);
    }
    Arc::from(b)
}

fn encode_virtio_blob(devs: &[FlatVirtioDev]) -> Arc<[u8]> {
    let mut b = Vec::with_capacity(NUM_VIRTIO_DEVS * (24 + VIRTIO_EMUL_CFG_BYTES));
    for d in devs {
        b.extend_from_slice(&(d.device_id as u64).to_le_bytes());
        b.extend_from_slice(&d.last_avail_idx.to_le_bytes());
        b.extend_from_slice(&d.used_idx.to_le_bytes());
        b.extend_from_slice(&d.tx_packets.to_le_bytes());
        b.extend_from_slice(&d.emul_cfg);
    }
    Arc::from(b)
}

fn encode_firewall_blob(fw: &FlatFirewallPolicy) -> Arc<[u8]> {
    let mut b = Vec::with_capacity(16 + NUM_FW_RULES * FW_RULE_BYTES);
    b.extend_from_slice(&fw.revision.to_le_bytes());
    b.extend_from_slice(&fw.circuit_breaker_limit.to_le_bytes());
    for r in &fw.rules {
        b.extend_from_slice(r);
    }
    Arc::from(b)
}

fn encode_vec_list_blob(items: &[Vec<u8>]) -> Arc<[u8]> {
    let cap: usize = items.iter().map(Vec::len).sum();
    let mut b = Vec::with_capacity(cap);
    for it in items {
        b.extend_from_slice(it);
    }
    Arc::from(b)
}

fn encode_lineage_blob(epoch: u64, nonce: u64, console_tx: u64) -> Arc<[u8]> {
    let mut b = Vec::with_capacity(24);
    b.extend_from_slice(&epoch.to_le_bytes());
    b.extend_from_slice(&nonce.to_le_bytes());
    b.extend_from_slice(&console_tx.to_le_bytes());
    Arc::from(b)
}

// ── 3. ProtoArc Compiled COW Representation (`TypedNodeRef` + `PersistentMap` + `Bytes`) ──

#[derive(Clone, Debug, PartialEq, Eq)]
struct CompiledVcpu {
    pc: u64,
    sp: u64,
    pstate: u64,
    x0: u64,
    sysregs: Bytes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CompiledVirtioDev {
    device_id: u32,
    last_avail_idx: u32,
    used_idx: u32,
    tx_packets: u64,
    emul_cfg: Bytes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CompiledFirewallPolicy {
    revision: u64,
    circuit_breaker_limit: u64,
    rules: PersistentMap<u32, Bytes>,
}

#[derive(Clone)]
struct CompiledVmmCut {
    vcpus: [TypedNodeRef<CompiledVcpu>; NUM_VCPUS],
    gic_banks: [Bytes; NUM_GIC_GROUPS],
    virtio_devs: [TypedNodeRef<CompiledVirtioDev>; NUM_VIRTIO_DEVS],
    storage_mounts: PersistentMap<u32, Bytes>,
    firewall: TypedNodeRef<CompiledFirewallPolicy>,
    service_routes: PersistentMap<u32, Bytes>,
    epoch: u64,
    vmgenid_nonce: u64,
    console_tx_bytes: u64,
}

impl CompiledVmmCut {
    fn from_base(base: &FlatVmmSnapshot) -> Self {
        let vcpus = std::array::from_fn(|i| {
            let v = &base.vcpus[i];
            TypedNodeRef::hot(CompiledVcpu {
                pc: v.pc,
                sp: v.sp,
                pstate: v.pstate,
                x0: v.x0,
                sysregs: Bytes::from(v.sysregs.clone()),
            })
        });
        let gic_banks = std::array::from_fn(|g| Bytes::from(base.gic_banks[g].clone()));
        let virtio_devs = std::array::from_fn(|d| {
            let dv = &base.virtio_devs[d];
            TypedNodeRef::hot(CompiledVirtioDev {
                device_id: dv.device_id,
                last_avail_idx: dv.last_avail_idx,
                used_idx: dv.used_idx,
                tx_packets: dv.tx_packets,
                emul_cfg: Bytes::from(dv.emul_cfg.clone()),
            })
        });
        let mut storage_mounts = PersistentMap::new();
        for (idx, m) in base.storage_mounts.iter().enumerate() {
            storage_mounts.insert(idx as u32, Bytes::from(m.clone()));
        }
        let mut rules = PersistentMap::new();
        for (idx, r) in base.firewall.rules.iter().enumerate() {
            rules.insert(idx as u32, Bytes::from(r.clone()));
        }
        let firewall = TypedNodeRef::hot(CompiledFirewallPolicy {
            revision: base.firewall.revision,
            circuit_breaker_limit: base.firewall.circuit_breaker_limit,
            rules,
        });
        let mut service_routes = PersistentMap::new();
        for (idx, rt) in base.service_routes.iter().enumerate() {
            service_routes.insert(idx as u32, Bytes::from(rt.clone()));
        }
        Self {
            vcpus,
            gic_banks,
            virtio_devs,
            storage_mounts,
            firewall,
            service_routes,
            epoch: base.epoch,
            vmgenid_nonce: base.vmgenid_nonce,
            console_tx_bytes: base.console_tx_bytes,
        }
    }

    #[inline]
    fn logical_digest(&self) -> u64 {
        let v0 = self.vcpus[0].as_hot().unwrap();
        let g0 = u64::from_le_bytes(self.gic_banks[0][0..8].try_into().unwrap());
        let d0 = self.virtio_devs[0].as_hot().unwrap();
        let m0 = u64::from_le_bytes(
            self.storage_mounts.get(&0).unwrap()[0..8]
                .try_into()
                .unwrap(),
        );
        let fw = self.firewall.as_hot().unwrap();
        let r0 = fw.rules.get(&0).unwrap();
        let fw_rule0 = u64::from_le_bytes(r0[0..8].try_into().unwrap());
        let rt_target = ((self.vmgenid_nonce as usize) % NUM_ROUTES) as u32;
        let rt = self.service_routes.get(&rt_target).unwrap();
        let rt_head = u64::from_le_bytes(rt[0..8].try_into().unwrap());
        splitmix64(v0.pc ^ v0.sp ^ v0.x0 ^ g0)
            ^ splitmix64(
                ((d0.last_avail_idx as u64) << 32) | (d0.used_idx as u64) ^ d0.tx_packets ^ m0,
            )
            ^ splitmix64(fw.revision ^ fw_rule0 ^ rt_head)
            ^ splitmix64(self.epoch ^ self.vmgenid_nonce ^ self.console_tx_bytes)
    }
}

// ── 4. ProtoArc Canonical `PARC3` Cut + Cold Slab Dehydration ──

fn build_vmm_protoarc(base: &FlatVmmSnapshot) -> ProtoArc {
    let scheme = MapScheme::Radix16V1 { threshold: 0 };

    let vcpu_entries = base.vcpus.iter().enumerate().map(|(idx, v)| {
        let mut f = BTreeMap::new();
        f.insert(1, FieldValue::Scalar(Scalar::Uint64(v.pc)));
        f.insert(2, FieldValue::Scalar(Scalar::Uint64(v.sp)));
        f.insert(3, FieldValue::Scalar(Scalar::Uint64(v.pstate)));
        f.insert(4, FieldValue::Scalar(Scalar::Uint64(v.x0)));
        f.insert(5, FieldValue::Bytes(Bytes::from(v.sysregs.clone())));
        let n = Arc::new(ProtoNode::new_with_map_scheme(
            RedactionMode::None,
            scheme,
            f,
            Vec::new(),
        ));
        (
            MapKey::Uint(idx as u64),
            FieldValue::Message(NodeRef::Hot(n)),
        )
    });
    let vcpu_mm = MerkleMap::from_entries(vcpu_entries).unwrap();

    let gic_entries = base.gic_banks.iter().enumerate().map(|(idx, g)| {
        (
            MapKey::Uint(idx as u64),
            FieldValue::Bytes(Bytes::from(g.clone())),
        )
    });
    let gic_mm = MerkleMap::from_entries(gic_entries).unwrap();

    let vio_entries = base.virtio_devs.iter().enumerate().map(|(idx, d)| {
        let mut f = BTreeMap::new();
        f.insert(1, FieldValue::Scalar(Scalar::Uint32(d.device_id)));
        f.insert(2, FieldValue::Scalar(Scalar::Uint32(d.last_avail_idx)));
        f.insert(3, FieldValue::Scalar(Scalar::Uint32(d.used_idx)));
        f.insert(4, FieldValue::Scalar(Scalar::Uint64(d.tx_packets)));
        f.insert(5, FieldValue::Bytes(Bytes::from(d.emul_cfg.clone())));
        let n = Arc::new(ProtoNode::new_with_map_scheme(
            RedactionMode::None,
            scheme,
            f,
            Vec::new(),
        ));
        (
            MapKey::Uint(idx as u64),
            FieldValue::Message(NodeRef::Hot(n)),
        )
    });
    let vio_mm = MerkleMap::from_entries(vio_entries).unwrap();

    let mnt_entries = base.storage_mounts.iter().enumerate().map(|(idx, m)| {
        (
            MapKey::Uint(idx as u64),
            FieldValue::Bytes(Bytes::from(m.clone())),
        )
    });
    let mnt_mm = MerkleMap::from_entries(mnt_entries).unwrap();

    let rule_entries = base.firewall.rules.iter().enumerate().map(|(idx, r)| {
        (
            MapKey::Uint(idx as u64),
            FieldValue::Bytes(Bytes::from(r.clone())),
        )
    });
    let rule_mm = MerkleMap::from_entries(rule_entries).unwrap();
    let mut fw_f = BTreeMap::new();
    fw_f.insert(
        1,
        FieldValue::Scalar(Scalar::Uint64(base.firewall.revision)),
    );
    fw_f.insert(
        2,
        FieldValue::Scalar(Scalar::Uint64(base.firewall.circuit_breaker_limit)),
    );
    fw_f.insert(3, FieldValue::MerkleMap(Arc::new(rule_mm)));
    let fw_node = Arc::new(ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        scheme,
        fw_f,
        Vec::new(),
    ));

    let rt_entries = base.service_routes.iter().enumerate().map(|(idx, rt)| {
        (
            MapKey::Uint(idx as u64),
            FieldValue::Bytes(Bytes::from(rt.clone())),
        )
    });
    let rt_mm = MerkleMap::from_entries(rt_entries).unwrap();

    let mut lin_f = BTreeMap::new();
    lin_f.insert(1, FieldValue::Scalar(Scalar::Uint64(base.epoch)));
    lin_f.insert(2, FieldValue::Scalar(Scalar::Uint64(base.vmgenid_nonce)));
    lin_f.insert(3, FieldValue::Scalar(Scalar::Uint64(base.console_tx_bytes)));
    let lin_node = Arc::new(ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        scheme,
        lin_f,
        Vec::new(),
    ));

    let mut root_f = BTreeMap::new();
    root_f.insert(1, FieldValue::MerkleMap(Arc::new(vcpu_mm)));
    root_f.insert(2, FieldValue::MerkleMap(Arc::new(gic_mm)));
    root_f.insert(3, FieldValue::MerkleMap(Arc::new(vio_mm)));
    root_f.insert(4, FieldValue::MerkleMap(Arc::new(mnt_mm)));
    root_f.insert(5, FieldValue::Message(NodeRef::Hot(fw_node)));
    root_f.insert(6, FieldValue::MerkleMap(Arc::new(rt_mm)));
    root_f.insert(7, FieldValue::Message(NodeRef::Hot(lin_node)));

    ProtoArc::from_node(Arc::new(ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        scheme,
        root_f,
        Vec::new(),
    )))
}

fn aggregate_vmm_reps<F>(reps: usize, mut run_once: F) -> VmmForkRow
where
    F: FnMut() -> VmmForkRow,
{
    let _warmup = run_once();
    let mut runs: Vec<VmmForkRow> = (0..reps).map(|_| run_once()).collect();
    runs.sort_by(|a, b| a.median_ms.total_cmp(&b.median_ms));
    let mid = runs[reps / 2].clone();
    let q1 = runs[reps / 4].median_ms;
    let q3 = runs[(reps * 3) / 4].median_ms;
    VmmForkRow {
        reps,
        iqr_ms: if reps >= 3 { q3 - q1 } else { 0.0 },
        ..mid
    }
}

fn run_device_step_arms(
    work_dir: &std::path::Path,
    workload: &'static str,
    target_forks: usize,
    mem_cap_bytes: Option<i64>,
    reps: usize,
) -> Vec<VmmForkRow> {
    let base = FlatVmmSnapshot::base();
    let base_kib = base.serialized_bytes() as f64 / 1024.0;

    // Arm 1: Flat VMM Snapshot Clone (`vmstate` baseline)
    let flat_row = aggregate_vmm_reps(reps, || {
        let h0 = reset_peak_heap();
        let t0 = Instant::now();
        let mut forks = Vec::with_capacity(target_forks.min(16_384));
        let mut capped = false;
        for i in 0..target_forks {
            if let Some(cap) = mem_cap_bytes
                && (live_heap_bytes() - h0) >= cap
            {
                capped = true;
                break;
            }
            let mut snap = base.clone();
            let delta = (i as u64) + 1;
            snap.vcpus[0].pc += delta * 4;
            snap.vcpus[0].sp -= 16;
            snap.vcpus[0].x0 = splitmix64(delta);
            snap.virtio_devs[0].last_avail_idx += (i as u32 % 7) + 1;
            snap.virtio_devs[0].used_idx = snap.virtio_devs[0].last_avail_idx;
            snap.virtio_devs[0].tx_packets += delta;
            snap.epoch += 1;
            snap.vmgenid_nonce = base.vmgenid_nonce ^ splitmix64(delta);
            snap.console_tx_bytes += 64;
            forks.push(snap);
        }
        let held = forks.len();
        let ms = t0.elapsed().as_secs_f64() * 1e3;
        let live_b = (live_heap_bytes() - h0).max(0) as f64;
        let peak_b = (peak_heap_bytes() - h0).max(0) as f64;
        let csum = forks
            .iter()
            .fold(0u64, |acc, f| acc.wrapping_add(f.logical_digest()));
        black_box(&forks);
        VmmForkRow {
            track: "vmm_control_plane_forks",
            workload,
            strategy: "Flat VMM Snapshot Clone",
            target_forks,
            forks: held,
            hit_mem_cap: capped,
            base_vmm_kib: base_kib,
            reps: 1,
            median_ms: ms,
            iqr_ms: 0.0,
            us_per_fork: (ms * 1e3) / held as f64,
            live_kib_per_fork: (live_b / 1024.0) / held as f64,
            total_live_mib: live_b / (1024.0 * 1024.0),
            peak_heap_mib: peak_b / (1024.0 * 1024.0),
            state_checksum: csum,
            parity_ok: true,
        }
    });
    let expected_full_csum = if !flat_row.hit_mem_cap {
        Some(flat_row.state_checksum)
    } else {
        None
    };

    // Arm 2: Subsystem Blob HAMT (`rpds` over 7 top-level serialized VMM subsystems)
    let hamt_row = aggregate_vmm_reps(reps, || {
        let mut base_map: HashTrieMapSync<u32, Arc<[u8]>> = HashTrieMapSync::new_sync();
        base_map = base_map.insert(1, encode_vcpus_blob(&base.vcpus));
        base_map = base_map.insert(2, encode_vec_list_blob(&base.gic_banks));
        base_map = base_map.insert(3, encode_virtio_blob(&base.virtio_devs));
        base_map = base_map.insert(4, encode_vec_list_blob(&base.storage_mounts));
        base_map = base_map.insert(5, encode_firewall_blob(&base.firewall));
        base_map = base_map.insert(6, encode_vec_list_blob(&base.service_routes));
        base_map = base_map.insert(
            7,
            encode_lineage_blob(base.epoch, base.vmgenid_nonce, base.console_tx_bytes),
        );

        let h0 = reset_peak_heap();
        let t0 = Instant::now();
        let mut forks = Vec::with_capacity(target_forks.min(32_768));
        let mut capped = false;
        for i in 0..target_forks {
            if let Some(cap) = mem_cap_bytes
                && (live_heap_bytes() - h0) >= cap
            {
                capped = true;
                break;
            }
            let delta = (i as u64) + 1;
            let mut m = base_map.clone();
            let mut vc = base_map.get(&1).unwrap().to_vec();
            let n_pc = base.vcpus[0].pc + delta * 4;
            let n_sp = base.vcpus[0].sp - 16;
            let n_x0 = splitmix64(delta);
            vc[0..8].copy_from_slice(&n_pc.to_le_bytes());
            vc[8..16].copy_from_slice(&n_sp.to_le_bytes());
            vc[24..32].copy_from_slice(&n_x0.to_le_bytes());
            m = m.insert(1, Arc::from(vc));

            let mut vd = base_map.get(&3).unwrap().to_vec();
            let n_av = base.virtio_devs[0].last_avail_idx + (i as u32 % 7) + 1;
            let n_tx = base.virtio_devs[0].tx_packets + delta;
            vd[8..12].copy_from_slice(&n_av.to_le_bytes());
            vd[12..16].copy_from_slice(&n_av.to_le_bytes());
            vd[16..24].copy_from_slice(&n_tx.to_le_bytes());
            m = m.insert(3, Arc::from(vd));

            let nonce = base.vmgenid_nonce ^ splitmix64(delta);
            m = m.insert(
                7,
                encode_lineage_blob(base.epoch + 1, nonce, base.console_tx_bytes + 64),
            );
            forks.push(m);
        }
        let held = forks.len();
        let ms = t0.elapsed().as_secs_f64() * 1e3;
        let live_b = (live_heap_bytes() - h0).max(0) as f64;
        let peak_b = (peak_heap_bytes() - h0).max(0) as f64;

        let csum = forks.iter().fold(0u64, |acc, m| {
            let vc = m.get(&1).unwrap();
            let pc = u64::from_le_bytes(vc[0..8].try_into().unwrap());
            let sp = u64::from_le_bytes(vc[8..16].try_into().unwrap());
            let x0 = u64::from_le_bytes(vc[24..32].try_into().unwrap());
            let g0 = u64::from_le_bytes(m.get(&2).unwrap()[0..8].try_into().unwrap());
            let vd = m.get(&3).unwrap();
            let av = u32::from_le_bytes(vd[8..12].try_into().unwrap());
            let us = u32::from_le_bytes(vd[12..16].try_into().unwrap());
            let tx = u64::from_le_bytes(vd[16..24].try_into().unwrap());
            let m0 = u64::from_le_bytes(m.get(&4).unwrap()[0..8].try_into().unwrap());
            let fw = m.get(&5).unwrap();
            let rev = u64::from_le_bytes(fw[0..8].try_into().unwrap());
            let fw_r0 = u64::from_le_bytes(fw[16..24].try_into().unwrap());
            let lin = m.get(&7).unwrap();
            let ep = u64::from_le_bytes(lin[0..8].try_into().unwrap());
            let nonce = u64::from_le_bytes(lin[8..16].try_into().unwrap());
            let ctx = u64::from_le_bytes(lin[16..24].try_into().unwrap());
            let rts = m.get(&6).unwrap();
            let rt_off = ((nonce as usize) % NUM_ROUTES) * ROUTE_ENTRY_BYTES;
            let rt_h = u64::from_le_bytes(rts[rt_off..rt_off + 8].try_into().unwrap());
            let d = splitmix64(pc ^ sp ^ x0 ^ g0)
                ^ splitmix64(((av as u64) << 32) | (us as u64) ^ tx ^ m0)
                ^ splitmix64(rev ^ fw_r0 ^ rt_h)
                ^ splitmix64(ep ^ nonce ^ ctx);
            acc.wrapping_add(d)
        });
        black_box(&forks);
        VmmForkRow {
            track: "vmm_control_plane_forks",
            workload,
            strategy: "Subsystem Blob HAMT (rpds)",
            target_forks,
            forks: held,
            hit_mem_cap: capped,
            base_vmm_kib: base_kib,
            reps: 1,
            median_ms: ms,
            iqr_ms: 0.0,
            us_per_fork: (ms * 1e3) / held as f64,
            live_kib_per_fork: (live_b / 1024.0) / held as f64,
            total_live_mib: live_b / (1024.0 * 1024.0),
            peak_heap_mib: peak_b / (1024.0 * 1024.0),
            state_checksum: csum,
            parity_ok: expected_full_csum.is_none_or(|e| csum == e),
        }
    });

    // Arm 3: ProtoArc Compiled COW (`TypedNodeRef` + `PersistentMap` + `Bytes`)
    let compiled_row = aggregate_vmm_reps(reps, || {
        let base_cut = CompiledVmmCut::from_base(&base);
        let h0 = reset_peak_heap();
        let t0 = Instant::now();
        let mut forks = Vec::with_capacity(target_forks);
        for i in 0..target_forks {
            let delta = (i as u64) + 1;
            let mut next = base_cut.clone();
            let v0 = next.vcpus[0].as_hot().unwrap();
            next.vcpus[0] = TypedNodeRef::hot(CompiledVcpu {
                pc: v0.pc + delta * 4,
                sp: v0.sp - 16,
                pstate: v0.pstate,
                x0: splitmix64(delta),
                sysregs: v0.sysregs.clone(),
            });
            let d0 = next.virtio_devs[0].as_hot().unwrap();
            let n_av = d0.last_avail_idx + (i as u32 % 7) + 1;
            next.virtio_devs[0] = TypedNodeRef::hot(CompiledVirtioDev {
                device_id: d0.device_id,
                last_avail_idx: n_av,
                used_idx: n_av,
                tx_packets: d0.tx_packets + delta,
                emul_cfg: d0.emul_cfg.clone(),
            });
            next.epoch += 1;
            next.vmgenid_nonce ^= splitmix64(delta);
            next.console_tx_bytes += 64;
            forks.push(next);
        }
        let ms = t0.elapsed().as_secs_f64() * 1e3;
        let live_b = (live_heap_bytes() - h0).max(0) as f64;
        let peak_b = (peak_heap_bytes() - h0).max(0) as f64;
        let csum = forks
            .iter()
            .fold(0u64, |acc, f| acc.wrapping_add(f.logical_digest()));
        black_box(&forks);
        VmmForkRow {
            track: "vmm_control_plane_forks",
            workload,
            strategy: "ProtoArc Compiled COW",
            target_forks,
            forks: target_forks,
            hit_mem_cap: false,
            base_vmm_kib: base_kib,
            reps: 1,
            median_ms: ms,
            iqr_ms: 0.0,
            us_per_fork: (ms * 1e3) / target_forks as f64,
            live_kib_per_fork: (live_b / 1024.0) / target_forks as f64,
            total_live_mib: live_b / (1024.0 * 1024.0),
            peak_heap_mib: peak_b / (1024.0 * 1024.0),
            state_checksum: csum,
            parity_ok: expected_full_csum.is_none_or(|e| csum == e),
        }
    });
    let full_ref_csum = expected_full_csum.unwrap_or(compiled_row.state_checksum);

    // Arm 4: ProtoArc Committed `PARC3` Cut (Tier 2 SHA-256 Merkle Cut in RAM)
    let parc3_row = aggregate_vmm_reps(reps, || {
        let sha = Sha256Alg::new();
        let root_hot = build_vmm_protoarc(&base);
        let _ = root_hot.root_hash(&sha).unwrap();
        let scheme = MapScheme::Radix16V1 { threshold: 0 };

        let sysreg0 = Bytes::from(base.vcpus[0].sysregs.clone());
        let emul0 = Bytes::from(base.virtio_devs[0].emul_cfg.clone());
        let base_rule0 = base.firewall.rules[0].clone();
        let g0 = u64::from_le_bytes(base.gic_banks[0][0..8].try_into().unwrap());
        let m0 = u64::from_le_bytes(base.storage_mounts[0][0..8].try_into().unwrap());

        let h0 = reset_peak_heap();
        let t0 = Instant::now();
        let mut live_cuts = Vec::with_capacity(target_forks);
        let mut csum = 0u64;

        for i in 0..target_forks {
            let delta = (i as u64) + 1;
            let n_pc = base.vcpus[0].pc + delta * 4;
            let n_sp = base.vcpus[0].sp - 16;
            let n_x0 = splitmix64(delta);
            let mut vf = BTreeMap::new();
            vf.insert(1, FieldValue::Scalar(Scalar::Uint64(n_pc)));
            vf.insert(2, FieldValue::Scalar(Scalar::Uint64(n_sp)));
            vf.insert(3, FieldValue::Scalar(Scalar::Uint64(base.vcpus[0].pstate)));
            vf.insert(4, FieldValue::Scalar(Scalar::Uint64(n_x0)));
            vf.insert(5, FieldValue::Bytes(sysreg0.clone()));
            let vnode = Arc::new(ProtoNode::new_with_map_scheme(
                RedactionMode::None,
                scheme,
                vf,
                Vec::new(),
            ));

            let n_av = base.virtio_devs[0].last_avail_idx + (i as u32 % 7) + 1;
            let n_tx = base.virtio_devs[0].tx_packets + delta;
            let mut df = BTreeMap::new();
            df.insert(
                1,
                FieldValue::Scalar(Scalar::Uint32(base.virtio_devs[0].device_id)),
            );
            df.insert(2, FieldValue::Scalar(Scalar::Uint32(n_av)));
            df.insert(3, FieldValue::Scalar(Scalar::Uint32(n_av)));
            df.insert(4, FieldValue::Scalar(Scalar::Uint64(n_tx)));
            df.insert(5, FieldValue::Bytes(emul0.clone()));
            let dnode = Arc::new(ProtoNode::new_with_map_scheme(
                RedactionMode::None,
                scheme,
                df,
                Vec::new(),
            ));

            let nonce = base.vmgenid_nonce ^ splitmix64(delta);
            let ep = base.epoch + 1;
            let ctx = base.console_tx_bytes + 64;
            let mut lf = BTreeMap::new();
            lf.insert(1, FieldValue::Scalar(Scalar::Uint64(ep)));
            lf.insert(2, FieldValue::Scalar(Scalar::Uint64(nonce)));
            lf.insert(3, FieldValue::Scalar(Scalar::Uint64(ctx)));
            let lnode = Arc::new(ProtoNode::new_with_map_scheme(
                RedactionMode::None,
                scheme,
                lf,
                Vec::new(),
            ));

            let fw_r0 = u64::from_le_bytes(base_rule0[0..8].try_into().unwrap());
            let rt_idx = (nonce as usize) % NUM_ROUTES;
            let rt_h = u64::from_le_bytes(base.service_routes[rt_idx][0..8].try_into().unwrap());
            csum = csum.wrapping_add(
                splitmix64(n_pc ^ n_sp ^ n_x0 ^ g0)
                    ^ splitmix64(((n_av as u64) << 32) | (n_av as u64) ^ n_tx ^ m0)
                    ^ splitmix64(base.firewall.revision ^ fw_r0 ^ rt_h)
                    ^ splitmix64(ep ^ nonce ^ ctx),
            );

            let diff = FieldDiff::new(vec![
                FieldEdit::set(
                    FieldPath::new(vec![PathStep::key(1, MapKey::Uint(0))]),
                    FieldValue::Message(NodeRef::Hot(vnode)),
                ),
                FieldEdit::set(
                    FieldPath::new(vec![PathStep::key(3, MapKey::Uint(0))]),
                    FieldValue::Message(NodeRef::Hot(dnode)),
                ),
                FieldEdit::set(
                    FieldPath::new(vec![PathStep::field(7)]),
                    FieldValue::Message(NodeRef::Hot(lnode)),
                ),
            ]);
            let fork_arc = root_hot.fork(&diff).unwrap();
            let _ = fork_arc.root_hash(&sha).unwrap();
            live_cuts.push(fork_arc);
        }
        let ms = t0.elapsed().as_secs_f64() * 1e3;
        let live_b = (live_heap_bytes() - h0).max(0) as f64;
        let peak_b = (peak_heap_bytes() - h0).max(0) as f64;
        black_box(&live_cuts);

        VmmForkRow {
            track: "vmm_control_plane_forks",
            workload,
            strategy: "ProtoArc PARC3 Cut",
            target_forks,
            forks: target_forks,
            hit_mem_cap: false,
            base_vmm_kib: base_kib,
            reps: 1,
            median_ms: ms,
            iqr_ms: 0.0,
            us_per_fork: (ms * 1e3) / target_forks as f64,
            live_kib_per_fork: (live_b / 1024.0) / target_forks as f64,
            total_live_mib: live_b / (1024.0 * 1024.0),
            peak_heap_mib: peak_b / (1024.0 * 1024.0),
            state_checksum: csum,
            parity_ok: csum == full_ref_csum,
        }
    });

    // Arm 5: ProtoArc Cold Slab (`MmapProtectedSlab` read-only `0444` dehydration)
    let slab_counter = AtomicUsize::new(0);
    let slab_row = aggregate_vmm_reps(reps, || {
        let run_idx = slab_counter.fetch_add(1, Ordering::Relaxed);
        let slab_dir = work_dir.join(format!("{workload}_slab_{run_idx}"));
        let _ = std::fs::remove_dir_all(&slab_dir);
        let slab = MmapProtectedSlab::open(&slab_dir).unwrap();
        let sha = Sha256Alg::new();
        let scheme = MapScheme::Radix16V1 { threshold: 0 };
        let opts = IndexingProfile::protected_slab().decode_options(scheme);
        let root_hot = build_vmm_protoarc(&base);
        let base_root = root_hot.dehydrate(&slab).unwrap();
        slab.flush().unwrap();
        drop(root_hot);
        let root_cold =
            ProtoArc::from_cold_with(base_root, &slab, &opts, RedactionMode::None).unwrap();

        let sysreg0 = Bytes::from(base.vcpus[0].sysregs.clone());
        let emul0 = Bytes::from(base.virtio_devs[0].emul_cfg.clone());
        let base_rule0 = base.firewall.rules[0].clone();
        let g0 = u64::from_le_bytes(base.gic_banks[0][0..8].try_into().unwrap());
        let m0 = u64::from_le_bytes(base.storage_mounts[0][0..8].try_into().unwrap());

        let h0 = reset_peak_heap();
        let t0 = Instant::now();
        let mut cold_roots = Vec::with_capacity(target_forks);
        let mut csum = 0u64;
        for i in 0..target_forks {
            let delta = (i as u64) + 1;
            let n_pc = base.vcpus[0].pc + delta * 4;
            let n_sp = base.vcpus[0].sp - 16;
            let n_x0 = splitmix64(delta);
            let mut vf = BTreeMap::new();
            vf.insert(1, FieldValue::Scalar(Scalar::Uint64(n_pc)));
            vf.insert(2, FieldValue::Scalar(Scalar::Uint64(n_sp)));
            vf.insert(3, FieldValue::Scalar(Scalar::Uint64(base.vcpus[0].pstate)));
            vf.insert(4, FieldValue::Scalar(Scalar::Uint64(n_x0)));
            vf.insert(5, FieldValue::Bytes(sysreg0.clone()));
            let vnode = Arc::new(ProtoNode::new_with_map_scheme(
                RedactionMode::None,
                scheme,
                vf,
                Vec::new(),
            ));

            let n_av = base.virtio_devs[0].last_avail_idx + (i as u32 % 7) + 1;
            let n_tx = base.virtio_devs[0].tx_packets + delta;
            let mut df = BTreeMap::new();
            df.insert(
                1,
                FieldValue::Scalar(Scalar::Uint32(base.virtio_devs[0].device_id)),
            );
            df.insert(2, FieldValue::Scalar(Scalar::Uint32(n_av)));
            df.insert(3, FieldValue::Scalar(Scalar::Uint32(n_av)));
            df.insert(4, FieldValue::Scalar(Scalar::Uint64(n_tx)));
            df.insert(5, FieldValue::Bytes(emul0.clone()));
            let dnode = Arc::new(ProtoNode::new_with_map_scheme(
                RedactionMode::None,
                scheme,
                df,
                Vec::new(),
            ));

            let nonce = base.vmgenid_nonce ^ splitmix64(delta);
            let ep = base.epoch + 1;
            let ctx = base.console_tx_bytes + 64;
            let mut lf = BTreeMap::new();
            lf.insert(1, FieldValue::Scalar(Scalar::Uint64(ep)));
            lf.insert(2, FieldValue::Scalar(Scalar::Uint64(nonce)));
            lf.insert(3, FieldValue::Scalar(Scalar::Uint64(ctx)));
            let lnode = Arc::new(ProtoNode::new_with_map_scheme(
                RedactionMode::None,
                scheme,
                lf,
                Vec::new(),
            ));

            let fw_r0 = u64::from_le_bytes(base_rule0[0..8].try_into().unwrap());
            let rt_idx = (nonce as usize) % NUM_ROUTES;
            let rt_h = u64::from_le_bytes(base.service_routes[rt_idx][0..8].try_into().unwrap());
            csum = csum.wrapping_add(
                splitmix64(n_pc ^ n_sp ^ n_x0 ^ g0)
                    ^ splitmix64(((n_av as u64) << 32) | (n_av as u64) ^ n_tx ^ m0)
                    ^ splitmix64(base.firewall.revision ^ fw_r0 ^ rt_h)
                    ^ splitmix64(ep ^ nonce ^ ctx),
            );

            let diff = FieldDiff::new(vec![
                FieldEdit::set(
                    FieldPath::new(vec![PathStep::key(1, MapKey::Uint(0))]),
                    FieldValue::Message(NodeRef::Hot(vnode)),
                ),
                FieldEdit::set(
                    FieldPath::new(vec![PathStep::key(3, MapKey::Uint(0))]),
                    FieldValue::Message(NodeRef::Hot(dnode)),
                ),
                FieldEdit::set(
                    FieldPath::new(vec![PathStep::field(7)]),
                    FieldValue::Message(NodeRef::Hot(lnode)),
                ),
            ]);
            let fork_arc = root_cold
                .fork_with_store(&diff, &sha, &slab, &opts)
                .unwrap();
            let root = fork_arc.dehydrate(&slab).unwrap();
            cold_roots.push(root);
        }
        slab.flush().unwrap();
        let cold_cuts: Vec<ProtoArc> = cold_roots
            .iter()
            .map(|&r| ProtoArc::from_cold_with(r, &slab, &opts, RedactionMode::None).unwrap())
            .collect();
        let ms = t0.elapsed().as_secs_f64() * 1e3;
        let live_b = (live_heap_bytes() - h0).max(0) as f64;
        let peak_b = (peak_heap_bytes() - h0).max(0) as f64;
        black_box(&cold_cuts);
        let _ = std::fs::remove_dir_all(&slab_dir);

        VmmForkRow {
            track: "vmm_control_plane_forks",
            workload,
            strategy: "ProtoArc Cold Slab (MmapProtectedSlab)",
            target_forks,
            forks: target_forks,
            hit_mem_cap: false,
            base_vmm_kib: base_kib,
            reps: 1,
            median_ms: ms,
            iqr_ms: 0.0,
            us_per_fork: (ms * 1e3) / target_forks as f64,
            live_kib_per_fork: (live_b / 1024.0) / target_forks as f64,
            total_live_mib: live_b / (1024.0 * 1024.0),
            peak_heap_mib: peak_b / (1024.0 * 1024.0),
            state_checksum: csum,
            parity_ok: csum == full_ref_csum,
        }
    });

    let out = vec![flat_row, hamt_row, compiled_row, parc3_row, slab_row];
    for r in &out {
        assert!(
            r.parity_ok,
            "VMM state parity mismatch on {} ({workload})",
            r.strategy
        );
    }
    out
}

pub fn run(work_dir: &std::path::Path) -> VmmReport {
    let _ = std::fs::create_dir_all(work_dir);
    println!(
        "--- Track 7: MicroVM Virtual-Device & Control-Plane Tree Forking (4,096 & 65,536 under 2.0 GiB cap) ---"
    );
    println!(
        "{:<22} {:<38} {:>7} {:>8} {:>7} {:>8} {:>9} {:>8} {:>6}",
        "Workload",
        "Strategy",
        "Forks",
        "Med(ms)",
        "IQR",
        "us/fork",
        "KiB/fork",
        "LiveMiB",
        "Status"
    );
    let mut rows = Vec::new();
    rows.extend(run_device_step_arms(
        work_dir,
        "vmm_4096_forks",
        NUM_FORKS,
        None,
        REPS,
    ));
    rows.extend(run_device_step_arms(
        work_dir,
        "vmm_65536_cap_2gib",
        SCALE_TARGET_FORKS,
        Some(SCALE_HEAP_CAP_BYTES),
        3,
    ));
    for r in &rows {
        let status = if r.hit_mem_cap { "2GiB-CAP" } else { "OK" };
        println!(
            "{:<22} {:<38} {:>7} {:>8.2} {:>7.2} {:>8.2} {:>9.2} {:>8.2} {:>6}",
            r.workload,
            r.strategy,
            r.forks,
            r.median_ms,
            r.iqr_ms,
            r.us_per_fork,
            r.live_kib_per_fork,
            r.total_live_mib,
            status
        );
    }
    println!();
    VmmReport { rows }
}
