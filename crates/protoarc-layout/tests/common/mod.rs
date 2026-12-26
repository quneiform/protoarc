// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The test schemas, the ABI of each fixture target, and the symbols of the fixture objects.
#![allow(dead_code)]

use buffa_descriptor::{DescriptorPool, MessageDescriptor};
use object::{Object, ObjectSection, ObjectSymbol};
use protoarc_arcstar::{
    Abi, BitOrder, ByteOrder, Decoded, How, Layout, Lowering, Placed, Placement, Refusal, Sized,
    Source,
};
use protoarc_layout::{LayoutError, LayoutScheme, from_layout};
use protoarc_tree::RedactionMode;

pub fn pool() -> DescriptorPool {
    DescriptorPool::decode(include_bytes!(concat!(
        env!("OUT_DIR"),
        "/layout-tests.fds"
    )))
    .expect("test pool")
}

pub fn message<'a>(pool: &'a DescriptorPool, name: &str) -> &'a MessageDescriptor {
    pool.message_by_name(&format!("layout.test.{name}"))
        .unwrap_or_else(|| panic!("no message {name}"))
}

#[derive(Clone, Copy, Debug)]
pub struct Target {
    pub triple: &'static str,
    pub big: bool,
    pub word: u32,
    pub int64_align: u32,
    /// 0 where no fixture has an integer above 64 bits.
    pub wide_unit: u32,
}

const fn target(
    triple: &'static str,
    big: bool,
    word: u32,
    int64_align: u32,
    wide_unit: u32,
) -> Target {
    Target {
        triple,
        big,
        word,
        int64_align,
        wide_unit,
    }
}

pub const TARGETS: [Target; 9] = [
    target("armv7-none-eabi", false, 4, 8, 8),
    target("armebv7-none-eabi", true, 4, 8, 8),
    target("aarch64-none-elf", false, 8, 8, 16),
    target("aarch64_be-none-elf", true, 8, 8, 16),
    target("x86_64-unknown-linux-gnu", false, 8, 8, 8),
    target("i386-unknown-linux-gnu", false, 4, 4, 4),
    target("riscv64gc-unknown-none-elf", false, 8, 8, 0),
    target("riscv32imac-unknown-none-elf", false, 4, 8, 0),
    target("wasm32-unknown-unknown", false, 4, 8, 0),
];

pub fn named(triple: &str) -> Target {
    *TARGETS
        .iter()
        .find(|t| t.triple == triple)
        .unwrap_or_else(|| panic!("no target {triple}"))
}

impl Target {
    pub fn abi(&self) -> Abi {
        Abi {
            byte_order: if self.big {
                ByteOrder::BIG
            } else {
                ByteOrder::LITTLE
            }
            .into(),
            pointer_bytes: self.word,
            long_bytes: self.word,
            int64_align: self.int64_align,
            wide_unit: self.wide_unit,
            bit_field_order: if self.big {
                BitOrder::HIGH_FIRST
            } else {
                BitOrder::LOW_FIRST
            }
            .into(),
            ..Default::default()
        }
    }

    pub fn scheme(&self) -> LayoutScheme {
        LayoutScheme::new(abi_lowering(self.abi())).expect("ABI scheme")
    }
}

pub fn lowering(source: Option<Source>) -> Lowering {
    Lowering {
        how: Some(How::Layout(Box::new(Layout {
            source,
            ..Default::default()
        }))),
        ..Default::default()
    }
}

pub fn abi_lowering(abi: Abi) -> Lowering {
    lowering(Some(Source::Abi(Box::new(abi))))
}

/// `(message, bytes)` and `(message, field, bit offset, bit size)`.
pub fn placed_lowering(sizes: &[(&str, u64)], fields: &[(&str, u32, u64, u64)]) -> Lowering {
    lowering(Some(Source::Placed(Box::new(Placement {
        fields: fields
            .iter()
            .map(|&(message, number, bit_offset, bit_size)| Placed {
                message: format!("layout.test.{message}"),
                number,
                bit_offset,
                bit_size,
                ..Default::default()
            })
            .collect(),
        messages: sizes
            .iter()
            .map(|&(message, bytes)| Sized {
                message: format!("layout.test.{message}"),
                bytes,
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    }))))
}

pub fn decode(
    scheme: &LayoutScheme,
    pool: &DescriptorPool,
    name: &str,
    bytes: &[u8],
) -> Result<Decoded, LayoutError> {
    from_layout(
        scheme,
        pool,
        message(pool, name),
        bytes,
        0,
        RedactionMode::None,
    )
}

#[track_caller]
pub fn refusal<T: std::fmt::Debug>(result: Result<T, LayoutError>) -> Refusal {
    match result {
        Err(LayoutError::Refused(refusal)) => refusal,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// The one refusal expected of `result`, as `(at, path)`.
#[track_caller]
pub fn refused_at<T: std::fmt::Debug>(result: Result<T, LayoutError>) -> (u64, String) {
    let refusal = refusal(result);
    (refusal.at, refusal.path.to_string())
}

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn words(bytes: &[u8], big: bool) -> Vec<u64> {
    bytes
        .chunks(4)
        .map(|c| {
            let c: [u8; 4] = c.try_into().unwrap();
            u64::from(if big {
                u32::from_be_bytes(c)
            } else {
                u32::from_le_bytes(c)
            })
        })
        .collect()
}

/// The bytes of symbol `data` and the 32-bit words of symbol `table` in object `prefix` + triple.
pub fn load(prefix: &str, target: &Target, data: &str, table: &str) -> (Vec<u8>, Vec<u64>) {
    if target.triple.starts_with("wasm") {
        // Two lines read out of an instantiated module's linear memory: REC, then OFFS.
        let text = String::from_utf8(fixture(&format!("{}.hex", target.triple))).unwrap();
        let mut lines = text.lines();
        let data = unhex(lines.next().unwrap());
        return (data, words(&unhex(lines.next().unwrap()), false));
    }
    let raw = fixture(&format!("{prefix}{}.o", target.triple));
    let file = object::File::parse(&*raw).unwrap();
    assert_eq!(file.is_little_endian(), !target.big);
    let symbol = |name: &str| {
        let symbol = file.symbols().find(|s| s.name() == Ok(name)).expect(name);
        let section = file
            .section_by_index(symbol.section_index().unwrap())
            .unwrap();
        let start = (symbol.address() - section.address()) as usize;
        section.data().unwrap()[start..start + symbol.size() as usize].to_vec()
    };
    (symbol(data), words(&symbol(table), target.big))
}

pub fn load_rec(target: &Target) -> (Vec<u8>, Vec<u64>) {
    load("", target, "REC", "OFFS")
}
