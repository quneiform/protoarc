//! Commitment format v2, kept unexported for the v2 → v3 migration (core/E5.1.2): its domain
//! tags, block magics and a node block reader. A v3 reader refuses v2 blocks by their magic
//! ([`crate::BlockKind::from_magic`]); the migration reads them here, verifies them under the
//! v2 tags and re-roots them under v3. Format v2 has no list collections: its node body
//! grammar is format v3's without the `0x10` kind and without v3's bound on inline lists, so
//! the body decoder is shared with that bound lifted.

#![allow(dead_code)]

#[cfg(feature = "alloc")]
use crate::codec::{DecodedNode, DecodedValue, decode_node_body_bounded};
use crate::error::RuleError;
use crate::hasher::HasherAlg;
use crate::types::{NodeKind, TreeHash};

pub(crate) const TAG_MESSAGE: &[u8] = b"protoarc:v2:message";
pub(crate) const TAG_BUCKET: &[u8] = b"protoarc:v2:bucket";
pub(crate) const TAG_COLLECTION: &[u8] = b"protoarc:v2:collection";
pub(crate) const TAG_BYTES_ROOT: &[u8] = b"protoarc:v2:bytes";
pub(crate) const TAG_BYTES_CHUNK_LEAF: &[u8] = b"protoarc:v2:bytes:leaf";
pub(crate) const TAG_BYTES_CHUNK_NODE: &[u8] = b"protoarc:v2:bytes:node";
pub(crate) const TAG_STRING_ROOT: &[u8] = b"protoarc:v2:string";
pub(crate) const TAG_STRING_CHUNK_LEAF: &[u8] = b"protoarc:v2:string:leaf";
pub(crate) const TAG_STRING_CHUNK_NODE: &[u8] = b"protoarc:v2:string:node";
pub(crate) const TAG_MAP_KEY: &[u8] = b"protoarc:v2:mapkey";

pub(crate) const MAGIC_MESSAGE: &[u8; 4] = b"PAB3";
pub(crate) const MAGIC_BUCKET: &[u8; 4] = b"PABB";
pub(crate) const MAGIC_CHUNK_LEAF: &[u8; 4] = b"PABL";
pub(crate) const MAGIC_CHUNK_NODE: &[u8; 4] = b"PABN";
pub(crate) const MAGIC_CHUNK_ROOT: &[u8; 4] = b"PABR";

/// The node kind of a v2 node block's magic.
pub(crate) fn node_kind(magic: &[u8]) -> Result<NodeKind, RuleError> {
    if magic == MAGIC_MESSAGE {
        Ok(NodeKind::Message)
    } else if magic == MAGIC_BUCKET {
        Ok(NodeKind::Bucket)
    } else {
        Err(RuleError::InvalidMagic)
    }
}

/// The v2 digest of a node body.
pub(crate) fn hash_node_body(alg: &dyn HasherAlg, kind: NodeKind, body: &[u8]) -> TreeHash {
    let tag = match kind {
        NodeKind::Message => TAG_MESSAGE,
        NodeKind::Bucket => TAG_BUCKET,
    };
    alg.hash_parts(&[tag, body])
}

/// Verify a v2 node block against `expected` under the v2 tags and decode it.
#[cfg(feature = "alloc")]
pub(crate) fn decode_node_block(
    expected: TreeHash,
    block: &[u8],
    alg: &dyn HasherAlg,
    max_depth: Option<usize>,
) -> Result<DecodedNode, RuleError> {
    if block.len() < 4 {
        return Err(RuleError::UnexpectedEof);
    }
    let (magic, body) = block.split_at(4);
    let kind = node_kind(magic)?;
    if hash_node_body(alg, kind, body) != expected {
        return Err(RuleError::BlockDigestMismatch);
    }
    let node = decode_node_body_bounded(kind, body, max_depth, None)?;
    if node
        .fields
        .values()
        .any(|v| matches!(v, DecodedValue::Collection { .. }))
    {
        return Err(RuleError::InvalidFieldKindTag(0x10));
    }
    Ok(node)
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use crate::hasher::Sha256Alg;
    use crate::types::Scalar;

    /// The v2 message block of `crates/protoarc-tree/tests/v2_refused.rs`.
    const V2_MESSAGE: &str = "5041423302010207000000020ad3a15250aa4f96dfc70b386f007a51357667168f231ce3a5d5a330daafaaed0600";
    const V2_MESSAGE_HASH: &str =
        "5d2be1424b7201718894552cfe45b6dab2b57db0396050940d5d3f7f6d35d234";

    fn unhex(s: &str) -> alloc::vec::Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn a_v2_message_block_verifies_and_decodes_under_the_v2_tags() {
        let block = unhex(V2_MESSAGE);
        let hash = TreeHash::sha256(unhex(V2_MESSAGE_HASH).try_into().unwrap());
        let node = decode_node_block(hash, &block, &Sha256Alg::new(), Some(64)).unwrap();
        assert_eq!(node.kind, NodeKind::Message);
        assert_eq!(
            node.fields.get(&1),
            Some(&DecodedValue::Scalar(Scalar::Int32(7)))
        );
        assert!(matches!(
            node.fields.get(&2),
            Some(DecodedValue::BytesTree(_))
        ));
        // The v3 reader refuses the same block by its magic.
        assert_eq!(
            crate::codec::decode_node_block(&block, Some(64)),
            Err(RuleError::UnsupportedFormatVersion { version: 2 })
        );
    }

    /// Format v2 has no collections, so its lists of any length are inline; the v3 bound on
    /// inline lists does not apply to a v2 block.
    #[test]
    fn a_v2_block_keeps_an_inline_list_above_the_v3_threshold() {
        let mut body = alloc::vec![0x01, 0x01, 0x0E, 0x11];
        for i in 0..17i32 {
            body.push(0x02);
            body.extend_from_slice(&i.to_le_bytes());
        }
        body.push(0);
        let alg = Sha256Alg::new();
        let hash = hash_node_body(&alg, NodeKind::Message, &body);
        let mut block = MAGIC_MESSAGE.to_vec();
        block.extend_from_slice(&body);
        let node = decode_node_block(hash, &block, &alg, Some(64)).unwrap();
        let Some(DecodedValue::Repeated(items)) = node.fields.get(&1) else {
            panic!("an inline list");
        };
        assert_eq!(items.len(), 17);
    }
}
