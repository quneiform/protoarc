//! The consumer path for a per-block market record declared as Rust structs: the same
//! descriptor and bytes as the hand-written `proto/example/market/v1/*.proto`, then
//! encode → `protoarc_wire::from_wire` → read back by typed path constants.

use buffa::{Message as _, MessageField};
use buffa_descriptor::DescriptorPool;
use buffa_descriptor::generated::descriptor::FileDescriptorSet;
use protoarc_rule::{FieldPath, RedactionMode, Scalar};
use protoarc_schema::{Described, Path, Schema};
use protoarc_schema_conformance::FIXTURES_FDS;
use protoarc_schema_conformance::generated::example::market::v1 as buffa_market;
use protoarc_tree::FieldValue;
use protoarc_wire::PathElement;
use protoarc_wire::descriptor_path::resolve_field_path;

/// The band a MAST's price is held within, in basis points of its NAV.
#[derive(Schema, Debug, Clone, PartialEq)]
#[schema(name = "example.market.v1.Band")]
pub struct Band {
    #[schema(tag = 1)]
    pub lower_bps: i64,
    #[schema(tag = 2)]
    pub upper_bps: i64,
}

/// A reference price for an asset, from outside the pools.
#[derive(Schema, Debug, Clone, PartialEq)]
#[schema(name = "example.market.v1.Reference")]
pub struct Reference {
    #[schema(tag = 1)]
    pub asset: String,
    /// Parts per billion of the quote unit.
    #[schema(tag = 2)]
    pub price_ppb: u64,
}

/// One pool at a block.
#[derive(Schema, Debug, Clone, PartialEq)]
#[schema(name = "example.market.v1.Pool")]
pub struct Pool {
    #[schema(tag = 1)]
    pub address: Vec<u8>,
    #[schema(tag = 2)]
    pub base: String,
    #[schema(tag = 3)]
    pub quote: String,
    #[schema(tag = 4)]
    pub price_ppb: u64,
    /// Quote units the pool holds within its band.
    #[schema(tag = 5)]
    pub depth: u64,
}

/// One MAST at a block.
#[derive(Schema, Debug, Clone, PartialEq)]
#[schema(name = "example.market.v1.Mast")]
pub struct Mast {
    #[schema(tag = 1)]
    pub symbol: String,
    #[schema(tag = 2)]
    pub nav_ppb: u64,
    /// Price less NAV, in basis points of NAV; negative below.
    #[schema(tag = 3)]
    pub deviation_bps: i64,
    #[schema(tag = 4)]
    pub band: Option<Band>,
}

/// What the market held at one block: integers only.
#[derive(Schema, Debug, Clone, PartialEq)]
#[schema(name = "example.market.v1.Market")]
pub struct Market {
    #[schema(tag = 1)]
    pub block: u64,
    #[schema(tag = 2)]
    pub references: Vec<Reference>,
    #[schema(tag = 3)]
    pub pools: Vec<Pool>,
    #[schema(tag = 4)]
    pub masts: Vec<Mast>,
}

/// Typed path constants, nested through lists and messages.
const BLOCK: Path<Market, u64> = Market::paths().block();
const SECOND_POOL_PRICE: Path<Market, u64> = Market::paths().pools_at(1).price_ppb();
const FIRST_MAST_DEVIATION: Path<Market, i64> = Market::paths().masts_at(0).deviation_bps();
const FIRST_MAST_BAND_LOWER: Path<Market, i64> = Market::paths().masts_at(0).band().lower_bps();
const FIRST_MAST_BAND: Path<Market, Band> = Market::paths().masts_at(0).band().path();
const POOLS: Path<Market, Vec<Pool>> = Market::paths().pools();

fn market() -> Market {
    Market {
        block: 21_000_123,
        references: vec![Reference {
            asset: "USD".to_owned(),
            price_ppb: 1_000_000_000,
        }],
        pools: vec![
            Pool {
                address: vec![0xaa; 20],
                base: "mUSD".to_owned(),
                quote: "USDC".to_owned(),
                price_ppb: 999_800_000,
                depth: 5_000_000,
            },
            Pool {
                address: vec![0xbb; 20],
                base: "mUSD".to_owned(),
                quote: "DAI".to_owned(),
                price_ppb: 1_000_300_000,
                depth: 750_000,
            },
        ],
        masts: vec![Mast {
            symbol: "mUSD".to_owned(),
            nav_ppb: 1_000_000_000,
            deviation_bps: -2,
            band: Some(Band {
                lower_bps: -50,
                upper_bps: 50,
            }),
        }],
    }
}

fn buffa_value(m: &Market) -> buffa_market::Market {
    buffa_market::Market {
        block: m.block,
        references: m
            .references
            .iter()
            .map(|r| buffa_market::Reference {
                asset: r.asset.clone(),
                price_ppb: r.price_ppb,
                ..Default::default()
            })
            .collect(),
        pools: m
            .pools
            .iter()
            .map(|p| buffa_market::Pool {
                address: p.address.clone(),
                base: p.base.clone(),
                quote: p.quote.clone(),
                price_ppb: p.price_ppb,
                depth: p.depth,
                ..Default::default()
            })
            .collect(),
        masts: m
            .masts
            .iter()
            .map(|t| buffa_market::Mast {
                symbol: t.symbol.clone(),
                nav_ppb: t.nav_ppb,
                deviation_bps: t.deviation_bps,
                band: match &t.band {
                    Some(b) => MessageField::some(buffa_market::Band {
                        lower_bps: b.lower_bps,
                        upper_bps: b.upper_bps,
                        ..Default::default()
                    }),
                    None => MessageField::none(),
                },
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    }
}

#[test]
fn market_matches_the_hand_written_proto() {
    let protoc = FileDescriptorSet::decode_from_slice(FIXTURES_FDS).expect("fixtures");
    let canonical_derived =
        protoarc_schema::canonical_set(&Market::file_set().expect("set"), Market::TYPE.full_name)
            .expect("derived canonical set");
    let canonical_protoc = protoarc_schema::canonical_set(&protoc, Market::TYPE.full_name)
        .expect("protoc canonical set");
    assert_eq!(canonical_derived, canonical_protoc);
    assert_eq!(
        Market::identity().expect("identity"),
        protoarc_schema::identity_of(&protoc, Market::TYPE.full_name).expect("protoc identity")
    );

    let value = market();
    assert_eq!(value.encode(), buffa_value(&value).encode_to_vec());
    assert_eq!(Market::decode(&value.encode()).expect("decode"), value);
}

#[test]
fn encode_lower_and_read_back_by_path() {
    let value = market();
    let pool = protoarc_schema::pool_of::<Market>().expect("pool");
    let arc = protoarc_schema::lower(&pool, &value, RedactionMode::None).expect("lower");

    let read = |path: FieldPath| arc.get(&path).expect("exact path").cloned();
    assert_eq!(
        read(BLOCK.into()),
        Some(FieldValue::Scalar(Scalar::Uint64(21_000_123)))
    );
    assert_eq!(
        read(SECOND_POOL_PRICE.into()),
        Some(FieldValue::Scalar(Scalar::Uint64(1_000_300_000)))
    );
    assert_eq!(
        read(FIRST_MAST_DEVIATION.into()),
        Some(FieldValue::Scalar(Scalar::Int64(-2)))
    );
    assert_eq!(
        read(FIRST_MAST_BAND_LOWER.into()),
        Some(FieldValue::Scalar(Scalar::Int64(-50)))
    );
    assert!(matches!(
        read(FIRST_MAST_BAND.into()),
        Some(FieldValue::Message(_))
    ));
    assert!(matches!(read(POOLS.into()), Some(FieldValue::Repeated(list)) if list.len() == 2));

    // The same root as protoc's descriptor gives the same bytes.
    let protoc_pool = DescriptorPool::decode(FIXTURES_FDS).expect("protoc pool");
    let protoc_arc = protoarc_wire::from_wire(
        &protoc_pool,
        protoc_pool
            .message_by_name("example.market.v1.Market")
            .expect("Market"),
        &buffa_value(&value).encode_to_vec(),
        RedactionMode::None,
    )
    .expect("from_wire");
    assert_eq!(arc.tree_hash(), protoc_arc.tree_hash());

    let raised: Market = protoarc_schema::raise(&pool, &arc).expect("raise");
    assert_eq!(raised, value);
}

#[test]
fn paths_are_exactly_protoarcs_paths() {
    // Each typed path, read through protoarc's own resolver against the derived descriptor,
    // gives the same canonical path, and back the same numbered path: nothing is lost.
    let pool = protoarc_schema::pool_of::<Market>().expect("pool");
    let paths: [(FieldPath, protoarc_wire::CanonicalFieldPath); 5] = [
        (BLOCK.into(), BLOCK.into()),
        (SECOND_POOL_PRICE.into(), SECOND_POOL_PRICE.into()),
        (FIRST_MAST_DEVIATION.into(), FIRST_MAST_DEVIATION.into()),
        (FIRST_MAST_BAND_LOWER.into(), FIRST_MAST_BAND_LOWER.into()),
        (FIRST_MAST_BAND.into(), FIRST_MAST_BAND.into()),
    ];
    for (numbered, canonical) in paths {
        let elements = PathElement::from_structural(&numbered).expect("elements");
        let (_, resolved) = resolve_field_path(&pool, Market::TYPE.full_name, &elements, false)
            .expect("protoarc resolves the derived path");
        assert_eq!(resolved, canonical);
        assert_eq!(canonical.to_structural().expect("structural"), numbered);
    }
    assert_eq!(
        SECOND_POOL_PRICE.to_field_path(),
        FieldPath::new(vec![
            protoarc_rule::PathStep::index(3, 1),
            protoarc_rule::PathStep::field(4),
        ])
    );
}
