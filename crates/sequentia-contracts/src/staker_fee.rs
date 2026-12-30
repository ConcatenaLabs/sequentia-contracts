//! The protocol staker fee of the SeqDEX fills: `seqdex/order` version 4,
//! `seqdex/pool` version 3 and `seqdex/round-order` version 2.
//!
//! A fill's gross payment is `ceil(amount * num / den)`. By default,
//! `floor(gross * 5 / 10,000)` goes to the keyless `seqdex/fee-drip` version 1
//! covenant ([`crate::fee_drip`]) and the rest to the maker, both in the payment
//! asset. Covenant input `k` owns outputs `4k` to `4k+3`:
//!
//! | Output | What |
//! |---|---|
//! | `4k` | the taker's (the round's, in a round); never read |
//! | `4k+1` | the maker's credit, `gross - fee`; for a pool, its coin of the payment asset |
//! | `4k+2` | the remainder at the same script; for a pool, its coin of the asset it pays out |
//! | `4k+3` | the fee, when it is at least one atom; otherwise never read |
//!
//! At the default rate a gross under [`FEE_DIVISOR`] atoms owes no fee and makes no fee output. The
//! programs take one split for each gross and no other, so a caller builds the
//! amounts with [`required`] and [`split`]. For custom terms use [`set_fee_terms`]
//! and [`split_at`], paying the script returned by [`set_fee_terms`].
//!
//! # Cross-layout `MAKER` rule
//!
//! In `seqdex/order` version 4 and `seqdex/round-order` version 2, `MAKER`
//! **must** be the SHA-256 of a plain key/wallet payout `scriptPubKey` — never
//! a covenant script sharing the opposite output parity (in particular, never a
//! legacy 2-output covenant such as `seqdex/order` versions 1–3,
//! `seqdex/guarded-order` versions 1–2, `seqdex/round-order` version 1, or
//! `seqdex/pool` versions 1–2). At input `k >= 1`, output `4k + 1` equals
//! `2(2k) + 1`, the remainder slot of a 2-output covenant spent at input `2k`:
//! setting `MAKER` to that covenant's script lets its own remainder satisfy the
//! stride-4 order's credit. Use [`validate_maker_script`], [`OrderParams`] and
//! [`RoundOrderParams`] when constructing orders, and [`PoolParams`] (which
//! enforces `BASE != QUOTE`, matching the `seqdex/pool` version 3 program) when
//! constructing pools.

use std::collections::BTreeMap;

use crate::descriptor::{self, Descriptor, TreeDerived};
use crate::elements::hashes::{sha256, Hash};
use crate::elements::{AssetId, TxOut};
use crate::fee_drip;

/// The default fee, in basis points of the gross payment.
pub const FEE_BPS: u64 = 5;

/// Basis points in a whole.
pub const BPS_DENOMINATOR: u64 = 10_000;

/// `floor(gross * 5 / 10,000)` is `floor(gross / 2,000)`: the default
/// threshold for owing a fee.
pub const FEE_DIVISOR: u64 = BPS_DENOMINATOR / FEE_BPS;

/// Outputs a covenant input owns.
pub const OUTPUTS_PER_INPUT: u32 = 4;

/// A gross payment divided between the maker and the stakers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Split {
    /// What the taker pays: `maker + fee`.
    pub gross: u64,
    /// The maker's credit, at output `4k+1`.
    pub maker: u64,
    /// The staker fee, at output `4k+3` when it is not zero.
    pub fee: u64,
}

impl Split {
    /// The value of `FEE` in the fill's `PATH`: whether there is a fee output.
    #[must_use]
    pub const fn has_fee(self) -> bool {
        self.fee > 0
    }

    /// The default collector output for `asset`, or `None` when no fee is due.
    #[must_use]
    pub fn fee_output(self, asset: AssetId) -> Option<TxOut> {
        self.has_fee().then(|| fee_drip::utxo(asset, self.fee))
    }
}

/// The outputs of covenant input `k`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slots {
    /// `4k`: the taker's.
    pub taker: u32,
    /// `4k+1`: the maker's credit.
    pub credit: u32,
    /// `4k+2`: what stays in the covenant.
    pub rest: u32,
    /// `4k+3`: the staker fee.
    pub fee: u32,
}

/// The outputs covenant input `k` owns, or `None` past 32 bits.
#[must_use]
pub fn slots(k: u32) -> Option<Slots> {
    let taker = k.checked_mul(OUTPUTS_PER_INPUT)?;
    Some(Slots {
        taker,
        credit: taker.checked_add(1)?,
        rest: taker.checked_add(2)?,
        fee: taker.checked_add(3)?,
    })
}

/// The gross payment for `amount` at `num / den`: `ceil(amount * num / den)`.
///
/// An order's is `required(fill, RATE_NUM, RATE_DEN)`; a round order's
/// `required(fill, n, d)` at the round's rate; a pool's
/// `required(base_out, ASK_NUM, ASK_DEN)` of `QUOTE` when it sells, and
/// `required(quote_out, BID_DEN, BID_NUM)` of `BASE` when it buys.
///
/// # Errors
/// When `den` is zero or the payment does not fit in 64 bits: no such fill
/// exists.
pub fn required(amount: u64, num: u64, den: u64) -> Result<u64, String> {
    if den == 0 {
        return Err("the price has a zero denominator".into());
    }
    let gross = (u128::from(amount) * u128::from(num)).div_ceil(u128::from(den));
    u64::try_from(gross).map_err(|_| format!("a payment of {gross} atoms does not fit in 64 bits"))
}

/// Divides a gross payment between the maker and the stakers.
#[must_use]
pub const fn split(gross: u64) -> Split {
    split_validated(gross, FEE_BPS)
}

const fn split_validated(gross: u64, bps: u64) -> Split {
    // A validated rate is less than one whole, so fee <= gross.
    let fee = ((gross as u128 * bps as u128) / BPS_DENOMINATOR as u128) as u64;
    Split { gross, maker: gross - fee, fee }
}

fn validate_bps(bps: u64) -> Result<(), String> {
    if bps >= BPS_DENOMINATOR {
        return Err("FEE_BPS must be below 10000".into());
    }
    Ok(())
}

/// Set both fee terms on a descriptor parameter map and return the collector
/// script for the payment output.
///
/// # Errors
/// Rejects invalid fee rates or drip denominators.
pub fn set_fee_terms(
    params: &mut BTreeMap<String, String>,
    bps: u64,
    denom: u64,
) -> Result<crate::elements::Script, String> {
    validate_bps(bps)?;
    let collector = fee_drip::derive_output_for(denom)?;
    let bytes = descriptor::unhex_exact(&collector.script_pubkey, 34)?;
    let hash = sha256::Hash::hash(&bytes).to_byte_array();
    params.insert("FEE_BPS".into(), crate::hex(&bps.to_be_bytes()));
    params.insert("FEE_SCRIPT".into(), crate::hex(&hash));
    Ok(crate::elements::Script::from(bytes))
}

/// Split a payment at the committed basis point rate.
///
/// # Errors
/// Returns an error for rates of 10,000 basis points or more.
pub fn split_at(gross: u64, bps: u64) -> Result<Split, String> {
    validate_bps(bps)?;
    Ok(split_validated(gross, bps))
}

/// Whether `(template_name, version)` is a legacy 2-output SeqDEX covenant
/// whose remainder (or pool `QUOTE` output) sits at odd output `2m + 1`.
///
/// Scripts derived from these templates **must never** be used as `MAKER` in
/// `seqdex/order` version 4 or `seqdex/round-order` version 2, because at input
/// `k >= 1` and `m = 2k`, output `4k + 1` equals `2m + 1`.
#[must_use]
pub fn is_legacy_two_output_seqdex(template_name: &str, version: u64) -> bool {
    matches!(
        (template_name, version),
        ("seqdex/order", 1..=3)
            | ("seqdex/guarded-order", 1..=2)
            | ("seqdex/round-order", 1)
            | ("seqdex/pool", 1..=2)
    )
}

/// Validates a pre-hashed 32-byte `MAKER` (`SHA256(scriptPubKey)`) against
/// non-wallet scripts and any caller-supplied `known_covenant_spks` (such as
/// resting legacy 2-output SeqDEX covenant `scriptPubKey`s).
///
/// # Warning
/// Because `SHA256(scriptPubKey)` and Taproot tweaked output keys cannot be
/// inverted without the covenant's terms, an arbitrary 32-byte hash cannot be
/// proven covenant-free from its bytes alone. Callers **must** derive `MAKER`
/// from a wallet/key payout script via [`validate_maker_script`] and supply any
/// known resting covenant scripts in `known_covenant_spks`.
///
/// # Errors
/// When `maker_hash` is the hash of the empty Elements fee script, the keyless
/// `seqdex/fee-drip` version 1 script, or any script in `known_covenant_spks`.
pub fn validate_maker_script_hash<S: AsRef<[u8]>>(
    maker_hash: [u8; 32],
    known_covenant_spks: &[S],
) -> Result<[u8; 32], String> {
    if maker_hash == sha256::Hash::hash(&[]).to_byte_array() {
        return Err("MAKER cannot be the empty Elements fee script".into());
    }
    if maker_hash == fee_drip::script_pubkey_hash() {
        return Err("MAKER cannot be the keyless seqdex/fee-drip covenant script".into());
    }
    for (idx, cov) in known_covenant_spks.iter().enumerate() {
        let cov_hash = sha256::Hash::hash(cov.as_ref()).to_byte_array();
        if maker_hash == cov_hash {
            return Err(format!(
                "MAKER aliases known covenant script #{idx}: MAKER must be a key/wallet \
                 payout script, never a legacy 2-output covenant (4k+1 == 2*(2k)+1)"
            ));
        }
    }
    Ok(maker_hash)
}

/// Validates a `MAKER` payout `scriptPubKey` and returns its 32-byte SHA-256
/// hash for `seqdex/order` version 4 or `seqdex/round-order` version 2.
///
/// Rejects empty scripts (Elements network fee outputs), `OP_RETURN` burn
/// scripts, the keyless `seqdex/fee-drip` covenant script, and every script in
/// `known_covenant_spks`.
///
/// # Warning
/// A Taproot tweaked output key `0x51 0x20 <Q>` hides whether `<Q>` commits to
/// a wallet key or a 2-output covenant tree unless the covenant's derived
/// `scriptPubKey` is included in `known_covenant_spks`. Always originate
/// `maker_spk` from a plain wallet/key address and pass any active legacy
/// 2-output covenant scripts (`seqdex/order` v1–v3, `seqdex/guarded-order`
/// v1–v2, `seqdex/round-order` v1, `seqdex/pool` v1–v2) in
/// `known_covenant_spks`.
///
/// # Errors
/// When `maker_spk` is empty, `OP_RETURN`, `seqdex/fee-drip` version 1, or
/// matches any entry in `known_covenant_spks`.
pub fn validate_maker_script<S: AsRef<[u8]>>(
    maker_spk: &[u8],
    known_covenant_spks: &[S],
) -> Result<[u8; 32], String> {
    if maker_spk.is_empty() {
        return Err("MAKER scriptPubKey cannot be empty (Elements fee output)".into());
    }
    if maker_spk.first() == Some(&0x6a) {
        return Err("MAKER scriptPubKey cannot be OP_RETURN".into());
    }
    let hash = sha256::Hash::hash(maker_spk).to_byte_array();
    validate_maker_script_hash(hash, known_covenant_spks)
}

/// Terms of a `seqdex/order` version 4 instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrderParams {
    pub asset_a: [u8; 32],
    pub asset_b: [u8; 32],
    pub rate_num: u64,
    pub rate_den: u64,
    pub min_lot: u64,
    pub maker: [u8; 32],
    pub expiry: u32,
    pub refund_key: [u8; 32],
}

impl OrderParams {
    /// Builds `seqdex/order` version 4 terms after validating `maker_spk` with
    /// [`validate_maker_script`].
    ///
    /// # Errors
    /// When `maker_spk` fails [`validate_maker_script`].
    pub fn with_maker_script<S: AsRef<[u8]>>(
        asset_a: [u8; 32],
        asset_b: [u8; 32],
        rate_num: u64,
        rate_den: u64,
        min_lot: u64,
        maker_spk: &[u8],
        known_covenant_spks: &[S],
        expiry: u32,
        refund_key: [u8; 32],
    ) -> Result<Self, String> {
        let maker = validate_maker_script(maker_spk, known_covenant_spks)?;
        Ok(Self {
            asset_a,
            asset_b,
            rate_num,
            rate_den,
            min_lot,
            maker,
            expiry,
            refund_key,
        })
    }

    /// Descriptor parameter map (lowercase big-endian hex).
    #[must_use]
    pub fn to_param_map(&self) -> BTreeMap<String, String> {
        BTreeMap::from([
            ("FEE_BPS".into(), crate::hex(&FEE_BPS.to_be_bytes())),
            (
                "FEE_SCRIPT".into(),
                crate::hex(&fee_drip::script_pubkey_hash()),
            ),
            ("ASSET_A".into(), crate::hex(&self.asset_a)),
            ("ASSET_B".into(), crate::hex(&self.asset_b)),
            ("RATE_NUM".into(), crate::hex(&self.rate_num.to_be_bytes())),
            ("RATE_DEN".into(), crate::hex(&self.rate_den.to_be_bytes())),
            ("MIN_LOT".into(), crate::hex(&self.min_lot.to_be_bytes())),
            ("MAKER".into(), crate::hex(&self.maker)),
            ("EXPIRY".into(), crate::hex(&self.expiry.to_be_bytes())),
            ("REFUND_KEY".into(), crate::hex(&self.refund_key)),
        ])
    }

    /// Validates [`Self::maker`] against `known_covenant_spks` and derives the
    /// Taproot output for `seqdex/order` version 4.
    ///
    /// # Errors
    /// When `MAKER` aliases a forbidden script or `REFUND_KEY` is not a valid
    /// x-only public key.
    pub fn derive<S: AsRef<[u8]>>(&self, known_covenant_spks: &[S]) -> Result<TreeDerived, String> {
        Template::Order.derive(&self.to_param_map(), known_covenant_spks)
    }
}

/// Terms of a `seqdex/pool` version 3 instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolParams {
    pub base: [u8; 32],
    pub quote: [u8; 32],
    pub bid_num: u64,
    pub bid_den: u64,
    pub ask_num: u64,
    pub ask_den: u64,
    pub min_lot: u64,
    pub reserve_base: u64,
    pub reserve_quote: u64,
    pub maker_key: [u8; 32],
}

impl PoolParams {
    /// Checks pool term invariants enforced by `seqdex/pool` version 3
    /// (`BASE != QUOTE`).
    ///
    /// # Errors
    /// When `base == quote`.
    pub fn validate(&self) -> Result<(), String> {
        if self.base == self.quote {
            return Err("pool BASE and QUOTE must differ".into());
        }
        Ok(())
    }

    /// Descriptor parameter map (lowercase big-endian hex).
    #[must_use]
    pub fn to_param_map(&self) -> BTreeMap<String, String> {
        BTreeMap::from([
            ("FEE_BPS".into(), crate::hex(&FEE_BPS.to_be_bytes())),
            (
                "FEE_SCRIPT".into(),
                crate::hex(&fee_drip::script_pubkey_hash()),
            ),
            ("BASE".into(), crate::hex(&self.base)),
            ("QUOTE".into(), crate::hex(&self.quote)),
            ("BID_NUM".into(), crate::hex(&self.bid_num.to_be_bytes())),
            ("BID_DEN".into(), crate::hex(&self.bid_den.to_be_bytes())),
            ("ASK_NUM".into(), crate::hex(&self.ask_num.to_be_bytes())),
            ("ASK_DEN".into(), crate::hex(&self.ask_den.to_be_bytes())),
            ("MIN_LOT".into(), crate::hex(&self.min_lot.to_be_bytes())),
            ("RESERVE_BASE".into(), crate::hex(&self.reserve_base.to_be_bytes())),
            ("RESERVE_QUOTE".into(), crate::hex(&self.reserve_quote.to_be_bytes())),
            ("MAKER_KEY".into(), crate::hex(&self.maker_key)),
        ])
    }

    /// Validates `BASE != QUOTE` and derives the Taproot output for
    /// `seqdex/pool` version 3.
    ///
    /// # Errors
    /// When `base == quote` or `maker_key` is not a valid x-only public key.
    pub fn derive(&self) -> Result<TreeDerived, String> {
        self.validate()?;
        let empty: [&[u8]; 0] = [];
        Template::Pool.derive(&self.to_param_map(), &empty)
    }
}

/// Terms of a `seqdex/round-order` version 2 instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoundOrderParams {
    pub asset_a: [u8; 32],
    pub asset_b: [u8; 32],
    pub limit_num: u64,
    pub limit_den: u64,
    pub min_lot: u64,
    pub maker: [u8; 32],
    pub expiry: u32,
    pub refund_key: [u8; 32],
    pub clearer: [u8; 32],
}

impl RoundOrderParams {
    /// Builds `seqdex/round-order` version 2 terms after validating `maker_spk`
    /// with [`validate_maker_script`].
    ///
    /// # Errors
    /// When `maker_spk` fails [`validate_maker_script`].
    #[allow(clippy::too_many_arguments)]
    pub fn with_maker_script<S: AsRef<[u8]>>(
        asset_a: [u8; 32],
        asset_b: [u8; 32],
        limit_num: u64,
        limit_den: u64,
        min_lot: u64,
        maker_spk: &[u8],
        known_covenant_spks: &[S],
        expiry: u32,
        refund_key: [u8; 32],
        clearer: [u8; 32],
    ) -> Result<Self, String> {
        let maker = validate_maker_script(maker_spk, known_covenant_spks)?;
        Ok(Self {
            asset_a,
            asset_b,
            limit_num,
            limit_den,
            min_lot,
            maker,
            expiry,
            refund_key,
            clearer,
        })
    }

    /// Descriptor parameter map (lowercase big-endian hex).
    #[must_use]
    pub fn to_param_map(&self) -> BTreeMap<String, String> {
        BTreeMap::from([
            ("FEE_BPS".into(), crate::hex(&FEE_BPS.to_be_bytes())),
            (
                "FEE_SCRIPT".into(),
                crate::hex(&fee_drip::script_pubkey_hash()),
            ),
            ("ASSET_A".into(), crate::hex(&self.asset_a)),
            ("ASSET_B".into(), crate::hex(&self.asset_b)),
            ("LIMIT_NUM".into(), crate::hex(&self.limit_num.to_be_bytes())),
            ("LIMIT_DEN".into(), crate::hex(&self.limit_den.to_be_bytes())),
            ("MIN_LOT".into(), crate::hex(&self.min_lot.to_be_bytes())),
            ("MAKER".into(), crate::hex(&self.maker)),
            ("EXPIRY".into(), crate::hex(&self.expiry.to_be_bytes())),
            ("REFUND_KEY".into(), crate::hex(&self.refund_key)),
            ("CLEARER".into(), crate::hex(&self.clearer)),
        ])
    }

    /// Validates [`Self::maker`] against `known_covenant_spks` and derives the
    /// Taproot output for `seqdex/round-order` version 2.
    ///
    /// # Errors
    /// When `MAKER` aliases a forbidden script or `REFUND_KEY` / `CLEARER` is
    /// not a valid x-only public key.
    pub fn derive<S: AsRef<[u8]>>(&self, known_covenant_spks: &[S]) -> Result<TreeDerived, String> {
        Template::RoundOrder.derive(&self.to_param_map(), known_covenant_spks)
    }
}

/// The templates whose fills pay the staker fee.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Template {
    /// `seqdex/order` version 4.
    Order,
    /// `seqdex/pool` version 3.
    Pool,
    /// `seqdex/round-order` version 2.
    RoundOrder,
}

impl Template {
    /// Every template, in the order above.
    pub const ALL: [Self; 3] = [Self::Order, Self::Pool, Self::RoundOrder];

    const fn files(self) -> (&'static str, &'static str) {
        match self {
            Self::Order => (
                include_str!("../../../templates/seqdex_order_4/descriptor.json"),
                include_str!("../../../templates/seqdex_order_4/fills.json"),
            ),
            Self::Pool => (
                include_str!("../../../templates/seqdex_pool_3/descriptor.json"),
                include_str!("../../../templates/seqdex_pool_3/fills.json"),
            ),
            Self::RoundOrder => (
                include_str!("../../../templates/seqdex_round_order_2/descriptor.json"),
                include_str!("../../../templates/seqdex_round_order_2/fills.json"),
            ),
        }
    }

    /// The template's embedded descriptor.
    ///
    /// # Errors
    /// Only if the embedded descriptor does not parse.
    pub fn descriptor(self) -> Result<Descriptor, String> {
        Descriptor::parse(self.files().0)
    }

    /// Derives an instance's Taproot output after enforcing template safety
    /// guards:
    /// - All templates require `FEE_BPS < 10_000`.
    /// - `Template::Pool` refuses `BASE == QUOTE`.
    /// - `Template::Order` and `Template::RoundOrder` validate `MAKER` with
    ///   [`validate_maker_script_hash`] against `known_covenant_spks`.
    ///
    /// # Errors
    /// When descriptor derivation fails, the fee rate is out of range,
    /// `BASE == QUOTE` on a pool, or `MAKER`
    /// matches a forbidden script on an order or round order.
    pub fn derive<S: AsRef<[u8]>>(
        self,
        params: &BTreeMap<String, String>,
        known_covenant_spks: &[S],
    ) -> Result<TreeDerived, String> {
        let d = self.descriptor()?;
        let derived = d.model()?.derive(params, &BTreeMap::new())?;
        let bps = u64::from_str_radix(&params["FEE_BPS"], 16).map_err(|e| e.to_string())?;
        validate_bps(bps)?;
        match self {
            Self::Pool => {
                let base = descriptor::unhex_exact(&params["BASE"], 32)?;
                let quote = descriptor::unhex_exact(&params["QUOTE"], 32)?;
                if base == quote {
                    return Err("pool BASE and QUOTE must differ".into());
                }
            }
            Self::Order | Self::RoundOrder => {
                let maker_bytes = descriptor::unhex_exact(&params["MAKER"], 32)?;
                let maker_hash: [u8; 32] = maker_bytes.try_into().expect("32 bytes");
                if params["MAKER"] == params["FEE_SCRIPT"] {
                    return Err("MAKER cannot be the fee destination".into());
                }
                validate_maker_script_hash(maker_hash, known_covenant_spks)?;
            }
        }
        Ok(derived)
    }

    /// The constant pruned program of the path `fills.json` calls `path`, such
    /// as `fill` or `fill_no_fee`.
    ///
    /// # Errors
    /// When the template has no such path.
    pub fn pruned_program(self, path: &str) -> Result<Vec<u8>, String> {
        let v = descriptor::parse_json(self.files().1)?;
        let entry = v
            .get("paths")
            .and_then(|p| p.get(path))
            .ok_or_else(|| format!("fills.json has no path {path:?}"))?;
        let program = entry.get("program").and_then(|p| p.as_str());
        let bytes = entry.get("program_bytes").and_then(|n| n.as_u64());
        match (program, bytes.and_then(|n| usize::try_from(n).ok())) {
            (Some(p), Some(n)) => descriptor::unhex_exact(p, n),
            _ => Err(format!("fills.json: the path {path:?} has no program")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_PUBKEY: [u8; 32] = [
        0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a,
        0x5e, 0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80,
        0x3a, 0xc0,
    ];

    #[test]
    fn the_split_is_five_basis_points_rounded_down() {
        for gross in (0..=20_001).chain([u64::MAX - 1, u64::MAX]) {
            let s = split(gross);
            let want = u128::from(gross) * u128::from(FEE_BPS) / u128::from(BPS_DENOMINATOR);
            assert_eq!(u128::from(s.fee), want, "{gross}");
            assert_eq!(s.maker + s.fee, gross);
            assert_eq!(s.has_fee(), gross >= FEE_DIVISOR);
        }
        assert_eq!(split(1_999), Split { gross: 1_999, maker: 1_999, fee: 0 });
        assert_eq!(split(2_000), Split { gross: 2_000, maker: 1_999, fee: 1 });
    }

    #[test]
    fn required_rounds_up_and_refuses_what_no_fill_can_pay() {
        assert_eq!(required(3, 1, 2), Ok(2));
        assert_eq!(required(4, 1, 2), Ok(2));
        assert_eq!(required(u64::MAX, u64::MAX, u64::MAX), Ok(u64::MAX));
        assert!(required(u64::MAX, 2, 1).is_err());
        assert!(required(1, 1, 0).is_err());
    }

    #[test]
    fn slots_are_four_to_an_input() {
        assert_eq!(slots(3), Some(Slots { taker: 12, credit: 13, rest: 14, fee: 15 }));
        assert_eq!(slots(u32::MAX / 4).map(|s| s.fee), Some(u32::MAX));
        assert_eq!(slots(u32::MAX / 4 + 1), None);
    }

    #[test]
    fn default_fee_destination_matches_the_collector() {
        let mut params = BTreeMap::new();
        let script = set_fee_terms(&mut params, FEE_BPS, fee_drip::DRIP_DIVISOR).unwrap();
        assert_eq!(script, fee_drip::script_pubkey());
        assert_eq!(
            params["FEE_SCRIPT"],
            crate::hex(&fee_drip::script_pubkey_hash())
        );
        assert_eq!(params["FEE_BPS"], "0000000000000005");
        assert!(set_fee_terms(&mut params, 10_000, 720).is_err());
        assert!(set_fee_terms(&mut params, 3, 0).is_err());
        let alt = set_fee_terms(&mut params, 3, 720).unwrap();
        assert_ne!(alt, script);
        assert_eq!(params["FEE_BPS"], "0000000000000003");
    }

    #[test]
    fn the_embedded_templates_read() {
        for (t, name, version, path) in [
            (Template::Order, "seqdex/order", 4, "fill_no_fee"),
            (Template::Pool, "seqdex/pool", 3, "sell_no_fee"),
            (Template::RoundOrder, "seqdex/round-order", 2, "fill_flip_no_fee"),
        ] {
            let d = t.descriptor().unwrap();
            assert_eq!(d.template["name"], name);
            assert_eq!(d.template["version"], version);
            assert!(!t.pruned_program(path).unwrap().is_empty());
            assert!(t.pruned_program("no such path").is_err());
        }
    }

    #[test]
    fn legacy_two_output_seqdex_templates_are_identified() {
        for (name, ver) in [
            ("seqdex/order", 1),
            ("seqdex/order", 2),
            ("seqdex/order", 3),
            ("seqdex/guarded-order", 1),
            ("seqdex/guarded-order", 2),
            ("seqdex/round-order", 1),
            ("seqdex/pool", 1),
            ("seqdex/pool", 2),
        ] {
            assert!(is_legacy_two_output_seqdex(name, ver), "{name} v{ver}");
        }
        for (name, ver) in [
            ("seqdex/order", 4),
            ("seqdex/round-order", 2),
            ("seqdex/pool", 3),
            ("seqdex/fee-drip", 1),
        ] {
            assert!(!is_legacy_two_output_seqdex(name, ver), "{name} v{ver}");
        }
    }

    #[test]
    fn validate_maker_script_rejects_non_wallet_and_legacy_covenant_scripts() {
        let wallet_spk = [&[0x51, 0x20][..], &[0x22; 32][..]].concat();
        let legacy_v3_spk = [&[0x51, 0x20][..], &[0x99; 32][..]].concat();
        let empty: [&[u8]; 0] = [];

        let ok_hash = validate_maker_script(&wallet_spk, &[legacy_v3_spk.as_slice()]).unwrap();
        assert_eq!(ok_hash, sha256::Hash::hash(&wallet_spk).to_byte_array());

        assert!(validate_maker_script(&[], &empty).is_err());
        assert!(validate_maker_script(&[0x6a, 0x04, 1, 2, 3, 4], &empty).is_err());
        assert!(validate_maker_script(fee_drip::script_pubkey().as_bytes(), &empty).is_err());
        assert!(validate_maker_script(&legacy_v3_spk, &[legacy_v3_spk.as_slice()]).is_err());

        assert!(OrderParams::with_maker_script(
            [1; 32],
            [2; 32],
            1,
            1,
            1,
            &legacy_v3_spk,
            &[legacy_v3_spk.as_slice()],
            100,
            VALID_PUBKEY,
        )
        .is_err());
        assert!(RoundOrderParams::with_maker_script(
            [1; 32],
            [2; 32],
            1,
            1,
            1,
            &legacy_v3_spk,
            &[legacy_v3_spk.as_slice()],
            100,
            VALID_PUBKEY,
            VALID_PUBKEY,
        )
        .is_err());

        let order = OrderParams::with_maker_script(
            [1; 32],
            [2; 32],
            1,
            1,
            1,
            &wallet_spk,
            &[legacy_v3_spk.as_slice()],
            100,
            VALID_PUBKEY,
        )
        .unwrap();
        assert!(order.derive(&[legacy_v3_spk.as_slice()]).is_ok());
        assert!(order.derive(&[wallet_spk.as_slice()]).is_err());
    }

    #[test]
    fn pool_builder_refuses_equal_base_and_quote() {
        let same = PoolParams {
            base: [7; 32],
            quote: [7; 32],
            bid_num: 99,
            bid_den: 100,
            ask_num: 101,
            ask_den: 100,
            min_lot: 1,
            reserve_base: 1,
            reserve_quote: 1,
            maker_key: VALID_PUBKEY,
        };
        assert!(same.validate().is_err());
        assert!(same.derive().is_err());
        let empty: [&[u8]; 0] = [];
        assert!(Template::Pool.derive(&same.to_param_map(), &empty).is_err());

        let distinct = PoolParams { quote: [8; 32], ..same };
        assert!(distinct.validate().is_ok());
        assert!(distinct.derive().is_ok());
    }
}
