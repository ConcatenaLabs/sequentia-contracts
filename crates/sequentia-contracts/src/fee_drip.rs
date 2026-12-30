//! The keyless staker fee drip covenant, `seqdex/fee-drip` version 1
//! (`templates/seqdex_fee_drip`).
//!
//! All assets share one script per denominator D (default 1,440):
//!
//! ```text
//! P2TR(NUMS, {TapLeaf_0xbe(CMR), H_TapData(DRIP_DENOM)})
//! ```
//!
//! A spend collects `1..=16` inputs at this script in one explicit asset, each
//! waiting at least `1` block by its own BIP68 sequence (transaction version at
//! least `2`) with no annex, peg-in or issuance. With `S` their sum and
//! `min_seq` the smallest BIP68 block-distance lock across the inputs:
//!
//! - **Normal drip (`2` outputs, `min_seq >= 1`):** output `0` re-creates this
//!   script with `V0 >= 1` atoms of the asset (explicit, null nonce), and
//!   output `1` is an explicit Elements fee output (`scriptPubKey` empty, null
//!   nonce) of the asset holding `V1` atoms with `1 <= V1 <= ceil(S / D)`
//!   and `V0 + V1 == S`.
//! - **Dust sweep (`1` output, allowed only when `1 <= S <= D` and
//!   `S <= min_seq`):** output `0` is an explicit Elements fee output of the
//!   asset holding all `S` atoms, once every spent input has aged at least `S`
//!   blocks (at most `1` atom per block), sweeping a residual pot cleanly to
//!   zero outputs at rest.
//!
//! Both paths repeat DRIP_DENOM in the witness. Each path prunes to one constant
//! Simplicity program (`templates/seqdex_fee_drip/fills.json`), so callers can
//! derive the collector script, build multi-input drip or sweep transactions,
//! attach witnesses and verify spends without invoking the compiler at run
//! time.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::descriptor::{self, Descriptor, TreeDerived};
use crate::elements::confidential::{Asset, Nonce, Value as Amount};
use crate::elements::hashes::{sha256, Hash};
use crate::elements::taproot::ControlBlock;
use crate::elements::{
    AssetId, AssetIssuance, BlockHash, LockTime, OutPoint, Script, Sequence, Transaction, TxIn,
    TxInWitness, TxOut, TxOutWitness,
};
use crate::simplicity::jet::elements::{ElementsEnv, ElementsUtxo};
use crate::simplicity::jet::Elements;
use crate::simplicity::{BitIter, BitMachine, Cmr, RedeemNode};

/// The template's canonical catalog name.
pub const TEMPLATE_NAME: &str = "seqdex/fee-drip";

/// The template's catalog version.
pub const TEMPLATE_VERSION: u64 = 1;

/// Default per-block drip divisor: at most `ceil(S / D)` atoms release per block
/// (~1-day characteristic decay at 1-minute blocks).
pub const DRIP_DIVISOR: u64 = 1440;

/// Default residual balance ceiling at or below which `ceil(S / D) == 1` and, once
/// every input has aged at least `S` blocks, a 1-output spend may sweep all `S`
/// atoms directly to an explicit Elements fee output.
pub const DUST_FLOOR: u64 = DRIP_DIVISOR;

/// Maximum number of `StakerFeeDrip` inputs aggregated in one spend.
pub const MAX_INPUTS: usize = 16;

/// Minimum BIP68 relative height lock (in blocks) required on every normal
/// 2-output drip input.
pub const MIN_SEQUENCE_BLOCKS: u16 = 1;

/// SHA-256 of the canonical `seqdex/fee-drip` v1 template JSON, lowercase hex.
pub const TEMPLATE_HASH_HEX: &str =
    "59f3d06fddc6e9cb28d5b276ec0e5f0dd8da073e1c2d2c8e84246badf49e2340";

/// Commitment Merkle root of `seqdex_fee_drip.simf` under the pinned compiler.
pub const CMR_HEX: &str = "1a176032f6cc58f8f1f99e6ff39f817d5b02599588c02fd9fb9520d2c20f5010";

/// BIP341 NUMS internal key (no known discrete logarithm, zero key-path spend).
pub const INTERNAL_KEY_HEX: &str = descriptor::NUMS_KEY;

/// Merkle root for the default denominator.
pub const MERKLE_ROOT_HEX: &str =
    "e6964ea1599be91e364ccaf051ac14e8d0516ceb2c5301a0257abb625eeafdd6";

/// Tweaked x-only Taproot output key, lowercase hex.
pub const OUTPUT_KEY_HEX: &str = "583c3a46f329e53f91c25e80802b3c5a6a6754599c24e52ba1c989039c9c8c4c";

/// Y-parity of the tweaked Taproot output key (`1` = odd).
pub const OUTPUT_KEY_PARITY: u8 = 1;

/// Canonical 34-byte `OP_1 <output_key>` `ScriptPubKey`, identical for all
/// assets, lowercase hex.
pub const SCRIPT_PUBKEY_HEX: &str =
    "5120583c3a46f329e53f91c25e80802b3c5a6a6754599c24e52ba1c989039c9c8c4c";

/// Canonical 65-byte Taproot control block `(0xbe | parity) || NUMS || terms`, lowercase
/// hex.
pub const CONTROL_BLOCK_HEX: &str =
    "bf50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0ecfec3a4024910953b0874c99dad2061a30b1dd1cf5393ad92815dd4ec989668";

const DESCRIPTOR_JSON: &str = include_str!("../../../templates/seqdex_fee_drip/descriptor.json");
const FILLS_JSON: &str = include_str!("../../../templates/seqdex_fee_drip/fills.json");

/// One `StakerFeeDrip` coin to aggregate in a drip or dust-sweep transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DripInput {
    pub outpoint: OutPoint,
    pub asset: AssetId,
    pub amount: u64,
}

/// Output split of a valid `StakerFeeDrip` spend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DripPlan {
    /// Two-output normal drip: `remainder` back to `StakerFeeDrip` at output 0,
    /// `fee` to an explicit Elements fee output at output 1 (`nSequence >= 1`).
    Drip { remainder: u64, fee: u64 },
    /// One-output dust sweep (`1 <= fee <= denominator`, `nSequence >= fee`):
    /// all `fee == total` atoms to an explicit Elements fee output at output 0.
    Sweep { fee: u64 },
}

impl DripPlan {
    /// Whether this spend uses the 1-output dust-sweep shape.
    #[must_use]
    pub const fn is_sweep(self) -> bool {
        matches!(self, Self::Sweep { .. })
    }

    /// Amount released to the explicit Elements fee output.
    #[must_use]
    pub const fn fee(self) -> u64 {
        match self {
            Self::Drip { fee, .. } | Self::Sweep { fee } => fee,
        }
    }

    /// Amount retained in `StakerFeeDrip` (`0` for a dust sweep).
    #[must_use]
    pub const fn remainder(self) -> u64 {
        match self {
            Self::Drip { remainder, .. } => remainder,
            Self::Sweep { .. } => 0,
        }
    }

    /// Minimum BIP68 relative height lock (in blocks) required on every spent
    /// input for this plan: `1` block for a normal 2-output `Drip`, or `fee`
    /// blocks (`1..=65535`) for a 1-output dust `Sweep`.
    ///
    /// # Errors
    /// Only if a manually constructed `DripPlan::Sweep` holds `fee == 0` or
    /// `fee > 65535`.
    pub fn required_sequence_blocks(self) -> Result<u16, String> {
        match self {
            Self::Drip { .. } => Ok(MIN_SEQUENCE_BLOCKS),
            Self::Sweep { fee } => {
                if fee == 0 || fee > 65535 {
                    return Err(format!("sweep fee {fee} is outside 1..=65535"));
                }
                u16::try_from(fee).map_err(|e| e.to_string())
            }
        }
    }
}

/// Overflow-safe `ceil(total / 1,440)` for every `u64` in `0..=u64::MAX`.
#[must_use]
pub const fn max_drip(total: u64) -> u64 {
    total.div_ceil(DRIP_DIVISOR)
}

fn check_denom(denom: u64) -> Result<(), String> {
    if !(1..=65535).contains(&denom) {
        return Err("DRIP_DENOM must be in 1..=65535".into());
    }
    Ok(())
}

/// Plans a `StakerFeeDrip` spend for `total` input atoms.
///
/// When `fee_override` is `None`, pots at or below [`DUST_FLOOR`] sweep in full
/// (`DripPlan::Sweep`, requiring `total` blocks of BIP68 input age) and larger
/// pots drip `max_drip(total)` (`DripPlan::Drip`, requiring `1` block of age).
/// When `fee_override` is `Some(fee)`, validates `1 <= fee <= max_drip(total)`
/// for a 2-output drip (`fee < total`) or `fee == total <= DUST_FLOOR` for a
/// 1-output sweep.
///
/// # Errors
/// When `total == 0`, `fee == 0`, `fee > total`, a full sweep exceeds
/// [`DUST_FLOOR`], or a 2-output drip exceeds `max_drip(total)`.
pub fn plan_spend(total: u64, fee_override: Option<u64>) -> Result<DripPlan, String> {
    plan_spend_for(DRIP_DIVISOR, total, fee_override)
}

/// Plan a spend for a specific denominator. With D = 1 a drip must
/// still leave one atom in the reserve.
///
/// # Errors
/// As for [`plan_spend`], with the selected denominator as the sweep limit.
pub fn plan_spend_for(
    denom: u64,
    total: u64,
    fee_override: Option<u64>,
) -> Result<DripPlan, String> {
    check_denom(denom)?;
    if total == 0 {
        return Err("total input amount must be at least 1 atom".into());
    }
    let cap = total.div_ceil(denom).min(total - 1);
    match fee_override {
        None => {
            if total <= denom {
                Ok(DripPlan::Sweep { fee: total })
            } else {
                Ok(DripPlan::Drip {
                    remainder: total - cap,
                    fee: cap,
                })
            }
        }
        Some(fee) => {
            if fee == 0 {
                return Err("fee output must be at least 1 atom".into());
            }
            if fee > total {
                return Err(format!("fee {fee} exceeds total input {total}"));
            }
            if fee == total {
                if total > denom {
                    return Err(format!(
                        "full dust sweep of {total} atoms exceeds sweep limit {denom}"
                    ));
                }
                Ok(DripPlan::Sweep { fee })
            } else {
                if fee > cap {
                    return Err(format!("fee {fee} exceeds max_drip({total}) = {cap}"));
                }
                Ok(DripPlan::Drip {
                    remainder: total - fee,
                    fee,
                })
            }
        }
    }
}

/// The embedded `seqdex/fee-drip` v1 contract descriptor.
///
/// # Errors
/// Only if the embedded descriptor JSON fails parsing.
pub fn descriptor() -> Result<Descriptor, String> {
    Descriptor::parse(DESCRIPTOR_JSON)
}

/// Derives the canonical `StakerFeeDrip` Taproot tree from the embedded
/// descriptor (`P2TR(NUMS, {TapLeaf_0xbe(CMR), H_TapData(DRIP_DENOM)})`).
///
/// # Errors
/// Only if descriptor derivation fails.
pub fn derive_output() -> Result<TreeDerived, String> {
    derive_output_for(DRIP_DIVISOR)
}

/// Derive the collector for a denominator without compiling Simplicity.
///
/// # Errors
/// Rejects denominators outside the BIP68 block-distance range.
pub fn derive_output_for(denom: u64) -> Result<TreeDerived, String> {
    check_denom(denom)?;
    let params = BTreeMap::from([("DRIP_DENOM".into(), format!("{denom:016x}"))]);
    descriptor()?.model()?.derive(&params, &BTreeMap::new())
}

/// Commitment Merkle root of `seqdex_fee_drip.simf`.
#[must_use]
pub fn cmr() -> Cmr {
    let bytes = descriptor::unhex_exact(CMR_HEX, 32).expect("pinned 32-byte CMR hex");
    Cmr::from_byte_array(bytes.try_into().expect("32 bytes"))
}

/// Canonical 34-byte `StakerFeeDrip` `ScriptPubKey`, identical across all
/// explicit Sequentia assets.
#[must_use]
pub fn script_pubkey() -> Script {
    let bytes =
        descriptor::unhex_exact(SCRIPT_PUBKEY_HEX, 34).expect("pinned 34-byte ScriptPubKey hex");
    Script::from(bytes)
}

/// SHA-256 of the canonical `StakerFeeDrip` `ScriptPubKey` (matching
/// `jet::current_script_hash()`).
#[must_use]
pub fn script_pubkey_hash() -> [u8; 32] {
    sha256::Hash::hash(script_pubkey().as_bytes()).to_byte_array()
}

/// Canonical 65-byte Taproot control block for spending `StakerFeeDrip`.
#[must_use]
pub fn control_block() -> ControlBlock {
    let bytes =
        descriptor::unhex_exact(CONTROL_BLOCK_HEX, 65).expect("pinned 65-byte control block hex");
    ControlBlock::from_slice(&bytes).expect("valid 65-byte control block")
}

/// Unblinded bech32m Taproot address of `StakerFeeDrip` on a network with the
/// given human-readable prefix (e.g. `"tb"` or `"ert"`).
///
/// # Errors
/// When `bech32_hrp` violates BIP173/BIP350 prefix rules.
pub fn address(bech32_hrp: &str) -> Result<String, String> {
    descriptor::check_hrp(bech32_hrp)?;
    descriptor::address(OUTPUT_KEY_HEX, bech32_hrp)
        .ok_or_else(|| format!("could not encode bech32m address for hrp {bech32_hrp:?}"))
}

/// Builds a canonical `StakerFeeDrip` `TxOut` holding `amount` atoms of explicit
/// `asset`.
#[must_use]
pub fn utxo(asset: AssetId, amount: u64) -> TxOut {
    TxOut {
        asset: Asset::Explicit(asset),
        value: Amount::Explicit(amount),
        nonce: Nonce::Null,
        script_pubkey: script_pubkey(),
        witness: TxOutWitness::default(),
    }
}

/// Builds an explicit Elements `FEE` `TxOut` (empty `scriptPubKey`, null nonce)
/// holding `amount` atoms of `asset`.
#[must_use]
pub fn fee_txout(asset: AssetId, amount: u64) -> TxOut {
    TxOut {
        asset: Asset::Explicit(asset),
        value: Amount::Explicit(amount),
        nonce: Nonce::Null,
        script_pubkey: Script::new(),
        witness: TxOutWitness::default(),
    }
}

/// Constant pruned Simplicity program bytes for the normal 2-output `drip` path
/// (`is_sweep == false`) or the 1-output dust `sweep` path (`is_sweep == true`).
///
/// # Errors
/// Only if the embedded `fills.json` fails decoding.
pub fn pruned_program_bytes(is_sweep: bool) -> Result<Vec<u8>, String> {
    let v = descriptor::parse_json(FILLS_JSON)?;
    let key = if is_sweep { "sweep" } else { "drip" };
    let hex_prog = v["paths"][key]["program"]
        .as_str()
        .ok_or_else(|| format!("fills.json missing paths.{key}.program"))?;
    descriptor::unhex_any(hex_prog)
}

/// Canonical 4-item Simplicity witness stack `[denominator, pruned_program, cmr, control_block]`
/// with no annex.
///
/// # Errors
/// Only if the embedded `fills.json` fails decoding.
pub fn witness_stack(is_sweep: bool) -> Result<Vec<Vec<u8>>, String> {
    witness_stack_for(DRIP_DIVISOR, is_sweep)
}

/// Build the witness using the data leaf for `denom`.
///
/// # Errors
/// Rejects invalid denominators or malformed embedded artifacts.
pub fn witness_stack_for(denom: u64, is_sweep: bool) -> Result<Vec<Vec<u8>>, String> {
    let tree = derive_output_for(denom)?;
    stack_for_tree(denom, &tree, is_sweep)
}

fn control_block_bytes(tree: &TreeDerived) -> Result<Vec<u8>, String> {
    let cb = tree.leaves["fee_drip"]
        .control_block
        .as_deref()
        .ok_or("missing control block")?;
    descriptor::unhex_exact(cb, 65)
}

fn stack_for_tree(denom: u64, tree: &TreeDerived, is_sweep: bool) -> Result<Vec<Vec<u8>>, String> {
    Ok(vec![
        denom.to_be_bytes().to_vec(),
        pruned_program_bytes(is_sweep)?,
        cmr().as_ref().to_vec(),
        control_block_bytes(tree)?,
    ])
}

/// Attaches the canonical `StakerFeeDrip` Simplicity witness stack to every
/// input of `tx`, choosing `drip` (`2` outputs) or `sweep` (`1` output) from
/// `tx.output.len()`.
///
/// # Errors
/// When `tx` does not have `1..=MAX_INPUTS` inputs or `1..=2` outputs.
pub fn attach_witnesses(tx: &mut Transaction) -> Result<(), String> {
    attach_witnesses_for(DRIP_DIVISOR, &derive_output()?, tx)
}

fn attach_witnesses_for(
    denom: u64,
    tree: &TreeDerived,
    tx: &mut Transaction,
) -> Result<(), String> {
    if tx.input.is_empty() || tx.input.len() > MAX_INPUTS {
        return Err(format!(
            "input count {} is outside 1..={MAX_INPUTS}",
            tx.input.len()
        ));
    }
    let is_sweep = match tx.output.len() {
        1 => true,
        2 => false,
        other => {
            return Err(format!(
                "output count {other} is neither 1 (sweep) nor 2 (drip)"
            ))
        }
    };
    let stack = stack_for_tree(denom, tree, is_sweep)?;
    for txin in &mut tx.input {
        txin.witness.script_witness.clone_from(&stack);
    }
    Ok(())
}

/// Builds a complete multi-input `StakerFeeDrip` drip or dust-sweep transaction
/// (version 2, required BIP68 relative height lock on every input: `1` block
/// for `drip`, `total` blocks for `sweep`, canonical Simplicity witness
/// attached) along with its spent UTXOs and [`DripPlan`].
///
/// # Errors
/// When `inputs` is empty or exceeds [`MAX_INPUTS`], duplicates an outpoint,
/// mixes assets, overflows `u64` or sums to `0`, or `fee_override` violates the
/// drip or sweep bounds.
pub fn build_drip_transaction(
    inputs: &[DripInput],
    fee_override: Option<u64>,
) -> Result<(Transaction, Vec<TxOut>, DripPlan), String> {
    build_drip_transaction_for(DRIP_DIVISOR, inputs, fee_override)
}

/// Build a spend of coins sharing the collector for `denom`.
///
/// # Errors
/// As for [`build_drip_transaction`], also rejecting invalid denominators.
pub fn build_drip_transaction_for(
    denom: u64,
    inputs: &[DripInput],
    fee_override: Option<u64>,
) -> Result<(Transaction, Vec<TxOut>, DripPlan), String> {
    let tree = derive_output_for(denom)?;
    let spk = Script::from(descriptor::unhex_exact(&tree.script_pubkey, 34)?);
    let coin = |asset, amount| TxOut {
        script_pubkey: spk.clone(),
        ..fee_txout(asset, amount)
    };
    if inputs.is_empty() || inputs.len() > MAX_INPUTS {
        return Err(format!(
            "input count {} is outside 1..={MAX_INPUTS}",
            inputs.len()
        ));
    }
    let asset = inputs[0].asset;
    let mut seen_outpoints = BTreeSet::new();
    let mut total = 0u64;
    let mut spent_utxos = Vec::with_capacity(inputs.len());
    for (idx, item) in inputs.iter().enumerate() {
        if !seen_outpoints.insert(item.outpoint) {
            return Err(format!(
                "input {idx} duplicates previous outpoint {}",
                item.outpoint
            ));
        }
        if item.asset != asset {
            return Err(format!(
                "input {idx} holds asset {}, expected {asset}",
                item.asset
            ));
        }
        total = total
            .checked_add(item.amount)
            .ok_or("input amounts overflow u64")?;
        spent_utxos.push(coin(item.asset, item.amount));
    }

    let plan = plan_spend_for(denom, total, fee_override)?;
    let seq_blocks = plan.required_sequence_blocks()?;
    let tx_inputs: Vec<TxIn> = inputs
        .iter()
        .map(|item| TxIn {
            previous_output: item.outpoint,
            is_pegin: false,
            script_sig: Script::new(),
            sequence: Sequence::from_height(seq_blocks),
            asset_issuance: AssetIssuance::default(),
            witness: TxInWitness::default(),
        })
        .collect();

    let outputs = match plan {
        DripPlan::Drip { remainder, fee } => vec![coin(asset, remainder), fee_txout(asset, fee)],
        DripPlan::Sweep { fee } => vec![fee_txout(asset, fee)],
    };

    let mut tx = Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: tx_inputs,
        output: outputs,
    };
    attach_witnesses_for(denom, &tree, &mut tx)?;
    Ok((tx, spent_utxos, plan))
}

/// Verifies every input and output of `tx` against `utxos` by checking
/// off-chain transaction hygiene (unique outpoints, empty `script_sig`, no
/// peg-in or issuance/rangeproof witnesses, empty output witnesses and null
/// nonces), decoding each input's 4-item Simplicity witness stack, checking the
/// canonical `StakerFeeDrip` CMR, control block and Sequentia witness execution
/// budget, and running the program on the Simplicity Bit Machine.
///
/// # Errors
/// When any transaction hygiene rule, witness stack, budget, Taproot commitment
/// or Simplicity execution fails.
pub fn verify_drip_transaction(tx: &Transaction, utxos: &[TxOut]) -> Result<DripPlan, String> {
    verify_drip_transaction_for(DRIP_DIVISOR, tx, utxos)
}

/// Verify a transaction against the chosen collector.
///
/// # Errors
/// As for [`verify_drip_transaction`], also rejecting invalid denominators.
pub fn verify_drip_transaction_for(
    denom: u64,
    tx: &Transaction,
    utxos: &[TxOut],
) -> Result<DripPlan, String> {
    if tx.input.is_empty() || tx.input.len() > MAX_INPUTS {
        return Err(format!(
            "input count {} is outside 1..={MAX_INPUTS}",
            tx.input.len()
        ));
    }
    if utxos.len() != tx.input.len() {
        return Err(format!(
            "utxo count {} does not match input count {}",
            utxos.len(),
            tx.input.len()
        ));
    }
    for (out_idx, txout) in tx.output.iter().enumerate() {
        if !txout.nonce.is_null() {
            return Err(format!("output {out_idx}: non-null output nonce"));
        }
        if !txout.witness.is_empty() {
            return Err(format!(
                "output {out_idx}: non-empty confidential output witness"
            ));
        }
    }

    let want_cmr = cmr();
    let derived = derive_output_for(denom)?;
    let want_cb_bytes = control_block_bytes(&derived)?;
    let want_spk = Script::from(descriptor::unhex_exact(&derived.script_pubkey, 34)?);

    let tx_arc = Arc::new(tx.clone());
    let env_utxos: Vec<ElementsUtxo> = utxos.iter().cloned().map(ElementsUtxo::from).collect();
    let mut seen_outpoints = BTreeSet::new();

    for (idx, (txin, prev)) in tx.input.iter().zip(utxos).enumerate() {
        if !seen_outpoints.insert(txin.previous_output) {
            return Err(format!(
                "input {idx}: duplicate previous outpoint {}",
                txin.previous_output
            ));
        }
        if !txin.script_sig.is_empty() {
            return Err(format!("input {idx}: non-empty script_sig is not permitted"));
        }
        if txin.is_pegin || !txin.witness.pegin_witness.is_empty() {
            return Err(format!("input {idx}: peg-in inputs are not permitted"));
        }
        if txin.has_issuance()
            || txin.witness.amount_rangeproof.is_some()
            || txin.witness.inflation_keys_rangeproof.is_some()
        {
            return Err(format!(
                "input {idx}: asset issuance or issuance rangeproofs are not permitted"
            ));
        }
        if prev.script_pubkey != want_spk {
            return Err(format!(
                "input {idx}: spent scriptPubKey is not StakerFeeDrip"
            ));
        }
        let stack = &txin.witness.script_witness;
        if stack.len() != 4 {
            return Err(format!(
                "input {idx}: expected 4 witness stack items (no annex), got {}",
                stack.len()
            ));
        }
        let witness_bytes = &stack[0];
        let program_bytes = &stack[1];
        let cmr_bytes = &stack[2];
        let cb_bytes = &stack[3];

        if cmr_bytes.as_slice() != want_cmr.as_ref() {
            return Err(format!("input {idx}: CMR mismatch"));
        }
        if cb_bytes.as_slice() != want_cb_bytes.as_slice() {
            return Err(format!("input {idx}: control block mismatch"));
        }
        let cb = ControlBlock::from_slice(cb_bytes)
            .map_err(|e| format!("input {idx}: invalid control block: {e}"))?;

        // Check Sequentia's Simplicity witness budget (`4 * stack_bytes + 50`).
        let budget_wu = crate::descriptor3::stack_budget(stack);
        let cost_milli = crate::descriptor3::read_pruned_cost(witness_bytes, program_bytes)
            .map_err(|e| format!("input {idx}: pruned program gate failed: {e}"))?;
        let cost_wu = cost_milli.div_ceil(1000);
        if cost_wu > budget_wu {
            return Err(format!(
                "input {idx}: cost {cost_wu} WU exceeds witness budget {budget_wu} WU"
            ));
        }

        let redeem = RedeemNode::decode::<_, _, Elements>(
            BitIter::from(program_bytes.as_slice()),
            BitIter::from(witness_bytes.as_slice()),
        )
        .map_err(|e| format!("input {idx}: Simplicity decode failed: {e}"))?;
        if redeem.cmr() != want_cmr {
            return Err(format!("input {idx}: decoded program CMR mismatch"));
        }

        let index_u32 = u32::try_from(idx).map_err(|e| e.to_string())?;
        let env = ElementsEnv::new(
            Arc::clone(&tx_arc),
            env_utxos.clone(),
            index_u32,
            want_cmr,
            cb,
            None,
            BlockHash::all_zeros(),
        );
        let mut machine = BitMachine::for_program(&redeem)
            .map_err(|e| format!("input {idx}: BitMachine init failed: {e}"))?;
        machine
            .exec(&redeem, &env)
            .map_err(|e| format!("input {idx}: Simplicity execution failed: {e}"))?;
    }

    match tx.output.as_slice() {
        [fee_out] => match fee_out.value {
            Amount::Explicit(fee) => Ok(DripPlan::Sweep { fee }),
            _ => Err("sweep fee output is not explicit".into()),
        },
        [rem_out, fee_out] => match (rem_out.value, fee_out.value) {
            (Amount::Explicit(remainder), Amount::Explicit(fee)) => {
                Ok(DripPlan::Drip { remainder, fee })
            }
            _ => Err("drip outputs are not explicit".into()),
        },
        other => Err(format!("unexpected output count {}", other.len())),
    }
}
