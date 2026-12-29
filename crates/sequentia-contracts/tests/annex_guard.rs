//! Annex-rule execution tests for every versioned covenant added for issue #46:
//!
//!   - `pignus_vault_3` (`pignus/vault` v3) vs `pignus_vault` (v2)
//!   - `pignus_offer_3` (`pignus/offer` v3) vs `pignus_offer` (v2)
//!   - `pignus_vault_threshold_2` (`pignus/vault-threshold` v2) vs `pignus_vault_threshold` (v1)
//!   - `pignus_offer_threshold_2` (`pignus/offer-threshold` v2) vs `pignus_offer_threshold` (v1)
//!   - `oracle_bond_2` (`sequentia/oracle-bond` v2) vs `oracle_bond` (v1)
//!   - `pool_split_2` (`sequentia/pool-split` v2) vs `pool_split` (v1)
//!   - `mint_limiter_2` (`sequentia/mint-limiter` v2) vs `mint_limiter` (v1)
//!
//! For every spend path of every pair:
//!   1. The new template compiles, satisfies, prunes and executes cleanly on
//!      `BitMachine` with no annex (`None`), and its witness stack earns more
//!      budget than the pruned program costs (`annex_for == Ok(None)`).
//!   2. Padding an already-pruned honest spend with a non-empty annex (1-byte
//!      `[0x50]`, 3-byte zero-padded `[0x50, 0, 0]`, 3-byte `[0x50, 0xaa, 0xbb]`,
//!      or 1,000-byte `[0x50, 0xab; 999]`), as a block producer can do on any
//!      spend whose path signs nothing covering `current_annex_hash()`, fails
//!      on `BitMachine` for every new version while succeeding on the legacy
//!      version's non-annex-covering paths.
//!   3. Satisfying directly against an annexed `ElementsEnv` (even when a
//!      `sig_all_hash` signer signs over the annexed transaction) fails for
//!      every path of every new version.
//!   4. Every legacy template directory retains its published commitment root
//!      and template hash unchanged.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use secp256k1::{Keypair, Message, Secp256k1};
use sequentia_contracts::attestation::{tagged_hash, Attestation};
use sequentia_contracts::bond;
use sequentia_contracts::descriptor::Descriptor;
use sequentia_contracts::descriptor3::{
    annex_for, follow_stack, stack_budget, walk_stack, Descriptor3, Next,
};
use sequentia_contracts::elements::confidential::{Asset, Nonce, Value as Amount};
use sequentia_contracts::elements::hashes::{sha256, Hash};
use sequentia_contracts::elements::secp256k1_zkp::Tweak;
use sequentia_contracts::elements::taproot::ControlBlock;
use sequentia_contracts::elements::{
    AssetId, AssetIssuance, BlockHash, LockTime, OutPoint, Script, Sequence, Transaction, TxIn,
    TxOut, Txid,
};
use sequentia_contracts::pool;
use sequentia_contracts::simplicity::jet::elements::{ElementsEnv, ElementsUtxo};
use sequentia_contracts::simplicity::BitMachine;
use sequentia_contracts::simplicityhl::{CompiledProgram, WitnessValues};
use serde_json::{json, Map, Value};

const TEMPLATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../templates");

/// Non-empty BIP341 annex payloads (bytes after the leading `0x50` tag byte):
/// 1-byte `[0x50]`, 3-byte zero-padded, 3-byte arbitrary, and 1,000-byte.
fn annex_payloads() -> Vec<Vec<u8>> {
    vec![vec![], vec![0x00, 0x00], vec![0xaa, 0xbb], vec![0xab; 999]]
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn h(label: &str) -> [u8; 32] {
    sha256::Hash::hash(label.as_bytes()).to_byte_array()
}

fn script_hash(spk: &[u8]) -> [u8; 32] {
    sha256::Hash::hash(spk).to_byte_array()
}

fn p2tr_spk(label: &str) -> Vec<u8> {
    let mut v = vec![0x51, 0x20];
    v.extend_from_slice(&h(label));
    v
}

fn out(asset: &[u8], value: u64, spk: &[u8]) -> TxOut {
    TxOut {
        asset: Asset::Explicit(AssetId::from_slice(asset).unwrap()),
        value: Amount::Explicit(value),
        nonce: Nonce::Null,
        script_pubkey: Script::from(spk.to_vec()),
        witness: Default::default(),
    }
}

fn txin(label: &str, vout: u32, sequence: Sequence) -> TxIn {
    TxIn {
        previous_output: OutPoint::new(Txid::from_byte_array(h(label)), vout),
        sequence,
        ..Default::default()
    }
}

fn schnorr(kp: &Keypair, digest: [u8; 32]) -> [u8; 64] {
    Secp256k1::new()
        .sign_schnorr_no_aux_rand(&Message::from_digest(digest), kp)
        .serialize()
}

fn cost_milli(cost: impl std::fmt::Debug) -> u64 {
    format!("{cost:?}")
        .trim_start_matches("Cost(")
        .trim_end_matches(')')
        .parse()
        .expect("Cost debug format")
}

fn find_simplicity<'a>(tree: &'a Value) -> (&'a str, &'a Value) {
    if let Some(sim) = tree.get("simplicity") {
        return (tree["leaf"].as_str().unwrap(), sim);
    }
    for child in tree["branch"].as_array().unwrap() {
        if child.get("simplicity").is_some() || child.get("branch").is_some() {
            if let Some((leaf, sim)) = try_find_simplicity(child) {
                return (leaf, sim);
            }
        }
    }
    panic!("no simplicity leaf in tree");
}

fn try_find_simplicity<'a>(tree: &'a Value) -> Option<(&'a str, &'a Value)> {
    if let Some(sim) = tree.get("simplicity") {
        return Some((tree["leaf"].as_str().unwrap(), sim));
    }
    if let Some(branch) = tree.get("branch").and_then(Value::as_array) {
        for child in branch {
            if let Some(found) = try_find_simplicity(child) {
                return Some(found);
            }
        }
    }
    None
}

struct LoadedTemplate {
    dir: &'static str,
    leaf: String,
    descriptor: Descriptor,
    program: CompiledProgram,
    field_types: Vec<(String, String)>,
}

impl LoadedTemplate {
    fn load(dir: &'static str) -> Self {
        let desc_path = format!("{TEMPLATES}/{dir}/descriptor.json");
        let descriptor = Descriptor::load(Path::new(&desc_path)).unwrap();
        let (leaf, sim) = find_simplicity(&descriptor.template["tree"]);
        let src_name = sim["source"].as_str().unwrap();
        let raw = std::fs::read_to_string(format!("{TEMPLATES}/{dir}/{src_name}")).unwrap();
        let expanded = sequentia_contracts::expand(&raw).unwrap();
        let program = sequentia_contracts::compile(&expanded, Default::default()).unwrap();
        assert_eq!(
            sequentia_contracts::cmr_hex(&program),
            sim["cmr"].as_str().unwrap(),
            "{dir}: compiled CMR mismatches descriptor.json"
        );
        let mut field_types = Vec::new();
        for section in ["params", "slots"] {
            if let Some(arr) = descriptor.template.get(section).and_then(Value::as_array) {
                for item in arr {
                    field_types.push((
                        item["name"].as_str().unwrap().to_string(),
                        item["type"].as_str().unwrap().to_string(),
                    ));
                }
            }
        }
        Self {
            dir,
            leaf: leaf.to_string(),
            descriptor,
            program,
            field_types,
        }
    }

    fn derive(
        &self,
        params: &BTreeMap<String, String>,
        slots: &BTreeMap<String, String>,
    ) -> (Vec<u8>, Vec<u8>, ControlBlock) {
        let d = self
            .descriptor
            .model()
            .unwrap()
            .derive(params, slots)
            .unwrap();
        let leaves = serde_json::to_value(&d.leaves).unwrap();
        let cb_bytes = unhex(leaves[&self.leaf]["control_block"].as_str().unwrap());
        let cb = ControlBlock::from_slice(&cb_bytes).unwrap();
        (unhex(&d.script_pubkey), cb_bytes, cb)
    }

    fn tapleaf_hash(&self) -> [u8; 32] {
        use sequentia_contracts::elements::taproot::{LeafVersion, TapLeafHash};
        let cmr = self.program.commit().cmr();
        TapLeafHash::from_script(
            &Script::from(cmr.as_ref().to_vec()),
            LeafVersion::from_u8(0xbe).unwrap(),
        )
        .to_byte_array()
    }

    fn witness_values(
        &self,
        params: &BTreeMap<String, String>,
        slots: &BTreeMap<String, String>,
        extra: Vec<(&str, Value)>,
    ) -> WitnessValues {
        let mut w = Map::new();
        for (name, ty) in &self.field_types {
            let Some(hex_val) = params.get(name).or_else(|| slots.get(name)) else {
                continue;
            };
            let val = match ty.as_str() {
                "u8" | "u16" | "u32" | "u64" => {
                    let n = u64::from_str_radix(hex_val, 16).unwrap();
                    json!({"value": n.to_string(), "type": ty})
                }
                _ => json!({"value": format!("0x{hex_val}"), "type": ty}),
            };
            w.insert(name.clone(), val);
        }
        for (k, v) in extra {
            w.insert(k.to_string(), v);
        }
        serde_json::from_str(&Value::Object(w).to_string()).unwrap()
    }

    fn make_env(
        &self,
        mut tx: Transaction,
        utxos: Vec<TxOut>,
        k: u32,
        cb: ControlBlock,
        annex_payload: Option<Vec<u8>>,
        genesis: BlockHash,
    ) -> ElementsEnv<Arc<Transaction>> {
        if let Some(a) = &annex_payload {
            let mut item = vec![0x50u8];
            item.extend_from_slice(a);
            tx.input[k as usize].witness.script_witness = vec![vec![], item];
        }
        ElementsEnv::new(
            Arc::new(tx),
            utxos.into_iter().map(ElementsUtxo::from).collect(),
            k,
            self.program.commit().cmr(),
            cb,
            annex_payload,
            genesis,
        )
    }

    /// Exercises `label` with no annex (verifying clean execution and witness
    /// budget without padding), then exercises every non-empty annex variant
    /// both by padding the already-pruned honest `RedeemNode` directly on
    /// `BitMachine` (block-producer padding) and by satisfying against the
    /// annexed `ElementsEnv`.
    #[allow(clippy::too_many_arguments)]
    fn check_annex_behavior(
        &self,
        label: &str,
        params: &BTreeMap<String, String>,
        slots: &BTreeMap<String, String>,
        tx: Transaction,
        utxos: Vec<TxOut>,
        k: u32,
        genesis: BlockHash,
        must_refuse_annex: bool,
        padding_honest_node_succeeds_on_legacy: bool,
        build_extra: &dyn Fn([u8; 32]) -> Vec<(&'static str, Value)>,
    ) -> Vec<Vec<u8>> {
        let (spk, cb_bytes, cb) = self.derive(params, slots);
        assert_eq!(
            utxos[k as usize].script_pubkey.as_bytes(),
            &spk[..],
            "{}/{label}: spent UTXO script mismatches derived script",
            self.dir
        );

        let clean_env = self.make_env(tx.clone(), utxos.clone(), k, cb.clone(), None, genesis);
        let clean_sighash = clean_env.c_tx_env().sighash_all().to_byte_array();
        let clean_wv = self.witness_values(params, slots, build_extra(clean_sighash));
        let satisfied = self
            .program
            .satisfy_with_env(clean_wv, Some(&clean_env))
            .unwrap_or_else(|e| panic!("{}/{label}: clean satisfy failed: {e}", self.dir));
        let honest_node = satisfied.redeem().clone();
        let mut mac = BitMachine::for_program(&honest_node).unwrap();
        mac.exec(&honest_node, &clean_env)
            .unwrap_or_else(|e| panic!("{}/{label}: clean BitMachine exec failed: {e}", self.dir));

        let (prog_bytes, wit_bytes) = honest_node.to_vec_with_witness();
        let cmr_bytes = self.program.commit().cmr().as_ref().to_vec();
        let stack = vec![wit_bytes, prog_bytes, cmr_bytes, cb_bytes];
        let cost_wu = cost_milli(honest_node.bounds().cost).div_ceil(1000);
        assert!(
            stack_budget(&stack) >= cost_wu,
            "{}/{label}: witness budget {} WU < cost {} WU",
            self.dir,
            stack_budget(&stack),
            cost_wu
        );
        assert_eq!(
            annex_for(&stack, cost_wu),
            Ok(None),
            "{}/{label}: spend unexpectedly needed annex padding",
            self.dir
        );

        for payload in annex_payloads() {
            let annex_len = payload.len() + 1;
            let annexed_env = self.make_env(
                tx.clone(),
                utxos.clone(),
                k,
                cb.clone(),
                Some(payload),
                genesis,
            );

            // 1. Block-producer padding: run the exact already-pruned honest
            //    node against the annexed environment without re-signing.
            let mut pad_mac = BitMachine::for_program(&honest_node).unwrap();
            let padded_res = pad_mac.exec(&honest_node, &annexed_env);
            if must_refuse_annex {
                assert!(
                    padded_res.is_err(),
                    "{}/{label}: honest pruned program accepted {annex_len}-byte block-producer annex",
                    self.dir
                );
            } else if padding_honest_node_succeeds_on_legacy {
                assert!(
                    padded_res.is_ok(),
                    "{}/{label}: legacy honest pruned program unexpectedly refused {annex_len}-byte annex: {padded_res:?}",
                    self.dir
                );
            } else {
                assert!(
                    padded_res.is_err(),
                    "{}/{label}: legacy signed honest pruned program unexpectedly accepted {annex_len}-byte un-resigned annex",
                    self.dir
                );
            }

            // 2. Deliberate satisfaction against the annexed environment (with
            //    any sig_all_hash signer signing over the annexed sighash).
            let annexed_sighash = annexed_env.c_tx_env().sighash_all().to_byte_array();
            let annexed_wv = self.witness_values(params, slots, build_extra(annexed_sighash));
            let sat_res = self
                .program
                .satisfy_with_env(annexed_wv, Some(&annexed_env))
                .map_err(|e| e.to_string())
                .and_then(|sat| {
                    let n = sat.redeem().clone();
                    let mut m = BitMachine::for_program(&n).map_err(|e| e.to_string())?;
                    m.exec(&n, &annexed_env)
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                });
            if must_refuse_annex {
                assert!(
                    sat_res.is_err(),
                    "{}/{label}: satisfy_with_env accepted {annex_len}-byte annex",
                    self.dir
                );
            } else {
                assert!(
                    sat_res.is_ok(),
                    "{}/{label}: legacy satisfy_with_env unexpectedly refused {annex_len}-byte annex: {sat_res:?}",
                    self.dir
                );
            }
        }

        stack
    }
}

fn u_hex(n: u64, bytes: usize) -> String {
    format!("{n:0width$x}", width = bytes * 2)
}

#[test]
fn legacy_templates_keep_published_roots_and_hashes() {
    let pinned = [
        (
            "pignus_vault",
            "5fbca220e82362f0896b29d49812f244ca0ac30209e3d74429700e75b9ed2649",
            "6b17869c4e2abe782fe3d8a3ece4865b8f0aa483028b1d0a815e6bcb4e8939ac",
        ),
        (
            "pignus_offer",
            "c88d2c4ea79563ad0d6c28e1c9d6b99e1131b0c66ddf48d326618deca0b5d9bc",
            "4e999cdc9efa1186c0876ce9ebcc8e6dac60c10885bfb2cb5dce9489840084e7",
        ),
        (
            "pignus_vault_threshold",
            "3cac5bd7c27deeae0b7ce06d0d994f31f14ed466fd8d6a6aca9bf19ede8fb731",
            "b7fee3aa3dd5f1078204e91384f14bd7c78d7d8a051fc7ace00e9b3bde0e6f75",
        ),
        (
            "pignus_offer_threshold",
            "1d31ebc5104f93e3c514059cdd1150c539d5ad03d805c4c285d5e650c066c88d",
            "c8d981f09b6bd60b52e152a093ed54070e76fe82b305ca02a43c568e81e1e811",
        ),
        (
            "oracle_bond",
            "55ef67715810f21dc359f5157f083bb840d3002bff0916c97289c50d209b1a0f",
            "36e09201b19cdd4ad589ce35c6f04fc25010c9ccc2a684355d37ee361aed9b96",
        ),
        (
            "pool_split",
            "8c96dacbfde0955116e8c46cd96c70bffc6df018d570491c1986b2487c4503e0",
            "8808db749829226dfb58e1fd1e36637bde53cab668769b3954367ec6af9f085f",
        ),
        (
            "mint_limiter",
            "1238d68052662f890d4290c9c97d64ca964bf733a5771ba9821425a5473b09b9",
            "77218080daacd33cb636f1411920eb5f2d6ee805cb94d8d0651ce1808c0b557b",
        ),
        (
            "seqdex_guarded_order",
            "c676964fbb78174782e24f18b5fb3fdd65a844d7317ca43b84547807461ca659",
            "d68cecbf19c501abc78987833bec226e4a081ef19e484c0b060d3033b4239f60",
        ),
    ];
    for (dir, want_cmr, want_hash) in pinned {
        let t = LoadedTemplate::load(dir);
        assert_eq!(sequentia_contracts::cmr_hex(&t.program), want_cmr, "{dir} CMR changed");
        assert_eq!(t.descriptor.template_hash, want_hash, "{dir} template_hash changed");
    }
}

#[test]
fn pignus_vault_and_offer_v3_enforce_no_annex_and_v3_vault_binding() {
    let secp = Secp256k1::new();
    let oracle_sk = h("pignus single oracle");
    let oracle_kp = Keypair::from_seckey_slice(&secp, &oracle_sk).unwrap();
    let oracle_pk = oracle_kp.x_only_public_key().0.serialize();

    let coll = h("collateral asset");
    let debt_asset = h("debt asset");
    let beacon_asset = h("beacon asset");
    let other_asset = h("fee asset");
    let lender_spk = p2tr_spk("lender payout");
    let borrower_spk = p2tr_spk("borrower payout");
    let beacon_prog = h("live beacon program");
    let mut beacon_spk = vec![0x51, 0x20];
    beacon_spk.extend_from_slice(&beacon_prog);

    let start_time = 1_750_000_000u32;
    let liq_time = 1_750_001_000u32;
    let maturity = 1_750_100_000u32;
    let recover_after = 1_750_200_000u32;
    let expiry = 1_750_050_000u32;

    let mut base_params = BTreeMap::new();
    base_params.insert("COLL".into(), hex(&coll));
    base_params.insert("DEBT_ASSET".into(), hex(&debt_asset));
    base_params.insert("ORACLE".into(), hex(&oracle_pk));
    base_params.insert("BEACON_ASSET".into(), hex(&beacon_asset));
    base_params.insert("PRECISION".into(), u_hex(4, 1));
    base_params.insert("LIQ_BP".into(), u_hex(15_000, 4));
    base_params.insert("TARGET_BP".into(), u_hex(18_000, 4));
    base_params.insert("BONUS_BP".into(), u_hex(10_500, 4));
    base_params.insert("MATURITY".into(), u_hex(maturity as u64, 4));
    base_params.insert("RECOVER_AFTER".into(), u_hex(recover_after as u64, 4));
    base_params.insert("LENDER".into(), hex(&script_hash(&lender_spk)));

    let mut vault_params = base_params.clone();
    vault_params.insert("BORROWER".into(), hex(&script_hash(&borrower_spk)));

    let mut offer_params = base_params.clone();
    offer_params.insert("LOT".into(), u_hex(100_000, 8));
    offer_params.insert("DEBT".into(), u_hex(100_000, 8));
    offer_params.insert("COLLATERAL".into(), u_hex(200_000, 8));
    offer_params.insert("EXPIRY".into(), u_hex(expiry as u64, 4));

    let vault_v2 = LoadedTemplate::load("pignus_vault");
    let vault_v3 = LoadedTemplate::load("pignus_vault_3");
    let offer_v2 = LoadedTemplate::load("pignus_offer");
    let offer_v3 = LoadedTemplate::load("pignus_offer_3");
    let genesis = BlockHash::all_zeros();

    let path_ty = "Either<Either<(), ()>, Either<(u64, u32, u256, Signature, u32, bool), ()>>";

    for (vt, must_refuse) in [(&vault_v2, false), (&vault_v3, true)] {
        let mut slots = BTreeMap::new();
        slots.insert("DEBT_OUT".into(), u_hex(100_000, 8));
        slots.insert("LAST_TIME".into(), u_hex(start_time as u64, 4));
        let (v_spk, _, _) = vt.derive(&vault_params, &slots);

        // 1. Partial repay at k = 0 and k = 1.
        let mut next_slots = slots.clone();
        next_slots.insert("DEBT_OUT".into(), u_hex(60_000, 8));
        let (next_spk, _, _) = vt.derive(&vault_params, &next_slots);
        for k in [0u32, 1] {
            let mut inputs = Vec::new();
            let mut utxos = Vec::new();
            let mut outputs = Vec::new();
            if k == 1 {
                inputs.push(txin("filler", 0, Sequence::MAX));
                utxos.push(out(&other_asset, 1_000, &[0x51]));
                outputs.push(out(&other_asset, 500, &[0x51]));
                outputs.push(out(&other_asset, 500, &[0x51]));
            }
            inputs.push(txin("vault coin", k, Sequence::MAX));
            utxos.push(out(&coll, 200_000, &v_spk));
            outputs.push(out(&coll, 200_000, &next_spk));
            outputs.push(out(&debt_asset, 40_000, &lender_spk));
            let tx = Transaction {
                version: 2,
                lock_time: LockTime::ZERO,
                input: inputs,
                output: outputs,
            };
            let stack = vt.check_annex_behavior(
                &format!("repay_partial_k{k}"),
                &vault_params,
                &slots,
                tx,
                utxos,
                k,
                genesis,
                must_refuse,
                true,
                &|_| vec![("PATH", json!({"value": "Left(Left(()))", "type": path_ty}))],
            );
            if must_refuse && k == 0 {
                let v3_text =
                    std::fs::read_to_string(format!("{TEMPLATES}/pignus_vault_3/descriptor.v3.json"))
                        .unwrap();
                let d3 = Descriptor3::parse(&v3_text).unwrap();
                let (leaf, _) = walk_stack(&d3, &vault_params, &slots, &stack).unwrap();
                assert_eq!(leaf, "vault");
                assert!(matches!(
                    follow_stack(
                        &d3,
                        &vault_params,
                        &slots,
                        &stack,
                        &[hex(&next_spk), hex(&lender_spk)],
                    ),
                    Next::Unknown(_)
                ));
            }
        }

        // 2. Full repay (vault closes, collateral paid to borrower).
        let tx_repay_full = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![txin("vault full", 0, Sequence::MAX)],
            output: vec![
                out(&coll, 200_000, &borrower_spk),
                out(&debt_asset, 100_000, &lender_spk),
            ],
        };
        vt.check_annex_behavior(
            "repay_full",
            &vault_params,
            &slots,
            tx_repay_full,
            vec![out(&coll, 200_000, &v_spk)],
            0,
            genesis,
            must_refuse,
            true,
            &|_| vec![("PATH", json!({"value": "Left(Left(()))", "type": path_ty}))],
        );

        // 3. Top-up in place.
        let tx_top_up = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![txin("vault topup", 0, Sequence::MAX)],
            output: vec![out(&coll, 250_000, &v_spk)],
        };
        let top_stack = vt.check_annex_behavior(
            "top_up",
            &vault_params,
            &slots,
            tx_top_up,
            vec![out(&coll, 200_000, &v_spk)],
            0,
            genesis,
            must_refuse,
            true,
            &|_| vec![("PATH", json!({"value": "Left(Right(()))", "type": path_ty}))],
        );
        if must_refuse {
            let v3_text =
                std::fs::read_to_string(format!("{TEMPLATES}/pignus_vault_3/descriptor.v3.json"))
                    .unwrap();
            let d3 = Descriptor3::parse(&v3_text).unwrap();
            assert_eq!(
                follow_stack(&d3, &vault_params, &slots, &top_stack, &[hex(&v_spk)]),
                Next::Found {
                    output: 0,
                    slots: slots.clone()
                }
            );
        }

        // 4. Partial liquidation before maturity (collateral=200_000, debt=100_000,
        //    price=0.7000 -> 7_000 at precision 4: ratio 140% < 150% LIQ_BP;
        //    repay r=50_000, seize s=75_000 <= 50_000 * 1.05 / 0.7 = 75_000;
        //    remaining debt=50_000, kept=125_000 -> value 87_500 >= 75_000 healthy).
        let att_unhealthy = Attestation {
            key: oracle_pk,
            base: coll,
            quote: debt_asset,
            price: 7_000,
            precision: 4,
            time: liq_time,
            beacon: beacon_prog,
        };
        let sig_unhealthy = att_unhealthy.sign(&oracle_sk, &[0u8; 32]).unwrap();
        let mut liq_next_slots = BTreeMap::new();
        liq_next_slots.insert("DEBT_OUT".into(), u_hex(50_000, 8));
        liq_next_slots.insert("LAST_TIME".into(), u_hex(liq_time as u64, 4));
        let (liq_next_spk, _, _) = vt.derive(&vault_params, &liq_next_slots);
        let tx_liq_partial = Transaction {
            version: 2,
            lock_time: LockTime::from_consensus(liq_time),
            input: vec![
                txin("vault liq", 0, Sequence::ENABLE_LOCKTIME_NO_RBF),
                txin("beacon coin", 0, Sequence::ENABLE_LOCKTIME_NO_RBF),
            ],
            output: vec![
                out(&coll, 125_000, &liq_next_spk),
                out(&debt_asset, 50_000, &lender_spk),
                out(&beacon_asset, 1, &beacon_spk),
            ],
        };
        let liq_val = format!(
            "Right(Left((7000, {liq_time}, 0x{}, 0x{}, 1, false)))",
            hex(&beacon_prog),
            hex(&sig_unhealthy)
        );
        vt.check_annex_behavior(
            "liquidate_partial",
            &vault_params,
            &slots,
            tx_liq_partial,
            vec![
                out(&coll, 200_000, &v_spk),
                out(&beacon_asset, 1, &beacon_spk),
            ],
            0,
            genesis,
            must_refuse,
            true,
            &|_| vec![("PATH", json!({"value": liq_val, "type": path_ty}))],
        );

        // 5. Matured call liquidation closing the vault (price=1.0000 -> 10_000,
        //    repay 100_000, seize 105_000, return 95_000 surplus to borrower).
        let call_time = maturity + 100;
        let att_call = Attestation {
            key: oracle_pk,
            base: coll,
            quote: debt_asset,
            price: 10_000,
            precision: 4,
            time: call_time,
            beacon: beacon_prog,
        };
        let sig_call = att_call.sign(&oracle_sk, &[0u8; 32]).unwrap();
        let tx_call = Transaction {
            version: 2,
            lock_time: LockTime::from_consensus(call_time),
            input: vec![
                txin("vault call", 0, Sequence::ENABLE_LOCKTIME_NO_RBF),
                txin("beacon call", 0, Sequence::ENABLE_LOCKTIME_NO_RBF),
            ],
            output: vec![
                out(&coll, 95_000, &borrower_spk),
                out(&debt_asset, 100_000, &lender_spk),
                out(&beacon_asset, 1, &beacon_spk),
            ],
        };
        let call_val = format!(
            "Right(Left((10000, {call_time}, 0x{}, 0x{}, 1, true)))",
            hex(&beacon_prog),
            hex(&sig_call)
        );
        vt.check_annex_behavior(
            "liquidate_matured_close",
            &vault_params,
            &slots,
            tx_call,
            vec![
                out(&coll, 200_000, &v_spk),
                out(&beacon_asset, 1, &beacon_spk),
            ],
            0,
            genesis,
            must_refuse,
            true,
            &|_| vec![("PATH", json!({"value": call_val, "type": path_ty}))],
        );

        // 6. Recover after RECOVER_AFTER.
        let tx_recover = Transaction {
            version: 2,
            lock_time: LockTime::from_consensus(recover_after),
            input: vec![txin("vault recover", 0, Sequence::ENABLE_LOCKTIME_NO_RBF)],
            output: vec![out(&coll, 200_000, &lender_spk)],
        };
        vt.check_annex_behavior(
            "recover",
            &vault_params,
            &slots,
            tx_recover,
            vec![out(&coll, 200_000, &v_spk)],
            0,
            genesis,
            must_refuse,
            true,
            &|_| vec![("PATH", json!({"value": "Right(Right(()))", "type": path_ty}))],
        );
    }

    // Offers: v2 opens v2 vaults and v3 opens v3 vaults (and refuses v2 vaults).
    let empty_slots = BTreeMap::new();
    let mut open_slots = BTreeMap::new();
    open_slots.insert("DEBT_OUT".into(), u_hex(100_000, 8));
    open_slots.insert("LAST_TIME".into(), u_hex(start_time as u64, 4));
    let (vault_v2_spk, _, _) = vault_v2.derive(&vault_params, &open_slots);
    let (vault_v3_spk, _, _) = vault_v3.derive(&vault_params, &open_slots);
    assert_ne!(vault_v2_spk, vault_v3_spk);

    for (ot, opened_spk, wrong_spk, must_refuse) in [
        (&offer_v2, &vault_v2_spk, &vault_v3_spk, false),
        (&offer_v3, &vault_v3_spk, &vault_v2_spk, true),
    ] {
        let (o_spk, _, o_cb) = ot.derive(&offer_params, &empty_slots);
        let borrower_hex = hex(&script_hash(&borrower_spk));

        // Partial take (250_000 -> 100_000 lot taken, 150_000 rest recreated).
        let tx_take_partial = Transaction {
            version: 2,
            lock_time: LockTime::from_consensus(start_time),
            input: vec![txin("offer partial", 0, Sequence::ENABLE_LOCKTIME_NO_RBF)],
            output: vec![
                out(&coll, 200_000, opened_spk),
                out(&debt_asset, 150_000, &o_spk),
            ],
        };
        let take_stack = ot.check_annex_behavior(
            "take_partial",
            &offer_params,
            &empty_slots,
            tx_take_partial,
            vec![out(&debt_asset, 250_000, &o_spk)],
            0,
            genesis,
            must_refuse,
            true,
            &|_| {
                vec![(
                    "PATH",
                    json!({"value": format!("Left(0x{borrower_hex})"), "type": "Either<u256, ()>"}),
                )]
            },
        );
        if must_refuse {
            let v3_text =
                std::fs::read_to_string(format!("{TEMPLATES}/pignus_offer_3/descriptor.v3.json"))
                    .unwrap();
            let d3 = Descriptor3::parse(&v3_text).unwrap();
            let (leaf, _) = walk_stack(&d3, &offer_params, &empty_slots, &take_stack).unwrap();
            assert_eq!(leaf, "offer");
        }

        // Whole take (exact lot = 100_000, no rest output required).
        let tx_take_whole = Transaction {
            version: 2,
            lock_time: LockTime::from_consensus(start_time),
            input: vec![txin("offer whole", 0, Sequence::ENABLE_LOCKTIME_NO_RBF)],
            output: vec![out(&coll, 200_000, opened_spk)],
        };
        ot.check_annex_behavior(
            "take_whole",
            &offer_params,
            &empty_slots,
            tx_take_whole,
            vec![out(&debt_asset, 100_000, &o_spk)],
            0,
            genesis,
            must_refuse,
            true,
            &|_| {
                vec![(
                    "PATH",
                    json!({"value": format!("Left(0x{borrower_hex})"), "type": "Either<u256, ()>"}),
                )]
            },
        );

        // Wrong vault version output is refused (v3 offer cannot open a v2 vault).
        let tx_wrong_vault = Transaction {
            version: 2,
            lock_time: LockTime::from_consensus(start_time),
            input: vec![txin("offer wrong vault", 0, Sequence::ENABLE_LOCKTIME_NO_RBF)],
            output: vec![out(&coll, 200_000, wrong_spk)],
        };
        let wrong_env = ot.make_env(
            tx_wrong_vault,
            vec![out(&debt_asset, 100_000, &o_spk)],
            0,
            o_cb,
            None,
            genesis,
        );
        let wrong_wv = ot.witness_values(
            &offer_params,
            &empty_slots,
            vec![(
                "PATH",
                json!({"value": format!("Left(0x{borrower_hex})"), "type": "Either<u256, ()>"}),
            )],
        );
        assert!(
            ot.program.satisfy_with_env(wrong_wv, Some(&wrong_env)).is_err(),
            "{} accepted vault of the wrong template version",
            ot.dir
        );

        // Refund after EXPIRY.
        let tx_refund = Transaction {
            version: 2,
            lock_time: LockTime::from_consensus(expiry),
            input: vec![txin("offer refund", 0, Sequence::ENABLE_LOCKTIME_NO_RBF)],
            output: vec![out(&debt_asset, 250_000, &lender_spk)],
        };
        ot.check_annex_behavior(
            "refund",
            &offer_params,
            &empty_slots,
            tx_refund,
            vec![out(&debt_asset, 250_000, &o_spk)],
            0,
            genesis,
            must_refuse,
            true,
            &|_| vec![("PATH", json!({"value": "Right(())", "type": "Either<u256, ()>"}))],
        );
    }
}

#[test]
fn pignus_threshold_vault_and_offer_v2_enforce_no_annex_and_v2_vault_binding() {
    let secp = Secp256k1::new();
    let sks = [
        h("threshold oracle 1"),
        h("threshold oracle 2"),
        h("threshold oracle 3"),
    ];
    let pks: Vec<[u8; 32]> = sks
        .iter()
        .map(|sk| {
            Keypair::from_seckey_slice(&secp, sk)
                .unwrap()
                .x_only_public_key()
                .0
                .serialize()
        })
        .collect();
    let beacon_assets = [
        h("threshold beacon asset 1"),
        h("threshold beacon asset 2"),
        h("threshold beacon asset 3"),
    ];
    let beacon_progs = [
        h("threshold beacon prog 1"),
        h("threshold beacon prog 2"),
        h("threshold beacon prog 3"),
    ];
    let beacon_spks: Vec<Vec<u8>> = beacon_progs
        .iter()
        .map(|p| {
            let mut s = vec![0x51, 0x20];
            s.extend_from_slice(p);
            s
        })
        .collect();

    let coll = h("threshold coll");
    let debt_asset = h("threshold debt");
    let lender_spk = p2tr_spk("threshold lender");
    let borrower_spk = p2tr_spk("threshold borrower");

    let start_time = 1_760_000_000u32;
    let liq_time = 1_760_001_000u32;
    let maturity = 1_760_100_000u32;
    let recover_after = 1_760_200_000u32;
    let expiry = 1_760_050_000u32;

    let mut base_params = BTreeMap::new();
    base_params.insert("COLL".into(), hex(&coll));
    base_params.insert("DEBT_ASSET".into(), hex(&debt_asset));
    base_params.insert("ORACLE_1".into(), hex(&pks[0]));
    base_params.insert("ORACLE_2".into(), hex(&pks[1]));
    base_params.insert("ORACLE_3".into(), hex(&pks[2]));
    base_params.insert("BEACON_ASSET_1".into(), hex(&beacon_assets[0]));
    base_params.insert("BEACON_ASSET_2".into(), hex(&beacon_assets[1]));
    base_params.insert("BEACON_ASSET_3".into(), hex(&beacon_assets[2]));
    base_params.insert("THRESHOLD".into(), u_hex(2, 1));
    base_params.insert("PRECISION".into(), u_hex(4, 1));
    base_params.insert("LIQ_BP".into(), u_hex(15_000, 4));
    base_params.insert("TARGET_BP".into(), u_hex(18_000, 4));
    base_params.insert("BONUS_BP".into(), u_hex(10_500, 4));
    base_params.insert("MATURITY".into(), u_hex(maturity as u64, 4));
    base_params.insert("RECOVER_AFTER".into(), u_hex(recover_after as u64, 4));
    base_params.insert("LENDER".into(), hex(&script_hash(&lender_spk)));

    let mut vault_params = base_params.clone();
    vault_params.insert("BORROWER".into(), hex(&script_hash(&borrower_spk)));

    let mut offer_params = base_params.clone();
    offer_params.insert("LOT".into(), u_hex(100_000, 8));
    offer_params.insert("DEBT".into(), u_hex(100_000, 8));
    offer_params.insert("COLLATERAL".into(), u_hex(200_000, 8));
    offer_params.insert("EXPIRY".into(), u_hex(expiry as u64, 4));

    let vault_v1 = LoadedTemplate::load("pignus_vault_threshold");
    let vault_v2 = LoadedTemplate::load("pignus_vault_threshold_2");
    let offer_v1 = LoadedTemplate::load("pignus_offer_threshold");
    let offer_v2 = LoadedTemplate::load("pignus_offer_threshold_2");
    let genesis = BlockHash::all_zeros();

    let path_ty = "Either<Either<(), ()>, Either<(u64, u32, [Option<(Signature, u256, u32)>; 3], bool), ()>>";

    for (vt, must_refuse) in [(&vault_v1, false), (&vault_v2, true)] {
        let mut slots = BTreeMap::new();
        slots.insert("DEBT_OUT".into(), u_hex(100_000, 8));
        slots.insert("LAST_TIME".into(), u_hex(start_time as u64, 4));
        let (v_spk, _, _) = vt.derive(&vault_params, &slots);

        // 1. Partial repay.
        let mut next_slots = slots.clone();
        next_slots.insert("DEBT_OUT".into(), u_hex(60_000, 8));
        let (next_spk, _, _) = vt.derive(&vault_params, &next_slots);
        let tx_repay = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![txin("th vault repay", 0, Sequence::MAX)],
            output: vec![
                out(&coll, 200_000, &next_spk),
                out(&debt_asset, 40_000, &lender_spk),
            ],
        };
        let repay_stack = vt.check_annex_behavior(
            "repay_partial",
            &vault_params,
            &slots,
            tx_repay,
            vec![out(&coll, 200_000, &v_spk)],
            0,
            genesis,
            must_refuse,
            true,
            &|_| vec![("PATH", json!({"value": "Left(Left(()))", "type": path_ty}))],
        );
        if must_refuse {
            let v3_text = std::fs::read_to_string(format!(
                "{TEMPLATES}/pignus_vault_threshold_2/descriptor.v3.json"
            ))
            .unwrap();
            let d3 = Descriptor3::parse(&v3_text).unwrap();
            let (leaf, _) = walk_stack(&d3, &vault_params, &slots, &repay_stack).unwrap();
            assert_eq!(leaf, "vault");
        }

        // 2. Full repay.
        let tx_repay_full = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![txin("th vault full", 0, Sequence::MAX)],
            output: vec![
                out(&coll, 200_000, &borrower_spk),
                out(&debt_asset, 100_000, &lender_spk),
            ],
        };
        vt.check_annex_behavior(
            "repay_full",
            &vault_params,
            &slots,
            tx_repay_full,
            vec![out(&coll, 200_000, &v_spk)],
            0,
            genesis,
            must_refuse,
            true,
            &|_| vec![("PATH", json!({"value": "Left(Left(()))", "type": path_ty}))],
        );

        // 3. Top-up.
        let tx_top_up = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![txin("th vault topup", 0, Sequence::MAX)],
            output: vec![out(&coll, 250_000, &v_spk)],
        };
        let th_top_stack = vt.check_annex_behavior(
            "top_up",
            &vault_params,
            &slots,
            tx_top_up,
            vec![out(&coll, 200_000, &v_spk)],
            0,
            genesis,
            must_refuse,
            true,
            &|_| vec![("PATH", json!({"value": "Left(Right(()))", "type": path_ty}))],
        );
        if must_refuse {
            let v3_text = std::fs::read_to_string(format!(
                "{TEMPLATES}/pignus_vault_threshold_2/descriptor.v3.json"
            ))
            .unwrap();
            let d3 = Descriptor3::parse(&v3_text).unwrap();
            assert_eq!(
                follow_stack(&d3, &vault_params, &slots, &th_top_stack, &[hex(&v_spk)]),
                Next::Found {
                    output: 0,
                    slots: slots.clone()
                }
            );
        }

        // 4. 2-of-3 threshold partial liquidation (oracles 1 and 3 sign, slot 2 None).
        let sig0 = Attestation {
            key: pks[0],
            base: coll,
            quote: debt_asset,
            price: 7_000,
            precision: 4,
            time: liq_time,
            beacon: beacon_progs[0],
        }
        .sign(&sks[0], &[0u8; 32])
        .unwrap();
        let sig2 = Attestation {
            key: pks[2],
            base: coll,
            quote: debt_asset,
            price: 7_000,
            precision: 4,
            time: liq_time,
            beacon: beacon_progs[2],
        }
        .sign(&sks[2], &[0u8; 32])
        .unwrap();
        let mut liq_next_slots = BTreeMap::new();
        liq_next_slots.insert("DEBT_OUT".into(), u_hex(50_000, 8));
        liq_next_slots.insert("LAST_TIME".into(), u_hex(liq_time as u64, 4));
        let (liq_next_spk, _, _) = vt.derive(&vault_params, &liq_next_slots);
        let tx_liq = Transaction {
            version: 2,
            lock_time: LockTime::from_consensus(liq_time),
            input: vec![
                txin("th vault liq", 0, Sequence::ENABLE_LOCKTIME_NO_RBF),
                txin("th beacon 1", 0, Sequence::ENABLE_LOCKTIME_NO_RBF),
                txin("th beacon 3", 0, Sequence::ENABLE_LOCKTIME_NO_RBF),
            ],
            output: vec![
                out(&coll, 125_000, &liq_next_spk),
                out(&debt_asset, 50_000, &lender_spk),
                out(&beacon_assets[0], 1, &beacon_spks[0]),
                out(&beacon_assets[2], 1, &beacon_spks[2]),
            ],
        };
        let liq_val = format!(
            "Right(Left((7000, {liq_time}, [Some((0x{}, 0x{}, 1)), None, Some((0x{}, 0x{}, 2))], false)))",
            hex(&sig0),
            hex(&beacon_progs[0]),
            hex(&sig2),
            hex(&beacon_progs[2]),
        );
        vt.check_annex_behavior(
            "liquidate_2_of_3",
            &vault_params,
            &slots,
            tx_liq,
            vec![
                out(&coll, 200_000, &v_spk),
                out(&beacon_assets[0], 1, &beacon_spks[0]),
                out(&beacon_assets[2], 1, &beacon_spks[2]),
            ],
            0,
            genesis,
            must_refuse,
            true,
            &|_| vec![("PATH", json!({"value": liq_val, "type": path_ty}))],
        );

        // 5. Recover.
        let tx_recover = Transaction {
            version: 2,
            lock_time: LockTime::from_consensus(recover_after),
            input: vec![txin("th vault recover", 0, Sequence::ENABLE_LOCKTIME_NO_RBF)],
            output: vec![out(&coll, 200_000, &lender_spk)],
        };
        vt.check_annex_behavior(
            "recover",
            &vault_params,
            &slots,
            tx_recover,
            vec![out(&coll, 200_000, &v_spk)],
            0,
            genesis,
            must_refuse,
            true,
            &|_| vec![("PATH", json!({"value": "Right(Right(()))", "type": path_ty}))],
        );
    }

    // Threshold offers: v2 opens v2 threshold vaults and refuses v1 threshold vaults.
    let empty_slots = BTreeMap::new();
    let mut open_slots = BTreeMap::new();
    open_slots.insert("DEBT_OUT".into(), u_hex(100_000, 8));
    open_slots.insert("LAST_TIME".into(), u_hex(start_time as u64, 4));
    let (vault_v1_spk, _, _) = vault_v1.derive(&vault_params, &open_slots);
    let (vault_v2_spk, _, _) = vault_v2.derive(&vault_params, &open_slots);
    assert_ne!(vault_v1_spk, vault_v2_spk);

    for (ot, opened_spk, wrong_spk, must_refuse) in [
        (&offer_v1, &vault_v1_spk, &vault_v2_spk, false),
        (&offer_v2, &vault_v2_spk, &vault_v1_spk, true),
    ] {
        let (o_spk, _, o_cb) = ot.derive(&offer_params, &empty_slots);
        let borrower_hex = hex(&script_hash(&borrower_spk));

        let tx_take = Transaction {
            version: 2,
            lock_time: LockTime::from_consensus(start_time),
            input: vec![txin("th offer take", 0, Sequence::ENABLE_LOCKTIME_NO_RBF)],
            output: vec![
                out(&coll, 200_000, opened_spk),
                out(&debt_asset, 150_000, &o_spk),
            ],
        };
        let take_stack = ot.check_annex_behavior(
            "take_partial",
            &offer_params,
            &empty_slots,
            tx_take,
            vec![out(&debt_asset, 250_000, &o_spk)],
            0,
            genesis,
            must_refuse,
            true,
            &|_| {
                vec![(
                    "PATH",
                    json!({"value": format!("Left(0x{borrower_hex})"), "type": "Either<u256, ()>"}),
                )]
            },
        );
        if must_refuse {
            let v3_text = std::fs::read_to_string(format!(
                "{TEMPLATES}/pignus_offer_threshold_2/descriptor.v3.json"
            ))
            .unwrap();
            let d3 = Descriptor3::parse(&v3_text).unwrap();
            let (leaf, _) = walk_stack(&d3, &offer_params, &empty_slots, &take_stack).unwrap();
            assert_eq!(leaf, "offer");
        }

        let tx_wrong = Transaction {
            version: 2,
            lock_time: LockTime::from_consensus(start_time),
            input: vec![txin("th offer wrong", 0, Sequence::ENABLE_LOCKTIME_NO_RBF)],
            output: vec![out(&coll, 200_000, wrong_spk)],
        };
        let wrong_env = ot.make_env(
            tx_wrong,
            vec![out(&debt_asset, 100_000, &o_spk)],
            0,
            o_cb,
            None,
            genesis,
        );
        let wrong_wv = ot.witness_values(
            &offer_params,
            &empty_slots,
            vec![(
                "PATH",
                json!({"value": format!("Left(0x{borrower_hex})"), "type": "Either<u256, ()>"}),
            )],
        );
        assert!(
            ot.program.satisfy_with_env(wrong_wv, Some(&wrong_env)).is_err(),
            "{} accepted threshold vault of the wrong template version",
            ot.dir
        );

        let tx_refund = Transaction {
            version: 2,
            lock_time: LockTime::from_consensus(expiry),
            input: vec![txin("th offer refund", 0, Sequence::ENABLE_LOCKTIME_NO_RBF)],
            output: vec![out(&debt_asset, 250_000, &lender_spk)],
        };
        ot.check_annex_behavior(
            "refund",
            &offer_params,
            &empty_slots,
            tx_refund,
            vec![out(&debt_asset, 250_000, &o_spk)],
            0,
            genesis,
            must_refuse,
            true,
            &|_| vec![("PATH", json!({"value": "Right(())", "type": "Either<u256, ()>"}))],
        );
    }
}

#[test]
fn oracle_bond_v2_refuses_annex_on_notice_withdraw_and_slash() {
    let secp = Secp256k1::new();
    let oracle_sk = h("bonded oracle secret");
    let oracle_kp = Keypair::from_seckey_slice(&secp, &oracle_sk).unwrap();
    let oracle_pk = oracle_kp.x_only_public_key().0.serialize();

    let bond_asset = h("bond asset");
    let base_asset = h("gold base");
    let quote_asset = h("usd quote");
    let dest_spk = p2tr_spk("oracle withdraw destination");
    let dest_hash = script_hash(&dest_spk);
    let notice_seq = 0x0040_000au32; // BIP68 time flag (1 << 22) | 10 units of 512s
    let genesis = BlockHash::from_byte_array(h("bond chain genesis"));

    let mut params = BTreeMap::new();
    params.insert("ORACLE".into(), hex(&oracle_pk));
    params.insert("BOND_ASSET".into(), hex(&bond_asset));
    params.insert("NOTICE".into(), u_hex(notice_seq as u64, 4));

    let mut slots_0 = BTreeMap::new();
    slots_0.insert("STATE".into(), "00".into());
    let mut slots_1 = BTreeMap::new();
    slots_1.insert("STATE".into(), "01".into());

    let bond_v1 = LoadedTemplate::load("oracle_bond");
    let bond_v2 = LoadedTemplate::load("oracle_bond_2");
    let path_ty = "Either<Either<Signature, (u256, Signature)>, (u256, u256, u8, u32, (u64, u256, Signature), (u64, u256, Signature))>";

    // Conflicting format-2 attestations (same pair, precision, time; two prices).
    let b1 = h("beacon epoch 1");
    let b2 = h("beacon epoch 2");
    let att1 = Attestation {
        key: oracle_pk,
        base: base_asset,
        quote: quote_asset,
        price: 300_000_000,
        precision: 5,
        time: 1_790_000_000,
        beacon: b1,
    };
    let att2 = Attestation {
        key: oracle_pk,
        base: base_asset,
        quote: quote_asset,
        price: 240_000_000,
        precision: 5,
        time: 1_790_000_000,
        beacon: b2,
    };
    let s1 = att1.sign(&oracle_sk, &[0u8; 32]).unwrap();
    let s2 = att2.sign(&oracle_sk, &[0u8; 32]).unwrap();
    assert_eq!(
        bond::conflict(&oracle_pk, &att1.message(), &s1, &att2.message(), &s2),
        Ok(())
    );

    for (bt, must_refuse) in [(&bond_v1, false), (&bond_v2, true)] {
        let (spk_0, _, _) = bt.derive(&params, &slots_0);
        let (spk_1, _, _) = bt.derive(&params, &slots_1);

        // 1. Notice (STATE 0 -> STATE 1), tested at k = 0 and k = 1.
        for k in [0u32, 1] {
            let coin_txid = h(&format!("bond notice coin {k}"));
            let notice_dg = bond::digest(bond::NOTICE, &genesis.to_byte_array(), &coin_txid, k, None);
            let notice_sig = schnorr(&oracle_kp, notice_dg);
            let mut inputs = Vec::new();
            let mut utxos = Vec::new();
            let mut outputs = Vec::new();
            if k == 1 {
                inputs.push(txin("fee input", 0, Sequence::MAX));
                utxos.push(out(&bond_asset, 1_000, &[0x51]));
                outputs.push(out(&bond_asset, 500, &[0x51]));
                outputs.push(out(&bond_asset, 500, &[0x51]));
            }
            inputs.push(TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array(coin_txid), k),
                sequence: Sequence::MAX,
                ..Default::default()
            });
            utxos.push(out(&bond_asset, 1_000_001, &spk_0));
            outputs.push(out(&bond_asset, 1_000_001, &spk_1));
            let tx = Transaction {
                version: 2,
                lock_time: LockTime::ZERO,
                input: inputs,
                output: outputs,
            };
            let val = format!("Left(Left(0x{}))", hex(&notice_sig));
            bt.check_annex_behavior(
                &format!("notice_k{k}"),
                &params,
                &slots_0,
                tx,
                utxos,
                k,
                genesis,
                must_refuse,
                true, // notice digest does NOT cover annex, so legacy honest node accepts annex!
                &|_| vec![("PATH", json!({"value": val, "type": path_ty}))],
            );
        }

        // 2. Withdraw (STATE 1, waited NOTICE via BIP68 sequence).
        let w_txid = h("bond withdraw coin");
        let w_dg = bond::digest(
            bond::WITHDRAW,
            &genesis.to_byte_array(),
            &w_txid,
            0,
            Some(&dest_hash),
        );
        let w_sig = schnorr(&oracle_kp, w_dg);
        let tx_withdraw = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array(w_txid), 0),
                sequence: Sequence::from_consensus(notice_seq),
                ..Default::default()
            }],
            output: vec![out(&bond_asset, 1_000_001, &dest_spk)],
        };
        let w_val = format!("Left(Right((0x{}, 0x{})))", hex(&dest_hash), hex(&w_sig));
        bt.check_annex_behavior(
            "withdraw",
            &params,
            &slots_1,
            tx_withdraw,
            vec![out(&bond_asset, 1_000_001, &spk_1)],
            0,
            genesis,
            must_refuse,
            true, // withdraw digest does NOT cover annex either!
            &|_| vec![("PATH", json!({"value": w_val, "type": path_ty}))],
        );

        // 3. Slash in both STATE 0 and STATE 1 (burning ceil(1_000_001 / 2) = 500_001 to OP_RETURN).
        let slash_val = format!(
            "Right((0x{}, 0x{}, 5, 1790000000, (300000000, 0x{}, 0x{}), (240000000, 0x{}, 0x{})))",
            hex(&base_asset),
            hex(&quote_asset),
            hex(&b1),
            hex(&s1),
            hex(&b2),
            hex(&s2),
        );
        for (state_label, slots, spk) in [("state0", &slots_0, &spk_0), ("state1", &slots_1, &spk_1)]
        {
            let tx_slash = Transaction {
                version: 2,
                lock_time: LockTime::ZERO,
                input: vec![txin("bond slash coin", 0, Sequence::MAX)],
                output: vec![
                    out(&bond_asset, bond::burn_min(1_000_001), &bond::BURN_SCRIPT),
                    out(&bond_asset, 500_000, &[0x51]),
                ],
            };
            bt.check_annex_behavior(
                &format!("slash_{state_label}"),
                &params,
                slots,
                tx_slash,
                vec![out(&bond_asset, 1_000_001, spk)],
                0,
                genesis,
                must_refuse,
                true,
                &|_| vec![("PATH", json!({"value": slash_val, "type": path_ty}))],
            );
        }
    }
}

#[test]
fn pool_split_v2_refuses_annex_on_single_and_multi_coin_claims() {
    let reward_asset = h("staking reward asset");
    let rows = vec![
        (p2tr_spk("pool row 0"), 500u32),
        (p2tr_spk("member row 1"), 6_000u32),
        (p2tr_spk("member row 2"), 3_500u32),
    ];
    let denom = 10_000u32;
    let cap_bp = 100u16;
    let table = pool::table_hash(&rows);

    let mut params = BTreeMap::new();
    params.insert("TABLE".into(), hex(&table));
    params.insert("DENOM".into(), u_hex(denom as u64, 4));
    params.insert("WITHHOLD_CAP_BP".into(), u_hex(cap_bp as u64, 2));
    let empty_slots = BTreeMap::new();

    let rows_lit = rows
        .iter()
        .map(|(s, n)| format!("(0x{}, {n})", hex(&script_hash(s))))
        .collect::<Vec<_>>()
        .join(", ");
    let rows_val = format!("list![{rows_lit}]");

    let pool_v1 = LoadedTemplate::load("pool_split");
    let pool_v2 = LoadedTemplate::load("pool_split_2");
    let genesis = BlockHash::all_zeros();

    for (pt, must_refuse) in [(&pool_v1, false), (&pool_v2, true)] {
        let (spk, _, _) = pt.derive(&params, &empty_slots);

        for (label, coin_amounts, withheld) in [
            ("claim_1_coin", &[1_000_000u64][..], 10_000u64),
            ("claim_3_coins", &[400_000u64, 350_000, 250_003][..], 5_000u64),
        ] {
            let collected: u64 = coin_amounts.iter().sum();
            let shares = pool::payouts(&[500, 6_000, 3_500], denom, cap_bp, collected, withheld).unwrap();
            let inputs: Vec<TxIn> = (0..coin_amounts.len())
                .map(|i| txin(&format!("pool coin {i}"), i as u32, Sequence::MAX))
                .collect();
            let utxos: Vec<TxOut> = coin_amounts
                .iter()
                .map(|&amt| out(&reward_asset, amt, &spk))
                .collect();
            let outputs: Vec<TxOut> = rows
                .iter()
                .zip(shares.iter())
                .map(|((row_spk, _), &amt)| out(&reward_asset, amt, row_spk))
                .collect();
            let tx = Transaction {
                version: 2,
                lock_time: LockTime::ZERO,
                input: inputs,
                output: outputs,
            };
            pt.check_annex_behavior(
                label,
                &params,
                &empty_slots,
                tx.clone(),
                utxos.clone(),
                0,
                genesis,
                must_refuse,
                true,
                &|_| {
                    vec![
                        (
                            "WITHHELD",
                            json!({"value": withheld.to_string(), "type": "u64"}),
                        ),
                        (
                            "ROWS",
                            json!({"value": rows_val, "type": "List<(u256, u32), 64>"}),
                        ),
                    ]
                },
            );

            // Follower-input annex test: input 0 has NO annex, while a follower
            // pool input (`follower_idx >= 1`, spent by the unsigned Tapscript
            // `follow` leaf) is padded with a BIP341 annex. `pool_split_2`
            // checks `jet::input_annex_hash(idx)` across all pool inputs and
            // must refuse it; `pool_split` v1 accepts it.
            if coin_amounts.len() > 1 {
                let (_, _, cb0) = pt.derive(&params, &empty_slots);
                let derived = pt
                    .descriptor
                    .model()
                    .unwrap()
                    .derive(&params, &empty_slots)
                    .unwrap();
                let follow_leaf = &derived.leaves["follow"];
                let fscript = unhex(follow_leaf.script.as_deref().unwrap());
                let fcb = unhex(follow_leaf.control_block.as_deref().unwrap());

                let clean_env = pt.make_env(tx.clone(), utxos.clone(), 0, cb0.clone(), None, genesis);
                let wv = pt.witness_values(
                    &params,
                    &empty_slots,
                    vec![
                        (
                            "WITHHELD",
                            json!({"value": withheld.to_string(), "type": "u64"}),
                        ),
                        (
                            "ROWS",
                            json!({"value": rows_val, "type": "List<(u256, u32), 64>"}),
                        ),
                    ],
                );
                let honest_node = pt
                    .program
                    .satisfy_with_env(wv, Some(&clean_env))
                    .unwrap()
                    .redeem()
                    .clone();

                for follower_idx in 1..coin_amounts.len() {
                    for payload in annex_payloads() {
                        let annex_len = payload.len() + 1;
                        let mut ftx = tx.clone();
                        for i in 1..coin_amounts.len() {
                            ftx.input[i].witness.script_witness = vec![fscript.clone(), fcb.clone()];
                        }
                        let mut annex_item = vec![0x50u8];
                        annex_item.extend_from_slice(&payload);
                        ftx.input[follower_idx]
                            .witness
                            .script_witness
                            .push(annex_item);

                        let fenv =
                            pt.make_env(ftx, utxos.clone(), 0, cb0.clone(), None, genesis);

                        // 1. Block-producer padding on the follower input against
                        //    input 0's already-pruned honest node.
                        let mut mac = BitMachine::for_program(&honest_node).unwrap();
                        let pad_res = mac.exec(&honest_node, &fenv);
                        if must_refuse {
                            assert!(
                                pad_res.is_err(),
                                "{}: honest pruned program accepted {annex_len}-byte annex on follower input {follower_idx}",
                                pt.dir
                            );
                        } else {
                            assert!(
                                pad_res.is_ok(),
                                "{}: legacy honest pruned program unexpectedly refused {annex_len}-byte annex on follower input {follower_idx}: {pad_res:?}",
                                pt.dir
                            );
                        }

                        // 2. Deliberate satisfaction against the follower-annexed transaction.
                        let wv2 = pt.witness_values(
                            &params,
                            &empty_slots,
                            vec![
                                (
                                    "WITHHELD",
                                    json!({"value": withheld.to_string(), "type": "u64"}),
                                ),
                                (
                                    "ROWS",
                                    json!({"value": rows_val, "type": "List<(u256, u32), 64>"}),
                                ),
                            ],
                        );
                        let sat_res = pt
                            .program
                            .satisfy_with_env(wv2, Some(&fenv))
                            .map_err(|e| e.to_string())
                            .and_then(|sat| {
                                let n = sat.redeem().clone();
                                let mut m =
                                    BitMachine::for_program(&n).map_err(|e| e.to_string())?;
                                m.exec(&n, &fenv).map(|_| ()).map_err(|e| e.to_string())
                            });
                        if must_refuse {
                            assert!(
                                sat_res.is_err(),
                                "{}: satisfy_with_env accepted {annex_len}-byte annex on follower input {follower_idx}",
                                pt.dir
                            );
                        } else {
                            assert!(
                                sat_res.is_ok(),
                                "{}: legacy satisfy_with_env unexpectedly refused {annex_len}-byte annex on follower input {follower_idx}: {sat_res:?}",
                                pt.dir
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn mint_limiter_v2_refuses_annex_on_mint_arm_disarm_and_recover() {
    let secp = Secp256k1::new();
    let op_kp = Keypair::from_seckey_slice(&secp, &h("mint operator key")).unwrap();
    let cold_kp = Keypair::from_seckey_slice(&secp, &h("mint cold key")).unwrap();
    let op_pk = op_kp.x_only_public_key().0.serialize();
    let cold_pk = cold_kp.x_only_public_key().0.serialize();

    // Compute real Elements reissuance asset id from entropy.
    let entropy_bytes = h("mint limiter asset entropy");
    let entropy = sha256::Midstate::from_byte_array(entropy_bytes);
    let asset_id = AssetId::from_entropy(entropy);
    let token_id = AssetId::reissuance_token_from_entropy(entropy, false);
    let asset_bytes: [u8; 32] = asset_id.into_inner().to_byte_array();
    let token_bytes: [u8; 32] = token_id.into_inner().to_byte_array();

    let window = 100u16;
    let allowance = 1_000_000u64;
    let recovery_delay = 12u16;
    let genesis = BlockHash::from_byte_array(h("mint limiter genesis"));

    let mut params = BTreeMap::new();
    params.insert("ASSET".into(), hex(&asset_bytes));
    params.insert("TOKEN".into(), hex(&token_bytes));
    params.insert("OPERATOR_KEY".into(), hex(&op_pk));
    params.insert("COLD_KEY".into(), hex(&cold_pk));
    params.insert("WINDOW".into(), u_hex(window as u64, 2));
    params.insert("ALLOWANCE".into(), u_hex(allowance, 8));
    params.insert("RECOVERY_DELAY".into(), u_hex(recovery_delay as u64, 2));

    let ml_v1 = LoadedTemplate::load("mint_limiter");
    let ml_v2 = LoadedTemplate::load("mint_limiter_2");
    let path_ty = "Either<(), Either<(), Either<(), ()>>>";
    let zero_sig = json!({"value": format!("0x{}", "00".repeat(64)), "type": "Signature"});

    for (mt, must_refuse) in [(&ml_v1, false), (&ml_v2, true)] {
        let state = |minted: u64, elapsed: u16, armed: u8| {
            let mut s = BTreeMap::new();
            s.insert("MINTED".into(), u_hex(minted, 8));
            s.insert("ELAPSED".into(), u_hex(elapsed as u64, 2));
            s.insert("ARMED".into(), u_hex(armed as u64, 1));
            s
        };

        // Pre-signed arm message for this template's leaf hash.
        let mut arm_payload = Vec::new();
        arm_payload.extend_from_slice(&genesis.to_byte_array());
        arm_payload.extend_from_slice(&mt.tapleaf_hash());
        arm_payload.extend_from_slice(&asset_bytes);
        arm_payload.extend_from_slice(&token_bytes);
        arm_payload.extend_from_slice(&op_pk);
        arm_payload.extend_from_slice(&cold_pk);
        arm_payload.extend_from_slice(&window.to_be_bytes());
        arm_payload.extend_from_slice(&allowance.to_be_bytes());
        arm_payload.extend_from_slice(&recovery_delay.to_be_bytes());
        let arm_digest = tagged_hash("sequentia/mint-limiter/arm", &arm_payload);
        let arm_sig = schnorr(&cold_kp, arm_digest);

        let s_unarmed = state(200_000, 10, 0);
        let s_minted = state(500_000, 12, 0);
        let s_new_win = state(400_000, 0, 0);
        let s_armed = state(200_000, 10, 1);
        let (spk_unarmed, _, _) = mt.derive(&params, &s_unarmed);
        let (spk_minted, _, _) = mt.derive(&params, &s_minted);
        let (spk_new_win, _, _) = mt.derive(&params, &s_new_win);
        let (spk_armed, _, _) = mt.derive(&params, &s_armed);

        // 1. Mint within a window (age = 2 blocks, amount = 300_000).
        let mut mint_in = txin("mint coin", 0, Sequence::from_consensus(2));
        mint_in.asset_issuance = AssetIssuance {
            asset_blinding_nonce: Tweak::from_slice(&[0x01; 32]).unwrap(),
            asset_entropy: entropy_bytes,
            amount: Amount::Explicit(300_000),
            inflation_keys: Amount::Null,
        };
        let tx_mint = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![mint_in],
            output: vec![
                out(&token_bytes, 1, &spk_minted),
                out(&asset_bytes, 300_000, &[0x51]),
            ],
        };
        mt.check_annex_behavior(
            "mint_within_window",
            &params,
            &s_unarmed,
            tx_mint,
            vec![out(&token_bytes, 1, &spk_unarmed)],
            0,
            genesis,
            must_refuse,
            false, // mint signs sig_all_hash, so an un-resigned honest node already fails on v1
            &|sighash| {
                let sig = schnorr(&op_kp, sighash);
                vec![
                    ("PATH", json!({"value": "Left(())", "type": path_ty})),
                    (
                        "OPERATOR_SIG",
                        json!({"value": format!("0x{}", hex(&sig)), "type": "Signature"}),
                    ),
                    ("ARM_SIG", zero_sig.clone()),
                    ("COLD_SIG", zero_sig.clone()),
                    ("RECOVER_SIG", zero_sig.clone()),
                ]
            },
        );

        // 2. Mint opening a new window (elapsed 10 + age 90 == window 100).
        let mut mint_win_in = txin("mint new window coin", 0, Sequence::from_consensus(90));
        mint_win_in.asset_issuance = AssetIssuance {
            asset_blinding_nonce: Tweak::from_slice(&[0x01; 32]).unwrap(),
            asset_entropy: entropy_bytes,
            amount: Amount::Explicit(400_000),
            inflation_keys: Amount::Null,
        };
        let tx_mint_win = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![mint_win_in],
            output: vec![
                out(&token_bytes, 1, &spk_new_win),
                out(&asset_bytes, 400_000, &[0x51]),
            ],
        };
        mt.check_annex_behavior(
            "mint_new_window",
            &params,
            &s_unarmed,
            tx_mint_win,
            vec![out(&token_bytes, 1, &spk_unarmed)],
            0,
            genesis,
            must_refuse,
            false,
            &|sighash| {
                let sig = schnorr(&op_kp, sighash);
                vec![
                    ("PATH", json!({"value": "Left(())", "type": path_ty})),
                    (
                        "OPERATOR_SIG",
                        json!({"value": format!("0x{}", hex(&sig)), "type": "Signature"}),
                    ),
                    ("ARM_SIG", zero_sig.clone()),
                    ("COLD_SIG", zero_sig.clone()),
                    ("RECOVER_SIG", zero_sig.clone()),
                ]
            },
        );

        // 3. Arm (signs static arm_message, NOT sig_all_hash -> vulnerable to
        //    block-producer annex padding on v1, refused on v2!).
        let tx_arm = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![txin("arm coin", 0, Sequence::MAX)],
            output: vec![out(&token_bytes, 1, &spk_armed)],
        };
        mt.check_annex_behavior(
            "arm",
            &params,
            &s_unarmed,
            tx_arm,
            vec![out(&token_bytes, 1, &spk_unarmed)],
            0,
            genesis,
            must_refuse,
            true, // arm signature does NOT cover annex: legacy honest node accepts annex!
            &|_| {
                vec![
                    ("PATH", json!({"value": "Right(Left(()))", "type": path_ty})),
                    ("OPERATOR_SIG", zero_sig.clone()),
                    (
                        "ARM_SIG",
                        json!({"value": format!("0x{}", hex(&arm_sig)), "type": "Signature"}),
                    ),
                    ("COLD_SIG", zero_sig.clone()),
                    ("RECOVER_SIG", zero_sig.clone()),
                ]
            },
        );

        // 4. Disarm (ARMED 1 -> 0).
        let tx_disarm = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![txin("disarm coin", 0, Sequence::MAX)],
            output: vec![out(&token_bytes, 1, &spk_unarmed)],
        };
        mt.check_annex_behavior(
            "disarm",
            &params,
            &s_armed,
            tx_disarm,
            vec![out(&token_bytes, 1, &spk_armed)],
            0,
            genesis,
            must_refuse,
            false,
            &|sighash| {
                let sig = schnorr(&cold_kp, sighash);
                vec![
                    (
                        "PATH",
                        json!({"value": "Right(Right(Left(())))", "type": path_ty}),
                    ),
                    ("OPERATOR_SIG", zero_sig.clone()),
                    ("ARM_SIG", zero_sig.clone()),
                    (
                        "COLD_SIG",
                        json!({"value": format!("0x{}", hex(&sig)), "type": "Signature"}),
                    ),
                    ("RECOVER_SIG", zero_sig.clone()),
                ]
            },
        );

        // 5. Recover (ARMED 1, BIP68 relative time lock >= RECOVERY_DELAY).
        let recover_seq = (1u32 << 22) | (recovery_delay as u32);
        let tx_recover = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![txin(
                "recover coin",
                0,
                Sequence::from_consensus(recover_seq),
            )],
            output: vec![out(&token_bytes, 1, &p2tr_spk("cold recovery dest"))],
        };
        mt.check_annex_behavior(
            "recover",
            &params,
            &s_armed,
            tx_recover,
            vec![out(&token_bytes, 1, &spk_armed)],
            0,
            genesis,
            must_refuse,
            false,
            &|sighash| {
                let sig = schnorr(&cold_kp, sighash);
                vec![
                    (
                        "PATH",
                        json!({"value": "Right(Right(Right(())))", "type": path_ty}),
                    ),
                    ("OPERATOR_SIG", zero_sig.clone()),
                    ("ARM_SIG", zero_sig.clone()),
                    ("COLD_SIG", zero_sig.clone()),
                    (
                        "RECOVER_SIG",
                        json!({"value": format!("0x{}", hex(&sig)), "type": "Signature"}),
                    ),
                ]
            },
        );
    }
}
