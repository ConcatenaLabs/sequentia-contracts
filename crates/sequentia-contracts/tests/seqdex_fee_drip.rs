//! Comprehensive unit, golden-vector, 272-pair constant-pruning, timelock
//! progression, SDK hygiene and adversarial Simplicity VM tests for
//! `StakerFeeDrip` (`seqdex/fee-drip` version 1, `templates/seqdex_fee_drip`).

use std::collections::BTreeMap;
use std::sync::Arc;

use secp256k1::{Parity, Scalar, Secp256k1, XOnlyPublicKey};
use sequentia_contracts::descriptor::{Descriptor, NUMS_KEY};
use sequentia_contracts::descriptor3::{self, Descriptor3};
use sequentia_contracts::elements::confidential::{Asset, Nonce, Value as Amount};
use sequentia_contracts::elements::hashes::{sha256, Hash};
use sequentia_contracts::elements::secp256k1_zkp::{
    Generator, PedersenCommitment, PublicKey as ZkpPublicKey, RangeProof,
    SecretKey as ZkpSecretKey, Tag as AssetTag, Tweak, ZERO_TWEAK,
};
use sequentia_contracts::elements::taproot::ControlBlock;
use sequentia_contracts::elements::{
    AssetId, AssetIssuance, BlockHash, LockTime, OutPoint, Script, Sequence, Transaction, TxIn,
    TxInWitness, TxOut, TxOutWitness, Txid,
};
use sequentia_contracts::fee_drip::{
    self, DripInput, DripPlan, CMR_HEX, CONTROL_BLOCK_HEX, DRIP_DIVISOR, DUST_FLOOR,
    INTERNAL_KEY_HEX, MAX_INPUTS, MERKLE_ROOT_HEX, MIN_SEQUENCE_BLOCKS, OUTPUT_KEY_HEX,
    OUTPUT_KEY_PARITY, SCRIPT_PUBKEY_HEX, TEMPLATE_HASH_HEX, TEMPLATE_NAME, TEMPLATE_VERSION,
};
use sequentia_contracts::simplicity::jet::elements::{ElementsEnv, ElementsUtxo};
use sequentia_contracts::simplicity::BitMachine;
use sequentia_contracts::simplicityhl::{CompiledProgram, WitnessValues};
use serde_json::{json, Value};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../templates/seqdex_fee_drip");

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

fn asset(label: &str) -> AssetId {
    AssetId::from_slice(&h(label)).unwrap()
}

fn outpoint(label: &str, vout: u32) -> OutPoint {
    OutPoint::new(Txid::from_byte_array(h(label)), vout)
}

fn compiled_program() -> CompiledProgram {
    let raw = std::fs::read_to_string(format!("{DIR}/seqdex_fee_drip.simf")).unwrap();
    let expanded = sequentia_contracts::expand(&raw).unwrap();
    sequentia_contracts::compile(&expanded, Default::default()).unwrap()
}

fn explicit_out(asset_id: AssetId, value: u64, spk: Script) -> TxOut {
    TxOut {
        asset: Asset::Explicit(asset_id),
        value: Amount::Explicit(value),
        nonce: Nonce::Null,
        script_pubkey: spk,
        witness: TxOutWitness::default(),
    }
}

/// Runs the compiled `seqdex_fee_drip.simf` program on input `k` of `tx` via
/// `satisfy_with_env` + `BitMachine::exec`, returning `(pruned_program, witness_bytes)`
/// on success or the execution/satisfaction error string on rejection.
fn exec_input(
    program: &CompiledProgram,
    mut tx: Transaction,
    utxos: &[TxOut],
    k: u32,
    cb_override: Option<ControlBlock>,
    annex: Option<&[u8]>,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let denom = tx.input[k as usize]
        .witness
        .script_witness
        .first()
        .and_then(|bytes| <[u8; 8]>::try_from(bytes.as_slice()).ok())
        .map(u64::from_be_bytes)
        .unwrap_or(DRIP_DIVISOR);
    let cmr = program.commit().cmr();
    let cb = cb_override.unwrap_or_else(fee_drip::control_block);
    if let Some(a) = annex {
        assert_eq!(a[0], 0x50, "annex must start with 0x50");
        tx.input[k as usize].witness.script_witness = vec![
            Vec::new(),
            vec![0],
            cmr.as_ref().to_vec(),
            cb.serialize(),
            a.to_vec(),
        ];
    }
    let env = ElementsEnv::new(
        Arc::new(tx),
        utxos.iter().cloned().map(ElementsUtxo::from).collect(),
        k,
        cmr,
        cb,
        annex.map(|a| a.to_vec()),
        BlockHash::all_zeros(),
    );
    let satisfied = program
        .satisfy_with_env(
            serde_json::from_str::<WitnessValues>(
                &json!({
                    "DRIP_DENOM": {"value": denom.to_string(), "type": "u64"}
                })
                .to_string(),
            )
            .unwrap(),
            Some(&env),
        )
        .map_err(|e| e.to_string())?;
    let node = satisfied.redeem().clone();
    let mut mac = BitMachine::for_program(&node).map_err(|e| e.to_string())?;
    mac.exec(&node, &env).map_err(|e| e.to_string())?;
    Ok(node.to_vec_with_witness())
}

/// Executes `seqdex_fee_drip.simf` across ALL inputs `0..tx.input.len()` of `tx`.
fn exec_all_inputs(
    program: &CompiledProgram,
    tx: &Transaction,
    utxos: &[TxOut],
) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
    let mut out = Vec::with_capacity(tx.input.len());
    for k in 0..tx.input.len() {
        out.push(exec_input(program, tx.clone(), utxos, k as u32, None, None)?);
    }
    Ok(out)
}

#[test]
fn golden_vectors_and_asset_independent_derivation_match_pinned_constants() {
    let program = compiled_program();
    assert_eq!(sequentia_contracts::cmr_hex(&program), CMR_HEX);
    assert_eq!(INTERNAL_KEY_HEX, NUMS_KEY);

    let d = Descriptor::load(std::path::Path::new(&format!("{DIR}/descriptor.json"))).unwrap();
    d.validate(std::path::Path::new(DIR)).unwrap();
    assert_eq!(d.template_hash, TEMPLATE_HASH_HEX);
    assert_eq!(d.template["name"].as_str(), Some(TEMPLATE_NAME));
    assert_eq!(d.template["version"].as_u64(), Some(TEMPLATE_VERSION));

    let derived = fee_drip::derive_output().unwrap();
    assert_eq!(derived.merkle_root, MERKLE_ROOT_HEX);
    assert_eq!(derived.output_key, OUTPUT_KEY_HEX);
    assert_eq!(derived.output_key_parity, OUTPUT_KEY_PARITY);
    assert_eq!(derived.script_pubkey, SCRIPT_PUBKEY_HEX);
    assert_eq!(
        derived.leaves["fee_drip"].control_block.as_deref(),
        Some(CONTROL_BLOCK_HEX)
    );
    assert_eq!(hex(fee_drip::script_pubkey().as_bytes()), SCRIPT_PUBKEY_HEX);
    assert_eq!(hex(&fee_drip::control_block().serialize()), CONTROL_BLOCK_HEX);

    let vectors: Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{DIR}/vectors.json")).unwrap())
            .unwrap();
    let v0 = &vectors["addresses"][0];
    assert_eq!(v0["script_pubkey"].as_str(), Some(SCRIPT_PUBKEY_HEX));
    assert_eq!(v0["output_key"].as_str(), Some(OUTPUT_KEY_HEX));
    assert_eq!(v0["merkle_root"].as_str(), Some(MERKLE_ROOT_HEX));
    assert_eq!(
        fee_drip::address("tb").unwrap(),
        "tb1ptq7r53hn98jnlywzt6qgq2eutf4xw4zensjw22apexys88yu33xqc7ashq"
    );
    assert_eq!(
        fee_drip::address("ert").unwrap(),
        "ert1ptq7r53hn98jnlywzt6qgq2eutf4xw4zensjw22apexys88yu33xqy5lgt7"
    );
    assert_eq!(
        v0["address"]["sequentia-testnet"].as_str(),
        Some("tb1ptq7r53hn98jnlywzt6qgq2eutf4xw4zensjw22apexys88yu33xqc7ashq")
    );
    assert_eq!(
        v0["address"]["elementsregtest"].as_str(),
        Some("ert1ptq7r53hn98jnlywzt6qgq2eutf4xw4zensjw22apexys88yu33xqy5lgt7")
    );

    // Every asset uses the exact same deterministic ScriptPubKey.
    for a in [asset("SEQ"), asset("USDC"), asset("USDT"), asset("WBTC")] {
        let coin = fee_drip::utxo(a, 100_000);
        assert_eq!(coin.script_pubkey, fee_drip::script_pubkey());
        assert_eq!(
            sha256::Hash::hash(coin.script_pubkey.as_bytes()).to_byte_array(),
            fee_drip::script_pubkey_hash()
        );
    }

    // Re-sealing as a version 3 descriptor in-memory preserves the exact same
    // address, CMR, witness schema, and cost bound.
    let raw = std::fs::read_to_string(format!("{DIR}/seqdex_fee_drip.simf")).unwrap();
    let expanded = sequentia_contracts::expand(&raw).unwrap();
    let mut v3_doc = json!({
        "descriptor": 3,
        "template": {
            "name": TEMPLATE_NAME,
            "version": TEMPLATE_VERSION,
            "summary": d.template["summary"],
            "internal_key": INTERNAL_KEY_HEX,
            "params": d.template["params"],
            "slots": [],
            "budget": {"per_witness_byte": 4, "offset": 50, "max": 4000050},
            "tree": d.template["tree"],
            "paths": d.template["paths"],
        },
        "template_hash": "",
        "chains": d.chains,
    });
    sequentia_contracts::seal3::seal_value(&mut v3_doc, &mut |_| Ok(expanded.clone())).unwrap();
    let d3 = Descriptor3::from_value(&v3_doc).unwrap();
    let derived3 = d3
        .model()
        .unwrap()
        .derive(
            &BTreeMap::from([("DRIP_DENOM".into(), format!("{DRIP_DIVISOR:016x}"))]),
            &BTreeMap::new(),
        )
        .unwrap();
    assert_eq!(derived3.script_pubkey, SCRIPT_PUBKEY_HEX);
    assert_eq!(derived3.output_key, OUTPUT_KEY_HEX);
}

#[test]
fn denominator_bounds_and_witness_binding() {
    let program = compiled_program();
    for (denom, total, expected) in [
        (1, 10, 9),
        (720, 721, 2),
        (720, 720, 720),
        (65535, 65535, 65535),
        (720, u64::MAX, u64::MAX.div_ceil(720)),
    ] {
        let input = DripInput {
            outpoint: outpoint("custom", 0),
            asset: asset("custom"),
            amount: total,
        };
        let (mut tx, coins, plan) =
            fee_drip::build_drip_transaction_for(denom, &[input], None).unwrap();
        assert_eq!(plan.fee(), expected);
        assert_eq!(
            fee_drip::verify_drip_transaction_for(denom, &tx, &coins).unwrap(),
            plan
        );
        assert!(fee_drip::verify_drip_transaction(&tx, &coins).is_err());
        let stack = &mut tx.input[0].witness.script_witness;
        assert_eq!(
            stack[1],
            fee_drip::pruned_program_bytes(plan.is_sweep()).unwrap()
        );
        stack[0] = DRIP_DIVISOR.to_be_bytes().to_vec();
        assert!(fee_drip::verify_drip_transaction_for(denom, &tx, &coins).is_err());
    }
    // Commit the invalid value as well as supplying it in the witness.
    for denom in [0u64, 65536, u64::MAX] {
        assert!(fee_drip::derive_output_for(denom).is_err());
        let params = BTreeMap::from([("DRIP_DENOM".into(), format!("{denom:016x}"))]);
        let tree = fee_drip::descriptor()
            .unwrap()
            .model()
            .unwrap()
            .derive(&params, &BTreeMap::new())
            .unwrap();
        let cb = ControlBlock::from_slice(&unhex(
            tree.leaves["fee_drip"].control_block.as_ref().unwrap(),
        ))
        .unwrap();
        let input = DripInput {
            outpoint: outpoint("bounds", 0),
            asset: asset("bounds"),
            amount: 1,
        };
        let (mut tx, mut coins, _) = fee_drip::build_drip_transaction(&[input], None).unwrap();
        coins[0].script_pubkey = Script::from(unhex(&tree.script_pubkey));
        tx.input[0].witness.script_witness[0] = denom.to_be_bytes().to_vec();
        assert!(exec_input(&program, tx, &coins, 0, Some(cb), None).is_err());
    }
}

#[test]
fn single_input_normal_drip_succeeds_and_verifies() {
    let program = compiled_program();
    let a = asset("fee-asset-alpha");
    let inputs = [DripInput {
        outpoint: outpoint("coin-0", 0),
        asset: a,
        amount: 144_000,
    }];
    let (tx, utxos, plan) = fee_drip::build_drip_transaction(&inputs, None).unwrap();
    assert_eq!(
        plan,
        DripPlan::Drip {
            remainder: 143_900,
            fee: 100
        }
    );
    assert_eq!(tx.input[0].sequence, Sequence::from_height(1));
    assert_eq!(tx.output.len(), 2);
    assert_eq!(tx.output[0].script_pubkey, fee_drip::script_pubkey());
    assert!(tx.output[1].script_pubkey.is_empty());

    exec_all_inputs(&program, &tx, &utxos).unwrap();
    assert_eq!(fee_drip::verify_drip_transaction(&tx, &utxos).unwrap(), plan);

    // Sub-cap positive drips (e.g. V1 = 50 or V1 = 1) also satisfy V0 >= S - max_drip.
    for v1 in [1u64, 50, 99, 100] {
        let (sub_tx, sub_utxos, sub_plan) =
            fee_drip::build_drip_transaction(&inputs, Some(v1)).unwrap();
        assert_eq!(
            sub_plan,
            DripPlan::Drip {
                remainder: 144_000 - v1,
                fee: v1
            }
        );
        exec_all_inputs(&program, &sub_tx, &sub_utxos).unwrap();
        assert_eq!(
            fee_drip::verify_drip_transaction(&sub_tx, &sub_utxos).unwrap(),
            sub_plan
        );
    }
}

#[test]
fn multi_input_aggregation_succeeds_up_to_max_inputs_and_rejects_above_max_inputs() {
    let program = compiled_program();
    let a = asset("fee-asset-multi");

    for m in [1usize, 2, 3, 4, 8, 15, MAX_INPUTS] {
        let inputs: Vec<DripInput> = (0..m)
            .map(|i| DripInput {
                outpoint: outpoint(&format!("multi-{m}-{i}"), i as u32),
                asset: a,
                amount: 10_000 + (i as u64) * 137,
            })
            .collect();
        let total: u64 = inputs.iter().map(|x| x.amount).sum();
        let want_fee = fee_drip::max_drip(total);
        let (tx, utxos, plan) = fee_drip::build_drip_transaction(&inputs, None).unwrap();
        assert_eq!(
            plan,
            DripPlan::Drip {
                remainder: total - want_fee,
                fee: want_fee
            }
        );
        let runs = exec_all_inputs(&program, &tx, &utxos).unwrap();
        assert_eq!(runs.len(), m);
        assert_eq!(fee_drip::verify_drip_transaction(&tx, &utxos).unwrap(), plan);
    }

    // m > MAX_INPUTS (17 and 32 inputs): rejected by the SDK builder AND by
    // the Simplicity program on the Bit Machine.
    for m in [MAX_INPUTS + 1, 32] {
        let inputs: Vec<DripInput> = (0..m)
            .map(|i| DripInput {
                outpoint: outpoint(&format!("too-many-{m}-{i}"), 0),
                asset: a,
                amount: 10_000,
            })
            .collect();
        assert!(fee_drip::build_drip_transaction(&inputs, None).is_err());

        let total = (m as u64) * 10_000;
        let fee = fee_drip::max_drip(total);
        let tx = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: inputs
                .iter()
                .map(|x| TxIn {
                    previous_output: x.outpoint,
                    is_pegin: false,
                    script_sig: Script::new(),
                    sequence: Sequence::from_height(MIN_SEQUENCE_BLOCKS),
                    asset_issuance: AssetIssuance::default(),
                    witness: TxInWitness::default(),
                })
                .collect(),
            output: vec![
                fee_drip::utxo(a, total - fee),
                fee_drip::fee_txout(a, fee),
            ],
        };
        let utxos: Vec<TxOut> = inputs
            .iter()
            .map(|x| fee_drip::utxo(x.asset, x.amount))
            .collect();
        assert!(
            exec_input(&program, tx.clone(), &utxos, 0, None, None).is_err(),
            "m={m} must be rejected at input 0"
        );
        assert!(
            exec_input(&program, tx, &utxos, (m - 1) as u32, None, None).is_err(),
            "m={m} must be rejected at input {}",
            m - 1
        );
    }
}

#[test]
fn boundary_rounding_and_u64_max_overflow_safe_ceil_div_1440() {
    let program = compiled_program();
    let a = asset("boundary-asset");

    // Exact arithmetic cross-check against u128 ceil((S + 1439) / 1440).
    for s in [
        0u64,
        1,
        2,
        1439,
        1440,
        1441,
        2879,
        2880,
        2881,
        144_000,
        144_001,
        u64::MAX - DRIP_DIVISOR,
        u64::MAX - (DRIP_DIVISOR - 1),
        u64::MAX - (DRIP_DIVISOR - 2),
        u64::MAX - 1,
        u64::MAX,
    ] {
        let want = if s == 0 {
            0
        } else {
            ((u128::from(s) + u128::from(DRIP_DIVISOR) - 1) / u128::from(DRIP_DIVISOR)) as u64
        };
        assert_eq!(fee_drip::max_drip(s), want, "max_drip({s})");
    }
    assert_eq!(fee_drip::max_drip(1440), 1);
    assert_eq!(fee_drip::max_drip(1441), 2);
    assert_eq!(fee_drip::max_drip(2880), 2);
    assert_eq!(fee_drip::max_drip(2881), 3);
    assert_eq!(fee_drip::max_drip(u64::MAX), 12_810_238_940_076_078);

    // Every boundary S >= 2 in 2-output drip mode: V1 = max_drip succeeds, and
    // V1 = max_drip + 1 (when S > max_drip + 1) is rejected on the Bit Machine.
    for s in [
        2u64,
        1439,
        1440,
        1441,
        2880,
        2881,
        u64::MAX - 1439,
        u64::MAX - 1438,
        u64::MAX - 1,
        u64::MAX,
    ] {
        let cap = fee_drip::max_drip(s);
        let inputs = [DripInput {
            outpoint: outpoint(&format!("bound-{s}"), 0),
            asset: a,
            amount: s,
        }];
        let (ok_tx, utxos, plan) =
            fee_drip::build_drip_transaction(&inputs, Some(cap)).unwrap();
        assert_eq!(
            plan,
            DripPlan::Drip {
                remainder: s - cap,
                fee: cap
            }
        );
        exec_all_inputs(&program, &ok_tx, &utxos).unwrap();
        fee_drip::verify_drip_transaction(&ok_tx, &utxos).unwrap();

        if s > cap + 1 {
            let mut over_tx = ok_tx.clone();
            over_tx.output = vec![
                fee_drip::utxo(a, s - (cap + 1)),
                fee_drip::fee_txout(a, cap + 1),
            ];
            assert!(
                exec_input(&program, over_tx.clone(), &utxos, 0, None, None).is_err(),
                "S={s}: over-drip V1={} must fail",
                cap + 1
            );
            assert!(fee_drip::verify_drip_transaction(&over_tx, &utxos).is_err());
        }
    }

    // At S = 2, V1 = 2 leaves V0 = 0 in 2-output mode -> rejected (must use 1-output sweep).
    let two_utxo = vec![fee_drip::utxo(a, 2)];
    let zero_rem_tx = Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: outpoint("s-eq-2", 0),
            is_pegin: false,
            script_sig: Script::new(),
            sequence: Sequence::from_height(1),
            asset_issuance: AssetIssuance::default(),
            witness: TxInWitness::default(),
        }],
        output: vec![fee_drip::utxo(a, 0), fee_drip::fee_txout(a, 2)],
    };
    assert!(exec_input(&program, zero_rem_tx, &two_utxo, 0, None, None).is_err());

    // Multi-input u64 sum overflow: 2 inputs summing past 2^64 must fail rather than wrap.
    let half_over = (u64::MAX / 2) + 500;
    let wrap_sum = half_over.wrapping_add(half_over); // 999 <= DUST_FLOOR if wrapped!
    assert!(wrap_sum <= DUST_FLOOR);
    let overflow_utxos = vec![fee_drip::utxo(a, half_over), fee_drip::utxo(a, half_over)];
    let overflow_tx = Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: outpoint("ovf-0", 0),
                is_pegin: false,
                script_sig: Script::new(),
                sequence: Sequence::from_height(wrap_sum as u16),
                asset_issuance: AssetIssuance::default(),
                witness: TxInWitness::default(),
            },
            TxIn {
                previous_output: outpoint("ovf-1", 0),
                is_pegin: false,
                script_sig: Script::new(),
                sequence: Sequence::from_height(wrap_sum as u16),
                asset_issuance: AssetIssuance::default(),
                witness: TxInWitness::default(),
            },
        ],
        output: vec![fee_drip::fee_txout(a, wrap_sum)],
    };
    assert!(exec_input(&program, overflow_tx, &overflow_utxos, 0, None, None).is_err());
}

#[test]
fn dust_sweep_enforces_min_seq_at_least_total_and_dust_floor_ceiling() {
    let program = compiled_program();
    let a = asset("dust-asset");

    // Single-input dust sweeps for 1..=DUST_FLOOR: succeeds at nSequence == S
    // (and S + 1, 0xffff), and FAILS at nSequence == S - 1!
    for s in [1u64, 2, 10, 100, 546, 1000, DUST_FLOOR - 1, DUST_FLOOR] {
        let inputs = [DripInput {
            outpoint: outpoint(&format!("dust-{s}"), 0),
            asset: a,
            amount: s,
        }];
        let (tx, utxos, plan) = fee_drip::build_drip_transaction(&inputs, None).unwrap();
        assert_eq!(plan, DripPlan::Sweep { fee: s });
        assert_eq!(tx.input[0].sequence, Sequence::from_height(s as u16));
        assert_eq!(tx.output.len(), 1);
        assert!(tx.output[0].script_pubkey.is_empty());
        exec_all_inputs(&program, &tx, &utxos).unwrap();
        assert_eq!(fee_drip::verify_drip_transaction(&tx, &utxos).unwrap(), plan);

        // Longer waits (e.g. s + 1 or 65535) also succeed.
        for longer in [(s as u16).saturating_add(1), u16::MAX] {
            let mut older_tx = tx.clone();
            older_tx.input[0].sequence = Sequence::from_height(longer);
            exec_all_inputs(&program, &older_tx, &utxos).unwrap();
            fee_drip::verify_drip_transaction(&older_tx, &utxos).unwrap();
        }

        // One block short (nSequence == S - 1) MUST fail!
        let mut short_tx = tx.clone();
        short_tx.input[0].sequence = Sequence::from_height((s - 1) as u16);
        assert!(
            exec_input(&program, short_tx.clone(), &utxos, 0, None, None).is_err(),
            "sweep of S={s} with nSequence={} must fail",
            s - 1
        );
        assert!(fee_drip::verify_drip_transaction(&short_tx, &utxos).is_err());
    }

    // Multi-input sweep (2 inputs of 50 atoms = 100): succeeds when BOTH have
    // nSequence >= 100, and FAILS if EITHER input has nSequence == 99!
    {
        let two_50 = [
            DripInput {
                outpoint: outpoint("s50-0", 0),
                asset: a,
                amount: 50,
            },
            DripInput {
                outpoint: outpoint("s50-1", 1),
                asset: a,
                amount: 50,
            },
        ];
        let (tx100, utxos100, plan100) =
            fee_drip::build_drip_transaction(&two_50, None).unwrap();
        assert_eq!(plan100, DripPlan::Sweep { fee: 100 });
        exec_all_inputs(&program, &tx100, &utxos100).unwrap();

        for lagging in [0usize, 1] {
            let mut bad_tx = tx100.clone();
            bad_tx.input[lagging].sequence = Sequence::from_height(99);
            assert!(
                exec_input(&program, bad_tx.clone(), &utxos100, 0, None, None).is_err(),
                "multi-input sweep total=100 with input {lagging} at seq=99 must fail"
            );
            assert!(fee_drip::verify_drip_transaction(&bad_tx, &utxos100).is_err());
        }
    }

    // Multi-input dust sweep (16 tiny coins of 90 atoms = 1,440 == DUST_FLOOR,
    // each aged >= 1,440 blocks; fails if input 15 aged only 1,439 blocks).
    let multi_dust: Vec<DripInput> = (0..MAX_INPUTS)
        .map(|i| DripInput {
            outpoint: outpoint(&format!("mdust-{i}"), 0),
            asset: a,
            amount: 90,
        })
        .collect();
    let (mtx, mutxos, mplan) = fee_drip::build_drip_transaction(&multi_dust, None).unwrap();
    assert_eq!(mplan, DripPlan::Sweep { fee: 1440 });
    assert!(mtx
        .input
        .iter()
        .all(|i| i.sequence == Sequence::from_height(1440)));
    exec_all_inputs(&program, &mtx, &mutxos).unwrap();
    fee_drip::verify_drip_transaction(&mtx, &mutxos).unwrap();
    {
        let mut short_mtx = mtx.clone();
        short_mtx.input[MAX_INPUTS - 1].sequence = Sequence::from_height(1439);
        assert!(exec_input(&program, short_mtx.clone(), &mutxos, 0, None, None).is_err());
        assert!(fee_drip::verify_drip_transaction(&short_mtx, &mutxos).is_err());
    }

    // Dust sweep when S > DUST_FLOOR (e.g. 1,441 or 144,000) MUST fail even
    // when nSequence == 0xffff!
    for s in [DUST_FLOOR + 1, 2_000, 144_000] {
        assert!(fee_drip::plan_spend(s, Some(s)).is_err());
        let utxos = vec![fee_drip::utxo(a, s)];
        let bad_sweep = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint(&format!("bad-sweep-{s}"), 0),
                is_pegin: false,
                script_sig: Script::new(),
                sequence: Sequence::from_height(u16::MAX),
                asset_issuance: AssetIssuance::default(),
                witness: TxInWitness::default(),
            }],
            output: vec![fee_drip::fee_txout(a, s)],
        };
        assert!(
            exec_input(&program, bad_sweep, &utxos, 0, None, None).is_err(),
            "dust sweep at S={s} > DUST_FLOOR must fail even at max block sequence"
        );
    }

    // Dust sweep with wrong output value (S - 1 or S + 1) or non-fee script MUST fail.
    let utxos_1000 = vec![fee_drip::utxo(a, 1000)];
    for bad_out in [
        fee_drip::fee_txout(a, 999),
        fee_drip::fee_txout(a, 1001),
        fee_drip::utxo(a, 1000),
        explicit_out(a, 1000, Script::from(vec![0x51])),
    ] {
        let bad_tx = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint("dust-1000", 0),
                is_pegin: false,
                script_sig: Script::new(),
                sequence: Sequence::from_height(1000),
                asset_issuance: AssetIssuance::default(),
                witness: TxInWitness::default(),
            }],
            output: vec![bad_out],
        };
        assert!(exec_input(&program, bad_tx, &utxos_1000, 0, None, None).is_err());
    }
}

#[test]
fn full_272_pair_pruning_matrix_matches_fills_json_within_witness_budget() {
    let program = compiled_program();
    if std::env::var_os("WRITE_FILLS").is_some() {
        let mut paths = json!({});
        for (name, amount) in [("drip", 9000), ("sweep", 10)] {
            let input = DripInput {
                outpoint: outpoint(name, 0),
                asset: asset(name),
                amount,
            };
            let (tx, coins, _) = fee_drip::build_drip_transaction(&[input], None).unwrap();
            let (p, w) = exec_input(&program, tx, &coins, 0, None, None).unwrap();
            paths[name] = json!({"program": hex(&p), "program_bytes": p.len(),
                                 "signature": false, "witness_hex": hex(&w)});
        }
        let fills =
            json!({"cmr": CMR_HEX, "fills": 1, "paths": paths, "template_hash": TEMPLATE_HASH_HEX});
        std::fs::write(
            format!("{DIR}/fills.json"),
            serde_json::to_string_pretty(&fills).unwrap() + "\n",
        )
        .unwrap();
    }
    let fills: Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{DIR}/fills.json")).unwrap())
            .unwrap();
    assert_eq!(fills["cmr"].as_str(), Some(CMR_HEX));
    assert_eq!(fills["template_hash"].as_str(), Some(TEMPLATE_HASH_HEX));

    let want_drip = fills["paths"]["drip"]["program"].as_str().unwrap();
    let want_sweep = fills["paths"]["sweep"]["program"].as_str().unwrap();

    // Exhaustive 136 (m, k) pairs for `drip` (m in 1..=16, k in 0..m) +
    // exhaustive 136 (m, k) pairs for `sweep` (m in 1..=16, k in 0..m) = 272 pairs.
    let mut drip_pairs = 0usize;
    let mut sweep_pairs = 0usize;
    for m in 1..=MAX_INPUTS {
        let a_drip = asset(&format!("matrix-drip-{m}"));
        let drip_inputs: Vec<DripInput> = (0..m)
            .map(|i| DripInput {
                outpoint: outpoint(&format!("md-{m}-{i}"), i as u32),
                asset: a_drip,
                amount: 9_000 + (i as u64) * 19,
            })
            .collect();
        let (dtx, dutxos, _) = fee_drip::build_drip_transaction(&drip_inputs, None).unwrap();
        for k in 0..m {
            let (p, w) = exec_input(&program, dtx.clone(), &dutxos, k as u32, None, None).unwrap();
            assert_eq!(w, DRIP_DIVISOR.to_be_bytes());
            assert_eq!(
                hex(&p),
                want_drip,
                "drip pruned program differed at m={m}, k={k}"
            );
            drip_pairs += 1;
        }

        let a_sweep = asset(&format!("matrix-sweep-{m}"));
        let per_sweep = (DUST_FLOOR / (m as u64)).max(1);
        let sweep_inputs: Vec<DripInput> = (0..m)
            .map(|i| DripInput {
                outpoint: outpoint(&format!("ms-{m}-{i}"), i as u32),
                asset: a_sweep,
                amount: per_sweep,
            })
            .collect();
        let (stx, sutxos, splan) =
            fee_drip::build_drip_transaction(&sweep_inputs, None).unwrap();
        assert!(splan.is_sweep());
        for k in 0..m {
            let (p, w) = exec_input(&program, stx.clone(), &sutxos, k as u32, None, None).unwrap();
            assert_eq!(w, DRIP_DIVISOR.to_be_bytes());
            assert_eq!(
                hex(&p),
                want_sweep,
                "sweep pruned program differed at m={m}, k={k}"
            );
            sweep_pairs += 1;
        }
    }
    assert_eq!(drip_pairs, 136);
    assert_eq!(sweep_pairs, 136);

    // Also check extreme single-input boundaries (`S = 1440`, `S = 1441`, `S = u64::MAX`)
    // prune to the exact same `drip` constant.
    for s in [1440u64, 1441, u64::MAX] {
        let a = asset(&format!("extreme-{s}"));
        let cap = fee_drip::max_drip(s);
        let (tx, utxos, _) = fee_drip::build_drip_transaction(
            &[DripInput {
                outpoint: outpoint(&format!("ext-{s}"), 0),
                asset: a,
                amount: s,
            }],
            Some(cap),
        )
        .unwrap();
        let (p, w) = exec_input(&program, tx, &utxos, 0, None, None).unwrap();
        assert_eq!(w, DRIP_DIVISOR.to_be_bytes());
        assert_eq!(hex(&p), want_drip);
    }

    // Verify witness budget covers cost without any annex on both paths.
    for is_sweep in [false, true] {
        let path = &fills["paths"][if is_sweep { "sweep" } else { "drip" }];
        let stack = vec![
            unhex(path["witness_hex"].as_str().unwrap()),
            unhex(path["program"].as_str().unwrap()),
            unhex(CMR_HEX),
            unhex(CONTROL_BLOCK_HEX),
        ];
        let budget_wu = descriptor3::stack_budget(&stack);
        let cost_milli = descriptor3::read_pruned_cost(&stack[0], &stack[1]).unwrap();
        let cost_wu = cost_milli.div_ceil(1000);
        println!("sweep={is_sweep} cost={cost_milli} budget={budget_wu}");
        assert!(
            cost_wu <= budget_wu,
            "is_sweep={is_sweep}: cost {cost_wu} WU exceeds budget {budget_wu} WU"
        );
        assert_eq!(descriptor3::annex_for(&stack, cost_wu).unwrap(), None);
    }
}

#[test]
fn sdk_builder_and_verifier_reject_duplicate_outpoints_script_sig_and_extra_witnesses() {
    let a = asset("hygiene-asset");
    let dup = outpoint("dup-coin", 0);

    // 1. Builder rejects duplicate outpoints.
    let dup_inputs = [
        DripInput {
            outpoint: dup,
            asset: a,
            amount: 50_000,
        },
        DripInput {
            outpoint: dup,
            asset: a,
            amount: 50_000,
        },
    ];
    assert!(fee_drip::build_drip_transaction(&dup_inputs, None)
        .unwrap_err()
        .contains("duplicates previous outpoint"));

    let valid_inputs = [
        DripInput {
            outpoint: outpoint("clean-0", 0),
            asset: a,
            amount: 72_000,
        },
        DripInput {
            outpoint: outpoint("clean-1", 1),
            asset: a,
            amount: 72_000,
        },
    ];
    let (clean_tx, clean_utxos, clean_plan) =
        fee_drip::build_drip_transaction(&valid_inputs, None).unwrap();
    assert_eq!(
        fee_drip::verify_drip_transaction(&clean_tx, &clean_utxos).unwrap(),
        clean_plan
    );

    // 2. Verifier rejects duplicate previous_output on a hand-mutated transaction.
    {
        let mut tx = clean_tx.clone();
        tx.input[1].previous_output = tx.input[0].previous_output;
        assert!(fee_drip::verify_drip_transaction(&tx, &clean_utxos)
            .unwrap_err()
            .contains("duplicate previous outpoint"));
    }

    // 3. Verifier rejects non-empty script_sig.
    {
        let mut tx = clean_tx.clone();
        tx.input[0].script_sig = Script::from(vec![0x51]);
        assert!(fee_drip::verify_drip_transaction(&tx, &clean_utxos)
            .unwrap_err()
            .contains("non-empty script_sig"));
    }

    // 4. Verifier rejects non-empty issuance rangeproofs (`amount_rangeproof` or
    //    `inflation_keys_rangeproof`).
    {
        let secp_zkp = sequentia_contracts::elements::secp256k1_zkp::Secp256k1::new();
        let gen = Generator::new_unblinded(&secp_zkp, AssetTag::from(h("rp-tag")));
        let sk = ZkpSecretKey::from_slice(&[0x33; 32]).unwrap();
        let bf = Tweak::from_slice(&[0x22; 32]).unwrap();
        let commit = PedersenCommitment::new(&secp_zkp, 100, bf, gen);
        let rp = RangeProof::new(
            &secp_zkp,
            1,
            commit,
            100,
            bf,
            b"",
            b"",
            sk,
            0,
            52,
            gen,
        )
        .unwrap();

        let mut tx_arp = clean_tx.clone();
        tx_arp.input[0].witness.amount_rangeproof = Some(Box::new(rp.clone()));
        assert!(fee_drip::verify_drip_transaction(&tx_arp, &clean_utxos)
            .unwrap_err()
            .contains("issuance rangeproofs"));

        let mut tx_irp = clean_tx.clone();
        tx_irp.input[1].witness.inflation_keys_rangeproof = Some(Box::new(rp.clone()));
        assert!(fee_drip::verify_drip_transaction(&tx_irp, &clean_utxos)
            .unwrap_err()
            .contains("issuance rangeproofs"));

        // 5. Verifier rejects non-empty txout.witness (`rangeproof` attached to an
        //    explicit output).
        let mut tx_out_rp = clean_tx.clone();
        tx_out_rp.output[0].witness.rangeproof = Some(Box::new(rp));
        assert!(fee_drip::verify_drip_transaction(&tx_out_rp, &clean_utxos)
            .unwrap_err()
            .contains("non-empty confidential output witness"));
    }
}

#[test]
fn fresh_trade_fee_and_rolled_remainder_enforce_one_block_csv_across_heights() {
    fn bip68_accepts(tx: &Transaction, coin_heights: &[u32], spend_height: u32) -> bool {
        if tx.version < 2 {
            return true;
        }
        for (txin, &h_in) in tx.input.iter().zip(coin_heights) {
            let seq = txin.sequence.0;
            if (seq & (1 << 31)) != 0 {
                continue;
            }
            if (seq & (1 << 22)) != 0 {
                return false;
            }
            let required = seq & 0xffff;
            if spend_height < h_in.saturating_add(required) {
                return false;
            }
        }
        true
    }

    let program = compiled_program();
    let a = asset("trade-fee-asset");
    let h = 500_000u32;

    // Trade settles in block H, creating a 144,000-atom fee output at StakerFeeDrip.
    let fresh_fee = DripInput {
        outpoint: outpoint("dex-fill-in-block-H", 3),
        asset: a,
        amount: 144_000,
    };
    let (drip_h1, utxos_h1, plan_h1) =
        fee_drip::build_drip_transaction(&[fresh_fee], None).unwrap();
    assert_eq!(
        plan_h1,
        DripPlan::Drip {
            remainder: 143_900,
            fee: 100
        }
    );

    // Same-block spend at H:
    assert!(!bip68_accepts(&drip_h1, &[h], h));
    for mut bypass in [drip_h1.clone(), drip_h1.clone(), drip_h1.clone()]
        .into_iter()
        .enumerate()
        .map(|(idx, mut t)| {
            match idx {
                0 => t.input[0].sequence = Sequence::ZERO,
                1 => t.input[0].sequence = Sequence::MAX,
                _ => t.version = 1,
            }
            t
        })
    {
        let _ = fee_drip::attach_witnesses(&mut bypass);
        assert!(bip68_accepts(&bypass, &[h], h));
        assert!(exec_input(&program, bypass, &utxos_h1, 0, None, None).is_err());
    }

    // Block H + 1: fresh fee has 1 confirmation, so both BIP68 and Simplicity accept.
    assert!(bip68_accepts(&drip_h1, &[h], h + 1));
    exec_all_inputs(&program, &drip_h1, &utxos_h1).unwrap();
    fee_drip::verify_drip_transaction(&drip_h1, &utxos_h1).unwrap();

    // Output 0 of drip_h1 (143,900 atoms, confirmed at H + 1) cannot be dripped
    // again in block H + 1; it can only be dripped in block H + 2.
    let rolled_h1 = DripInput {
        outpoint: OutPoint::new(drip_h1.txid(), 0),
        asset: a,
        amount: 143_900,
    };
    let (drip_h2, utxos_h2, plan_h2) =
        fee_drip::build_drip_transaction(&[rolled_h1], None).unwrap();
    assert_eq!(
        plan_h2,
        DripPlan::Drip {
            remainder: 143_800,
            fee: 100
        }
    );
    assert!(!bip68_accepts(&drip_h2, &[h + 1], h + 1));
    assert!(bip68_accepts(&drip_h2, &[h + 1], h + 2));
    exec_all_inputs(&program, &drip_h2, &utxos_h2).unwrap();
    fee_drip::verify_drip_transaction(&drip_h2, &utxos_h2).unwrap();
}

#[test]
fn adversarial_rejections_each_against_an_accepted_control() {
    let program = compiled_program();
    let a = asset("primary-asset");
    let b = asset("other-asset");
    let attacker_spk = Script::from(
        [0x51, 0x20]
            .into_iter()
            .chain(h("attacker output key"))
            .collect::<Vec<u8>>(),
    );

    // Accepted 2-input normal drip control: 72,000 + 72,000 = 144,000 -> V0 = 143,900, V1 = 100.
    let control_inputs = [
        DripInput {
            outpoint: outpoint("ctrl-0", 0),
            asset: a,
            amount: 72_000,
        },
        DripInput {
            outpoint: outpoint("ctrl-1", 1),
            asset: a,
            amount: 72_000,
        },
    ];
    let (control_tx, control_utxos, _) =
        fee_drip::build_drip_transaction(&control_inputs, None).unwrap();
    exec_all_inputs(&program, &control_tx, &control_utxos).unwrap();

    // 1. Over-drip (V1 == max_drip + 1 == 101, V0 == 143,899) -> rejected.
    {
        let mut tx = control_tx.clone();
        tx.output[0].value = Amount::Explicit(143_899);
        tx.output[1].value = Amount::Explicit(101);
        assert!(exec_input(&program, tx, &control_utxos, 0, None, None).is_err());
    }

    // 2. Zero-drip (V1 == 0, V0 == 144,000) -> rejected.
    {
        let mut tx = control_tx.clone();
        tx.output[0].value = Amount::Explicit(144_000);
        tx.output[1].value = Amount::Explicit(0);
        assert!(exec_input(&program, tx, &control_utxos, 0, None, None).is_err());
    }

    // 3. Value burn / under-paid remainder (V1 == 100, V0 == 143,899) and inflation (V0 == 143,901) -> rejected.
    for bad_v0 in [143_899u64, 143_901] {
        let mut tx = control_tx.clone();
        tx.output[0].value = Amount::Explicit(bad_v0);
        assert!(exec_input(&program, tx, &control_utxos, 0, None, None).is_err());
    }

    // 4. Wrong Output 0 ScriptPubKey (theft to attacker address, or empty FEE script) -> rejected.
    for bad_spk in [attacker_spk.clone(), Script::new(), Script::from(vec![0x6a])] {
        let mut tx = control_tx.clone();
        tx.output[0].script_pubkey = bad_spk;
        assert!(exec_input(&program, tx, &control_utxos, 0, None, None).is_err());
    }

    // 5. Non-fee Output 1 (theft to attacker address, OP_RETURN, or back to StakerFeeDrip) -> rejected.
    for bad_spk in [
        attacker_spk.clone(),
        fee_drip::script_pubkey(),
        Script::from(vec![0x6a]),
    ] {
        let mut tx = control_tx.clone();
        tx.output[1].script_pubkey = bad_spk;
        assert!(exec_input(&program, tx, &control_utxos, 0, None, None).is_err());
    }

    // 6. Swapped outputs (FEE at output 0, StakerFeeDrip remainder at output 1) -> rejected.
    {
        let mut tx = control_tx.clone();
        tx.output.swap(0, 1);
        assert!(exec_input(&program, tx, &control_utxos, 0, None, None).is_err());
    }

    // 7. Extra Output 2 (num_outputs == 3) and zero outputs (num_outputs == 0) -> rejected.
    {
        let mut tx3 = control_tx.clone();
        tx3.output.push(explicit_out(b, 500, attacker_spk.clone()));
        assert!(exec_input(&program, tx3, &control_utxos, 0, None, None).is_err());

        let mut tx0 = control_tx.clone();
        tx0.output.clear();
        assert!(exec_input(&program, tx0, &control_utxos, 0, None, None).is_err());
    }

    // 8. Missing 1-block CSV (nSequence == 0, 0xffff_ffff, disable flag 0x8000_0001,
    //    time-lock flag 0x0040_0001, or tx.version < 2) on input 0 OR input 1 -> rejected.
    for bad_seq in [
        Sequence::ZERO,
        Sequence::MAX,
        Sequence(0x8000_0001),
        Sequence(0x0040_0001),
        Sequence(0x0040_0000),
    ] {
        for target_in in [0usize, 1] {
            let mut tx = control_tx.clone();
            tx.input[target_in].sequence = bad_seq;
            assert!(
                exec_input(&program, tx, &control_utxos, 0, None, None).is_err(),
                "bad sequence {bad_seq:?} on input {target_in} must fail"
            );
        }
    }
    for bad_ver in [0u32, 1] {
        let mut tx = control_tx.clone();
        tx.version = bad_ver;
        assert!(exec_input(&program, tx, &control_utxos, 0, None, None).is_err());
    }

    // 9. Mixed assets across inputs or mismatched output asset -> rejected.
    {
        let mut mixed_utxos = control_utxos.clone();
        mixed_utxos[1] = fee_drip::utxo(b, 72_000);
        assert!(exec_input(&program, control_tx.clone(), &mixed_utxos, 0, None, None).is_err());
        assert!(exec_input(&program, control_tx.clone(), &mixed_utxos, 1, None, None).is_err());

        let mut bad_out0 = control_tx.clone();
        bad_out0.output[0].asset = Asset::Explicit(b);
        assert!(exec_input(&program, bad_out0, &control_utxos, 0, None, None).is_err());

        let mut bad_out1 = control_tx.clone();
        bad_out1.output[1].asset = Asset::Explicit(b);
        assert!(exec_input(&program, bad_out1, &control_utxos, 0, None, None).is_err());
    }

    // 10. Non-empty annex (on current input OR sibling input) -> rejected.
    {
        let long_annex = [vec![0x50u8], vec![0x00; 999]].concat();
        for annex in [&[0x50u8, 0xaa, 0xbb][..], &long_annex[..]] {
            assert!(
                exec_input(&program, control_tx.clone(), &control_utxos, 0, None, Some(annex))
                    .is_err(),
                "annex of {} bytes on input 0 must fail",
                annex.len()
            );
            let mut sibling_annex_tx = control_tx.clone();
            sibling_annex_tx.input[1]
                .witness
                .script_witness
                .push(annex.to_vec());
            assert!(
                exec_input(&program, sibling_annex_tx, &control_utxos, 0, None, None).is_err(),
                "annex of {} bytes on sibling input 1 must fail",
                annex.len()
            );
        }
    }

    // 11. Non-zero input issuance (new issuance, reissuance, token-only) or peg-in
    //     on input 0 OR sibling input 1 -> rejected.
    {
        let issuances = [
            AssetIssuance {
                asset_blinding_nonce: ZERO_TWEAK,
                asset_entropy: [0x11; 32],
                amount: Amount::Explicit(1_000),
                inflation_keys: Amount::Null,
            },
            AssetIssuance {
                asset_blinding_nonce: Tweak::from_slice(&[0x01; 32]).unwrap(),
                asset_entropy: [0x22; 32],
                amount: Amount::Explicit(500),
                inflation_keys: Amount::Null,
            },
            AssetIssuance {
                asset_blinding_nonce: ZERO_TWEAK,
                asset_entropy: [0x33; 32],
                amount: Amount::Null,
                inflation_keys: Amount::Explicit(1),
            },
        ];
        for iss in issuances {
            for target_in in [0usize, 1] {
                let mut tx = control_tx.clone();
                tx.input[target_in].asset_issuance = iss;
                assert!(exec_input(&program, tx, &control_utxos, 0, None, None).is_err());
            }
        }
        for target_in in [0usize, 1] {
            let mut tx = control_tx.clone();
            tx.input[target_in].is_pegin = true;
            tx.input[target_in].witness.pegin_witness = vec![
                72_000u64.to_le_bytes().to_vec(),
                sequentia_contracts::elements::encode::serialize(&a),
                [0x44u8; 32].to_vec(),
                Vec::new(),
                Vec::new(),
                vec![0u8; 80],
            ];
            assert!(tx.input[target_in].pegin_data().is_some());
            assert!(exec_input(&program, tx.clone(), &control_utxos, 0, None, None).is_err());
            assert!(fee_drip::verify_drip_transaction(&tx, &control_utxos).is_err());
        }
    }

    // 12. Confidential/blinded input or output, or non-null output nonce -> rejected.
    {
        let secp_zkp = sequentia_contracts::elements::secp256k1_zkp::Secp256k1::new();
        let blind_tag = AssetTag::from(h("blind-asset"));
        let gen = Generator::new_unblinded(&secp_zkp, blind_tag);
        let commit = PedersenCommitment::new_unblinded(&secp_zkp, 72_000, gen);
        let sk = ZkpSecretKey::from_slice(&[0x07; 32]).unwrap();
        let pk = ZkpPublicKey::from_secret_key(&secp_zkp, &sk);
        let non_null_nonce = Nonce::Confidential(pk);

        for target_in in [0usize, 1] {
            let mut u_asset = control_utxos.clone();
            u_asset[target_in].asset = Asset::Confidential(gen);
            assert!(exec_input(&program, control_tx.clone(), &u_asset, 0, None, None).is_err());

            let mut u_val = control_utxos.clone();
            u_val[target_in].value = Amount::Confidential(commit);
            assert!(exec_input(&program, control_tx.clone(), &u_val, 0, None, None).is_err());
        }

        for target_out in [0usize, 1] {
            let mut tx_a = control_tx.clone();
            tx_a.output[target_out].asset = Asset::Confidential(gen);
            assert!(exec_input(&program, tx_a, &control_utxos, 0, None, None).is_err());

            let mut tx_v = control_tx.clone();
            tx_v.output[target_out].value = Amount::Confidential(commit);
            assert!(exec_input(&program, tx_v, &control_utxos, 0, None, None).is_err());

            let mut tx_n = control_tx.clone();
            tx_n.output[target_out].nonce = non_null_nonce;
            assert!(exec_input(&program, tx_n, &control_utxos, 0, None, None).is_err());
        }
    }

    // 13. Non-StakerFeeDrip foreign input mixed in (at input 1 or input 0) -> rejected.
    {
        let mut foreign_1 = control_utxos.clone();
        foreign_1[1] = explicit_out(a, 72_000, attacker_spk.clone());
        assert!(exec_input(&program, control_tx.clone(), &foreign_1, 0, None, None).is_err());

        let mut foreign_0 = control_utxos.clone();
        foreign_0[0] = explicit_out(a, 72_000, attacker_spk);
        assert!(exec_input(&program, control_tx.clone(), &foreign_0, 1, None, None).is_err());
    }

    // 14. Non-canonical Taproot internal key or sibling leaf in control block -> rejected.
    {
        let secp = Secp256k1::new();
        let g_x = unhex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
        let g_key = XOnlyPublicKey::from_slice(&g_x).unwrap();
        let leaf_hash = unhex(MERKLE_ROOT_HEX);
        let terms = unhex(CONTROL_BLOCK_HEX)[33..].to_vec();
        let tweak_tag = h("TapTweak/elements");
        let tweak = sha256::Hash::hash(
            &[&tweak_tag[..], &tweak_tag[..], &g_x[..], &leaf_hash[..]].concat(),
        )
        .to_byte_array();
        let (q_g, parity_g) = g_key
            .add_tweak(&secp, &Scalar::from_be_bytes(tweak).unwrap())
            .unwrap();
        let spk_g = Script::from(
            [0x51, 0x20]
                .into_iter()
                .chain(q_g.serialize())
                .collect::<Vec<u8>>(),
        );
        let cb_g = ControlBlock::from_slice(
            &[
                vec![0xbe | u8::from(parity_g == Parity::Odd)],
                g_x,
                terms.clone(),
            ]
            .concat(),
        )
        .unwrap();
        let tx_g = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint("g-coin", 0),
                is_pegin: false,
                script_sig: Script::new(),
                sequence: Sequence::from_height(1),
                asset_issuance: AssetIssuance::default(),
                witness: TxInWitness::default(),
            }],
            output: vec![
                explicit_out(a, 143_900, spk_g.clone()),
                fee_drip::fee_txout(a, 100),
            ],
        };
        assert!(exec_input(
            &program,
            tx_g,
            &[explicit_out(a, 144_000, spk_g)],
            0,
            Some(cb_g),
            None
        )
        .is_err());

        let nums = XOnlyPublicKey::from_slice(&unhex(NUMS_KEY)).unwrap();
        let sibling = h("hidden sibling leaf");
        let branch_tag = h("TapBranch/elements");
        let (lo, hi) = if leaf_hash.as_slice() < &sibling[..] {
            (&leaf_hash[..], &sibling[..])
        } else {
            (&sibling[..], &leaf_hash[..])
        };
        let root2 =
            sha256::Hash::hash(&[&branch_tag[..], &branch_tag[..], lo, hi].concat()).to_byte_array();
        let tweak2 = sha256::Hash::hash(
            &[&tweak_tag[..], &tweak_tag[..], &nums.serialize()[..], &root2[..]].concat(),
        )
        .to_byte_array();
        let (q2, parity2) = nums
            .add_tweak(&secp, &Scalar::from_be_bytes(tweak2).unwrap())
            .unwrap();
        let spk2 = Script::from(
            [0x51, 0x20]
                .into_iter()
                .chain(q2.serialize())
                .collect::<Vec<u8>>(),
        );
        let cb2 = ControlBlock::from_slice(
            &[
                vec![0xbe | u8::from(parity2 == Parity::Odd)],
                unhex(NUMS_KEY),
                terms,
                sibling.to_vec(),
            ]
            .concat(),
        )
        .unwrap();
        let tx2 = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint("two-leaf-coin", 0),
                is_pegin: false,
                script_sig: Script::new(),
                sequence: Sequence::from_height(1),
                asset_issuance: AssetIssuance::default(),
                witness: TxInWitness::default(),
            }],
            output: vec![
                explicit_out(a, 143_900, spk2.clone()),
                fee_drip::fee_txout(a, 100),
            ],
        };
        assert!(exec_input(
            &program,
            tx2,
            &[explicit_out(a, 144_000, spk2)],
            0,
            Some(cb2),
            None
        )
        .is_err());
    }
}
