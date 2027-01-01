//! The fee credit minter (`seqdex/fee-credit-minter` version 1,
//! `templates/seqdex_fee_credit_minter`) on the Bit Machine: its parameters
//! against the data leaf, the lot and the reissued amount at their bounds,
//! shard counts and script types, the conservation of every explicit asset,
//! and one constant pruned program inside the witness budget. Each refusal is
//! one change to a mint that is accepted. The proofs a confidential output
//! carries are consensus's to check, and the regtest harness's x8 makes them.

use std::path::Path;
use std::sync::Arc;

use sequentia_contracts::descriptor::{Descriptor, SEQUENTIA_BUDGET};
use sequentia_contracts::elements::confidential::{Asset, Nonce, Value as Amount};
use sequentia_contracts::elements::hashes::{sha256, Hash};
use sequentia_contracts::elements::secp256k1_zkp::{
    Generator, PedersenCommitment, PublicKey, Secp256k1, SecretKey, Tweak,
};
use sequentia_contracts::elements::taproot::ControlBlock;
use sequentia_contracts::elements::{
    AssetId, AssetIssuance, BlockHash, ContractHash, LockTime, OutPoint, Script, Sequence,
    Transaction, TxIn, TxInWitness, TxOut, TxOutWitness, Txid,
};
use sequentia_contracts::fee_drip;
use sequentia_contracts::simplicity::jet::elements::{ElementsEnv, ElementsUtxo};
use sequentia_contracts::simplicity::BitMachine;
use sequentia_contracts::simplicityhl::{CompiledProgram, WitnessValues};
use serde_json::{json, Value};

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../templates/seqdex_fee_credit_minter"
);
const MAX_MONEY: u64 = 400_000_000 * 100_000_000;
const MAX_CREDIT: u64 = MAX_MONEY - 1_000_000_000_000;
const SLOTS: usize = 17;
const FEE: u64 = 500;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn h(label: &str) -> [u8; 32] {
    sha256::Hash::hash(label.as_bytes()).to_byte_array()
}

fn asset(label: &str) -> AssetId {
    AssetId::from_slice(&h(label)).unwrap()
}

fn id(a: AssetId) -> [u8; 32] {
    a.into_inner().0
}

fn p2tr(label: &str) -> Script {
    Script::from([&[0x51, 0x20][..], &h(label)].concat())
}

fn explicit_out(a: AssetId, value: u64, spk: Script) -> TxOut {
    TxOut {
        asset: Asset::Explicit(a),
        value: Amount::Explicit(value),
        nonce: Nonce::Null,
        script_pubkey: spk,
        witness: TxOutWitness::default(),
    }
}

/// A commitment to `value` of `a` under blinders made from `label`.
fn shard_out(a: AssetId, value: u64, spk: Script, label: &str) -> TxOut {
    let secp = Secp256k1::new();
    let blind = |what: &str| Tweak::from_slice(&h(&format!("{label}/{what}"))).unwrap();
    let generator = Generator::new_blinded(&secp, a.into_tag(), blind("asset"));
    let key = SecretKey::from_slice(&h(&format!("{label}/nonce"))).unwrap();
    TxOut {
        asset: Asset::Confidential(generator),
        value: Amount::Confidential(PedersenCommitment::new(
            &secp,
            value,
            blind("value"),
            generator,
        )),
        nonce: Nonce::Confidential(PublicKey::from_secret_key(&secp, &key)),
        script_pubkey: spk,
        witness: TxOutWitness::default(),
    }
}

/// What a slot of SHARDS names: two script bytes and 32 bytes of program.
type Slot = Option<([u8; 2], [u8; 32])>;

/// The slot that names `spk`, or an invalid one for any other script.
fn slot_of(spk: &Script) -> Slot {
    let b = spk.as_bytes();
    let mut program = [0u8; 32];
    let data = &b[b.len().min(2)..];
    let n = data.len().min(32);
    program[..n].copy_from_slice(&data[..n]);
    Some(([b[0], b[1]], program))
}

#[derive(Clone)]
struct Params {
    asset: AssetId,
    entropy: sha256::Midstate,
    credit: AssetId,
    token: AssetId,
    bps: u64,
    denom: u64,
    base: u64,
}

impl Params {
    fn new(bps: u64, denom: u64, base: u64) -> Self {
        let init = OutPoint::new(Txid::from_byte_array(h("genesis coin")), 0);
        let entropy =
            AssetId::generate_asset_entropy(init, ContractHash::from_byte_array([0; 32]));
        Params {
            asset: asset("quote"),
            entropy,
            credit: AssetId::from_entropy(entropy),
            token: AssetId::reissuance_token_from_entropy(entropy, false),
            bps,
            denom,
            base,
        }
    }

    /// (scriptPubKey, control block), from the descriptor alone.
    fn place(&self) -> (Script, ControlBlock) {
        let d = Descriptor::load(&Path::new(DIR).join("descriptor.json")).unwrap();
        let params = [
            ("ASSET", hex(&id(self.asset))),
            ("CREDIT_ASSET", hex(&id(self.credit))),
            ("TOKEN", hex(&id(self.token))),
            ("FEE_BPS", format!("{:016x}", self.bps)),
            ("DRIP_DENOM", format!("{:016x}", self.denom)),
            ("BASE_LOT", format!("{:016x}", self.base)),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        let x = d.model().unwrap().derive(&params, &Default::default()).unwrap();
        let cb = x.leaves["minter"].control_block.as_deref().unwrap();
        (
            Script::from(unhex(&x.script_pubkey)),
            ControlBlock::from_slice(&unhex(cb)).unwrap(),
        )
    }

    fn drip(&self) -> Script {
        // Derived without the drip's own range check, so that a minter at a
        // denominator the drip does not take is refused by the minter itself.
        let params = [("DRIP_DENOM".to_string(), format!("{:016x}", self.denom))].into();
        let model = fee_drip::descriptor().unwrap().model().unwrap();
        let x = model.derive(&params, &Default::default()).unwrap();
        Script::from(unhex(&x.script_pubkey))
    }

    fn credit_for(&self, lot: u64) -> u64 {
        u64::try_from(u128::from(lot) * 10_000 / u128::from(self.bps)).unwrap()
    }

    fn max_lot(&self) -> u64 {
        u64::try_from(u128::from(MAX_CREDIT) * u128::from(self.bps) / 10_000).unwrap()
    }
}

/// A mint and everything the spender says about it.
#[derive(Clone)]
struct Mint {
    params: Params,
    cb: ControlBlock,
    tx: Transaction,
    utxos: Vec<TxOut>,
    index: u32,
    fee_asset: AssetId,
    slots: Vec<Slot>,
    annex: Option<Vec<u8>>,
}

fn txin(label: &str) -> TxIn {
    TxIn {
        previous_output: OutPoint::new(Txid::from_byte_array(h(label)), 0),
        is_pegin: false,
        script_sig: Script::new(),
        sequence: Sequence::MAX,
        asset_issuance: AssetIssuance::default(),
        witness: TxInWitness::default(),
    }
}

/// An honest mint: `lot` of the quote asset over `shards`, its fee in
/// `fee_asset`, change in each asset, and `extra` more inputs of one atom.
fn mint_with(p: &Params, lot: u64, shards: &[Script], fee_asset: AssetId, extra: usize) -> Mint {
    let (spk, cb) = p.place();
    let credit = p.credit_for(lot);
    let mut coin = txin("minter coin");
    let mut nonce = [0u8; 32];
    nonce[0] = 1;
    coin.asset_issuance = AssetIssuance {
        asset_blinding_nonce: Tweak::from_slice(&nonce).unwrap(),
        asset_entropy: p.entropy.0,
        amount: Amount::Explicit(credit),
        inflation_keys: Amount::Null,
    };
    let mut input = vec![coin, txin("quote coin"), txin("fee coin")];
    let mut utxos = vec![
        explicit_out(p.token, 1, spk.clone()),
        explicit_out(p.asset, lot + 70, p2tr("maker")),
        explicit_out(fee_asset, 9_000, p2tr("maker")),
    ];
    for i in 0..extra {
        input.push(txin(&format!("extra coin {i}")));
        utxos.push(explicit_out(fee_asset, 1, p2tr("maker")));
    }
    let mut output = vec![
        explicit_out(p.token, 1, spk.clone()),
        explicit_out(p.asset, lot, p.drip()),
    ];
    let part = credit / shards.len() as u64;
    for (i, s) in shards.iter().enumerate() {
        let value = if i == 0 {
            credit - part * (shards.len() as u64 - 1)
        } else {
            part
        };
        output.push(shard_out(p.credit, value, s.clone(), &format!("shard {i}")));
    }
    output.push(explicit_out(p.asset, 70, p2tr("change")));
    output.push(explicit_out(
        fee_asset,
        9_000 + extra as u64 - FEE,
        p2tr("fee change"),
    ));
    output.push(explicit_out(fee_asset, FEE, Script::new()));
    let mut slots: Vec<Slot> = shards.iter().map(slot_of).collect();
    slots.resize(SLOTS.max(slots.len()), None);
    Mint {
        params: p.clone(),
        cb,
        tx: Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input,
            output,
        },
        utxos,
        index: 0,
        fee_asset,
        slots,
        annex: None,
    }
}

fn taproot_shards(k: usize) -> Vec<Script> {
    (0..k).map(|i| p2tr(&format!("recipient {i}"))).collect()
}

fn mint(p: &Params, lot: u64, k: usize) -> Mint {
    mint_with(p, lot, &taproot_shards(k), asset("fee"), 0)
}

fn defaults() -> Params {
    Params::new(5, 1440, 2048)
}

fn program() -> CompiledProgram {
    let raw = std::fs::read_to_string(format!("{DIR}/seqdex_fee_credit_minter.simf")).unwrap();
    sequentia_contracts::compile(&raw, Default::default()).unwrap()
}

struct Ran {
    program: Vec<u8>,
    witness: Vec<u8>,
    cost_milli: u64,
}

fn run(program: &CompiledProgram, m: &Mint) -> Result<Ran, String> {
    let cmr = program.commit().cmr();
    let mut tx = m.tx.clone();
    if let Some(a) = &m.annex {
        tx.input[m.index as usize].witness.script_witness = vec![a.clone()];
    }
    let env = ElementsEnv::new(
        Arc::new(tx),
        m.utxos.iter().cloned().map(ElementsUtxo::from).collect(),
        m.index,
        cmr,
        m.cb.clone(),
        m.annex.as_ref().map(|a| a[1..].to_vec()),
        BlockHash::all_zeros(),
    );
    let u256 = |b: [u8; 32]| json!({"value": format!("0x{}", hex(&b)), "type": "u256"});
    let u64v = |n: u64| json!({"value": n.to_string(), "type": "u64"});
    let slots: Vec<String> = m
        .slots
        .iter()
        .map(|s| match s {
            Some((prefix, data)) => format!("Some((0x{}, 0x{}))", hex(prefix), hex(data)),
            None => "None".to_string(),
        })
        .collect();
    let p = &m.params;
    let witness = json!({
        "ASSET": u256(id(p.asset)),
        "CREDIT_ASSET": u256(id(p.credit)),
        "TOKEN": u256(id(p.token)),
        "FEE_BPS": u64v(p.bps),
        "DRIP_DENOM": u64v(p.denom),
        "BASE_LOT": u64v(p.base),
        "FEE_ASSET": u256(id(m.fee_asset)),
        "SHARDS": {"value": format!("[{}]", slots.join(", ")), "type": "[Option<(u16, u256)>; 17]"},
    });
    let values: WitnessValues = serde_json::from_str(&witness.to_string()).unwrap();
    let satisfied = program
        .satisfy_with_env(values, Some(&env))
        .map_err(|e| e.to_string())?;
    let node = satisfied.redeem().clone();
    let mut mac = BitMachine::for_program(&node).map_err(|e| e.to_string())?;
    mac.exec(&node, &env).map_err(|e| e.to_string())?;
    let (program, witness) = node.to_vec_with_witness();
    let cost_milli = format!("{:?}", node.bounds().cost)
        .trim_start_matches("Cost(")
        .trim_end_matches(')')
        .parse()
        .unwrap();
    Ok(Ran {
        program,
        witness,
        cost_milli,
    })
}

/// The weight the node lets this spend cost: the serialized witness stack
/// times the rate, plus the allowance. There is no annex to buy more with.
fn budget(r: &Ran) -> u64 {
    let item = |n: usize| (if n < 253 { 1 } else { 3 }) + n;
    let stack = 1 + item(r.witness.len()) + item(r.program.len()) + item(32) + item(65);
    SEQUENTIA_BUDGET.earned(stack as u64)
}

/// The witness of a mint, written with no compiler: the six terms, FEE_ASSET,
/// then each slot as a 0 bit, or a 1 bit and its 34 bytes; zeros to the byte.
fn witness_bytes(m: &Mint) -> Vec<u8> {
    let p = &m.params;
    let mut bits: Vec<bool> = Vec::new();
    let mut put = |bytes: &[u8]| {
        for b in bytes {
            bits.extend((0..8).rev().map(|i| b >> i & 1 == 1));
        }
    };
    for a in [p.asset, p.credit, p.token] {
        put(&id(a));
    }
    for n in [p.bps, p.denom, p.base] {
        put(&n.to_be_bytes());
    }
    put(&id(m.fee_asset));
    for slot in &m.slots {
        bits.push(slot.is_some());
        if let Some((prefix, program)) = slot {
            for b in prefix.iter().chain(program) {
                bits.extend((0..8).rev().map(|i| b >> i & 1 == 1));
            }
        }
    }
    bits.chunks(8)
        .map(|c| c.iter().enumerate().fold(0, |b, (i, x)| b | u8::from(*x) << (7 - i)))
        .collect()
}

/// Runs `m`, whose witness is the one a caller with no compiler writes.
fn accept(program: &CompiledProgram, label: &str, m: &Mint) -> Ran {
    let r = run(program, m).unwrap_or_else(|e| panic!("{label}: refused: {e}"));
    assert_eq!(hex(&r.witness), hex(&witness_bytes(m)), "{label}: another witness");
    r
}

fn refuse(program: &CompiledProgram, label: &str, m: &Mint) {
    assert!(run(program, m).is_err(), "{label}: accepted");
}

/// `base` is accepted, and each change to it is refused.
fn refuse_each(program: &CompiledProgram, base: &Mint, changes: &[(&str, &dyn Fn(&mut Mint))]) {
    accept(program, "control", base);
    for (label, change) in changes {
        let mut m = base.clone();
        change(&mut m);
        refuse(program, label, &m);
    }
}

fn set_value(o: &mut TxOut, f: impl Fn(u64) -> u64) {
    o.value = Amount::Explicit(f(o.value.explicit().unwrap()));
}

fn some_nonce() -> Nonce {
    shard_out(asset("x"), 1, Script::new(), "a nonce").nonce
}

#[test]
fn descriptor_vectors_and_the_drip_root_agree() {
    let d = Descriptor::load(&Path::new(DIR).join("descriptor.json")).unwrap();
    d.validate(Path::new(DIR)).unwrap();
    assert_eq!(d.template["name"], "seqdex/fee-credit-minter");
    assert_eq!(d.template["version"], 1);

    // The drip the program pays is the one the drip's own descriptor names.
    let source = std::fs::read_to_string(format!("{DIR}/seqdex_fee_credit_minter.simf")).unwrap();
    assert_eq!(source.matches(&format!("0x{}", fee_drip::CMR_HEX)).count(), 1);
    assert_eq!(
        defaults().drip().as_bytes(),
        unhex(fee_drip::SCRIPT_PUBKEY_HEX).as_slice()
    );

    // Golden vectors with both output key parities and both leaf orders.
    let v: Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{DIR}/vectors.json")).unwrap())
            .unwrap();
    let all = v["addresses"].as_array().unwrap();
    for parity in [0, 1] {
        assert!(all.iter().any(|a| a["output_key_parity"] == parity));
    }
    let program_first = |a: &Value| {
        a["leaves"]["minter"]["hash"].as_str() < a["leaves"]["terms"]["hash"].as_str()
    };
    assert!(all.iter().any(program_first));
    assert!(!all.iter().all(program_first));
}

/// Every valid mint prunes to the program `fills.json` holds, whatever the
/// number of inputs, shards and trailing outputs, the shards' script types, the
/// amounts and the assets, and earns its cost with no annex.
#[test]
fn every_mint_prunes_to_one_program_within_its_budget() {
    let prog = program();
    let p = defaults();
    let p2wpkh = |i: usize| Script::from([&[0x00, 0x14][..], &h(&format!("pkh {i}"))[..20]].concat());
    let p2wsh = |i: usize| Script::from([&[0x00, 0x20][..], &h(&format!("wsh {i}"))].concat());
    let mut seen: Vec<(String, Ran)> = Vec::new();
    for k in 2..=16 {
        let extra = k - 2; // up to 14 extra inputs are too many: 13 is the most
        let m = mint_with(&p, 2048 << k, &taproot_shards(k), asset("fee"), extra.min(13));
        seen.push((format!("{k} shards"), accept(&prog, &format!("{k} shards"), &m)));
    }
    let all_pkh: Vec<Script> = (0..2).map(p2wpkh).collect();
    let all_wsh: Vec<Script> = (0..2).map(p2wsh).collect();
    let mixed = vec![p2wpkh(0), p2wsh(1), p2tr("t"), p2wpkh(3)];
    for (label, shards) in [("P2WPKH", all_pkh), ("P2WSH", all_wsh), ("mixed", mixed)] {
        let m = mint_with(&p, 2048, &shards, asset("fee"), 0);
        seen.push((label.into(), accept(&prog, label, &m)));
    }
    // The fee in the quote asset itself.
    let m = mint_with(&p, 4096, &taproot_shards(2), p.asset, 0);
    seen.push(("fee in the quote asset".into(), accept(&prog, "fee in the quote asset", &m)));
    // One funding input and no change: the fee is the only trailing output.
    let mut m = mint_with(&p, 2048, &taproot_shards(2), p.asset, 0);
    m.tx.input.truncate(2);
    m.utxos.truncate(2);
    m.utxos[1].value = Amount::Explicit(2048 + FEE);
    m.tx.output.drain(4..6);
    seen.push(("no change".into(), accept(&prog, "no change", &m)));
    // Fifteen trailing outputs.
    let mut m = mint(&p, 2048, 2);
    for i in 0..12 {
        set_value(&mut m.tx.output[4], |v| v - 1);
        m.tx.output.push(explicit_out(p.asset, 1, p2tr(&format!("part {i}"))));
    }
    assert_eq!(m.tx.output.len(), 4 + 15);
    seen.push(("15 trailing".into(), accept(&prog, "15 trailing", &m)));
    // Empty slots anywhere among the named ones.
    let mut m = mint(&p, 2048, 3);
    m.slots.rotate_right(1);
    m.slots.swap(2, 9);
    m.slots.swap(2, 3);
    let order: Vec<Slot> = m.slots.iter().filter(|s| s.is_some()).copied().collect();
    assert_ne!(order[1], slot_of(&m.tx.output[3].script_pubkey));
    m.tx.output.swap(3, 4);
    seen.push(("sparse slots".into(), accept(&prog, "sparse slots", &m)));
    // Other terms, amounts past 2^53 and the largest lot there is.
    for (bps, denom, base) in [(1, 1, 2), (9_999, 65_535, 65_536), (3, 1440, 1441), (7, 1, 3)] {
        let q = Params::new(bps, denom, base);
        let mut lot = base;
        while lot * 2 <= q.max_lot() {
            lot *= 2;
        }
        for lot in [base, lot] {
            let label = format!("{bps} bps, 1/{denom}, lot {lot}");
            seen.push((label.clone(), accept(&prog, &label, &mint(&q, lot, 2))));
        }
    }

    let first = hex(&seen[0].1.program);
    for (label, r) in &seen {
        assert_eq!(hex(&r.program), first, "{label}: another pruned program");
        let cost = r.cost_milli.div_ceil(1000);
        assert!(cost <= budget(r), "{label}: costs {cost}, earns {}", budget(r));
    }

    let d = Descriptor::load(&Path::new(DIR).join("descriptor.json")).unwrap();
    let fills = json!({
        "cmr": sequentia_contracts::cmr_hex(&prog),
        "fills": 1,
        "paths": {"mint": {
            "program": first,
            "program_bytes": seen[0].1.program.len(),
            "signature": false,
        }},
        "template_hash": d.template_hash,
    });
    let path = format!("{DIR}/fills.json");
    if std::env::var_os("UPDATE_FEE_CREDIT_MINTER_FILLS").is_some() {
        let text = serde_json::to_string_pretty(&fills).unwrap() + "\n";
        std::fs::write(&path, text).unwrap();
    }
    let held: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(held, fills);
}

#[test]
fn terms_are_the_data_leaf_and_inside_their_ranges() {
    let prog = program();
    let p = defaults();
    let other_key = ControlBlock::from_slice(&{
        let mut b = p.place().1.serialize();
        // The generator's x coordinate: a key somebody can sign with.
        b[1..33].copy_from_slice(&unhex(
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        ));
        b
    })
    .unwrap();
    let deeper =
        ControlBlock::from_slice(&[&p.place().1.serialize()[..], &[7; 32]].concat()).unwrap();
    refuse_each(
        &prog,
        &mint(&p, 2048, 2),
        &[
            ("an internal key with a key path", &|m| m.cb = other_key.clone()),
            ("a third leaf", &|m| m.cb = deeper.clone()),
        ],
    );

    // A mint that is right for other terms, from a coin that commits to these.
    let (spk, cb) = p.place();
    let with = |change: &dyn Fn(&mut Params)| {
        let mut q = p.clone();
        change(&mut q);
        q
    };
    let other = Params {
        entropy: sha256::Midstate(h("other entropy")),
        ..p.clone()
    };
    for (label, q) in [
        ("another quote asset", with(&|q| q.asset = asset("worthless"))),
        ("another credit", {
            let credit = AssetId::from_entropy(other.entropy);
            Params { credit, ..other.clone() }
        }),
        ("another token", with(&|q| q.token = asset("token"))),
        ("a lower rate", with(&|q| q.bps = 4)),
        ("another denominator", with(&|q| q.denom = 1439)),
        ("a smaller base lot", with(&|q| q.base = 1441)),
    ] {
        let mut m = mint(&q, q.base, 2);
        accept(&prog, label, &m);
        m.utxos[0].script_pubkey = spk.clone();
        m.tx.output[0].script_pubkey = spk.clone();
        m.cb = cb.clone();
        refuse(&prog, &format!("{label}, from this coin"), &m);
    }

    // A credit cannot be paid for in itself.
    let itself = with(&|q| q.asset = q.credit);
    refuse(&prog, "the credit as the quote asset", &mint(&itself, 2048, 2));

    // Terms outside their ranges make a coin that never mints.
    for (label, bps, denom, base, ok) in [
        ("1 basis point", 1, 1440, 2048, true),
        ("9,999 basis points", 9_999, 1440, 2048, true),
        ("10,000 basis points", 10_000, 1440, 2048, false),
        ("denominator 1", 5, 1, 2, true),
        ("denominator 0", 5, 0, 2, false),
        ("denominator 65,535", 5, 65_535, 65_536, true),
        ("denominator 65,536", 5, 65_536, 131_072, false),
        ("base lot one above the denominator", 5, 1440, 1441, true),
        ("base lot at the denominator", 5, 1440, 1440, false),
        ("base lot below the denominator", 5, 1440, 1024, false),
    ] {
        let m = mint(&Params::new(bps, denom, base), base, 2);
        if ok {
            accept(&prog, label, &m);
        } else {
            refuse(&prog, label, &m);
        }
    }
    // A rate of zero, with the largest amount an issuance can name.
    let mut m = mint(&p, 2048, 2);
    m.params = Params::new(1, 1440, 2048);
    m.params.bps = 0;
    let (spk, cb) = m.params.place();
    m.cb = cb;
    m.utxos[0].script_pubkey = spk.clone();
    m.tx.output[0].script_pubkey = spk;
    refuse(&prog, "0 basis points", &m);
}

#[test]
fn the_token_stays_one_atom_at_the_covenant() {
    let prog = program();
    let p = defaults();
    let base = mint(&p, 2048, 2);
    let token = p.token;
    refuse_each(
        &prog,
        &base,
        &[
            ("an annex", &|m| m.annex = Some(vec![0x50, 1, 2])),
            ("an empty annex", &|m| m.annex = Some(vec![0x50])),
            ("a coin of another asset", &|m| {
                m.utxos[0].asset = Asset::Explicit(asset("other"));
            }),
            ("a coin of two atoms", &|m| set_value(&mut m.utxos[0], |_| 2)),
            ("two atoms in, two out", &|m| {
                set_value(&mut m.utxos[0], |_| 2);
                set_value(&mut m.tx.output[0], |_| 2);
            }),
            ("a confidential coin", &|m| {
                m.utxos[0] = shard_out(token, 1, m.utxos[0].script_pubkey.clone(), "coin");
            }),
            ("the token sent elsewhere", &|m| {
                m.tx.output[0].script_pubkey = p2tr("thief");
            }),
            ("the token burned", &|m| {
                m.tx.output[0].script_pubkey = Script::from(vec![0x6a]);
            }),
            ("another asset at output 0", &|m| {
                m.tx.output[0].asset = Asset::Explicit(asset("fee"));
            }),
            ("two atoms at output 0", &|m| set_value(&mut m.tx.output[0], |_| 2)),
            ("a nonce at output 0", &|m| m.tx.output[0].nonce = some_nonce()),
            ("a confidential output 0", &|m| {
                m.tx.output[0] = shard_out(token, 1, m.utxos[0].script_pubkey.clone(), "token");
            }),
        ],
    );

    // Two coins of the covenant in one transaction, the second one's atom
    // paid away as the other asset: the program at input 0 cannot see that
    // input 1 is a coin of its own, and the one at input 1 refuses its place.
    let mut two = mint_with(&p, 2048, &taproot_shards(2), p.token, 0);
    two.utxos[1].value = Amount::Explicit(2048 + 70 + FEE);
    two.utxos[2] = two.utxos[0].clone();
    two.tx.output[5] = explicit_out(p.token, 1, p2tr("thief"));
    two.tx.output[6] = explicit_out(p.asset, FEE, Script::new());
    accept(&prog, "the coin at input 0", &two);
    two.index = 2;
    refuse(&prog, "a coin at input 2", &two);
}

#[test]
fn the_lot_is_a_doubled_base_lot_paid_to_the_drip() {
    let prog = program();
    let p = defaults();
    let other_drip = Params::new(5, 1439, 2048).drip();
    refuse_each(
        &prog,
        &mint(&p, 2048, 2),
        &[
            ("the lot to another script", &|m| {
                m.tx.output[1].script_pubkey = p2tr("maker");
            }),
            ("the lot to another denominator's drip", &|m| {
                m.tx.output[1].script_pubkey = other_drip.clone();
            }),
            ("the lot in the other asset", &|m| {
                // Both assets balance: only the lot's asset is wrong.
                m.tx.output[1].asset = Asset::Explicit(asset("fee"));
                m.utxos[1].value = Amount::Explicit(70);
                m.utxos[2].value = Amount::Explicit(9_000 + 2048);
            }),
            ("a nonce on the lot", &|m| m.tx.output[1].nonce = some_nonce()),
            ("a confidential lot", &|m| {
                let spk = m.tx.output[1].script_pubkey.clone();
                m.tx.output[1] = shard_out(asset("quote"), 2048, spk, "lot");
            }),
        ],
    );
    for (times, ok) in [(1, true), (2, true), (3, false), (4, true), (6, false), (7, false), (1 << 20, true)] {
        let m = mint(&p, 2048 * times, 2);
        if ok {
            accept(&prog, &format!("{times} base lots"), &m);
        } else {
            refuse(&prog, &format!("{times} base lots"), &m);
        }
    }
    for lot in [1, 1024, 2047, 2049, 3072, 4095] {
        refuse(&prog, &format!("a lot of {lot}"), &mint(&p, lot, 2));
    }
    let mut none = mint(&p, 2048, 2);
    none.tx.output[1].value = Amount::Explicit(0);
    none.tx.input[0].asset_issuance.amount = Amount::Explicit(0);
    none.utxos[1].value = Amount::Explicit(70);
    refuse(&prog, "a lot of zero", &none);

    // The bound on a lot, met exactly and passed by one atom.
    for bps in [1, 5, 30, 9_999] {
        let max = Params::new(bps, 1440, 2048).max_lot();
        let at = Params::new(bps, 1440, max);
        assert!(at.credit_for(max) <= MAX_CREDIT);
        accept(&prog, &format!("the largest lot at {bps}"), &mint(&at, max, 2));
        let over = Params::new(bps, 1440, max + 1);
        refuse(&prog, &format!("one atom over at {bps}"), &mint(&over, max + 1, 2));
    }
    let huge = Params::new(5, 1440, 1 << 62);
    let mut m = mint(&huge, 1 << 50, 2);
    m.tx.output[1].value = Amount::Explicit(1 << 62);
    m.utxos[1].value = Amount::Explicit((1 << 62) + 70);
    refuse(&prog, "a lot whose credit passes 64 bits", &m);
}

#[test]
fn the_reissuance_is_explicit_and_exactly_the_floor() {
    let prog = program();
    fn issued(m: &mut Mint) -> &mut AssetIssuance {
        &mut m.tx.input[0].asset_issuance
    }
    fn add(m: &mut Mint, by: i64) {
        let a = issued(m).amount.explicit().unwrap();
        issued(m).amount = Amount::Explicit(a.checked_add_signed(by).unwrap());
    }
    // 10,000 * 1441 / 3 leaves a remainder, and 10,000 * 2048 / 5 leaves none.
    for p in [Params::new(3, 1440, 1441), defaults()] {
        refuse_each(
            &prog,
            &mint(&p, p.base, 2),
            &[
                ("one atom more", &|m| add(m, 1)),
                ("one atom less", &|m| add(m, -1)),
                ("an explicit zero", &|m| issued(m).amount = Amount::Explicit(0)),
                ("the largest amount", &|m| issued(m).amount = Amount::Explicit(u64::MAX)),
                ("a confidential amount", &|m| {
                    issued(m).amount = shard_out(asset("x"), 4_096_000, Script::new(), "m").value;
                }),
                ("another asset reissued", &|m| issued(m).asset_entropy = h("other entropy")),
                ("a new issuance", &|m| {
                    issued(m).asset_blinding_nonce =
                        sequentia_contracts::elements::secp256k1_zkp::ZERO_TWEAK;
                }),
                ("another nonce", &|m| {
                    issued(m).asset_blinding_nonce = Tweak::from_slice(&h("nonce")).unwrap();
                }),
                ("no issuance", &|m| *issued(m) = AssetIssuance::default()),
            ],
        );
    }
}

#[test]
fn funding_inputs_are_explicit_with_no_issuance_and_no_credit() {
    let prog = program();
    let p = defaults();
    let credit = p.credit;
    refuse_each(
        &prog,
        &mint(&p, 2048, 2),
        &[
            ("an issuance on input 1", &|m| {
                m.tx.input[1].asset_issuance.amount = Amount::Explicit(5);
            }),
            ("an issuance on input 2", &|m| {
                m.tx.input[2].asset_issuance.amount = Amount::Explicit(5);
            }),
            ("a token issuance on input 2", &|m| {
                m.tx.input[2].asset_issuance.inflation_keys = Amount::Explicit(5);
            }),
            ("a confidential input", &|m| {
                m.utxos[1] = shard_out(asset("quote"), 2118, p2tr("maker"), "in");
            }),
            ("a confidential amount of an explicit asset", &|m| {
                m.utxos[1].value = shard_out(asset("quote"), 2118, p2tr("maker"), "in").value;
            }),
            ("an explicit amount of a confidential asset", &|m| {
                m.utxos[1].asset = shard_out(asset("quote"), 2118, p2tr("maker"), "in").asset;
            }),
            ("a third asset, balanced", &|m| {
                m.tx.input.push(txin("third"));
                m.utxos.push(explicit_out(asset("third"), 9, p2tr("maker")));
                m.tx.output.push(explicit_out(asset("third"), 9, p2tr("maker")));
            }),
            ("a credit coin put into the shards", &|m| {
                m.tx.input.push(txin("credit coin"));
                m.utxos.push(explicit_out(credit, 9, p2tr("maker")));
            }),
            ("the other asset misnamed", &|m| m.fee_asset = asset("third")),
        ],
    );
    // Explicit credit in and out, in balance, named as the other asset.
    let fee_in_quote = mint_with(&p, 2048, &taproot_shards(2), p.asset, 0);
    accept(&prog, "fee in the quote asset", &fee_in_quote);
    let mut m = fee_in_quote;
    m.fee_asset = credit;
    accept_shape_but_refuse_credit(&prog, &mut m, credit);

    for (extra, ok) in [(12, true), (13, true), (14, false), (20, false)] {
        let m = mint_with(&p, 2048, &taproot_shards(2), asset("fee"), extra);
        if ok {
            accept(&prog, &format!("{} inputs", 3 + extra), &m);
        } else {
            refuse(&prog, &format!("{} inputs", 3 + extra), &m);
        }
    }
    // A seventeenth input nobody reads would be free to hold anything.
    let mut m = mint_with(&p, 2048, &taproot_shards(2), asset("fee"), 13);
    m.tx.input.push(txin("unread"));
    m.utxos.push(explicit_out(credit, 1_000_000, p2tr("maker")));
    refuse(&prog, "an unread input", &m);
}

/// `m` names `other` as its second asset and then moves some of it, balanced.
/// With an ordinary asset there it is accepted, and with the credit refused,
/// whether or not any of it moves.
fn accept_shape_but_refuse_credit(prog: &CompiledProgram, m: &mut Mint, credit: AssetId) {
    for moved in [false, true] {
        for (a, ok) in [(asset("ordinary"), true), (credit, false)] {
            let mut n = m.clone();
            n.fee_asset = a;
            if moved {
                n.tx.input.push(txin("moved"));
                n.utxos.push(explicit_out(a, 9, p2tr("maker")));
                n.tx.output.push(explicit_out(a, 9, p2tr("maker")));
            }
            let label = format!("second asset, ordinary: {ok}, moved: {moved}");
            if ok {
                accept(prog, &label, &n);
            } else {
                refuse(prog, &label, &n);
            }
        }
    }
}

#[test]
fn shards_are_confidential_and_spendable() {
    let prog = program();
    let p = defaults();
    let credit = p.credit;
    // The script at output 2, and the slot that would name it.
    let to = |bytes: Vec<u8>| {
        move |m: &mut Mint| {
            let s = Script::from(bytes.clone());
            m.slots[0] = slot_of(&s);
            m.tx.output[2].script_pubkey = s;
        }
    };
    let cat = |a: &[u8], b: &[u8]| [a, b].concat();
    let op_return = to(vec![0x6a, 0x00]);
    let op_return_32 = to(cat(&[0x6a, 0x20], &h("data")));
    let op_return_junk = to(cat(&[0x6a, 0xff], &h("data")));
    let p2sh = to([&[0xa9, 0x14][..], &h("sh")[..20], &[0x87]].concat());
    let version_2 = to(cat(&[0x52, 0x20], &h("v2")));
    let short_v1 = to(cat(&[0x51, 0x14], &h("v1")[..20]));
    let long_v0 = to(cat(&[0x00, 0x20], &[&h("v0")[..], &[0]].concat()));
    refuse_each(
        &prog,
        &mint(&p, 2048, 2),
        &[
            ("an explicit shard", &|m| {
                m.tx.output[2] = explicit_out(credit, 2_048_000, p2tr("recipient 0"));
            }),
            ("a shard with an explicit amount", &|m| {
                m.tx.output[2].value = Amount::Explicit(2_048_000);
            }),
            ("a shard with an explicit asset", &|m| {
                m.tx.output[2].asset = Asset::Explicit(credit);
            }),
            ("a shard to another script", &|m| {
                m.tx.output[2].script_pubkey = p2tr("another");
            }),
            ("an empty script", &|m| m.tx.output[2].script_pubkey = Script::new()),
            ("OP_RETURN", &op_return),
            ("OP_RETURN and a push", &op_return_32),
            ("OP_RETURN and no push", &op_return_junk),
            ("P2SH", &p2sh),
            ("witness version 2", &version_2),
            ("a 20-byte version 1 program", &short_v1),
            ("a byte after a version 0 program", &long_v0),
            ("a confidential output no slot names", &|m| m.slots[1] = None),
            ("a slot no output fills", &|m| m.slots[2] = slot_of(&p2tr("none"))),
            ("slots out of order", &|m| m.slots.swap(0, 1)),
        ],
    );
    // A 20-byte program has one form in the witness.
    let pkh = Script::from(cat(&[0x00, 0x14], &h("pkh")[..20]));
    let base = mint_with(&p, 2048, &[pkh, p2tr("t")], asset("fee"), 0);
    let pad = |at: usize| move |m: &mut Mint| m.slots[0].as_mut().unwrap().1[at] = 1;
    refuse_each(
        &prog,
        &base,
        &[("padding", &pad(20)), ("padding, last byte", &pad(31)), ("program", &pad(19))],
    );

    refuse(&prog, "one shard", &mint(&p, 2048, 1));
    refuse(&prog, "seventeen shards", &mint(&p, 2048, 17));
}

#[test]
fn everything_explicit_balances_in_each_asset_beside_one_fee() {
    let prog = program();
    let p = defaults();
    // Outputs: 0 token, 1 lot, 2 and 3 shards, 4 change, 5 fee change, 6 fee.
    refuse_each(
        &prog,
        &mint(&p, 2048, 2),
        &[
            ("an atom of the quote asset left out", &|m| {
                set_value(&mut m.tx.output[4], |v| v - 1);
            }),
            ("an atom of the quote asset too many", &|m| {
                set_value(&mut m.tx.output[4], |v| v + 1);
            }),
            ("an atom of the fee asset left out", &|m| {
                set_value(&mut m.tx.output[5], |v| v - 1);
            }),
            ("an atom of the fee asset too many", &|m| {
                set_value(&mut m.tx.output[5], |v| v + 1);
            }),
            ("an atom moved from one asset to the other", &|m| {
                set_value(&mut m.tx.output[4], |v| v - 1);
                set_value(&mut m.tx.output[5], |v| v + 1);
            }),
            ("a fee an atom short", &|m| set_value(&mut m.tx.output[6], |v| v - 1)),
            ("totals that wrap past 64 bits", &|m| {
                m.tx.output.push(explicit_out(asset("quote"), u64::MAX, p2tr("a")));
                m.tx.output.push(explicit_out(asset("quote"), 1, p2tr("b")));
            }),
            ("confidential change", &|m| {
                m.tx.output[4] = shard_out(asset("quote"), 70, p2tr("change"), "change");
            }),
            ("change with a confidential amount", &|m| {
                m.tx.output[4].value = shard_out(asset("quote"), 70, p2tr("c"), "c").value;
            }),
            ("explicit credit in the change", &|m| {
                m.tx.output.push(explicit_out(p.credit, 1, p2tr("maker")));
            }),
            ("no fee output", &|m| m.tx.output[6].script_pubkey = p2tr("maker")),
            ("two fee outputs", &|m| {
                set_value(&mut m.tx.output[6], |v| v - 1);
                m.tx.output.push(explicit_out(asset("fee"), 1, Script::new()));
            }),
            ("two fee outputs in two assets", &|m| {
                m.tx.output[4].script_pubkey = Script::new();
            }),
        ],
    );
    // The sixteenth trailing output is refused even when all of them balance.
    let split = |parts: u64| {
        let mut m = mint(&p, 2048, 2);
        for i in 0..parts {
            set_value(&mut m.tx.output[4], |v| v - 1);
            let to = p2tr(&format!("part {i}"));
            m.tx.output.push(explicit_out(asset("quote"), 1, to));
        }
        m
    };
    accept(&prog, "15 trailing outputs", &split(12));
    refuse(&prog, "16 trailing outputs", &split(13));
    let mut m = split(12);
    m.tx.output.push(shard_out(p.credit, 1, p2tr("maker"), "unread"));
    refuse(&prog, "an unread output", &m);
}
