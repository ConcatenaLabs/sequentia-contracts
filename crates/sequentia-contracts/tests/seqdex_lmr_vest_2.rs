//! `seqdex/lmr-vest` version 2 (`templates/seqdex_lmr_vest_2`): the linear
//! release and the split into seven Sequentia Core staking outputs, run on the
//! Bit Machine. Every refusal is one change away from a spend that is accepted.
//!
//! `UPDATE_LMR_VEST_2_FILLS=1 cargo test --test seqdex_lmr_vest_2` rewrites
//! `fills.json`.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, LazyLock};

use secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use sequentia_contracts::descriptor::{Descriptor, NUMS_KEY};
use sequentia_contracts::elements::confidential::{Asset, Nonce, Value as Amount};
use sequentia_contracts::elements::hashes::{sha256, Hash};
use sequentia_contracts::elements::secp256k1_zkp::{
    Generator, PedersenCommitment, PublicKey as ZkpPublicKey, SecretKey as ZkpSecretKey,
    Tag as AssetTag, Tweak,
};
use sequentia_contracts::elements::taproot::ControlBlock;
use sequentia_contracts::elements::{
    AssetId, AssetIssuance, BlockHash, LockTime, OutPoint, Script, Sequence, Transaction, TxIn,
    TxInWitness, TxOut, TxOutWitness, Txid,
};
use sequentia_contracts::simplicity::jet::elements::{ElementsEnv, ElementsUtxo};
use sequentia_contracts::simplicity::BitMachine;
use sequentia_contracts::simplicityhl::{CompiledProgram, WitnessValues};
use serde_json::{json, Map, Value};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../templates/seqdex_lmr_vest_2");

const LOCK: u32 = 259_200;
const DURATION: u32 = 518_400;
const MONTH: u32 = 43_200;
const CSV_UNBOND: u32 = (1 << 22) | 2_532;
/// A claim start whose seven tranche heights all fit three script bytes.
const START: u32 = 1_000_000;
/// The latest start whose vesting still ends below 500,000,000.
const LAST_START: u32 = 499_999_999 - DURATION;
const SPONSOR: u64 = 50_000;

static PROGRAM: LazyLock<CompiledProgram> = LazyLock::new(|| {
    let raw = std::fs::read_to_string(format!("{DIR}/seqdex_lmr_vest_2.simf")).unwrap();
    let expanded = sequentia_contracts::expand(&raw).unwrap();
    sequentia_contracts::compile(&expanded, Default::default()).unwrap()
});
static DESCRIPTOR: LazyLock<Descriptor> =
    LazyLock::new(|| Descriptor::load(Path::new(&format!("{DIR}/descriptor.json"))).unwrap());

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn h(label: &str) -> [u8; 32] {
    sha256::Hash::hash(label.as_bytes()).to_byte_array()
}

fn key(label: &str) -> Keypair {
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&h(label)).unwrap())
}

fn seq() -> AssetId {
    AssetId::from_slice(&h("SEQ")).unwrap()
}

// --- Sequentia Core's script builder, src/script/script.h and src/pos.cpp ---

/// `CScriptNum::serialize`.
fn script_num(value: i64) -> Vec<u8> {
    if value == 0 {
        return Vec::new();
    }
    let (neg, mut abs, mut out) = (value < 0, value.unsigned_abs(), Vec::new());
    while abs > 0 {
        out.push((abs & 0xff) as u8);
        abs >>= 8;
    }
    if out.last().unwrap() & 0x80 != 0 {
        out.push(if neg { 0x80 } else { 0 });
    } else if neg {
        *out.last_mut().unwrap() |= 0x80;
    }
    out
}

/// `CScript::push_int64` into `s`.
fn push_int(s: &mut Vec<u8>, n: i64) {
    match n {
        0 => s.push(0x00),
        -1 | 1..=16 => s.push((n + 0x50) as u8),
        _ => {
            let b = script_num(n);
            s.push(b.len() as u8);
            s.extend(b);
        }
    }
}

/// `BuildStakeScript(pubkey, csv, {}, {}, liquid_locktime)`.
fn build_stake_script(pubkey: &[u8], csv: u32, liquid_locktime: i64) -> Vec<u8> {
    let mut s = Vec::new();
    push_int(&mut s, csv.into());
    s.extend([0xb2, 0x75]);
    if liquid_locktime > 0 {
        push_int(&mut s, liquid_locktime);
        s.extend([0xb1, 0x75]);
    }
    s.push(pubkey.len() as u8);
    s.extend(pubkey);
    s.push(0xac);
    s
}

// --- One spend ---

#[derive(Clone)]
struct Terms {
    maker: [u8; 32],
    total: u64,
    start: u32,
    end: u32,
    lock: u32,
}

impl Terms {
    fn new(total: u64, start: u32) -> Self {
        let maker = key("maker").x_only_public_key().0.serialize();
        Terms { maker, total, start, end: start + DURATION, lock: start + LOCK }
    }

    fn params(&self) -> BTreeMap<String, String> {
        BTreeMap::from([
            ("ASSET".into(), hex(&h("SEQ"))),
            ("MAKER_PUBKEY".into(), hex(&self.maker)),
            ("TOTAL_GRANT".into(), format!("{:016x}", self.total)),
            ("CLAIM_START".into(), format!("{:08x}", self.start)),
            ("STAGE2_END".into(), format!("{:08x}", self.end)),
            ("STAKING_LOCK_END".into(), format!("{:08x}", self.lock)),
        ])
    }

    /// The data leaf's bytes, as `lmr_terms` hashes them.
    fn data(&self) -> Vec<u8> {
        [&h("SEQ")[..], &self.maker, &self.total.to_be_bytes(), &self.start.to_be_bytes(),
            &self.end.to_be_bytes(), &self.lock.to_be_bytes()].concat()
    }

    fn script(&self) -> (Script, ControlBlock) {
        // The descriptor derives nothing for a key that is no point. Such a
        // coin can still be made, so its control block is put together here;
        // the script stands in for its own, which no rule compares.
        if secp256k1::XOnlyPublicKey::from_slice(&self.maker).is_err() {
            let (spk, cb) = Terms { maker: Terms::new(1, 0).maker, ..self.clone() }.script();
            let tag = h("TapData");
            let leaf = sha256::Hash::hash(&[&tag[..], &tag, &self.data()].concat());
            let cb = [&cb.serialize()[..33], &leaf.to_byte_array()].concat();
            return (spk, ControlBlock::from_slice(&cb).unwrap());
        }
        let d = DESCRIPTOR.model().unwrap().derive(&self.params(), &BTreeMap::new()).unwrap();
        let cb = unhex(d.leaves["vest"].control_block.as_ref().unwrap());
        (Script::from(unhex(&d.script_pubkey)), ControlBlock::from_slice(&cb).unwrap())
    }

    /// The seven (amount, height) pairs of a split.
    fn tranches(&self) -> [(u64, u32); 7] {
        let (half, q) = (self.total / 2, self.total / 12);
        std::array::from_fn(|m| {
            let v = match m {
                0 => half,
                6 => self.total - half - 5 * q,
                _ => q,
            };
            // Terms that wrap are built only to be refused.
            (v, self.lock.wrapping_add(m as u32 * MONTH))
        })
    }
}

#[derive(Clone)]
struct Spend {
    terms: Terms,
    tx: Transaction,
    utxos: Vec<TxOut>,
    split: bool,
    odd: bool,
    release: u64,
    signer: Keypair,
    control_block: ControlBlock,
    annex: Option<Vec<u8>>,
    index: u32,
}

fn out(amount: u64, script_pubkey: Script) -> TxOut {
    TxOut {
        asset: Asset::Explicit(seq()),
        value: Amount::Explicit(amount),
        nonce: Nonce::Null,
        script_pubkey,
        witness: TxOutWitness::default(),
    }
}

fn input(label: &str) -> TxIn {
    TxIn {
        previous_output: OutPoint::new(Txid::from_byte_array(h(label)), 0),
        is_pegin: false,
        script_sig: Script::new(),
        sequence: Sequence::from_consensus(0xffff_fffe),
        asset_issuance: AssetIssuance::default(),
        witness: TxInWitness::default(),
    }
}

fn wallet() -> Script {
    Script::from([&[0x51, 0x20][..], &h("wallet")].concat())
}

impl Spend {
    fn base(terms: &Terms, balance: u64, height: u32, outputs: Vec<TxOut>) -> Self {
        let (spk, control_block) = terms.script();
        Spend {
            terms: terms.clone(),
            tx: Transaction {
                version: 2,
                lock_time: LockTime::from_consensus(height),
                input: vec![input("vest")],
                output: outputs,
            },
            utxos: vec![out(balance, spk)],
            split: false,
            odd: false,
            release: 0,
            signer: key("maker"),
            control_block,
            annex: None,
            index: 0,
        }
    }

    /// RELEASE of `r` out of `balance`, the rest at output 0.
    fn release(terms: &Terms, balance: u64, r: u64, height: u32) -> Self {
        let mut outputs = vec![out(r, wallet())];
        if let Some(rest) = balance.checked_sub(r).filter(|x| *x > 0) {
            outputs.insert(0, out(rest, terms.script().0));
        }
        Spend { release: r, ..Self::base(terms, balance, height, outputs) }
    }

    /// STAKE_SPLIT with the staking key of parity `odd`, at lock time 0.
    fn split(terms: &Terms, odd: bool) -> Self {
        let pk = [&[2 + u8::from(odd)][..], &terms.maker].concat();
        let outputs = terms
            .tranches()
            .iter()
            .map(|&(v, t)| out(v, build_stake_script(&pk, CSV_UNBOND, t.into()).into()))
            .collect();
        Spend { split: true, odd, ..Self::base(terms, terms.total, 0, outputs) }
    }

    /// The same spend with a fee sponsor at input 1, its change and the fee.
    fn sponsored(mut self) -> Self {
        self.tx.input.push(input("sponsor"));
        self.utxos.push(out(SPONSOR, wallet()));
        self.tx.output.push(out(SPONSOR - 1_000, wallet()));
        self.tx.output.push(out(1_000, Script::new()));
        self
    }

    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut s = self.clone();
        change(&mut s);
        s
    }

    fn run(&self) -> Result<Ran, String> {
        let env = ElementsEnv::new(
            Arc::new(self.tx.clone()),
            self.utxos.iter().cloned().map(ElementsUtxo::from).collect(),
            self.index,
            PROGRAM.commit().cmr(),
            self.control_block.clone(),
            self.annex.clone(),
            BlockHash::all_zeros(),
        );
        let digest = env.c_tx_env().sighash_all().to_byte_array();
        let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest(digest), &self.signer);
        let t = &self.terms;
        let mut w = Map::new();
        for (name, value, ty) in [
            ("ASSET", format!("0x{}", hex(&h("SEQ"))), "u256"),
            ("MAKER_PUBKEY", format!("0x{}", hex(&t.maker)), "Pubkey"),
            ("TOTAL_GRANT", t.total.to_string(), "u64"),
            ("CLAIM_START", t.start.to_string(), "u32"),
            ("STAGE2_END", t.end.to_string(), "u32"),
            ("STAKING_LOCK_END", t.lock.to_string(), "u32"),
            ("IS_STAKE_SPLIT", self.split.to_string(), "bool"),
            ("PARITY_ODD", self.odd.to_string(), "bool"),
            ("RELEASE_AMOUNT", self.release.to_string(), "u64"),
            ("SIG", format!("0x{}", hex(&sig.serialize())), "Signature"),
        ] {
            w.insert(name.into(), json!({"value": value, "type": ty}));
        }
        let wv: WitnessValues = serde_json::from_str(&Value::Object(w).to_string()).unwrap();
        let node = PROGRAM.satisfy_with_env(wv, Some(&env)).map_err(|e| e.to_string())?.redeem().clone();
        let mut mac = BitMachine::for_program(&node).map_err(|e| e.to_string())?;
        mac.exec(&node, &env).map_err(|e| e.to_string())?;
        let milli: u64 = node.bounds().cost.to_string().parse().unwrap();
        let (program, witness) = node.to_vec_with_witness();
        Ok(Ran { program, witness: witness.len(), cost_wu: milli.div_ceil(1000) })
    }

    #[track_caller]
    fn accepted(&self) -> Ran {
        self.run().unwrap_or_else(|e| panic!("refused: {e}"))
    }

    #[track_caller]
    fn refused(&self, why: &str) -> String {
        match self.run() {
            Ok(_) => panic!("accepted: {why}"),
            Err(e) => e,
        }
    }
}

struct Ran {
    program: Vec<u8>,
    witness: usize,
    cost_wu: u64,
}

impl Ran {
    /// The serialized witness stack: witness, program, root, control block.
    fn stack(&self) -> u64 {
        let item = |n: usize| (n + if n < 253 { 1 } else { 3 }) as u64;
        1 + item(self.witness) + item(self.program.len()) + item(32) + item(65)
    }
}

/// The most that may leave by `height`, `gone` atoms having left already.
fn releasable(t: &Terms, gone: u64, height: u32) -> u64 {
    let elapsed = u128::from((height - t.start).min(DURATION));
    (u128::from(t.total) * elapsed / u128::from(DURATION)) as u64 - gone
}

// --- Tests ---

#[test]
fn stake_script_bytes_are_cores() {
    // Printed by Core's own BuildStakeScript, its text taken from src/pos.cpp
    // at c33191bcdc88 and compiled against src/script/script.h.
    const GX: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    for (height, num) in [
        (259_200, "0380f403"),
        (0x7f_ffff, "03ffff7f"),
        (0x80_0000, "0400008000"),
        (0xff_ffff, "04ffffff00"),
        (0x100_0000, "0400000001"),
        (499_999_999, "04ff64cd1d"),
    ] {
        for parity in ["02", "03"] {
            let core = format!("03e40940b275{num}b17521{parity}{GX}ac");
            let pk = unhex(&format!("{parity}{GX}"));
            assert_eq!(hex(&build_stake_script(&pk, 0x0040_09e4, height)), core);
            assert_eq!(core.len() / 2, if height <= 0x7f_ffff { 47 } else { 48 });
        }
    }
    assert_eq!(CSV_UNBOND, 0x0040_09e4);
}

#[test]
fn the_descriptor_and_its_vectors_hold() {
    DESCRIPTOR.validate(Path::new(DIR)).unwrap();
    assert_eq!(DESCRIPTOR.template["internal_key"], NUMS_KEY);
    // The data leaf is laid out as version 1's.
    let t = Terms::new(12_005, START);
    let d = DESCRIPTOR.model().unwrap().derive(&t.params(), &BTreeMap::new()).unwrap();
    assert_eq!(d.leaves["terms"].data.as_deref(), Some(&*hex(&t.data())));
}

#[test]
fn release_follows_the_linear_schedule() {
    for total in [1_000_003, 12_005, 111_111 * 100_000_000, u64::MAX] {
        for start in [0, START, LAST_START] {
            let t = Terms::new(total, start);
            let (mut balance, mut gone) = (total, 0);
            for height in [t.lock, t.lock + 1, t.lock + 100_001, t.end - 1] {
                let most = releasable(&t, gone, height);
                if height == t.lock {
                    assert_eq!(most, total / 2);
                }
                if most > 0 {
                    Spend::release(&t, balance, most, height).accepted();
                    Spend::release(&t, balance, 1, height).sponsored().accepted();
                }
                Spend::release(&t, balance, most + 1, height).refused("one atom too many");
                Spend::release(&t, balance, balance, height).refused("the whole balance early");
                (balance, gone) = (balance - most, gone + most);
            }
            // At and after the end: any part, or everything.
            for height in [t.end, 499_999_999] {
                Spend::release(&t, balance, balance, height).accepted();
                Spend::release(&t, total, total, height).sponsored().accepted();
                Spend::release(&t, total, total - 1, height).accepted();
            }
        }
    }
    // The smallest grant leaves whole, and only at the end.
    let t = Terms::new(1, START);
    Spend::release(&t, 1, 1, t.end).accepted();
    Spend::release(&t, 1, 1, t.end - 1).refused("one atom early");
}

#[test]
fn release_keeps_the_remainder_at_output_0() {
    let t = Terms::new(1_000_000, START);
    let ok = Spend::release(&t, 1_000_000, 400_000, t.lock);
    ok.accepted();
    ok.with(|s| s.tx.output.swap(0, 1)).refused("the remainder at output 1, version 1's layout");
    ok.with(|s| s.tx.output[0].value = Amount::Explicit(599_999)).refused("an atom short");
    ok.with(|s| s.tx.output[0].value = Amount::Explicit(600_001)).refused("an atom over");
    ok.with(|s| s.tx.output[0].script_pubkey = wallet()).refused("another script");
    ok.with(|s| s.tx.output[0].asset = Asset::Explicit(AssetId::from_slice(&h("USDT")).unwrap()))
        .refused("another asset");
    ok.with(|s| s.tx.output[0].nonce = nonce()).refused("a nonce");
    ok.with(|s| s.tx.output[0].script_pubkey = Terms::new(1_000_000, START + 1).script().0)
        .refused("another schedule");
    ok.with(|s| s.tx.output.clear()).refused("no output");
    ok.with(|s| s.release = 0).refused("nothing released");
    ok.with(|s| s.release = 1_000_001).refused("more than the balance");
    // The witness cannot claim less than really leaves, or that all may leave.
    ok.with(|s| s.release = 1).refused("a witness that understates the release");
    ok.with(|s| s.release = 1_000_000).refused("a witness of the whole balance");
    // Spends consistent in every other way that release nothing, grow the
    // coin, or start from more than the grant.
    Spend::release(&t, 1_000_000, 0, t.lock).refused("nothing released");
    Spend::release(&t, 900_000, 1, t.end).accepted();
    Spend::release(&t, 900_000, 1, t.end).with(|s| {
        s.release = u64::MAX;
        s.tx.output[0].value = Amount::Explicit(900_001);
    }).refused("a release that wraps into a deposit");
    Spend::release(&t, 1_000_001, 1, t.lock).refused("a balance above the grant");
    let full = Spend::release(&t, 1_000_000, 1_000_000, t.end);
    full.accepted();
    full.with(|s| s.tx.lock_time = LockTime::from_consensus(t.end - 1)).refused("early full release");
}

#[test]
fn release_reads_an_enforced_block_height() {
    let t = Terms::new(1_000_000, START);
    let ok = Spend::release(&t, 1_000_000, 1, t.lock);
    ok.accepted();
    let at = |n| ok.with(|s| s.tx.lock_time = LockTime::from_consensus(n));
    at(t.lock - 1).refused("inside the staking lock");
    at(0).refused("no lock time");
    at(499_999_999).accepted();
    at(500_000_000).refused("a time");
    at(u32::MAX).refused("a time");
    ok.with(|s| s.tx.input[0].sequence = Sequence::MAX).refused("a final input");
    // A sponsor that is not final would make the lock time count; input 0 must.
    ok.clone().sponsored().with(|s| s.tx.input[0].sequence = Sequence::MAX)
        .refused("a final input 0 beside a sponsor");
}

#[test]
fn split_pays_seven_core_stake_scripts() {
    // Three-byte heights, each crossing into four bytes, four-byte heights.
    let crossing = (0..7).map(|m| 0x80_0000 - LOCK - m * MONTH);
    let starts: Vec<u32> =
        [0, START].into_iter().chain(crossing).chain([0x80_0000, 0x100_0000, LAST_START]).collect();
    for (total, starts) in [
        (12_005, &starts[..]),
        (12_000, &[0, 0x80_0000]),
        (12_011, &[START]),
        (111_111 * 100_000_000, &[START]),
        (u64::MAX, &[0, LAST_START]),
    ] {
        for &start in starts {
            let t = Terms::new(total, start);
            let tranches = t.tranches();
            assert_eq!(tranches.iter().map(|x| u128::from(x.0)).sum::<u128>(), total.into());
            assert_eq!(tranches[6].1, t.end);
            // Never ahead of the linear release.
            let mut gone = 0;
            for (v, height) in tranches {
                assert!(v >= 1_000 && v <= releasable(&t, gone, height));
                gone += v;
            }
            for odd in [false, true] {
                Spend::split(&t, odd).accepted();
                Spend::split(&t, odd).sponsored().accepted();
            }
        }
    }
}

#[test]
fn split_has_no_lock_time_rule() {
    for start in [START, 0x80_0000] {
        let t = Terms::new(12_005, start);
        for lock_time in [0, 1, t.lock, t.end, 499_999_999, 500_000_000, u32::MAX] {
            for sequence in [0, 0xffff_fffe, 0xffff_ffff] {
                Spend::split(&t, true).with(|s| {
                    s.tx.lock_time = LockTime::from_consensus(lock_time);
                    s.tx.input[0].sequence = Sequence::from_consensus(sequence);
                }).accepted();
            }
        }
    }
}

#[test]
fn split_needs_the_whole_grant_of_12000_or_more() {
    let t = Terms::new(12_005, START);
    let ok = Spend::split(&t, false);
    ok.accepted();
    for balance in [1, 12_000, 12_004, 12_006] {
        ok.with(|s| s.utxos[0].value = Amount::Explicit(balance)).refused("not the intact grant");
    }
    // A spent-down coin whose tranches are cut from what it still holds.
    let part = Terms::new(24_000, START);
    Spend::split(&part, false).accepted();
    let mut cut = Spend::split(&Terms::new(12_000, START), false);
    (cut.terms, cut.control_block) = (part.clone(), part.script().1);
    cut.utxos[0].script_pubkey = part.script().0;
    cut.refused("half the grant, split as if whole");
    Spend::split(&Terms::new(12_000, START), false).accepted();
    for total in [1, 12, 11_999] {
        Spend::split(&Terms::new(total, START), false).refused("a grant below 12,000");
    }
}

#[test]
fn split_pins_every_output() {
    for (start, parities) in [
        (START, &[false, true][..]),
        (0x80_0000 - LOCK - 3 * MONTH, &[true]),
        (LAST_START, &[false]),
    ] {
        let t = Terms::new(12_005, start);
        for &odd in parities {
            let ok = Spend::split(&t, odd);
            ok.accepted();
            let pk = |p: u8| [&[p][..], &t.maker].concat();
            let (ours, other) = (pk(2 + u8::from(odd)), pk(3 - u8::from(odd)));
            ok.with(|s| s.odd = !odd).refused("a witness of the other parity");
            for (i, (v, height)) in t.tranches().into_iter().enumerate() {
                let height = i64::from(height);
                let spk = |why: &str, script: Vec<u8>| {
                    ok.with(|s| s.tx.output[i].script_pubkey = script.into()).refused(&format!("{i}: {why}"));
                };
                spk("one block early", build_stake_script(&ours, CSV_UNBOND, height - 1));
                spk("one block late", build_stake_script(&ours, CSV_UNBOND, height + 1));
                spk("no locktime", build_stake_script(&ours, CSV_UNBOND, 0));
                for csv in [CSV_UNBOND - 1, CSV_UNBOND + 1, 2_532, 1] {
                    spk("another csv", build_stake_script(&ours, csv, height));
                }
                spk("the other parity", build_stake_script(&other, CSV_UNBOND, height));
                for p in [0, 1, 4] {
                    spk("no such parity byte", build_stake_script(&pk(p), CSV_UNBOND, height));
                }
                let mut padded = build_stake_script(&ours, CSV_UNBOND, height);
                let n = usize::from(padded[6]);
                padded[6] += 1;
                padded.insert(7 + n, 0);
                spk("a locktime that is not minimal", padded);
                spk("the maker's wallet", wallet().into_bytes());
                for bad in [v - 1, v + 1] {
                    ok.with(|s| s.tx.output[i].value = Amount::Explicit(bad)).refused("another amount");
                }
                ok.with(|s| s.tx.output[i].asset = Asset::Explicit(AssetId::from_slice(&h("USDT")).unwrap()))
                    .refused("another asset");
                ok.with(|s| s.tx.output[i].nonce = nonce()).refused("a nonce");
            }
            ok.with(|s| s.tx.output.truncate(6)).refused("six outputs");
            ok.with(|s| s.tx.output.swap(0, 6)).refused("tranches out of order");
            ok.with(|s| s.tx.output.insert(0, out(1, wallet()))).refused("tranches one output late");
            ok.with(|s| {
                s.tx.output[1].value = Amount::Explicit(1_001);
                s.tx.output[6].value = Amount::Explicit(t.tranches()[6].0 - 1);
            }).refused("the rounding in another tranche");
        }
    }
}

#[test]
fn the_staking_key_must_be_a_point() {
    // x = 5 is on no point; the field prime plus one is x = 1, a point, in a
    // form neither BIP340 nor Core's key parser accepts.
    let mut five = [0; 32];
    five[31] = 5;
    let over = unhex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30");
    assert!(secp256k1::XOnlyPublicKey::from_slice(&five).is_err());
    assert!(secp256k1::XOnlyPublicKey::from_slice(&over).is_err());
    let mut reasons = Vec::new();
    for maker in [five, over.try_into().unwrap()] {
        let t = Terms { maker, ..Terms::new(12_000, START) };
        for odd in [false, true] {
            reasons.push(Spend::split(&t, odd).refused("a key that is not a point"));
        }
        Spend::release(&t, 12_000, 1, t.lock).refused("a key that is not a point");
    }
    let signature = Spend::split(&Terms::new(12_000, START), false)
        .with(|s| s.signer = key("thief")).refused("another signer");
    println!("not a point: {}; signature: {signature}", reasons[0]);
    // jet::decompress refuses the first, the signature check the second.
    assert_eq!(reasons[0], reasons[1]);
    assert_ne!(reasons[0], signature);
    assert_eq!(reasons[2], signature);
    assert_eq!(reasons[3], signature);
}

fn pegin() -> Vec<Vec<u8>> {
    let asset = sequentia_contracts::elements::encode::serialize(&seq());
    vec![12_005u64.to_le_bytes().to_vec(), asset, vec![0x44; 32], vec![], vec![], vec![0; 80]]
}

fn nonce() -> Nonce {
    let sk = ZkpSecretKey::from_slice(&h("nonce")).unwrap();
    Nonce::Confidential(ZkpPublicKey::from_secret_key(&Default::default(), &sk))
}

/// Both paths, each accepted as it is.
fn both_paths() -> [(Terms, Spend); 2] {
    let t = Terms::new(12_005, START);
    let all = [(t.clone(), Spend::release(&t, 12_005, 5, t.lock)), (t.clone(), Spend::split(&t, true))];
    for (_, s) in &all {
        s.accepted();
        s.clone().sponsored().accepted();
    }
    all
}

#[test]
fn both_paths_need_the_makers_signature_and_clean_inputs() {
    for (_, ok) in both_paths() {
        ok.with(|s| s.signer = key("thief")).refused("another signer");
        ok.with(|s| s.split = !s.split).refused("the other path's rules");
        ok.with(|s| {
            s.annex = Some(vec![1, 2, 3]);
            s.tx.input[0].witness.script_witness = vec![vec![], vec![0x50, 1, 2, 3]];
        }).refused("an annex");
        for value in [Amount::Explicit(0), Amount::Explicit(12_006)] {
            ok.with(|s| s.utxos[0].value = value).refused("a balance outside 1 to the grant");
        }
        ok.with(|s| s.utxos[0].asset = Asset::Explicit(AssetId::from_slice(&h("USDT")).unwrap()))
            .refused("another asset");
        let secp = sequentia_contracts::elements::secp256k1_zkp::Secp256k1::new();
        let tag = AssetTag::from(h("SEQ"));
        let blind = Tweak::from_inner(h("blind")).unwrap();
        let generator = Generator::new_blinded(&secp, tag, blind);
        ok.with(|s| s.utxos[0].asset = Asset::Confidential(generator)).refused("a blinded asset");
        ok.with(|s| s.utxos[0].value = Amount::Confidential(PedersenCommitment::new(&secp, 12_005, blind, generator)))
            .refused("a blinded amount");

        let pair = ok.clone().sponsored();
        for i in 0..2 {
            pair.with(|s| s.tx.input[i].asset_issuance.amount = Amount::Explicit(1)).refused("an issuance");
            pair.with(|s| {
                s.tx.input[i].is_pegin = true;
                s.tx.input[i].witness.pegin_witness = pegin();
            }).refused("a peg-in");
        }
        pair.with(|s| s.tx.input[1].witness.script_witness = vec![vec![1], vec![0x50, 7]])
            .refused("an annex on the sponsor");
        pair.with(|s| {
            s.tx.input.swap(0, 1);
            s.utxos.swap(0, 1);
            s.index = 1;
        }).refused("the coin at input 1");
        pair.with(|s| {
            s.tx.input.push(input("third"));
            s.utxos.push(out(1, wallet()));
        }).refused("three inputs");
    }
}

#[test]
fn both_paths_need_the_schedule_and_the_tree() {
    for (t, ok) in both_paths() {
        // Terms the coin commits that are not this schedule's.
        let rebuilt = |bad: Terms| match ok.split {
            true => Spend::split(&bad, true),
            false => Spend::release(&bad, 12_005, 5, bad.lock.max(bad.start)),
        };
        rebuilt(t.clone()).accepted();
        rebuilt(Terms::new(12_005, LAST_START)).accepted();
        rebuilt(Terms { lock: t.lock - 1, ..t.clone() }).refused("a shorter lock");
        rebuilt(Terms { lock: t.lock + 1, ..t.clone() }).refused("a longer lock");
        rebuilt(Terms { end: t.end - 1, ..t.clone() }).refused("a shorter vest");
        rebuilt(Terms { end: t.end + 1, ..t.clone() }).refused("a longer vest");
        rebuilt(Terms::new(12_005, LAST_START + 1)).refused("an end at 500,000,000");
        let wrap = u32::MAX - 300_000;
        rebuilt(Terms { start: wrap, lock: wrap + LOCK, end: wrap.wrapping_add(DURATION), ..t.clone() })
            .refused("an end that wraps");
        // Terms in the witness that are not the coin's.
        ok.with(|s| s.terms.total += 1).refused("another grant");
        ok.with(|s| s.terms.maker = key("thief").x_only_public_key().0.serialize()).refused("another maker");
        ok.with(|s| s.terms = Terms::new(12_005, START - 1)).refused("another start");
        // A tree with a second sibling, or under a key someone may hold.
        let cb = ok.control_block.serialize();
        ok.with(|s| s.control_block = ControlBlock::from_slice(&[&cb[..], &h("leaf")].concat()).unwrap())
            .refused("another leaf");
        let owned = [&cb[..1], &key("owner").x_only_public_key().0.serialize(), &cb[33..]].concat();
        ok.with(|s| s.control_block = ControlBlock::from_slice(&owned).unwrap()).refused("another internal key");
    }
}

#[test]
fn fills_hold_the_program_of_every_spend() {
    let low = Terms::new(12_005, START);
    let high = Terms::new(12_005, 0x80_0000);
    let cases = [
        ("release_partial", Spend::release(&low, 12_005, 5, low.lock)),
        ("release_full", Spend::release(&low, 12_005, 12_005, low.end)),
        ("stake_split_3_byte", Spend::split(&low, false)),
        ("stake_split_4_byte", Spend::split(&high, false)),
        ("stake_split_mixed", Spend::split(&Terms::new(12_005, 0x80_0000 - LOCK - MONTH), false)),
    ];
    let mut paths = Map::new();
    for (name, plain) in cases {
        for (name, s) in [(name.to_string(), plain.clone()), (format!("{name}_sponsored"), plain.sponsored())] {
            let ran = s.accepted();
            // A node gives 4 weight units a byte of the stack, and 50 more.
            assert!(ran.cost_wu <= 4 * ran.stack() + 50, "{name} needs an annex");
            println!("{name}: program {} B, witness {} B, stack {} B, cost {} WU",
                ran.program.len(), ran.witness, ran.stack(), ran.cost_wu);
            paths.insert(name, json!({"program": hex(&ran.program),
                "program_bytes": ran.program.len(), "signature": true}));
        }
    }
    let fills = json!({"fills": 1, "cmr": sequentia_contracts::cmr_hex(&PROGRAM),
        "template_hash": DESCRIPTOR.template_hash, "paths": paths});
    let file = format!("{DIR}/fills.json");
    if std::env::var("UPDATE_LMR_VEST_2_FILLS").as_deref() == Ok("1") {
        std::fs::write(&file, serde_json::to_string_pretty(&fills).unwrap() + "\n").unwrap();
    }
    let held: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(held, fills);

    // The program depends on the path alone: not on the amounts (equal ones
    // included), the heights, the key or its parity.
    let is = |name: &str, s: Spend| {
        for (name, s) in [(name.to_string(), s.clone()), (format!("{name}_sponsored"), s.sponsored())] {
            assert_eq!(held["paths"][&name]["program"], hex(&s.accepted().program), "{name}");
        }
    };
    for total in [12_000, u64::MAX] {
        for start in [0, 0x7f_0000, LAST_START] {
            let t = Terms::new(total, start);
            let half = total / 2;
            is("release_partial", Spend::release(&t, total, half, t.lock));
            is("release_partial", Spend::release(&t, total, 1, 499_999_999));
            is("release_full", Spend::release(&t, total, total, t.end));
            is("release_full", Spend::release(&t, 1, 1, 499_999_999));
        }
        for odd in [false, true] {
            is("stake_split_3_byte", Spend::split(&Terms::new(total, 0), odd));
            is("stake_split_3_byte", Spend::split(&Terms::new(total, 0x7f_ffff - DURATION), odd));
            for m in 1..7 {
                is("stake_split_mixed", Spend::split(&Terms::new(total, 0x80_0000 - LOCK - m * MONTH), odd));
            }
            is("stake_split_4_byte", Spend::split(&Terms::new(total, 0x80_0000 - LOCK), odd));
            is("stake_split_4_byte", Spend::split(&Terms::new(total, LAST_START), odd));
        }
    }
}
