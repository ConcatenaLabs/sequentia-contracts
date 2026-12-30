//! The SeqDEX fills that pay the staker fee, on the Bit Machine:
//! `seqdex/order` version 4, `seqdex/pool` version 3 and `seqdex/round-order`
//! version 2.
//!
//! Every refusal here is one change to a spend the program accepts, and a
//! refused transaction is offered under every value of `PATH` a fill has, so
//! that no other way to run the program takes it. The pruned programs are held
//! to each template's `fills.json`;
//! `WRITE_FILLS=1 cargo test --test seqdex_staker_fee` rewrites the files.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use secp256k1::{Keypair, Message, Secp256k1};
use sequentia_contracts::descriptor::Descriptor;
use sequentia_contracts::elements::confidential::{Asset, Nonce, Value as Amount};
use sequentia_contracts::elements::hashes::{sha256, Hash};
use sequentia_contracts::elements::secp256k1_zkp::{Tweak, ZERO_TWEAK};
use sequentia_contracts::elements::taproot::ControlBlock;
use sequentia_contracts::elements::{
    AssetId, AssetIssuance, BlockHash, LockTime, OutPoint, Script, Sequence, Transaction, TxIn, TxOut, Txid,
};
use sequentia_contracts::fee_drip;
use sequentia_contracts::round::{clearing_digest, clearing_script};
use sequentia_contracts::simplicity::jet::elements::{ElementsEnv, ElementsUtxo};
use sequentia_contracts::simplicity::jet::Elements;
use sequentia_contracts::simplicity::node::{ConstructNode, JetConstructible};
use sequentia_contracts::simplicity::types::Context;
use sequentia_contracts::simplicity::BitMachine;
use sequentia_contracts::simplicityhl::{CompiledProgram, WitnessValues};
use sequentia_contracts::staker_fee::{
    self, is_legacy_two_output_seqdex, required, slots, split, validate_maker_script, OrderParams,
    PoolParams, RoundOrderParams,
};
use serde_json::{json, Map, Value};

const TEMPLATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../templates");
const TAKER: [u8; 1] = [0x51];

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn hex(b: &[u8]) -> String {
    sequentia_contracts::hex(b)
}

fn read(t: &str, name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(format!("{TEMPLATES}/{t}/{name}")).unwrap()).unwrap()
}

fn h(label: &str) -> [u8; 32] {
    sha256::Hash::hash(label.as_bytes()).to_byte_array()
}

fn key(label: &str) -> Keypair {
    Keypair::from_seckey_slice(&Secp256k1::new(), &h(label)).unwrap()
}

fn xonly(k: &Keypair) -> [u8; 32] {
    k.x_only_public_key().0.serialize()
}

fn schnorr(k: &Keypair, m: [u8; 32]) -> [u8; 64] {
    Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest(m), k).serialize()
}

fn maker_spk() -> Vec<u8> {
    [0x51u8, 0x20].into_iter().chain(h("maker program")).collect()
}

fn drip_spk() -> Vec<u8> {
    fee_drip::script_pubkey().to_bytes()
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

fn input(i: u32, sequence: Sequence) -> TxIn {
    TxIn {
        previous_output: OutPoint::new(Txid::from_byte_array(h(&format!("coin {i}"))), i),
        sequence,
        ..Default::default()
    }
}

fn bits(b: &[u8]) -> Vec<bool> {
    b.iter().flat_map(|x| (0..8).rev().map(move |i| x >> i & 1 == 1)).collect()
}

fn pack(b: &[bool]) -> Vec<u8> {
    b.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |a, (i, &x)| a | ((x as u8) << (7 - i)))).collect()
}

/// An instance's terms, as the descriptor's hex values.
#[derive(Clone)]
struct Terms(Map<String, Value>);

impl Terms {
    fn get(&self, k: &str) -> Vec<u8> {
        unhex(self.0[k].as_str().unwrap())
    }
    fn num(&self, k: &str) -> u64 {
        u64::from_str_radix(self.0[k].as_str().unwrap(), 16).unwrap()
    }
    fn set(&mut self, k: &str, v: &[u8]) {
        self.0.insert(k.into(), hex(v).into());
    }
    fn set_num(&mut self, k: &str, v: u64) {
        self.set(k, &v.to_be_bytes());
    }
}

struct Template {
    dir: &'static str,
    descriptor: Value,
    reader: Descriptor,
    program: CompiledProgram,
    /// (name, type) of each term, in the data leaf's order.
    terms: Vec<(String, String)>,
    path_type: String,
    signatures: Vec<String>,
}

impl Template {
    fn load(dir: &'static str) -> Template {
        let descriptor = read(dir, "descriptor.json");
        let t = &descriptor["template"];
        let sim = &t["tree"]["branch"][0]["simplicity"];
        let raw = std::fs::read_to_string(format!("{TEMPLATES}/{dir}/{}", sim["source"].as_str().unwrap())).unwrap();
        let program = sequentia_contracts::compile(&raw, Default::default()).unwrap();
        assert_eq!(sequentia_contracts::cmr_hex(&program), sim["cmr"].as_str().unwrap());
        let of_params: BTreeMap<&str, &str> = t["params"].as_array().unwrap().iter()
            .map(|p| (p["name"].as_str().unwrap(), p["type"].as_str().unwrap())).collect();
        let terms = t["tree"]["branch"][1]["data"].as_array().unwrap().iter()
            .map(|n| (n.as_str().unwrap().to_string(), of_params[n.as_str().unwrap()].to_string())).collect();
        let witness = sim["witness"].as_array().unwrap();
        let path_type = witness.iter().find(|w| w["name"] == "PATH").unwrap()["type"].as_str().unwrap().to_string();
        let signatures = witness.iter().filter(|w| w["type"] == "Signature")
            .map(|w| w["name"].as_str().unwrap().to_string()).collect();
        let reader = Descriptor::load(std::path::Path::new(&format!("{TEMPLATES}/{dir}/descriptor.json"))).unwrap();
        Template { dir, program, terms, path_type, signatures, descriptor, reader }
    }

    /// Base terms: every amount small, every key and the maker's script the
    /// test's own.
    fn base(&self) -> Terms {
        self.own(Terms(read(self.dir, "vectors.json")["addresses"][0]["params"].as_object().unwrap().clone()))
    }

    fn own(&self, mut t: Terms) -> Terms {
        for (name, _) in &self.terms {
            match name.as_str() {
                "MAKER" => t.set("MAKER", &sha256::Hash::hash(&maker_spk()).to_byte_array()),
                "REFUND_KEY" | "MAKER_KEY" => t.set(name, &xonly(&key("the maker"))),
                "CLEARER" => t.set(name, &xonly(&key("the clearer"))),
                "MIN_LOT" | "RESERVE_BASE" | "RESERVE_QUOTE" => t.set_num(name, 1),
                _ => {}
            }
        }
        t
    }

    fn derive(&self, t: &Terms) -> (Vec<u8>, Vec<u8>) {
        let params = t.0.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string())).collect();
        let x = self.reader.model().unwrap().derive(&params, &Default::default()).unwrap();
        let leaves = serde_json::to_value(&x.leaves).unwrap();
        let leaf = self.descriptor["template"]["tree"]["branch"][0]["leaf"].as_str().unwrap();
        (unhex(&x.script_pubkey), unhex(leaves[leaf]["control_block"].as_str().unwrap()))
    }

    fn data(&self, t: &Terms) -> Vec<u8> {
        self.terms.iter().flat_map(|(k, _)| t.get(k)).collect()
    }
}

fn order() -> &'static Template {
    static T: OnceLock<Template> = OnceLock::new();
    T.get_or_init(|| Template::load("seqdex_order_4"))
}
fn pool() -> &'static Template {
    static T: OnceLock<Template> = OnceLock::new();
    T.get_or_init(|| Template::load("seqdex_pool_3"))
}
fn round() -> &'static Template {
    static T: OnceLock<Template> = OnceLock::new();
    T.get_or_init(|| Template::load("seqdex_round_order_2"))
}

/// What a spend that ran to its end was.
struct Spent {
    program: Vec<u8>,
    witness: Vec<u8>,
    cost: u64,
    budget: u64,
}

fn stack_bytes(stack: &[&[u8]]) -> u64 {
    1 + stack.iter().map(|i| (if i.len() < 253 { 1 } else { 3 } + i.len()) as u64).sum::<u64>()
}

/// What `jet::tx_hash()` gives in `env`, an issuance included.
fn jet_tx_hash(env: &ElementsEnv<Arc<Transaction>>) -> [u8; 32] {
    let node = Context::with_context(|ctx| {
        let jet = Arc::<ConstructNode>::jet(&ctx, &Elements::TxHash);
        jet.finalize_unpruned().unwrap()
    });
    let mut mac = BitMachine::for_program(&node).unwrap();
    let value = mac.exec(&node, env).unwrap();
    let b: Vec<bool> = value.iter_padded().collect();
    pack(&b).try_into().unwrap()
}

/// Runs input `k` of `tx` by `path`, its signatures by the right keys over the
/// transaction as it stands, an annex included.
fn run(t: &Template, terms: &Terms, tx: &Transaction, utxos: &[TxOut], k: u32, path: &str, annex: Option<&[u8]>)
    -> Result<Spent, String> {
    run_with_terms(t, (terms, terms), tx, utxos, k, path, annex)
}

fn run_with_terms(
    t: &Template,
    (committed, terms): (&Terms, &Terms),
    tx: &Transaction,
    utxos: &[TxOut],
    k: u32,
    path: &str,
    annex: Option<&[u8]>,
) -> Result<Spent, String> {
    let (spk, cbb) = t.derive(committed);
    assert_eq!(utxos[k as usize].script_pubkey.as_bytes(), &spk[..], "the coin is not at the instance's script");
    let mut tx = tx.clone();
    if let Some(a) = annex {
        tx.input[k as usize].witness.script_witness = vec![vec![], [&[0x50], a].concat()];
    }
    let genesis = BlockHash::all_zeros();
    let env = ElementsEnv::new(Arc::new(tx.clone()), utxos.iter().cloned().map(ElementsUtxo::from).collect(), k,
        t.program.commit().cmr(), ControlBlock::from_slice(&cbb).unwrap(), annex.map(<[u8]>::to_vec), genesis);
    // An issuance is not something `round::tx_hash` reads, so the jet's own
    // value is signed.
    let tag = h("SeqDEX/clearing");
    let digest = sha256::Hash::hash(&[&tag[..], &tag, &genesis.to_byte_array(),
        &jet_tx_hash(&env)].concat()).to_byte_array();
    if let Ok(d) = clearing_digest(&genesis.to_byte_array(), &tx, utxos) {
        assert_eq!(d, digest, "round::clearing_digest differs from the program's jet");
    }
    let mut w = Map::new();
    for (name, ty) in &t.terms {
        let v = match ty.as_str() {
            "u64" | "u32" => terms.num(name).to_string(),
            _ => format!("0x{}", hex(&terms.get(name))),
        };
        w.insert(name.clone(), json!({"value": v, "type": ty}));
    }
    w.insert("PATH".into(), json!({"value": path, "type": t.path_type}));
    for s in &t.signatures {
        let sig = match s.as_str() {
            "CLEARER_SIG" => schnorr(&key("the clearer"), digest),
            _ => schnorr(&key("the maker"), env.c_tx_env().sighash_all().to_byte_array()),
        };
        w.insert(s.clone(), json!({"value": format!("0x{}", hex(&sig)), "type": "Signature"}));
    }
    let wv: WitnessValues = serde_json::from_str(&Value::Object(w).to_string()).unwrap();
    let node = t.program.satisfy_with_env(wv, Some(&env)).map_err(|e| e.to_string())?.redeem().clone();
    let mut mac = BitMachine::for_program(&node).map_err(|e| e.to_string())?;
    mac.exec(&node, &env).map_err(|e| e.to_string())?;
    let milli: u64 = node.bounds().cost.to_string().parse().unwrap();
    let (program, witness) = node.to_vec_with_witness();
    let budget = 4 * stack_bytes(&[&witness, &program, &[0; 32], &cbb]) + 50;
    Ok(Spent { program, witness, cost: milli.div_ceil(1000), budget })
}

/// The fills: an order's and a round order's in part and in whole, a pool's
/// from each side.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Order { partial: bool },
    Sell,
    Buy,
    Round { partial: bool, flip: bool },
}

const KINDS: [Kind; 8] = [
    Kind::Order { partial: true },
    Kind::Order { partial: false },
    Kind::Sell,
    Kind::Buy,
    Kind::Round { partial: true, flip: false },
    Kind::Round { partial: true, flip: true },
    Kind::Round { partial: false, flip: false },
    Kind::Round { partial: false, flip: true },
];

impl Kind {
    fn template(self) -> &'static Template {
        match self {
            Kind::Order { .. } => order(),
            Kind::Sell | Kind::Buy => pool(),
            Kind::Round { .. } => round(),
        }
    }
    fn is_pool(self) -> bool {
        matches!(self, Kind::Sell | Kind::Buy)
    }
    /// Whether output 4k+2 is the covenant's.
    fn has_rest(self) -> bool {
        !matches!(self, Kind::Order { partial: false } | Kind::Round { partial: false, .. })
    }
    fn name(self, fee: bool) -> String {
        let s = match self {
            Kind::Order { partial } => if partial { "fill" } else { "fill_whole" }.to_string(),
            Kind::Sell => "sell".into(),
            Kind::Buy => "buy".into(),
            Kind::Round { partial, flip } => format!(
                "{}{}", if partial { "fill" } else { "fill_whole" }, if flip { "_flip" } else { "" }),
        };
        if fee { s } else { s + "_no_fee" }
    }
}

/// A fill of one covenant at input `k`, at `num / den` of the payment asset
/// for `amount` of the asset that leaves the covenant.
#[derive(Clone)]
struct Fill {
    kind: Kind,
    terms: Terms,
    tx: Transaction,
    utxos: Vec<TxOut>,
    k: u32,
    price: (u64, u64),
    /// What the fill pays in, and what it takes.
    pays: Vec<u8>,
    takes: Vec<u8>,
}

const HELD: u64 = 1 << 40;

fn priced(kind: Kind, mut terms: Terms, (num, den): (u64, u64)) -> Terms {
    match kind {
        Kind::Order { .. } => { terms.set_num("RATE_NUM", num); terms.set_num("RATE_DEN", den); }
        Kind::Sell => { terms.set_num("ASK_NUM", num); terms.set_num("ASK_DEN", den); }
        Kind::Buy => { terms.set_num("BID_DEN", num); terms.set_num("BID_NUM", den); }
        Kind::Round { .. } => { terms.set_num("LIMIT_NUM", num); terms.set_num("LIMIT_DEN", den); }
    }
    terms
}

impl Fill {
    fn new(kind: Kind, k: u32, amount: u64, price: (u64, u64)) -> Fill {
        let terms = priced(kind, kind.template().base(), price);
        let gross = required(amount, price.0, price.1).unwrap();
        Fill::build(kind, terms, k, amount, price, split(gross).maker, split(gross).fee)
    }

    /// The fill with any credit and fee; a fee of zero makes no fee output.
    fn build(kind: Kind, terms: Terms, k: u32, amount: u64, price: (u64, u64), credit: u64, fee: u64) -> Fill {
        let (spk, _) = kind.template().derive(&terms);
        let other = h("someone else's asset");
        let (pays, takes) = match kind {
            Kind::Order { .. } | Kind::Round { .. } => (terms.get("ASSET_B"), terms.get("ASSET_A")),
            Kind::Sell => (terms.get("QUOTE"), terms.get("BASE")),
            Kind::Buy => (terms.get("BASE"), terms.get("QUOTE")),
        };
        let held = if kind.has_rest() { amount.checked_add(HELD).unwrap_or(u64::MAX) } else { amount };
        let (mut inputs, mut utxos, mut outputs) = (vec![], vec![], vec![]);
        for i in 0..k {
            inputs.push(input(i, Sequence::MAX));
            utxos.push(out(&other, 4_000, &TAKER));
            outputs.extend((0..4).map(|_| out(&other, 1_000, &TAKER)));
        }
        inputs.push(input(k, Sequence::MAX));
        outputs.push(out(&takes, amount, &TAKER));
        if kind.is_pool() {
            // A payment near 2^64 needs a pool that holds little of its asset.
            let had = 1_000.min(u64::MAX - credit);
            let (paid, sold) = (out(&pays, had, &spk), out(&takes, held, &spk));
            utxos.extend(if kind == Kind::Sell { [sold, paid] } else { [paid, sold] });
            inputs.push(input(k + 1, Sequence::MAX));
            outputs.push(out(&pays, had + credit, &spk));
        } else {
            utxos.push(out(&takes, held, &spk));
            outputs.push(out(&pays, credit, &maker_spk()));
        }
        outputs.push(if kind.has_rest() { out(&takes, held - amount, &spk) } else { out(&other, 1, &TAKER) });
        outputs.push(if fee > 0 { out(&pays, fee, &drip_spk()) } else { out(&other, 1, &TAKER) });
        inputs.push(input(k + 2, Sequence::MAX));
        utxos.push(out(&pays, 1, &TAKER));
        outputs.push(out(&other, 5, &[]));
        if let Kind::Round { flip, .. } = kind {
            outputs.push(out(&other, 0, &published(&takes, &pays, flip, price)));
        }
        let tx = Transaction { version: 2, lock_time: LockTime::ZERO, input: inputs, output: outputs };
        Fill { kind, terms, tx, utxos, k, price, pays, takes }
    }

    fn path(&self, fee: bool) -> String {
        path(self.kind, fee, self.price)
    }

    fn run(&self, fee: bool) -> Result<Spent, String> {
        run(self.kind.template(), &self.terms, &self.tx, &self.utxos, self.k, &self.path(fee), None)
    }

    fn accepted(&self, fee: bool, what: &str) -> Spent {
        self.run(fee).unwrap_or_else(|e| panic!("{:?} k={}: {what}: refused: {e}", self.kind, self.k))
    }

    /// No PATH a fill has takes it, whichever way FEE is said.
    fn refused(&self, what: &str) {
        for fee in [true, false] {
            assert!(self.run(fee).is_err(), "{:?} k={}: {what}: taken with FEE {fee}", self.kind, self.k);
        }
    }

    fn with(&self, change: impl FnOnce(&mut Fill)) -> Fill {
        let mut f = self.clone();
        change(&mut f);
        f
    }

    fn at(&mut self, slot: usize) -> &mut TxOut {
        &mut self.tx.output[4 * self.k as usize + slot]
    }
}

fn published(takes: &[u8], pays: &[u8], flip: bool, (num, den): (u64, u64)) -> Vec<u8> {
    let (a, b) = (takes.try_into().unwrap(), pays.try_into().unwrap());
    if flip { clearing_script(b, a, den, num) } else { clearing_script(a, b, num, den) }
}

fn path(kind: Kind, fee: bool, (num, den): (u64, u64)) -> String {
    match kind {
        Kind::Order { partial } => format!("Left(({partial}, {fee}))"),
        Kind::Sell => format!("Left((true, {fee}))"),
        Kind::Buy => format!("Left((false, {fee}))"),
        Kind::Round { partial, flip } => {
            let (n, d) = if flip { (den, num) } else { (num, den) };
            format!("Left(({partial}, ({fee}, ({flip}, ({n}, {d})))))")
        }
    }
}

fn plus(o: &mut TxOut, by: i64) {
    let v = o.value.explicit().unwrap();
    o.value = Amount::Explicit(v.checked_add_signed(by).unwrap());
}

/// The paths that owe no fee: (name, template, terms, tx, coins, input, PATH).
type Bare = (&'static str, &'static Template, Terms, Transaction, Vec<TxOut>, u32, &'static str);

/// Each refund and withdrawal, taking the whole coin and paying nothing.
fn bare_spends() -> Vec<Bare> {
    let mut v: Vec<Bare> = vec![];
    let tx = |lock: u32, output: Vec<TxOut>, n: u32| Transaction {
        version: 2,
        lock_time: LockTime::from_consensus(lock),
        input: (0..n).map(|i| input(i, Sequence::ENABLE_LOCKTIME_NO_RBF)).collect(),
        output,
    };
    for t in [order(), round()] {
        for (name, expiry) in [("refund_height", 1_200u32), ("refund_time", 1_800_000_000)] {
            let mut terms = t.base();
            terms.set("EXPIRY", &expiry.to_be_bytes());
            let (spk, _) = t.derive(&terms);
            let a = terms.get("ASSET_A");
            v.push((name, t, terms, tx(expiry, vec![out(&a, HELD, &TAKER)], 1), vec![out(&a, HELD, &spk)], 0, "Right(())"));
        }
    }
    let terms = pool().base();
    let (spk, _) = pool().derive(&terms);
    let (b, q) = (terms.get("BASE"), terms.get("QUOTE"));
    let coins = vec![out(&b, HELD, &spk), out(&q, HELD, &spk)];
    let away = tx(0, vec![out(&b, HELD, &TAKER), out(&q, HELD, &TAKER)], 2);
    for k in [0, 1] {
        v.push(("withdraw", pool(), terms.clone(), away.clone(), coins.clone(), k, "Right(Right(()))"));
    }
    v
}

// ------------------------------------------------------------ the fee ------

/// A split one atom away from the right one, whose credit differs by `dm` and
/// whose right fee is `fee`. It is refused, but for one that keeps the right
/// credit where no fee is due: output 4k+3 is then not the covenant's, and an
/// atom the taker gives the stakers there is the taker's own affair. It is
/// still no fee: with FEE true it is refused.
fn neighbour(f: &Fill, dm: i64, fee: u64, what: &str) {
    if fee == 0 && dm == 0 {
        f.accepted(false, what);
        assert!(f.run(true).is_err(), "{:?}: {what}: taken as a fee", f.kind);
    } else {
        f.refused(what);
    }
}

/// `check` for each kind of fill, at once.
fn each_kind(check: impl Fn(Kind) + Sync) {
    std::thread::scope(|scope| {
        for kind in KINDS {
            let check = &check;
            scope.spawn(move || check(kind));
        }
    });
}

#[test]
fn custom_rates_and_destination_on_every_fill() {
    let destination = unhex(&fee_drip::derive_output_for(720).unwrap().script_pubkey);
    let hash = sha256::Hash::hash(&destination).to_byte_array();
    each_kind(|kind| {
        let mut terms = priced(kind, kind.template().base(), (1, 1));
        terms.set("FEE_SCRIPT", &hash);
        for bps in [0, 3, 8, 9999] {
            terms.set_num("FEE_BPS", bps);
            for gross in [3333, 3334, 19_999, u64::MAX - 1] {
                let split = staker_fee::split_at(gross, bps).unwrap();
                assert_eq!(split.fee as u128, gross as u128 * bps as u128 / 10_000);
                let make = |fee| {
                    Fill::build(kind, terms.clone(), 0, gross, (1, 1), gross - fee, fee).with(|f| {
                        if fee > 0 {
                            f.at(3).script_pubkey = Script::from(destination.clone());
                        }
                    })
                };
                let f = make(split.fee);
                f.accepted(split.has_fee(), "custom fee");
                if gross == 3333 && bps == 0 {
                    // With a zero fee the destination goes unread at the output,
                    // but the witness still has to match both committed terms.
                    let mut wrong_rate = terms.clone();
                    wrong_rate.set_num("FEE_BPS", 1);
                    let mut wrong_script = terms.clone();
                    wrong_script.set("FEE_SCRIPT", &fee_drip::script_pubkey_hash());
                    for wrong in [wrong_rate, wrong_script] {
                        assert!(run_with_terms(
                            kind.template(),
                            (&terms, &wrong),
                            &f.tx,
                            &f.utxos,
                            0,
                            &f.path(false),
                            None
                        )
                        .is_err());
                    }
                }
                if gross == 19_999 {
                    make(split.fee + 1).refused("fee one atom high");
                    if split.has_fee() {
                        make(split.fee - 1).refused("fee one atom low");
                        f.with(|f| f.at(3).script_pubkey = fee_drip::script_pubkey())
                            .refused("default destination");
                    }
                }
            }
        }
        for bps in [10_000, u64::MAX] {
            assert!(staker_fee::split_at(1, bps).is_err());
            terms.set_num("FEE_BPS", bps);
            Fill::build(kind, terms.clone(), 0, 10_000, (1, 1), 10_000, 0).refused("invalid rate");
        }
    });
}

#[test]
fn each_gross_has_one_split_and_every_neighbour_is_refused() {
    each_kind(|kind| {
        // 1 to 1, so that the gross is the amount: no fee, the last gross with
        // none, the first with one atom, and the steps either side of two.
        for gross in [1u64, 1_000, 1_999, 2_000, 2_001, 3_999, 4_000, 10_000_000] {
            let (maker, fee) = (gross - gross * 5 / 10_000, gross * 5 / 10_000);
            assert_eq!(fee == 0, gross < 2_000);
            let f = Fill::new(kind, 0, gross, (1, 1));
            assert_eq!((split(gross).maker, split(gross).fee), (maker, fee));
            f.accepted(fee > 0, &format!("a gross of {gross}"));
            assert!(f.run(fee == 0).is_err(), "{kind:?}: gross {gross} taken with FEE misstated");
            for (dm, df) in [(-1i64, 0i64), (1, 0), (0, -1), (0, 1), (-1, 1), (1, -1), (-1, -1), (1, 1)] {
                let (Some(m), Some(x)) = (maker.checked_add_signed(dm), fee.checked_add_signed(df)) else { continue };
                neighbour(&Fill::build(kind, f.terms.clone(), 0, gross, (1, 1), m, x), dm, fee,
                    &format!("gross {gross}: a credit of {m} and a fee of {x}"));
            }
            if fee > 0 {
                Fill::build(kind, f.terms.clone(), 0, gross, (1, 1), gross, 0)
                    .refused(&format!("gross {gross}: all of it to the maker and no fee"));
                Fill::build(kind, f.terms.clone(), 0, gross, (1, 1), maker, 0)
                    .refused(&format!("gross {gross}: the fee kept by the taker"));
            }
        }
    });
}

#[test]
fn a_zero_atom_fee_output_is_never_asked_for_and_never_counts() {
    for kind in KINDS {
        let f = Fill::new(kind, 0, 1_999, (1, 1));
        // Nothing reads output 4k+3 when no fee is due: a zero-atom output at
        // the fee covenant may sit there, and FEE stays false.
        let zero = f.with(|f| { let a = f.pays.clone(); *f.at(3) = out(&a, 0, &drip_spk()); });
        zero.accepted(false, "a zero-atom output where no fee is due");
        assert!(zero.run(true).is_err(), "{kind:?}: a zero-atom fee was taken as a fee");
        // Where one is due it does not stand in for it.
        Fill::new(kind, 0, 2_000, (1, 1)).with(|f| f.at(3).value = Amount::Explicit(0))
            .refused("a zero-atom fee where one atom is due");
        // An order's or a pool's outputs may end at the last one it reads.
        if !matches!(kind, Kind::Round { .. }) {
            let used = if kind.has_rest() { 3 } else { 2 };
            f.with(|f| f.tx.output.truncate(used)).accepted(false, "no output 4k+3 at all");
            Fill::new(kind, 0, 2_000, (1, 1)).with(|f| f.tx.output.truncate(used)).refused("a due fee with no output 4k+3");
        }
    }
}

#[test]
fn the_fee_output_is_pinned_in_every_field() {
    let other = h("someone else's asset");
    for kind in KINDS {
        for k in [0u32, 2] {
            let f = Fill::new(kind, k, 10_000_001, (3, 2));
            f.accepted(true, "the control");
            let takes = f.takes.clone();
            let set_asset = |f: &mut Fill, slot, a: &[u8]| f.at(slot).asset = Asset::Explicit(AssetId::from_slice(a).unwrap());
            f.with(|f| set_asset(f, 3, &other)).refused("the fee in a third asset");
            f.with(|f| set_asset(f, 3, &takes)).refused("the fee in the asset the fill takes");
            for (spk, what) in [
                (maker_spk(), "the maker's script"),
                (TAKER.to_vec(), "the taker's script"),
                (vec![], "an empty script, a fee output of the chain"),
                (f.utxos[k as usize].script_pubkey.to_bytes(), "the covenant's own script"),
                ([&[0x51, 0x20], &h("another program")[..]].concat(), "another program"),
                (drip_spk()[..33].to_vec(), "the fee script cut short"),
            ] {
                f.with(|f| f.at(3).script_pubkey = Script::from(spk)).refused(&format!("the fee paid to {what}"));
            }
            let nonce = Nonce::from_commitment(&[&[2], &xonly(&key("a blinding key"))[..]].concat()).unwrap();
            for slot in [1usize, 3] {
                f.with(|f| f.at(slot).nonce = nonce).refused(&format!("a nonce on output 4k+{slot}"));
                let blind = Amount::from_commitment(&[&[8], &xonly(&key("a commitment"))[..]].concat()).unwrap();
                f.with(|f| f.at(slot).value = blind).refused(&format!("a confidential amount at output 4k+{slot}"));
            }
            f.with(|f| set_asset(f, 1, &other)).refused("the credit in another asset");
            f.with(|f| f.at(1).script_pubkey = Script::from(TAKER.to_vec())).refused("the credit to the taker");
            f.with(|f| f.at(1).script_pubkey = Script::from(drip_spk())).refused("the credit to the fee covenant");
            // Right amounts in the wrong slots.
            f.with(|f| f.tx.output.swap(4 * f.k as usize + 1, 4 * f.k as usize + 3)).refused("the credit and the fee swapped");
            f.with(|f| f.tx.output.swap(4 * f.k as usize, 4 * f.k as usize + 3)).refused("the fee at output 4k");
            f.with(|f| f.tx.output.swap(4 * f.k as usize, 4 * f.k as usize + 1)).refused("the credit at output 4k");
        }
    }
}

#[test]
fn output_4k_is_the_takers() {
    for kind in KINDS {
        let f = Fill::new(kind, 1, 10_000_001, (3, 2));
        let blind = Amount::from_commitment(&[&[8], &xonly(&key("a commitment"))[..]].concat()).unwrap();
        for change in [
            Box::new(|o: &mut TxOut| o.script_pubkey = Script::from(vec![0x6a])) as Box<dyn Fn(&mut TxOut)>,
            Box::new(|o| o.value = Amount::Explicit(0)),
            Box::new(move |o| o.value = blind),
            Box::new(|o| o.asset = Asset::Explicit(AssetId::from_slice(&h("anything")).unwrap())),
        ] {
            f.with(|f| change(f.at(0))).accepted(true, "output 4k changed");
        }
    }
}

// ---------------------------------------------------------- arithmetic -----

/// A price and amount within the 64-bit payment, from a seed.
fn drawn(seed: u64) -> Option<(u64, u64, u64)> {
    let word = |i: usize| u64::from_be_bytes(h(&format!("draw {seed}"))[8 * i..8 * i + 8].try_into().unwrap());
    let scale = |i: usize, s: u32| (word(i) >> (word(3) >> s & 63)).max(1);
    let (amount, num, den) = (scale(0, 0), scale(1, 6), scale(2, 12));
    let gross = required(amount, num, den).ok()?;
    (gross > 0).then_some((amount, num, den))
}

#[test]
fn drawn_prices_take_the_rounded_split_alone() {
    use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
    let (with_fee, without) = (AtomicU32::new(0), AtomicU32::new(0));
    each_kind(|kind| {
        let first = KINDS.iter().position(|k| *k == kind).unwrap() as u64;
        // Twelve draws to a kind, no two kinds sharing one.
        let draws = (first..).step_by(KINDS.len()).filter_map(|seed| Some((seed, drawn(seed)?)));
        for (seed, (amount, num, den)) in draws.filter(|(_, d)| d.0 < u64::MAX - 1).take(12) {
            let f = Fill::new(kind, (seed % 3) as u32, amount, (num, den));
            let s = split(required(amount, num, den).unwrap());
            // ceil, by its definition.
            let (exact, paid) = (amount as u128 * num as u128, s.gross as u128 * den as u128);
            assert!(exact <= paid && paid - exact < den as u128);
            f.accepted(s.has_fee(), &format!("{amount} at {num}/{den}"));
            if s.has_fee() { &with_fee } else { &without }.fetch_add(1, Relaxed);
            for (dm, df) in [(-1i64, 0i64), (1, 0), (0, -1), (0, 1), (-1, 1), (1, -1)] {
                let (Some(m), Some(x)) = (s.maker.checked_add_signed(dm), s.fee.checked_add_signed(df)) else { continue };
                neighbour(&Fill::build(kind, f.terms.clone(), f.k, amount, (num, den), m, x), dm, s.fee,
                    &format!("{amount} at {num}/{den}: a credit of {m} and a fee of {x}"));
            }
        }
    });
    let (with_fee, without) = (with_fee.into_inner(), without.into_inner());
    assert_eq!(with_fee + without, 96);
    assert!(with_fee > 20 && without > 20, "{with_fee} with a fee, {without} without");
}

#[test]
fn amounts_and_prices_at_the_edge_of_64_bits() {
    const M: u64 = u64::MAX;
    for kind in KINDS {
        // (amount, num, den): a gross of 2^64 - 1; products near 2^128; a price
        // that rounds up from just over an integer; a gross of one atom from a
        // product far below its denominator.
        for (amount, num, den) in [
            (M - 1, 1, 1),
            (1, M, 1),
            (M - 1, M, M),
            (M - 1, M - 1, M),
            (M - 1, 1, M),
            (1, 1, M),
            (2, M, M - 1),
            (1_999, M, M - 1),
            (1_999, M - 1, M),
        ] {
            let gross = required(amount, num, den).unwrap();
            let f = Fill::new(kind, 0, amount, (num, den));
            f.accepted(split(gross).has_fee(), &format!("{amount} at {num}/{den}"));
            f.with(|f| plus(f.at(1), -1)).refused(&format!("{amount} at {num}/{den}, a credit one atom short"));
        }
        // 1,999 at just over one is a gross of 2,000, and owes an atom.
        assert_eq!(required(1_999, M, M - 1).unwrap(), 2_000);
        // A gross past 64 bits: neither its low 64 bits nor the most a coin
        // holds pays for it.
        for (amount, num, den) in [(1u64 << 63, 2, 1), ((1 << 63) + 1_000, 2, 1), (M - 1, M, 1)] {
            assert!(required(amount, num, den).is_err());
            let terms = priced(kind, kind.template().base(), (num, den));
            for gross in [(amount as u128 * num as u128) as u64, M, 1] {
                let s = split(gross);
                Fill::build(kind, terms.clone(), 0, amount, (num, den), s.maker, s.fee)
                    .refused(&format!("{amount} at {num}/{den} for {gross}"));
            }
        }
        // The credit and the fee must not wrap past 64 bits together.
        let terms = priced(kind, kind.template().base(), (1, 1));
        Fill::build(kind, terms, 0, 1_000, (1, 1), M - 999, 2_000 - 1).refused("a credit and a fee that wrap to the gross");
        // A price with no denominator sells nothing.
        let terms = priced(kind, kind.template().base(), (1, 0));
        for gross in [1_000u64, 10_000, M] {
            let s = split(gross);
            Fill::build(kind, terms.clone(), 0, 1_000, (1, 0), s.maker, s.fee).refused("a zero denominator");
        }
    }
}

// ------------------------------------------------ several covenants at once --

/// Two covenants' fills in one transaction: `a` at input 0 and `b` after it,
/// each with its own outputs. Orders alone.
fn beside(a: &Fill, b: &Fill) -> (Fill, Fill) {
    assert!(a.k == 0 && b.k == 1 && !a.kind.is_pool() && !b.kind.is_pool());
    let mut tx = a.tx.clone();
    tx.input = vec![a.tx.input[0].clone(), b.tx.input[1].clone()];
    tx.output = [&a.tx.output[..4], &b.tx.output[4..]].concat();
    let utxos = vec![a.utxos[0].clone(), b.utxos[1].clone()];
    (Fill { tx: tx.clone(), utxos: utxos.clone(), ..a.clone() }, Fill { tx, utxos, ..b.clone() })
}

/// Both inputs must run for the transaction to stand.
fn both(a: &Fill, b: &Fill) -> bool {
    [true, false].iter().any(|&f| a.run(f).is_ok()) && [true, false].iter().any(|&f| b.run(f).is_ok())
}

#[test]
fn two_fills_never_share_an_output() {
    for (x, y) in [(KINDS[0], KINDS[0]), (KINDS[1], KINDS[1]), (KINDS[0], KINDS[1]), (KINDS[4], KINDS[4]), (KINDS[6], KINDS[6]), (KINDS[6], KINDS[7])] {
        // The same amounts and the same terms: the case in which one output
        // could pass for two. The last pair is a round's two sides, a bid
        // selling what the ask buys, which read one price.
        let gross = 10_000_000;
        let mut terms = priced(y, y.template().base(), (1, 1));
        if matches!(y, Kind::Round { flip: true, .. }) {
            let (a, b) = (terms.get("ASSET_A"), terms.get("ASSET_B"));
            terms.set("ASSET_A", &b);
            terms.set("ASSET_B", &a);
        }
        let s = split(gross);
        let (a, b) = beside(&Fill::new(x, 0, gross, (1, 1)), &Fill::build(y, terms, 1, gross, (1, 1), s.maker, s.fee));
        assert!(both(&a, &b), "{x:?} beside {y:?}");
        let change = |f: &dyn Fn(&mut Vec<TxOut>)| {
            let (mut a, mut b) = (a.clone(), b.clone());
            f(&mut a.tx.output);
            f(&mut b.tx.output);
            (a, b)
        };
        let junk = out(&h("someone else's asset"), 1, &TAKER);
        for slot in [1usize, 3] {
            // One output for both, at either input's slot, for one fill's amount
            // and for the two together.
            for (keep, drop) in [(slot, 4 + slot), (4 + slot, slot)] {
                for doubled in [false, true] {
                    let (a, b) = change(&|o| {
                        o[drop] = junk.clone();
                        if doubled {
                            let v = o[keep].value.explicit().unwrap();
                            o[keep].value = Amount::Explicit(2 * v);
                        }
                    });
                    assert!(!both(&a, &b), "{x:?} beside {y:?}: one output {keep} for two, doubled: {doubled}");
                }
            }
        }
        // The layout of two outputs to an input: the second covenant's outputs
        // straight after the first's credit.
        let (a2, b2) = change(&|o| { let moved = o[5].clone(); o[2] = moved; o[5] = junk.clone(); });
        assert!(!both(&a2, &b2), "{x:?} beside {y:?}: a credit at output 2k");
    }
    // The remainder of one order does not stand for the other's.
    let k = Kind::Order { partial: true };
    let (a, b) = beside(&Fill::new(k, 0, 10_000_000, (1, 1)), &Fill::new(k, 1, 10_000_000, (1, 1)));
    let steal = |f: &Fill| f.with(|f| f.tx.output[6] = out(&h("someone else's asset"), 1, &TAKER));
    assert!(!both(&steal(&a), &steal(&b)), "one remainder for two orders");
}

#[test]
fn a_maker_paid_at_the_fee_covenant_or_at_the_order_itself_shares_nothing() {
    // A maker whose own payout is the fee covenant's script: the credit still
    // does not count as the fee, nor the fee as the credit.
    for kind in [KINDS[0], KINDS[1], KINDS[4], KINDS[7]] {
        let mut terms = priced(kind, kind.template().base(), (1, 1));
        terms.set("MAKER", &fee_drip::script_pubkey_hash());
        let make = |credit, fee| Fill::build(kind, terms.clone(), 0, 10_000_000, (1, 1), credit, fee)
            .with(|f| f.at(1).script_pubkey = Script::from(drip_spk()));
        make(9_995_000, 5_000).accepted(true, "a maker paid at the fee covenant");
        make(10_000_000, 0).refused("the gross in one output at the fee covenant");
        make(9_995_000, 0).refused("the credit standing for the fee");
        make(5_000, 5_000).refused("the fee standing for the credit");
    }
}

#[test]
fn a_fill_beside_version_3_never_shares_a_wallet_credit() {
    // When both orders pay a plain key/wallet MAKER (distinct from any
    // 2-output covenant script), version 4's odd credit 4j+1 never meets
    // version 3's even credit 2m, nor can output 4k+1 = 2(2k)+1 satisfy both
    // version 4's wallet credit and version 3's covenant remainder.
    let old = Template::load("seqdex_order_3");
    let mut terms = old.own(Terms(read("seqdex_order_3", "vectors.json")["addresses"][0]["params"].as_object().unwrap().clone()));
    terms.set_num("RATE_NUM", 1);
    terms.set_num("RATE_DEN", 1);
    let (spk, _) = old.derive(&terms);
    assert_ne!(maker_spk(), spk, "wallet MAKER must never be a 2-output covenant script");
    for (partial, stands) in [(false, true), (true, false)] {
        let mut f = Fill::new(Kind::Order { partial }, 0, 10_000_000, (1, 1));
        f.tx.input.truncate(2);
        f.utxos = vec![f.utxos[0].clone(), out(&terms.get("ASSET_A"), 10_000_000, &spk)];
        // As built, version 3's coin has no credit.
        assert!(run(&old, &terms, &f.tx, &f.utxos, 1, "Left(false)", None).is_err());
        f.accepted(true, "version 4 as built");
        *f.at(2) = out(&terms.get("ASSET_B"), 10_000_000, &maker_spk());
        assert!(run(&old, &terms, &f.tx, &f.utxos, 1, "Left(false)", None).is_ok());
        assert_eq!(f.run(true).is_ok(), stands, "partial: {partial}");
    }
    // Even at k = 1 and m = 2, where 4k+1 == 2m+1 == 5, a wallet MAKER keeps
    // version 4's credit and version 3's partial-fill remainder mutually exclusive.
    let mut f = Fill::new(Kind::Order { partial: false }, 1, 10_000_000, (1, 1));
    let mut v3_sell_b = terms.clone();
    v3_sell_b.set("ASSET_A", &f.pays);
    v3_sell_b.set("ASSET_B", &f.takes);
    let (v3_b_spk, _) = old.derive(&v3_sell_b);
    f.tx.input.truncate(3);
    f.utxos = vec![f.utxos[0].clone(), f.utxos[1].clone(), out(&f.pays, 10_000_000, &v3_b_spk)];
    f.tx.output[4] = out(&f.takes, 5_000, &maker_spk());
    // With output 5 paying wallet MAKER, version 4 runs and version 3's partial fill fails.
    f.accepted(true, "version 4 credit at wallet MAKER");
    assert!(run(&old, &v3_sell_b, &f.tx, &f.utxos, 2, "Left(true)", None).is_err());
    // With output 5 holding version 3's remainder, version 3 runs and version 4 fails.
    f.tx.output[5] = out(&f.pays, 9_995_000, &v3_b_spk);
    assert!(run(&old, &v3_sell_b, &f.tx, &f.utxos, 2, "Left(true)", None).is_ok());
    f.refused("output 5 at version 3's covenant script instead of wallet MAKER");

    for k in 0..8u32 {
        assert!((0..8u32).all(|j| slots(j).unwrap().credit != 2 * k));
    }
}

#[test]
fn a_legacy_two_output_covenant_as_maker_aliases_its_remainder_and_the_sdk_refuses_it() {
    // Cross-layout aliasing PoC (stride-4 vs legacy stride-2): if a stride-4
    // order (seqdex/order v4 or seqdex/round-order v2) at input k = 1 were
    // misconfigured with MAKER = SHA256(legacy_v3_spk), a resting coin at that
    // legacy 2-output covenant spent at input m = 2k = 2 places its remainder
    // at output 2m+1 = 5 = 4k+1, simultaneously satisfying the stride-4 credit
    // out of the maker's own legacy coin while the taker pays only for the
    // tiny partial fill (5,000 atoms) at output 2m = 4 = 4k.
    let old = Template::load("seqdex_order_3");
    assert!(is_legacy_two_output_seqdex(
        old.descriptor["template"]["name"].as_str().unwrap(),
        old.descriptor["template"]["version"].as_u64().unwrap(),
    ));
    let mut v3_terms = old.own(Terms(read("seqdex_order_3", "vectors.json")["addresses"][0]["params"].as_object().unwrap().clone()));
    let base_v4 = order().base();
    let (asset_a, asset_b) = (base_v4.get("ASSET_A"), base_v4.get("ASSET_B"));
    // Legacy v3 order holds 10,000,000 ASSET_B, selling ASSET_B for ASSET_A at 1:1.
    v3_terms.set("ASSET_A", &asset_b);
    v3_terms.set("ASSET_B", &asset_a);
    v3_terms.set_num("RATE_NUM", 1);
    v3_terms.set_num("RATE_DEN", 1);
    let (v3_spk, _) = old.derive(&v3_terms);
    let v3_spk_hash = sha256::Hash::hash(&v3_spk).to_byte_array();

    // The SDK validators and builders refuse the legacy covenant script as MAKER.
    assert!(validate_maker_script(&v3_spk, &[v3_spk.as_slice()]).is_err());
    let pk = xonly(&key("the maker"));
    let (aa, ab): ([u8; 32], [u8; 32]) = (asset_a.clone().try_into().unwrap(), asset_b.clone().try_into().unwrap());
    assert!(OrderParams::with_maker_script(aa, ab, 1, 1, 1, &v3_spk, &[v3_spk.as_slice()], 400, pk).is_err());
    assert!(RoundOrderParams::with_maker_script(aa, ab, 1, 1, 1, &v3_spk, &[v3_spk.as_slice()], 400, pk, pk).is_err());

    for kind in [Kind::Order { partial: false }, Kind::Round { partial: false, flip: false }] {
        let mut bad_terms = priced(kind, kind.template().base(), (1, 1));
        bad_terms.set("ASSET_A", &asset_a);
        bad_terms.set("ASSET_B", &asset_b);
        bad_terms.set("MAKER", &v3_spk_hash);
        let raw_map: BTreeMap<String, String> = bad_terms.0.iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string())).collect();
        let sdk_t = if matches!(kind, Kind::Order { .. }) { staker_fee::Template::Order } else { staker_fee::Template::RoundOrder };
        assert!(sdk_t.derive(&raw_map, &[v3_spk.as_slice()]).is_err());

        // Bypassing the SDK guard reproduces the exact 4k+1 == 2(2k)+1 collision:
        // taker brings 0 ASSET_B and 0 ASSET_A (only a dummy third-asset coin at
        // input 0), drains 9,995,000 ASSET_A from input 1 to output 0, pays 5,000
        // ASSET_A to v3's maker at output 4, recycles 9,995,000 ASSET_B back into
        // v3_spk at output 5 (satisfying both inputs), and pays 5,000 ASSET_B fee
        // at output 7 from the 5,000 ASSET_B taken out of input 2.
        let (bad_spk, _) = kind.template().derive(&bad_terms);
        let dummy = h("someone else's asset");
        let mut outputs = vec![
            out(&asset_a, 9_995_000, &TAKER),
            out(&dummy, 250, &TAKER),
            out(&dummy, 250, &TAKER),
            out(&dummy, 250, &TAKER),
            out(&asset_a, 5_000, &maker_spk()),
            out(&asset_b, 9_995_000, &v3_spk),
            out(&dummy, 250, &TAKER),
            out(&asset_b, 5_000, &drip_spk()),
        ];
        if matches!(kind, Kind::Round { .. }) {
            outputs.push(out(&dummy, 0, &published(&asset_a, &asset_b, false, (1, 1))));
        }
        let tx = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: (0..3).map(|i| input(i, Sequence::MAX)).collect(),
            output: outputs,
        };
        let utxos = vec![
            out(&dummy, 1_000, &TAKER),
            out(&asset_a, 10_000_000, &bad_spk),
            out(&asset_b, 10_000_000, &v3_spk),
        ];
        assert!(run(kind.template(), &bad_terms, &tx, &utxos, 1, &path(kind, true, (1, 1)), None).is_ok());
        assert!(run(&old, &v3_terms, &tx, &utxos, 2, "Left(true)", None).is_ok());
    }
}

#[test]
fn a_pool_refuses_equal_base_and_quote_in_the_program_and_in_the_sdk() {
    let mut terms = pool().base();
    let same = terms.get("BASE");
    terms.set("QUOTE", &same);

    // The Rust SDK builders refuse BASE == QUOTE before deriving an address.
    let raw_map: BTreeMap<String, String> = terms.0.iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string())).collect();
    let empty: [&[u8]; 0] = [];
    assert!(staker_fee::Template::Pool.derive(&raw_map, &empty).is_err());
    let asset_arr: [u8; 32] = same.clone().try_into().unwrap();
    let bad_pool = PoolParams {
        base: asset_arr,
        quote: asset_arr,
        bid_num: 1,
        bid_den: 2_000,
        ask_num: 1,
        ask_den: 1_000,
        min_lot: 1,
        reserve_base: 1,
        reserve_quote: 1,
        maker_key: xonly(&key("the maker")),
    };
    assert!(bad_pool.validate().is_err());
    assert!(bad_pool.derive().is_err());

    // Even if a caller derives the NUMS tree manually without the SDK (including
    // an ASK < 1 quote that would otherwise let a taker swap 1,000 atoms out of
    // coin 0 for 1 atom into coin 1), every fill and pair path refuses it.
    for (kind, price, amount) in [
        (Kind::Sell, (1u64, 1_000u64), 1_000_000u64),
        (Kind::Sell, (1, 1), 10_000_000),
        (Kind::Buy, (1, 1_000), 1_000_000),
        (Kind::Buy, (1, 1), 10_000_000),
    ] {
        let t = priced(kind, terms.clone(), price);
        let s = split(required(amount, price.0, price.1).unwrap());
        let f = Fill::build(kind, t, 0, amount, price, s.maker, s.fee);
        f.refused("a pool fill with BASE == QUOTE");
        assert!(
            run(pool(), &f.terms, &f.tx, &f.utxos, 1, "Right(Left(()))", None).is_err(),
            "{kind:?}: pair accepted BASE == QUOTE"
        );
    }

    // MAKER_KEY can still withdraw coins accidentally sent to the misconfigured
    // NUMS address, so funds are never permanently burned.
    let (spk, _) = pool().derive(&terms);
    let coins = vec![out(&same, HELD, &spk), out(&same, HELD, &spk)];
    let rescue = Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: (0..2).map(|i| input(i, Sequence::ENABLE_LOCKTIME_NO_RBF)).collect(),
        output: vec![out(&same, HELD, &TAKER), out(&same, HELD, &TAKER)],
    };
    for k in [0u32, 1] {
        assert!(run(pool(), &terms, &rescue, &coins, k, "Right(Right(()))", None).is_ok());
    }
}

// ----------------------------------------------- the rules carried over ----

#[test]
fn the_remainder_and_the_lot_are_the_covenants() {
    for kind in KINDS.into_iter().filter(|k| k.has_rest()) {
        let f = Fill::new(kind, 1, 10_000_000, (1, 1));
        f.accepted(true, "the control");
        f.with(|f| plus(f.at(2), -1)).refused("a remainder one atom short, so that the fill is dearer");
        f.with(|f| f.at(2).script_pubkey = Script::from(TAKER.to_vec())).refused("the remainder to the taker");
        f.with(|f| f.at(2).script_pubkey = Script::from(drip_spk())).refused("the remainder to the fee covenant");
        f.with(|f| f.at(2).asset = Asset::Explicit(AssetId::from_slice(&h("x")).unwrap())).refused("the remainder in another asset");
        let nonce = Nonce::from_commitment(&[&[2], &xonly(&key("a blinding key"))[..]].concat()).unwrap();
        f.with(|f| f.at(2).nonce = nonce).refused("a nonce on the remainder");
    }
    // MIN_LOT is the fill's and the remainder's; a pool's is of BASE, gross.
    for kind in KINDS {
        for (lot, taken) in [(5_000u64, true), (5_001, false)] {
            let mut terms = priced(kind, kind.template().base(), (1, 1));
            terms.set_num("MIN_LOT", lot);
            let s = split(5_000);
            let f = Fill::build(kind, terms, 0, 5_000, (1, 1), s.maker, s.fee);
            if taken { f.accepted(true, "a fill of the minimum lot"); } else { f.refused("a fill under the minimum lot"); }
        }
    }
    for kind in [KINDS[0], KINDS[4], Kind::Sell, Kind::Buy] {
        let floor = match kind { Kind::Sell => "RESERVE_BASE", Kind::Buy => "RESERVE_QUOTE", _ => "MIN_LOT" };
        for (least, taken) in [(HELD, true), (HELD + 1, false)] {
            let amount = 2 * HELD;
            let mut terms = priced(kind, kind.template().base(), (1, 1));
            terms.set_num(floor, least);
            let s = split(amount);
            let f = Fill::build(kind, terms, 0, amount, (1, 1), s.maker, s.fee);
            if taken { f.accepted(true, "what stays at its floor"); } else { f.refused("what stays under its floor"); }
        }
    }
}

#[test]
fn a_pool_fill_needs_the_pools_own_pair() {
    for kind in [Kind::Sell, Kind::Buy] {
        for k in [0u32, 2] {
            let f = Fill::new(kind, k, 10_000_000, (1, 1));
            let pair = |f: &Fill| run(pool(), &f.terms, &f.tx, &f.utxos, f.k + 1, "Right(Left(()))", None);
            f.accepted(true, "the control");
            assert!(pair(&f).is_ok());
            f.with(|f| f.utxos[f.k as usize + 1].script_pubkey = Script::from(TAKER.to_vec())).refused("a partner at another script");
            f.with(|f| f.utxos[f.k as usize + 1].asset = f.utxos[f.k as usize].asset).refused("a partner of BASE");
            for bad in [
                f.with(|f| f.utxos[f.k as usize].script_pubkey = Script::from(TAKER.to_vec())),
                f.with(|f| f.utxos[f.k as usize].asset = f.utxos[f.k as usize + 1].asset),
            ] {
                assert!(pair(&bad).is_err(), "the QUOTE coin moved beside a coin that is not the pool's");
            }
            // Neither coin may be drained through the credit.
            f.with(|f| f.at(1).value = Amount::Explicit(999)).refused("a payment coin smaller than it was");
        }
    }
    // The QUOTE coin takes no fill of its own.
    let f = Fill::new(Kind::Sell, 0, 10_000_000, (1, 1));
    for p in ["Left((true, true))", "Left((true, false))", "Left((false, true))", "Left((false, false))"] {
        assert!(run(pool(), &f.terms, &f.tx, &f.utxos, 1, p, None).is_err());
    }
}

#[test]
fn a_round_order_keeps_its_limit_its_price_and_its_clearer() {
    for kind in KINDS.into_iter().filter(|k| matches!(k, Kind::Round { .. })) {
        let Kind::Round { flip, .. } = kind else { unreachable!() };
        // The limit is on the published price, before the fee.
        for (limit, taken) in [((3u64, 2u64), true), ((3_001, 2_000), false)] {
            let terms = priced(kind, round().base(), limit);
            let s = split(required(10_000_001, 3, 2).unwrap());
            let f = Fill::build(kind, terms, 0, 10_000_001, (3, 2), s.maker, s.fee);
            if taken { f.accepted(true, "a round at the limit"); } else { f.refused("a round one step under the limit"); }
        }
        let f = Fill::new(kind, 0, 10_000_001, (3, 2));
        let (a, b) = (f.takes.clone(), f.pays.clone());
        let last = f.tx.output.len() - 1;
        let with_last = |s: Vec<u8>| f.with(|f| f.tx.output[last].script_pubkey = Script::from(s));
        with_last(published(&a, &b, !flip, (3, 2))).refused("the price published the other way round");
        with_last(published(&a, &b, flip, (4, 2))).refused("another price published");
        f.with(|f| f.tx.output.push(out(&a, 1, &TAKER))).refused("a clearing output that is not the last");
        let mut terms = f.terms.clone();
        terms.set("CLEARER", &xonly(&key("another clearer")));
        let s = split(required(10_000_001, 3, 2).unwrap());
        Fill::build(kind, terms, 0, 10_000_001, (3, 2), s.maker, s.fee).refused("a round another key signed");
    }
}

#[test]
fn a_refund_and_a_withdrawal_take_everything_and_owe_nothing() {
    for (name, t, terms, tx, utxos, k, path) in bare_spends() {
        run(t, &terms, &tx, &utxos, k, path, None).unwrap_or_else(|e| panic!("{} {name}: {e}", t.dir));
        assert!(tx.output.iter().all(|o| o.script_pubkey != fee_drip::script_pubkey()), "{name} pays a fee");
        for (coin, o) in utxos.iter().zip(&tx.output) {
            assert_eq!((coin.asset, coin.value), (o.asset, o.value), "{name} takes less than the coin");
        }
        // A signature alone would suffice on these paths if the program
        // skipped the range check on the committed fee rate.
        for bps in [10_000, u64::MAX] {
            let mut invalid = terms.clone();
            invalid.set_num("FEE_BPS", bps);
            let (spk, _) = t.derive(&invalid);
            let moved: Vec<_> = utxos
                .iter()
                .map(|u| TxOut {
                    script_pubkey: Script::from(spk.clone()),
                    ..u.clone()
                })
                .collect();
            assert!(run(t, &invalid, &tx, &moved, k, path, None).is_err());
        }
        // Another key does not.
        let mut other = terms.clone();
        let field = if t.dir == "seqdex_pool_3" { "MAKER_KEY" } else { "REFUND_KEY" };
        other.set(field, &xonly(&key("another key")));
        let (spk, _) = t.derive(&other);
        let moved: Vec<TxOut> = utxos.iter().map(|u| TxOut { script_pubkey: Script::from(spk.clone()), ..u.clone() }).collect();
        assert!(run(t, &other, &tx, &moved, k, path, None).is_err(), "{} {name}: another key's signature", t.dir);
        // Nor does the refund key before the expiry.
        if name.starts_with("refund") {
            let mut early = tx.clone();
            early.lock_time = LockTime::from_consensus(tx.lock_time.to_consensus_u32() - 1);
            assert!(run(t, &terms, &early, &utxos, k, path, None).is_err(), "{} {name}: before the expiry", t.dir);
        }
    }
}

/// Every path of the three templates: (what, template, terms, tx, coins,
/// input, PATH).
fn every_path() -> Vec<(String, &'static Template, Terms, Transaction, Vec<TxOut>, u32, String)> {
    let mut v = vec![];
    for kind in KINDS {
        for (amount, fee) in [(10_000_000, true), (1_999, false)] {
            let f = Fill::new(kind, 0, amount, (1, 1));
            v.push((kind.name(fee), kind.template(), f.terms.clone(), f.tx.clone(), f.utxos.clone(), 0, f.path(fee)));
            if kind.is_pool() {
                v.push(("pair".into(), kind.template(), f.terms, f.tx, f.utxos, 1, "Right(Left(()))".into()));
            }
        }
    }
    v.extend(bare_spends().into_iter().map(|(n, t, a, b, c, k, p)| (n.to_string(), t, a, b, c, k, p.to_string())));
    v
}

#[test]
fn every_path_refuses_an_annex() {
    for (name, t, terms, tx, utxos, k, path) in every_path() {
        run(t, &terms, &tx, &utxos, k, &path, None).unwrap_or_else(|e| panic!("{} {name}: {e}", t.dir));
        for n in [0usize, 2, 999] {
            assert!(run(t, &terms, &tx, &utxos, k, &path, Some(&vec![0xab; n])).is_err(),
                "{} {name} took an annex of {} bytes", t.dir, n + 1);
        }
    }
}

#[test]
fn every_path_refuses_an_issuance_on_its_input() {
    let issuance = |nonce: Tweak, amount, inflation_keys| AssetIssuance {
        asset_blinding_nonce: nonce, asset_entropy: [0x11; 32], amount, inflation_keys };
    let one = Tweak::from_slice(&[1; 32]).unwrap();
    for (name, t, terms, tx, utxos, k, path) in every_path() {
        for (what, i) in [
            ("a new issuance", issuance(ZERO_TWEAK, Amount::Explicit(1_000), Amount::Null)),
            ("a reissuance", issuance(one, Amount::Explicit(500), Amount::Null)),
            ("an issuance of tokens alone", issuance(ZERO_TWEAK, Amount::Null, Amount::Explicit(1))),
        ] {
            let mut bad = tx.clone();
            bad.input[k as usize].asset_issuance = i;
            assert!(run(t, &terms, &bad, &utxos, k, &path, None).is_err(), "{} {name} took {what}", t.dir);
            // A pool's fill refuses one on its partner too.
            if path.starts_with("Left") && t.dir == "seqdex_pool_3" {
                let mut bad = tx.clone();
                bad.input[k as usize + 1].asset_issuance = i;
                assert!(run(t, &terms, &bad, &utxos, k, &path, None).is_err(), "{} {name} took {what} on its partner", t.dir);
            }
        }
    }
}

// ------------------------------------------------- the constant programs ---

#[test]
fn every_path_costs_far_less_than_its_witness_buys() {
    for (name, t, terms, tx, utxos, k, path) in every_path() {
        let s = run(t, &terms, &tx, &utxos, k, &path, None).unwrap();
        println!("{:<21} {name:<24} program {:>5} B, witness {:>3} B, cost {:>4} WU, budget {:>5} WU",
            t.dir, s.program.len(), s.witness.len(), s.cost, s.budget);
        assert!(4 * s.cost < s.budget, "{} {name}: {} of {}", t.dir, s.cost, s.budget);
        let bound = t.descriptor["template"]["tree"]["branch"][0]["simplicity"]["max_cost_wu"].as_u64().unwrap();
        assert!(s.cost <= bound);
    }
}

/// Every vector's terms, and terms that hold equal values.
fn instances(t: &Template) -> Vec<Terms> {
    let mut v: Vec<Terms> = read(t.dir, "vectors.json")["addresses"].as_array().unwrap().iter()
        .map(|a| t.own(Terms(a["params"].as_object().unwrap().clone()))).collect();
    let mut eq = v[0].clone();
    for (name, ty) in &t.terms {
        if ty == "u64" {
            eq.set_num(name, 7);
        }
    }
    v.push(eq.clone());
    if t.dir != "seqdex_pool_3" {
        eq.set("ASSET_B", &eq.get("ASSET_A"));
        v.push(eq);
    }
    if t.dir == "seqdex_round_order_2" {
        let mut keys = v[1].clone();
        keys.set("CLEARER", &keys.get("REFUND_KEY"));
        v.push(keys);
    }
    v
}

fn pins(t: &'static Template, paths: &[(&str, &str, bool)]) {
    let mut got: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut record = |name: String, s: Spent, terms: &Terms, tail: Option<Vec<bool>>| {
        let (_, path_bits, signed) = paths.iter().find(|p| p.0 == name).unwrap_or_else(|| panic!("{name}"));
        let mut want = bits(&t.data(terms));
        want.extend(path_bits.chars().map(|c| c == '1'));
        want.extend(tail.unwrap_or_default());
        assert_eq!(s.witness.len(), (want.len() + if *signed { 512 } else { 0 }).div_ceil(8), "{name}: the witness's length");
        let whole = if *signed { want.len() / 8 } else { s.witness.len() };
        assert_eq!(hex(&s.witness[..whole]), hex(&pack(&want)[..whole]), "{name}: the witness is not the terms and PATH");
        let first = got.entry(name.clone()).or_insert_with(|| s.program.clone());
        assert_eq!(hex(first), hex(&s.program), "{}: the {name} program differs", t.dir);
    };
    let instances = instances(t);
    for (n, terms) in instances.iter().enumerate() {
        for kind in KINDS.into_iter().filter(|k| std::ptr::eq(k.template(), t)) {
            // The clearer that is also the refund key signs with another key
            // than run() uses, so that instance is run on its refund alone.
            if matches!(kind, Kind::Round { .. }) && terms.get("CLEARER") == terms.get("REFUND_KEY") {
                continue;
            }
            let price = match kind {
                Kind::Order { .. } => (terms.num("RATE_NUM"), terms.num("RATE_DEN")),
                Kind::Sell => (terms.num("ASK_NUM"), terms.num("ASK_DEN")),
                Kind::Buy => (terms.num("BID_DEN"), terms.num("BID_NUM")),
                Kind::Round { .. } => (terms.num("LIMIT_NUM"), terms.num("LIMIT_DEN")),
            };
            for fee in [true, false] {
                let target: u128 = if fee { 5_000_000 } else { 900 };
                // The amount the target buys, and no more than a coin holds.
                let amount = (target * price.1 as u128 / price.0 as u128)
                    .clamp(terms.num("MIN_LOT") as u128, u64::MAX as u128 - 1)
                    as u64;
                let s = staker_fee::split_at(
                    required(amount, price.0, price.1).unwrap(),
                    terms.num("FEE_BPS"),
                )
                .unwrap();
                if s.has_fee() != fee {
                    // At this price one atom costs 2,000 or more, so every
                    // fill owes a fee, or all a coin holds costs less, so none does.
                    assert!(if fee { amount == u64::MAX - 1 } else { amount == 1 }, "{} instance {n}: choose another amount", t.dir);
                    continue;
                }
                for k in [0u32, 1, 3] {
                    let f = Fill::build(kind, terms.clone(), k, amount, price, s.maker, s.fee);
                    let tail = match kind {
                        Kind::Round { flip, .. } => {
                            let (x, y) = if flip { (price.1, price.0) } else { price };
                            Some([bits(&x.to_be_bytes()), bits(&y.to_be_bytes())].concat())
                        }
                        _ => None,
                    };
                    record(kind.name(fee), f.accepted(fee, &format!("instance {n}")), terms, tail);
                    if kind.is_pool() {
                        let p = run(t, terms, &f.tx, &f.utxos, k + 1, "Right(Left(()))", None).unwrap();
                        record("pair".into(), p, terms, None);
                    }
                }
            }
        }
        for (name, t2, base, mut tx, mut utxos, k, path) in bare_spends() {
            if !std::ptr::eq(t, t2) {
                continue;
            }
            let mut terms = terms.clone();
            if name != "withdraw" {
                terms.set("EXPIRY", &base.get("EXPIRY"));
                tx.output[0] = out(&terms.get("ASSET_A"), HELD, &TAKER);
            }
            let (spk, _) = t.derive(&terms);
            for u in utxos.iter_mut() {
                u.script_pubkey = Script::from(spk.clone());
            }
            record(name.into(), run(t, &terms, &tx, &utxos, k, path, None).unwrap(), &terms, None);
        }
    }
    assert_eq!(got.len(), paths.len(), "every path was built");
    let entries: Map<String, Value> = paths.iter().map(|(name, path_bits, signature)| {
        let p = &got[*name];
        (name.to_string(), json!({"path_bits": path_bits, "signature": signature, "program": hex(p), "program_bytes": p.len()}))
    }).collect();
    let want = json!({
        "fills": 1,
        "template_hash": t.descriptor["template_hash"],
        "cmr": t.descriptor["template"]["tree"]["branch"][0]["simplicity"]["cmr"],
        "paths": entries,
    });
    if std::env::var("WRITE_FILLS").is_ok() {
        std::fs::write(format!("{TEMPLATES}/{}/fills.json", t.dir), serde_json::to_string_pretty(&want).unwrap() + "\n").unwrap();
    }
    assert_eq!(read(t.dir, "fills.json"), want, "{}: fills.json differs from what the program prunes to", t.dir);
}

#[test]
fn every_order_spends_by_the_constant_programs_of_fills_json() {
    pins(order(), &[
        ("fill", "011", false),
        ("fill_no_fee", "010", false),
        ("fill_whole", "001", false),
        ("fill_whole_no_fee", "000", false),
        ("refund_height", "1", true),
        ("refund_time", "1", true),
    ]);
}

#[test]
fn every_pool_spends_by_the_constant_programs_of_fills_json() {
    pins(pool(), &[
        ("sell", "011", false),
        ("sell_no_fee", "010", false),
        ("buy", "001", false),
        ("buy_no_fee", "000", false),
        ("pair", "10", false),
        ("withdraw", "11", true),
    ]);
}

#[test]
fn every_round_order_spends_by_the_constant_programs_of_fills_json() {
    pins(round(), &[
        ("fill", "0110", true),
        ("fill_flip", "0111", true),
        ("fill_no_fee", "0100", true),
        ("fill_flip_no_fee", "0101", true),
        ("fill_whole", "0010", true),
        ("fill_whole_flip", "0011", true),
        ("fill_whole_no_fee", "0000", true),
        ("fill_whole_flip_no_fee", "0001", true),
        ("refund_height", "1", true),
        ("refund_time", "1", true),
    ]);
}
