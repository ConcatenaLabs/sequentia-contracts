//! `seqdex/perp-vault` (`templates/seqdex_perp_vault`), run on the Bit Machine.
//! Every byte of its data, the state, the terms and the companions' data is put
//! together here, not by the program or the descriptor, and every margin by this
//! file's own arithmetic. A transaction is signed anew after each change to it, so
//! a refusal is the covenant's and not a stale signature's. The anchor, the
//! escrow and the receipt beside the vault run their own programs over the same
//! transactions. The contests are scripts only, and so is the Bitcoin proof.

use std::path::Path;
use std::sync::{Arc, LazyLock};

use secp256k1::{Keypair, Message, Scalar, Secp256k1, SecretKey, XOnlyPublicKey};
use sequentia_contracts::descriptor::{Descriptor, NUMS_KEY};
use sequentia_contracts::elements::confidential::{Asset, Nonce, Value as Amount};
use sequentia_contracts::elements::hashes::{sha256, Hash};
use sequentia_contracts::elements::secp256k1_zkp::{
    Generator, PedersenCommitment, PublicKey as ZkpPublicKey, SecretKey as ZkpSecretKey, Tag as AssetTag, Tweak,
};
use sequentia_contracts::elements::taproot::ControlBlock;
use sequentia_contracts::elements::{
    AssetId, AssetIssuance, BlockHash, ContractHash, LockTime, OutPoint, Script, Sequence, Transaction, TxIn,
    TxInWitness, TxOut, TxOutWitness, Txid,
};
use sequentia_contracts::simplicity::jet::elements::{ElementsEnv, ElementsUtxo};
use sequentia_contracts::simplicity::dag::{DagLike, InternalSharing};
use sequentia_contracts::simplicity::node::{Inner, RedeemNode};
use sequentia_contracts::simplicity::{BitMachine, Cmr};
use sequentia_contracts::simplicityhl::{CompiledProgram, WitnessValues};
use serde_json::{json, Map, Value};

const TEMPLATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../templates");
/// The roots of the merged companions, as `origin/main` has them.
const DRIP_SCRIPT: &str = "5120583c3a46f329e53f91c25e80802b3c5a6a6754599c24e52ba1c989039c9c8c4c";
/// The node's own limit on the bits a program's machine may hold.
const CELLS_MAX: usize = 0x50_0000;
/// The state's time, the transaction's, and the oracles'.
const STATE_TIME: u32 = 1_800_000_000;
const NOW: u32 = STATE_TIME + 60;
const ORACLE_TIME: u32 = NOW + 30;
const EPOCH: u64 = 0x0102_0304_0506_0708;
const USD: i128 = 100_000_000;
const Q32: i128 = 1 << 32;
/// Secrets: X_T, X_L, WT_T, WT_L, the seven signers, a stranger.
const X_T: u8 = 1;
const X_L: u8 = 2;
const WT_T: [u8; 3] = [3, 4, 5];
const WT_L: [u8; 3] = [6, 7, 8];
const SIGNERS: [u8; 7] = [11, 12, 13, 14, 15, 16, 17];
const STRANGER: u8 = 40;
const FIVE: [usize; 5] = [1, 2, 4, 5, 7];

struct Template {
    dir: String,
    compiled: CompiledProgram,
    cmr: Cmr,
    descriptor: Descriptor,
}

impl Template {
    fn load(name: &str) -> Self {
        let dir = format!("{TEMPLATES}/{name}");
        let raw = std::fs::read_to_string(format!("{dir}/{name}.simf")).unwrap();
        let compiled =
            sequentia_contracts::compile(&sequentia_contracts::expand(&raw).unwrap(), Default::default()).unwrap();
        let descriptor = Descriptor::load(Path::new(&format!("{dir}/descriptor.json"))).unwrap();
        let cmr = compiled.commit().cmr();
        Template { dir, compiled, cmr, descriptor }
    }

    fn cmr(&self) -> [u8; 32] {
        self.cmr.to_byte_array()
    }

    fn program(&self) -> &Value {
        &self.descriptor.template["tree"]["branch"][0]["simplicity"]
    }
}

static VAULT: LazyLock<Template> = LazyLock::new(|| Template::load("seqdex_perp_vault"));
static ANCHOR: LazyLock<Template> = LazyLock::new(|| Template::load("seqdex_perp_principal_anchor"));
static CONTEST_CLOCK: LazyLock<Template> = LazyLock::new(|| Template::load("seqdex_perp_contest_clock"));
static LIQ_CLOCK: LazyLock<Template> = LazyLock::new(|| Template::load("seqdex_perp_liq_init_clock"));
static ESCROW: LazyLock<Template> = LazyLock::new(|| Template::load("seqdex_perp_aux_escrow"));
static RECEIPT: LazyLock<Template> = LazyLock::new(|| Template::load("seqdex_btc_pledge_receipt"));
static BOND: LazyLock<Template> = LazyLock::new(|| Template::load("seqdex_oracle_bond_2"));

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn x(b: &[u8]) -> String {
    format!("0x{}", hex(b))
}

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    sha256::Hash::hash(&parts.concat()).to_byte_array()
}

fn h(label: &str) -> [u8; 32] {
    sha(&[label.as_bytes()])
}

fn tagged(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    sha(&[&h(tag), &h(tag), &parts.concat()])
}

fn signer(n: u8) -> Keypair {
    let mut secret = [0u8; 32];
    secret[31] = n;
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&secret).unwrap())
}

fn xonly(n: u8) -> [u8; 32] {
    signer(n).x_only_public_key().0.serialize()
}

fn sign(n: u8, digest: [u8; 32]) -> String {
    x(&Secp256k1::new().sign_schnorr_with_aux_rand(&Message::from_digest(digest), &signer(n), &[0; 32]).serialize())
}

/// The output key of NUMS with this tree on a chain whose taproot tags end in
/// `suffix`, and its parity.
fn nums_key(root: [u8; 32], suffix: &str) -> ([u8; 32], u8) {
    let nums = unhex(NUMS_KEY);
    let tweak = tagged(&format!("TapTweak{suffix}"), &[&nums, &root]);
    let (output, parity) = XOnlyPublicKey::from_slice(&nums)
        .unwrap()
        .add_tweak(&Secp256k1::new(), &Scalar::from_be_bytes(tweak).unwrap())
        .unwrap();
    (output.serialize(), parity.to_u8())
}

fn branch(a: [u8; 32], b: [u8; 32], suffix: &str) -> [u8; 32] {
    tagged(&format!("TapBranch{suffix}"), &[&a.min(b), &a.max(b)])
}

fn p2tr(key: &[u8]) -> Script {
    Script::from([&[0x51, 0x20][..], key].concat())
}

/// `P2TR(NUMS, TapBranch(TapLeaf_0xbe(cmr), H_TapData(data)))`.
fn covenant(cmr: &[u8], data: &[u8]) -> (Script, ControlBlock) {
    let leaf = tagged("TapLeaf/elements", &[&[0xbe, 32], cmr]);
    let sibling = tagged("TapData", &[data]);
    let (output, parity) = nums_key(branch(leaf, sibling, "/elements"), "/elements");
    let cb = [&[0xbe | parity][..], &unhex(NUMS_KEY), &sibling].concat();
    (p2tr(&output), ControlBlock::from_slice(&cb).unwrap())
}

// --- The oracle's markets ---

#[derive(Clone, Copy)]
struct Quote {
    mark: u64,
    twap: u64,
    funding: i128,
    flags: u8,
}

#[derive(Clone)]
struct Market {
    id: u16,
    base: [u8; 32],
    quote: [u8; 32],
    decimals: u8,
    /// Initial, maintenance, penalty and beta.
    rates: [u16; 4],
    regime: u8,
    /// One for each of the seven signers.
    quotes: [Quote; 7],
}

impl Market {
    fn new(id: u16, decimals: u8, price: u64) -> Self {
        // Each signer a little apart, in no order.
        let spread = [3u64, 0, 5, 1, 6, 2, 4];
        Market {
            id,
            base: h(&format!("market {id}")),
            quote: h("USD"),
            decimals,
            rates: [500, 250, 100, 1000],
            regime: 1,
            quotes: spread.map(|s| Quote { mark: price + s, twap: price + 7 - s, funding: 1_000 * s as i128, flags: 1 }),
        }
    }

    fn feed(&self) -> Vec<u8> {
        [&[0][..], &self.id.to_le_bytes(), &self.base, &self.quote].concat()
    }

    fn catalog_leaf(&self) -> [u8; 32] {
        let rates = self.rates.map(u16::to_le_bytes).concat();
        sha(&[&self.feed(), &[self.decimals], &rates, &[self.regime]])
    }

    fn oracle_leaf(&self, signer: usize) -> [u8; 32] {
        let q = self.quotes[signer - 1];
        sha(&[&self.feed(), &q.mark.to_le_bytes(), &q.twap.to_le_bytes(), &q.funding.to_le_bytes(), &[self.decimals, q.flags]])
    }
}

/// The levels of a tree of 256 places, an empty place 32 zero bytes.
fn tree(leaves: Vec<(u16, [u8; 32])>) -> Vec<Vec<[u8; 32]>> {
    let mut level = vec![[0u8; 32]; 256];
    leaves.into_iter().for_each(|(i, leaf)| level[usize::from(i) % 256] = leaf);
    let mut levels = vec![level];
    while levels.last().unwrap().len() > 1 {
        let next = levels.last().unwrap().chunks(2).map(|p| sha(&[&[1], &p[0], &p[1]])).collect();
        levels.push(next);
    }
    levels
}

fn proof(levels: &[Vec<[u8; 32]>], id: u16) -> String {
    let steps: Vec<String> = (0..8).map(|l| x(&levels[l][((usize::from(id) % 256) >> l) ^ 1])).collect();
    format!("[{}]", steps.join(", "))
}

#[derive(Clone)]
struct Feed(Vec<Market>);

impl Feed {
    fn catalog(&self) -> Vec<Vec<[u8; 32]>> {
        tree(self.0.iter().map(|m| (m.id, m.catalog_leaf())).collect())
    }

    fn signed(&self, signer: usize) -> Vec<Vec<[u8; 32]>> {
        tree(self.0.iter().map(|m| (m.id, m.oracle_leaf(signer))).collect())
    }

    fn get(&self, id: u16) -> &Market {
        self.0.iter().find(|m| m.id == id).unwrap()
    }

    fn market(&mut self, id: u16) -> &mut Market {
        self.0.iter_mut().find(|m| m.id == id).unwrap()
    }

    /// Market `m` opened at place `id` with these trees' proofs.
    fn opening(&self, id: u16, m: &Market, five: &[usize]) -> String {
        let r = m.rates;
        let quotes: Vec<String> = five.iter().map(|&s| {
            let q = m.quotes[s - 1];
            format!("({}, {}, {}, {}, {})", q.mark, q.twap, q.funding as u128, q.flags, proof(&self.signed(s), id))
        }).collect();
        format!("((({}, {}), {}, ({}, {}, {}, {}), {}, {}), [{}])", x(&m.base), x(&m.quote), m.decimals, r[0], r[1],
            r[2], r[3], m.regime, proof(&self.catalog(), id), quotes.join(", "))
    }
}

fn median<T: Ord + Copy>(samples: impl Iterator<Item = T>) -> T {
    let mut s: Vec<T> = samples.collect();
    s.sort();
    s[s.len() / 2]
}

// --- The vault ---

#[derive(Clone)]
struct Pledge {
    token: [u8; 32],
    registration: ([u8; 32], u32),
    sats: u64,
    coin: ([u8; 32], u32),
    trader: [u8; 32],
    clearing: [u8; 32],
    spk: Vec<u8>,
    h_rel: [u8; 32],
    fund: u32,
    longstop: u32,
    least: u64,
    q_vault: [u8; 32],
}

fn push(b: &[u8]) -> Vec<u8> {
    [&[b.len() as u8][..], b].concat()
}

/// A number below 2^31 as a script pushes it: the fewest bytes, no sign bit.
fn script_number(n: u32) -> Vec<u8> {
    let mut b = n.to_le_bytes().to_vec();
    while b.last() == Some(&0) {
        b.pop();
    }
    if b.last().is_some_and(|top| top & 0x80 != 0) {
        b.push(0);
    }
    push(&b)
}

impl Pledge {
    fn new(token: [u8; 32], registration: ([u8; 32], u32), vault: &[u8; 32], keys: &[[u8; 32]; 7]) -> Self {
        let mut p = Pledge {
            token,
            registration,
            sats: 10_000_000,
            coin: (h("btc coin"), 3),
            trader: xonly(21),
            clearing: xonly(22),
            spk: [&[0x51, 0x20][..], &h("clearing wallet")].concat(),
            h_rel: h("h_rel"),
            fund: 950_000,
            longstop: 954_400,
            least: 100_000_000,
            q_vault: [0; 32],
        };
        p.q_vault = p.key(vault, keys);
        p
    }

    /// The pledge as the state holds it, from its first byte to Q_vault.
    fn bytes(&self) -> Vec<u8> {
        [&[1][..], &self.token, &self.registration.0, &self.registration.1.to_le_bytes(), &self.sats.to_le_bytes(),
            &self.coin.0, &self.coin.1.to_le_bytes(), &self.trader, &self.clearing, &[self.spk.len() as u8], &self.spk,
            &self.h_rel, &self.fund.to_le_bytes(), &self.longstop.to_le_bytes(), &self.least.to_le_bytes(), &self.q_vault]
            .concat()
    }

    fn static_hash(&self, vault: &[u8; 32], keys: &[[u8; 32]; 7]) -> [u8; 32] {
        sha(&[&self.bytes(), vault, &keys.concat()])
    }

    /// L_reclaim, L_liquidate and L_longstop, opcode by opcode.
    fn scripts(&self, vault: &[u8; 32], keys: &[[u8; 32]; 7]) -> [Vec<u8>; 3] {
        let size64 = [0x82, 0x01, 0x40, 0x88];
        let optional = [&[0x82, 0x92, 0x63][..], &size64, &[0x68]].concat();
        let mut liquidate = [push(vault), vec![0x75], push(&self.token), vec![0x75], size64.to_vec(), push(&self.clearing), vec![0xad]].concat();
        for (i, k) in keys.iter().enumerate() {
            liquidate.extend(match i {
                0 => [optional.clone(), push(k), vec![0xac]].concat(),
                _ => [vec![0x7c], optional.clone(), vec![0x7c], push(k), vec![0xba]].concat(),
            });
        }
        liquidate.extend([0x55, 0xa2]);
        [
            [vec![0xa8], push(&self.h_rel), vec![0x88], push(&self.trader), vec![0xac]].concat(),
            liquidate,
            [script_number(self.longstop), vec![0xb1, 0x75], push(&self.trader), vec![0xac]].concat(),
        ]
    }

    fn key(&self, vault: &[u8; 32], keys: &[[u8; 32]; 7]) -> [u8; 32] {
        Self::key_of(self.scripts(vault, keys))
    }

    fn key_of(scripts: [Vec<u8>; 3]) -> [u8; 32] {
        let [reclaim, liquidate, longstop] = scripts.map(|s| {
            let length = if s.len() < 253 { vec![s.len() as u8] } else { [&[0xfd][..], &(s.len() as u16).to_le_bytes()].concat() };
            tagged("TapLeaf", &[&[0xc0], &length, &s])
        });
        nums_key(branch(reclaim, branch(liquidate, longstop, ""), ""), "").0
    }

    /// The tapscript that opens with the proof of this pledge's payment.
    fn gate(&self, token: &[u8; 32]) -> Vec<u8> {
        let number = |n: u32| [&[4][..], &n.to_le_bytes(), &[0xe2, 0xe1]].concat();
        [
            vec![0x51, 0xc8, 0x51, 0x88], push(token), vec![0x88],
            number(self.fund + 5), vec![0xe7, 0x75],
            vec![0xe5, 0x75], number(self.fund), vec![0x88],
            vec![0x52, 0xe6], push(&self.coin.0), vec![0x88],
            number(self.coin.1), vec![0x00, 0xe6, 0x51, 0x88], push(&self.q_vault), vec![0x88],
            push(&self.sats.to_le_bytes()), vec![0x88, 0x51],
        ]
        .concat()
    }

    fn gate_spk(&self, token: &[u8; 32]) -> Script {
        let gate = self.gate(token);
        p2tr(&nums_key(tagged("TapLeaf/elements", &[&[0xc4, gate.len() as u8], &gate]), "/elements").0)
    }

    fn witness(&self) -> String {
        let spk: Vec<String> = self.spk.iter().map(u8::to_string).collect();
        format!("({}, ({}, {}), {}, ({}, {}), ({}, {}), list![{}], {}, ({}, {}), {}, {})", x(&self.token),
            x(&self.registration.0), self.registration.1, self.sats, x(&self.coin.0), self.coin.1, x(&self.trader),
            x(&self.clearing), spk.join(", "), x(&self.h_rel), self.fund, self.longstop, self.least, x(&self.q_vault))
    }
}

#[derive(Clone, Copy)]
struct Position {
    market: u16,
    quantity: i64,
    entry: u64,
    funding: i128,
}

impl Position {
    fn witness(&self) -> String {
        format!("({}, {}, {}, {})", self.market, self.quantity as u64, self.entry, self.funding as u128)
    }
}

#[derive(Clone)]
struct State {
    seq: u64,
    time: u32,
    min_height: u32,
    trader: u64,
    reserve: u64,
    fees: u64,
    release_bond: u64,
    pnl: i128,
    /// (last price, balance).
    aux: Vec<(u64, u64)>,
    pledge: Option<Pledge>,
    positions: Vec<Position>,
    /// How many positions the state says it has, when that is wrong.
    count: Option<usize>,
}

impl State {
    fn total(&self) -> u64 {
        self.trader + self.reserve + self.fees + self.release_bond
    }

    fn count(&self) -> usize {
        self.count.unwrap_or(self.positions.len())
    }

    /// `ser(S)` of the specification, as SeqDEX's perpmath package writes it.
    fn bytes(&self) -> Vec<u8> {
        let mut b = self.seq.to_le_bytes().to_vec();
        b.extend(self.time.to_le_bytes());
        b.extend(self.min_height.to_le_bytes());
        for n in [self.trader, self.reserve, self.fees, self.release_bond] {
            b.extend(n.to_le_bytes());
        }
        b.extend(self.pnl.to_le_bytes());
        b.push(self.aux.len() as u8);
        self.aux.iter().for_each(|a| b.extend(a.0.to_le_bytes()));
        self.aux.iter().for_each(|a| b.extend(a.1.to_le_bytes()));
        b.extend(self.pledge.as_ref().map_or(vec![0; 258], Pledge::bytes));
        b.push(self.count() as u8);
        for p in &self.positions {
            b.extend(p.market.to_le_bytes());
            b.extend(p.quantity.to_le_bytes());
            b.extend(p.entry.to_le_bytes());
            b.extend(p.funding.to_le_bytes());
        }
        b
    }

    fn digest(&self, genesis: [u8; 32], vault: [u8; 32], epoch: u64) -> [u8; 32] {
        tagged("SeqDEX/perp-state", &[&genesis, &vault, &epoch.to_le_bytes(), &self.bytes()])
    }

    fn head(&self) -> String {
        let aux = |i: usize| self.aux.get(i).map_or("None".into(), |a| format!("Some(({}, {}))", a.0, a.1));
        format!("(({}, {}, {}), ({}, {}, {}, {}), {}, ({}, {}), {}, {})", self.seq, self.time, self.min_height,
            self.trader, self.reserve, self.fees, self.release_bond, self.pnl as u128, aux(0), aux(1),
            self.pledge.as_ref().map_or("None".into(), |p| format!("Some({})", p.witness())), self.count())
    }

    fn positions(&self) -> String {
        sixteen(self.positions.iter().map(Position::witness).collect())
    }

    /// (equity, maintenance margin) at the mark and at the average, in 10^-8
    /// dollar, by the specification's own formulas.
    fn margin(&self, t: &Terms, feed: &Feed, five: &[usize], credit: bool) -> [(i128, i128); 2] {
        [false, true].map(|average| {
            let price = |m: &Market| median(five.iter().map(|&s| m.quotes[s - 1]).map(|q| if average { q.twap } else { q.mark })) as i128;
            let mut equity = i128::from(self.trader) * i128::from(t.scale) + self.pnl;
            for a in &t.aux {
                let m = feed.get(a.market);
                equity += i128::from(a.balance) * price(m) * i128::from(a.weights[1]) / (10i128.pow(m.decimals.into()) * 10_000);
            }
            if let Some(p) = self.pledge.as_ref().filter(|_| credit) {
                equity += i128::from(p.sats) * price(feed.get(0)) * 9_500 / (USD * 10_000);
            }
            let mut margin = 0;
            for p in &self.positions {
                let m = feed.get(p.market);
                let unit = 10i128.pow(m.decimals.into());
                let funding = median(five.iter().map(|&s| m.quotes[s - 1].funding));
                let change = (price(m) - i128::from(p.entry)) * Q32 - (funding - p.funding);
                equity += (i128::from(p.quantity) * change).div_euclid(unit * Q32);
                let notional = (i128::from(p.quantity.unsigned_abs()) * price(m) + unit - 1) / unit;
                margin += (notional * i128::from(m.rates[1]) + 9_999) / 10_000;
            }
            (equity, margin)
        })
    }
}

/// At most sixteen of something, as the program takes them.
fn sixteen(mut all: Vec<String>) -> String {
    let first = if all.is_empty() { "None".into() } else { format!("Some({})", all.remove(0)) };
    format!("({first}, list![{}])", all.join(", "))
}

#[derive(Clone)]
struct Aux {
    asset: [u8; 32],
    market: u16,
    decimals: u8,
    /// Initial and maintenance.
    weights: [u16; 2],
    balance: u64,
}

#[derive(Clone)]
struct Terms {
    watch_t: [[u8; 32]; 3],
    watch_l: [[u8; 32]; 3],
    payouts: [[u8; 32]; 2],
    scale: u8,
    bond: u64,
    fee_bps: u16,
    aux: Vec<Aux>,
    catalog: [u8; 32],
    signers: [([u8; 32], [u8; 32]); 7],
    static_hash: [u8; 32],
}

impl Terms {
    fn keys(&self) -> [[u8; 32]; 7] {
        self.signers.map(|s| s.0)
    }

    /// The 887 bytes `epoch_data_hash` is over.
    fn bytes(&self) -> Vec<u8> {
        let mut b = vec![1];
        [self.watch_t, self.watch_l].iter().for_each(|w| b.extend(w.concat()));
        b.extend(self.payouts.concat());
        b.push(self.scale);
        b.extend(self.bond.to_le_bytes());
        b.extend(self.fee_bps.to_le_bytes());
        b.push(self.aux.len() as u8);
        for a in &self.aux {
            b.extend(a.asset);
            b.extend(a.market.to_le_bytes());
            b.push(a.decimals);
            a.weights.iter().for_each(|w| b.extend(w.to_le_bytes()));
            b.extend(a.balance.to_le_bytes());
        }
        b.resize(b.len() + 47 * (2 - self.aux.len()), 0);
        b.extend(self.catalog);
        self.signers.iter().for_each(|s| b.extend([s.0, s.1].concat()));
        b.extend(self.static_hash);
        [120u16, 60, 30, 16, 60, 7_200].iter().for_each(|n| b.extend(n.to_le_bytes()));
        assert_eq!(b.len(), 887);
        b
    }

    fn witness(&self) -> String {
        let watch = |w: &[[u8; 32]; 3]| format!("({}, {}, {})", x(&w[0]), x(&w[1]), x(&w[2]));
        let aux = |i: usize| self.aux.get(i).map_or("None".into(), |a| format!("Some(({}, {}, {}, ({}, {}), {}))", x(&a.asset),
            a.market, a.decimals, a.weights[0], a.weights[1], a.balance));
        let signers: Vec<String> = self.signers.iter().map(|s| format!("({}, {})", x(&s.0), x(&s.1))).collect();
        format!("(({}, {}), ({}, {}), ({}, {}, {}), ({}, {}), {}, [{}], {})", watch(&self.watch_t), watch(&self.watch_l),
            x(&self.payouts[0]), x(&self.payouts[1]), self.scale, self.bond, self.fee_bps, aux(0), aux(1), x(&self.catalog),
            signers.join(", "), x(&self.static_hash))
    }
}

/// A receipt's static hash, credit_expired and seize_expired.
#[derive(Clone, Copy)]
struct Receipt([u8; 32], u8, u8);

impl Receipt {
    fn witness(&self) -> String {
        format!("({}, {}, {})", x(&self.0), self.1, self.2)
    }
}

#[derive(Clone)]
struct Vault {
    id: [u8; 32],
    epoch: u64,
    data_hash: [u8; 32],
    trader: [u8; 32],
    clearing: [u8; 32],
    operator: [u8; 32],
    contests: [[u8; 32]; 2],
    expiry: u32,
    delta: u16,
    settle: [u8; 32],
    total: u64,
    exit_fee: u64,
    token: [u8; 32],
    pledge_token: Option<[u8; 32]>,
    floor: u64,
    terms: Terms,
    state: State,
}

impl Vault {
    /// A long bitcoin position whose loss has nearly used up the trader's $1,000,
    /// and a state both signed. Settlement is in an asset of six decimals.
    fn new() -> Self {
        let feed = markets();
        let terms = Terms {
            watch_t: WT_T.map(xonly),
            watch_l: WT_L.map(xonly),
            payouts: [h("trader payout"), h("clearing payout")],
            scale: 100,
            bond: 150_000_000,
            fee_bps: 2,
            aux: vec![],
            catalog: feed.catalog()[8][0],
            signers: SIGNERS.map(|n| (xonly(n), h(&format!("beacon asset {n}")))),
            static_hash: [0; 32],
        };
        let state = State {
            seq: 41,
            time: STATE_TIME,
            min_height: 2_000_000,
            trader: 1_000_000_000,
            reserve: 2_000_000_000,
            fees: 700,
            release_bond: 0,
            pnl: 0,
            aux: vec![],
            pledge: None,
            positions: vec![Position { market: 0, quantity: 100_000_000, entry: 6_000_000_000_000, funding: 0 }],
            count: None,
        };
        let mut v = Vault {
            id: h("vault"),
            epoch: EPOCH,
            data_hash: [0; 32],
            trader: xonly(X_T),
            clearing: xonly(X_L),
            operator: xonly(9),
            contests: [h("perp-contest"), h("perp-liq-contest")],
            expiry: 750_000,
            delta: 144,
            settle: h("USDC"),
            total: 0,
            exit_fee: 500,
            token: h("vault token"),
            pledge_token: None,
            floor: 20,
            terms,
            state,
        };
        v.settle_up();
        v
    }

    /// The data's total and terms follow the state and the terms.
    fn settle_up(&mut self) {
        self.total = self.state.total();
        self.data_hash = sha(&[&self.terms.bytes()]);
    }

    fn change(mut self, f: impl FnOnce(&mut Self)) -> Self {
        f(&mut self);
        self.settle_up();
        self
    }

    fn with_aux(self, balances: &[u64]) -> Self {
        self.change(|v| {
            for (i, &balance) in balances.iter().enumerate() {
                let (market, decimals, price) = [(1, 2, 20_000_000_000), (2, 8, 300_000_000)][i];
                v.terms.aux.push(Aux { asset: h(["AAPL", "SEQ"][i]), market, decimals, weights: [8_000, 9_000], balance });
                v.state.aux.push((price, balance));
            }
        })
    }

    fn with_pledge(self) -> Self {
        self.with_pledge_of(|_| ())
    }

    /// A pledge changed by `f`, and everything that follows from it.
    fn with_pledge_of(self, f: impl FnOnce(&mut Pledge)) -> Self {
        self.change(|v| {
            let mut pledge = Pledge::new(h("pledge token"), (h("registration"), 0), &v.id, &v.terms.keys());
            f(&mut pledge);
            v.terms.static_hash = pledge.static_hash(&v.id, &v.terms.keys());
            v.pledge_token = Some(pledge.token);
            v.state.release_bond = 150_000_000;
            v.state.pledge = Some(pledge);
        })
    }

    fn set_hash(&self) -> [u8; 32] {
        sha(&[&VAULT.cmr(), &self.contests[0], &self.contests[1]])
    }

    /// `PerpVaultEpoch::data_bytes` of Arca's covenant crate.
    fn data(&self) -> Vec<u8> {
        let mut b = self.id.to_vec();
        b.extend(self.epoch.to_le_bytes());
        b.extend(self.data_hash);
        b.extend(self.trader);
        b.extend(self.clearing);
        b.extend(self.operator);
        b.extend(self.set_hash());
        b.extend(self.expiry.to_le_bytes());
        b.extend(self.delta.to_le_bytes());
        b.extend(self.settle);
        b.extend(self.total.to_le_bytes());
        b.extend(self.exit_fee.to_le_bytes());
        b.extend(self.token);
        b.push(u8::from(self.pledge_token.is_some()));
        b.extend(self.pledge_token.unwrap_or_default());
        b.extend(self.floor.to_le_bytes());
        b
    }

    fn principal(&self) -> (Script, ControlBlock) {
        covenant(&VAULT.cmr(), &self.data())
    }

    fn coin(&self) -> TxOut {
        out(self.settle, self.total, self.principal().0)
    }

    fn companion(&self) -> Vec<u8> {
        [&self.token[..], &self.id, &self.epoch.to_be_bytes()].concat()
    }

    fn anchor_data(&self) -> Vec<u8> {
        [self.companion(), self.set_hash().to_vec()].concat()
    }

    fn anchor(&self, atoms: u64) -> TxOut {
        out(self.token, atoms, covenant(&ANCHOR.cmr(), &self.anchor_data()).0)
    }

    fn contest_clock(&self, floor: u32) -> TxOut {
        let data = [&self.companion()[..], &ANCHOR.cmr(), &self.set_hash(), &LIQ_CLOCK.cmr(), &self.trader, &self.clearing,
            &self.terms.watch_t.concat(), &self.terms.watch_l.concat(), &floor.to_be_bytes()].concat();
        assert_eq!(data.len(), 428);
        out(self.token, 1, covenant(&CONTEST_CLOCK.cmr(), &data).0)
    }

    fn liq_clock(&self, min_t0: u32, matured: u8) -> TxOut {
        let data = [&self.companion()[..], &ANCHOR.cmr(), &self.set_hash(), &CONTEST_CLOCK.cmr(), &self.trader,
            &self.terms.watch_t.concat(), &min_t0.to_be_bytes(), &[matured]].concat();
        assert_eq!(data.len(), 301);
        out(self.token, 1, covenant(&LIQ_CLOCK.cmr(), &data).0)
    }

    fn escrow_data(&self, asset: [u8; 32]) -> Vec<u8> {
        [&self.companion()[..], &ANCHOR.cmr(), &self.set_hash(), &asset, &self.trader, &self.clearing].concat()
    }

    fn escrow(&self, asset: [u8; 32], amount: u64) -> TxOut {
        out(asset, amount, covenant(&ESCROW.cmr(), &self.escrow_data(asset)).0)
    }

    fn binding(&self) -> [u8; 32] {
        sha(&[&self.token, &ANCHOR.cmr(), &self.set_hash(), &BOND.cmr()])
    }

    fn receipt_data(&self, r: Receipt, status: u8) -> Vec<u8> {
        [&r.0[..], &self.binding(), &self.epoch.to_le_bytes(), &[r.1, r.2, status], &[0; 32]].concat()
    }

    fn receipt(&self, token: [u8; 32], r: Receipt, status: u8) -> TxOut {
        out(token, 1, covenant(&RECEIPT.cmr(), &self.receipt_data(r, status)).0)
    }

    fn fresh(&self) -> Receipt {
        Receipt(self.terms.static_hash, 0, 0)
    }

    /// What both contests' data start with: these 327 bytes, the state's digest,
    /// hop 0, and no challenger.
    fn contest_data(&self) -> Vec<u8> {
        let digest = self.state.digest(h("genesis"), self.id, self.epoch);
        [&self.data()[..], &digest, &[0; 4], &[0; 8], &[0; 32]].concat()
    }

    fn contest(&self) -> TxOut {
        let data = self.contest_data();
        assert_eq!(data.len(), 403);
        out(self.settle, self.total, covenant(&self.contests[0], &data).0)
    }

    fn liq_contest(&self, votes: &[Vote], credit: u8) -> TxOut {
        let mut data = self.contest_data();
        for v in votes {
            data.push(v.index as u8);
            data.extend(v.time.to_le_bytes());
            data.extend(v.root);
        }
        data.push(credit);
        assert_eq!(data.len(), 589);
        out(self.settle, self.total + self.terms.bond, covenant(&self.contests[1], &data).0)
    }
}

/// Bitcoin at $59,050, a stock of two decimals at $200, SEQ at $3, and others.
fn markets() -> Feed {
    let mut all = vec![Market::new(0, 8, 5_905_000_000_000), Market::new(1, 2, 20_000_000_000), Market::new(2, 8, 300_000_000)];
    all.extend((3..20).map(|i| Market::new(i * 13, (i % 13) as u8, 1_000_000_000 * u64::from(i))));
    Feed(all)
}

// --- Transactions ---

fn asset(id: [u8; 32]) -> Asset {
    Asset::Explicit(AssetId::from_slice(&id).unwrap())
}

fn out(id: [u8; 32], amount: u64, script_pubkey: Script) -> TxOut {
    TxOut { asset: asset(id), value: Amount::Explicit(amount), nonce: Nonce::Null, script_pubkey, witness: TxOutWitness::default() }
}

fn input(label: &str, vout: u32) -> TxIn {
    TxIn {
        previous_output: OutPoint::new(Txid::from_byte_array(h(label)), vout),
        is_pegin: false,
        script_sig: Script::new(),
        sequence: Sequence::from_consensus(0xffff_fffd),
        asset_issuance: AssetIssuance::default(),
        witness: TxInWitness::default(),
    }
}

fn wallet(label: &str) -> Script {
    p2tr(&h(label))
}

fn sponsor() -> TxOut {
    out(h("SEQ"), 50, wallet("sponsor"))
}

fn fee() -> TxOut {
    out(h("SEQ"), 50, Script::new())
}

fn filler() -> TxOut {
    out(h("SEQ"), 1, wallet("change"))
}

fn op_return() -> Script {
    Script::from(vec![0x6a])
}

fn drip(v: &Vault, amount: u64) -> TxOut {
    out(v.settle, amount, Script::from(unhex(DRIP_SCRIPT)))
}

fn nonce() -> Nonce {
    let sk = ZkpSecretKey::from_slice(&h("nonce")).unwrap();
    Nonce::Confidential(ZkpPublicKey::from_secret_key(&Default::default(), &sk))
}

fn blinded(id: Asset, amount: Amount) -> (Asset, Amount) {
    let secp = sequentia_contracts::elements::secp256k1_zkp::Secp256k1::new();
    let blind = Tweak::from_inner(h("blind")).unwrap();
    let tag = AssetTag::from(id.explicit().unwrap().into_inner().to_byte_array());
    let generator = Generator::new_blinded(&secp, tag, blind);
    let commitment = PedersenCommitment::new(&secp, amount.explicit().unwrap(), blind, generator);
    (Asset::Confidential(generator), Amount::Confidential(commitment))
}

fn issuance(amount: Amount, tokens: Amount) -> AssetIssuance {
    AssetIssuance { amount, inflation_keys: tokens, ..AssetIssuance::default() }
}

fn issuances() -> Vec<AssetIssuance> {
    vec![
        issuance(Amount::Explicit(1), Amount::Null),
        issuance(Amount::Null, Amount::Explicit(1)),
        AssetIssuance {
            amount: Amount::Explicit(1),
            asset_blinding_nonce: Tweak::from_inner(h("reissue")).unwrap(),
            asset_entropy: h("entropy"),
            ..AssetIssuance::default()
        },
    ]
}

#[derive(Clone)]
struct Vote {
    index: usize,
    time: u32,
    root: [u8; 32],
    seq: u64,
    beacon: [u8; 32],
    /// The secret that signs, and the version byte it signs.
    secret: u8,
    version: u8,
}

impl Vote {
    fn script(&self) -> Script {
        p2tr(&self.beacon)
    }

    fn digest(&self, key: [u8; 32]) -> [u8; 32] {
        tagged("Sequentia/oracle/perp-root", &[&[self.version], &key, &self.time.to_le_bytes(), &[8], &self.root,
            &self.seq.to_le_bytes(), &self.beacon])
    }

    fn witness(&self, key: [u8; 32]) -> String {
        let digest = self.digest(key);
        format!("Some(({}, {}, {}, {}, {}))", self.time, x(&self.root), self.seq, x(&self.beacon), sign(self.secret, digest))
    }
}

/// Who signs the transaction on a path of one side.
#[derive(Clone, Copy)]
enum Auth {
    Party(u8),
    Watch([Option<u8>; 3]),
}

impl Auth {
    fn witness(self, digest: [u8; 32]) -> String {
        match self {
            Auth::Party(n) => format!("Left({})", sign(n, digest)),
            Auth::Watch(keys) => {
                let [a, b, c] = keys.map(|k| k.map_or("None".into(), |n| format!("Some({})", sign(n, digest))));
                format!("Right(({a}, {b}, {c}))")
            }
        }
    }
}

#[derive(Clone)]
enum Way {
    Close(Option<Receipt>),
    Roll(Box<Vault>, Option<(Receipt, bool)>),
    Register(Box<Vault>, Box<Pledge>),
    Exit { trader: bool, auth: Auth },
    Liquidate { auth: Auth, votes: Vec<Vote>, receipt: Option<Receipt> },
}

/// A spend of the vault, signed when it runs.
#[derive(Clone)]
struct Scene {
    v: Vault,
    way: Way,
    tx: Transaction,
    utxos: Vec<TxOut>,
    /// The roots' markets, and what the spender says of each market.
    feed: Feed,
    opened: Feed,
    /// Whether the auxiliary assets' and Bitcoin's markets are opened.
    opens: [bool; 3],
    state_keys: [u8; 2],
    tx_keys: [u8; 2],
    /// The state both sign, when it is not the one shown.
    signed_state: Option<[u8; 32]>,
    /// Witness values in place of the vault's own.
    set: Vec<(&'static str, String)>,
    /// The vault's input.
    at: usize,
    control_block: ControlBlock,
}

struct Ran {
    program: usize,
    witness: usize,
    cost_wu: u64,
    cells: usize,
}

impl Ran {
    /// The serialized witness stack: witness, program, root, control block.
    fn stack(&self) -> u64 {
        let item = |n: usize| (n + if n < 253 { 1 } else { 3 }) as u64;
        1 + item(self.witness) + item(self.program) + item(32) + item(65)
    }
}

fn environment(t: &Template, tx: &Transaction, utxos: &[TxOut], k: usize, cb: &ControlBlock) -> ElementsEnv<Arc<Transaction>> {
    ElementsEnv::new(
        Arc::new(tx.clone()),
        utxos.iter().cloned().map(ElementsUtxo::from).collect(),
        k as u32,
        t.cmr,
        cb.clone(),
        None,
        BlockHash::from_byte_array(h("genesis")),
    )
}

/// The bits of memory `simplicity_analyseBounds` of the node's library bounds a
/// program by: for each node (after a tail call, otherwise).
fn node_cells(program: &RedeemNode) -> usize {
    let mut bounds: Vec<(usize, usize)> = vec![];
    for item in program.post_order_iter::<InternalSharing>() {
        let child = |i: Option<usize>| bounds[i.unwrap()];
        bounds.push(match item.node.inner() {
            Inner::Comp(first, _) => {
                let (a, b) = (child(item.left_index), child(item.right_index));
                let held = first.arrow().target.bit_width();
                ((held + a.0.max(b.1)).max(b.0), held + a.1)
            }
            Inner::Case(..) => {
                let (a, b) = (child(item.left_index), child(item.right_index));
                (a.0.max(b.0), a.1.max(b.1))
            }
            Inner::Pair(..) => {
                let (a, b) = (child(item.left_index), child(item.right_index));
                (b.0, a.0.max(a.1).max(b.1))
            }
            Inner::Disconnect(..) | Inner::Fail(_) => unreachable!(),
            _ => item.left_index.map_or((0, 0), |i| bounds[i]),
        });
    }
    let (tail, other) = bounds.pop().unwrap();
    tail.max(other)
}

fn run(t: &Template, witness: &[(&str, String)], env: &ElementsEnv<Arc<Transaction>>) -> Result<Ran, String> {
    let types = t.program()["witness"].as_array().unwrap();
    assert_eq!(types.len(), witness.len());
    let mut w = Map::new();
    for (name, value) in witness {
        let ty = &types.iter().find(|t| t["name"] == *name).unwrap()["type"];
        w.insert((*name).into(), json!({"value": value, "type": ty}));
    }
    // A witness that does not parse is a broken test, not a refusal.
    let wv: WitnessValues = serde_json::from_str(&Value::Object(w).to_string()).unwrap();
    let node = t.compiled.satisfy_with_env(wv, Some(env)).map_err(|e| e.to_string())?.redeem().clone();
    let mut mac = BitMachine::for_program(&node).map_err(|e| e.to_string())?;
    mac.exec(&node, env).map_err(|e| e.to_string())?;
    let milli: u64 = node.bounds().cost.to_string().parse().unwrap();
    let (program, witness) = node.to_vec_with_witness();
    Ok(Ran {
        program: program.len(),
        witness: witness.len(),
        cost_wu: milli.div_ceil(1000),
        cells: node_cells(&node),
    })
}

fn optional<T>(value: Option<T>, f: impl FnOnce(T) -> String) -> String {
    value.map_or("None".into(), |v| format!("Some({})", f(v)))
}

impl Scene {
    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut s = self.clone();
        change(&mut s);
        s
    }

    fn env(&self) -> ElementsEnv<Arc<Transaction>> {
        environment(&VAULT, &self.tx, &self.utxos, self.at, &self.control_block)
    }

    fn sighash(&self) -> [u8; 32] {
        self.env().c_tx_env().sighash_all().to_byte_array()
    }

    /// The signers each market is opened for: the first five to vote.
    fn five(&self) -> Vec<usize> {
        match &self.way {
            Way::Liquidate { votes, .. } => votes.iter().map(|v| v.index).chain([7; 5]).take(5).collect(),
            _ => vec![],
        }
    }

    fn opening(&self, id: u16) -> String {
        self.feed.opening(id, self.opened.get(id), &self.five())
    }

    fn next(next: &Vault) -> String {
        format!("({}, {}, {}, {}, {}, {})", x(&next.data_hash), x(&next.operator), next.expiry, next.delta, next.total, next.exit_fee)
    }

    fn path(&self) -> String {
        let digest = self.sighash();
        let both = || format!("({}, {})", sign(self.tx_keys[0], digest), sign(self.tx_keys[1], digest));
        let positions = self.v.state.positions();
        match &self.way {
            Way::Close(receipt) => format!("Left(({positions}, {}, Left({})))", both(), optional(*receipt, |r| r.witness())),
            Way::Roll(next, receipt) => format!("Left(({positions}, {}, Right(({}, Left({})))))", both(), Self::next(next),
                optional(*receipt, |(r, release)| format!("({}, {release})", r.witness()))),
            Way::Register(next, pledge) => format!("Left(({positions}, {}, Right(({}, Right(({}, {}))))))", both(), Self::next(next),
                self.v.terms.witness(), pledge.witness()),
            Way::Exit { trader, auth } => format!("Right(Left(({positions}, {}, {}({}))))", self.v.terms.witness(),
                if *trader { "Left" } else { "Right" }, auth.witness(digest)),
            Way::Liquidate { auth, votes, receipt } => {
                let keys = self.v.terms.keys();
                let votes: Vec<String> = (1..=7).map(|i| votes.iter().find(|v| v.index == i)
                    .map_or("None".into(), |v| v.witness(keys[i - 1]))).collect();
                format!("Right(Right(({}, {}, [{}], {})))", self.v.terms.witness(), auth.witness(digest), votes.join(", "),
                    optional(*receipt, |r| r.witness()))
            }
        }
    }

    fn witness(&self) -> Vec<(&'static str, String)> {
        let v = &self.v;
        let digest = self.signed_state.unwrap_or_else(|| v.state.digest(h("genesis"), v.id, v.epoch));
        let liquidates = matches!(self.way, Way::Liquidate { .. });
        let market = |open: bool, id: Option<u16>| match id {
            Some(id) if open && liquidates => format!("Some({})", self.opening(id)),
            _ => "None".into(),
        };
        let aux = |i: usize| v.terms.aux.get(i).map(|a| a.market);
        let book = if liquidates {
            v.state.positions.iter().map(|p| format!("({}, {})", p.witness(), self.opening(p.market))).collect()
        } else {
            vec![]
        };
        let mut w = vec![
            ("VAULT_ID", x(&v.id)),
            ("FUNDING_EPOCH_LE", x(&v.epoch.to_le_bytes())),
            ("EPOCH_DATA_HASH", x(&v.data_hash)),
            ("TRADER_KEY", x(&v.trader)),
            ("CLEARING_KEY", x(&v.clearing)),
            ("OPERATOR_KEY", x(&v.operator)),
            ("CMR_SET_HASH", x(&v.set_hash())),
            ("EXPIRY_HEIGHT_LE", x(&v.expiry.to_le_bytes())),
            ("EXIT_DELTA_LE", x(&v.delta.to_le_bytes())),
            ("SETTLE_ASSET", x(&v.settle)),
            ("SETTLE_TOTAL_LE", x(&v.total.to_le_bytes())),
            ("EXIT_FEE_LE", x(&v.exit_fee.to_le_bytes())),
            ("VAULT_TOKEN_ASSET", x(&v.token)),
            ("PLEDGE_PRESENT", u8::from(v.pledge_token.is_some()).to_string()),
            ("PLEDGE_TOKEN_ASSET", x(&v.pledge_token.unwrap_or_default())),
            ("COMMITTED_FEE_FLOOR_LE", x(&v.floor.to_le_bytes())),
            ("CONTEST_CMRS", format!("({}, {})", x(&v.contests[0]), x(&v.contests[1]))),
            ("STATE", format!("({}, ({}, {}))", v.state.head(), sign(self.state_keys[0], digest), sign(self.state_keys[1], digest))),
            ("PATH", self.path()),
            ("COLLATERAL", format!("({}, {}, {})", market(self.opens[0], aux(0)), market(self.opens[1], aux(1)), market(self.opens[2], Some(0)))),
            ("BOOK", sixteen(book)),
        ];
        for (name, value) in &self.set {
            w.iter_mut().find(|(n, _)| n == name).unwrap().1.clone_from(value);
        }
        w
    }

    fn run(&self) -> Result<Ran, String> {
        run(&VAULT, &self.witness(), &self.env())
    }

    #[track_caller]
    fn accepted(&self) -> Ran {
        let ran = self.run().unwrap_or_else(|e| panic!("refused: {e}"));
        // A node gives 4 weight units a byte of the stack and 50 more, and no
        // spend may have an annex.
        assert!(ran.cost_wu <= (4 * ran.stack() + 50).min(4_000_050), "{} WU for {} bytes", ran.cost_wu, ran.stack());
        assert!(ran.cells <= CELLS_MAX, "{} cells", ran.cells);
        ran
    }

    #[track_caller]
    fn refused(&self, why: &str) {
        assert!(self.run().is_err(), "accepted: {why}");
    }

    #[track_caller]
    fn change(&self, why: &str, f: impl FnOnce(&mut Self)) {
        self.with(f).refused(why);
    }

    /// The program reads output i, which is exactly this one.
    #[track_caller]
    fn output_is_fixed(&self, i: usize) {
        let held = self.tx.output[i].clone();
        let Amount::Explicit(atoms) = held.value else { panic!() };
        let (blind_asset, blind_amount) = blinded(held.asset, held.value);
        let what = |w: &str| format!("output {i}: {w}");
        self.change(&what("a blinded asset"), |s| s.tx.output[i].asset = blind_asset);
        if atoms > 0 {
            self.change(&what("a blinded amount"), |s| s.tx.output[i].value = blind_amount);
            self.change(&what("an atom less"), |s| s.tx.output[i].value = Amount::Explicit(atoms - 1));
        }
        self.change(&what("an atom more"), |s| s.tx.output[i].value = Amount::Explicit(atoms + 1));
        self.change(&what("another asset"), |s| s.tx.output[i].asset = asset(h("USDT")));
        self.change(&what("a nonce"), |s| s.tx.output[i].nonce = nonce());
        self.change(&what("another script"), |s| s.tx.output[i].script_pubkey = wallet("thief"));
        self.change(&what("missing"), |s| s.tx.output.truncate(i));
    }

    /// The program reads input i, which is exactly this coin, explicit, with no
    /// annex and, unless `issues`, no issuance.
    #[track_caller]
    fn input_is_fixed(&self, i: usize, issues: bool) {
        let held = self.utxos[i].clone();
        let (blind_asset, blind_amount) = blinded(held.asset, held.value);
        let what = |w: &str| format!("input {i}: {w}");
        self.change(&what("an annex"), |s| s.tx.input[i].witness.script_witness = vec![vec![], vec![0x50, 1, 2, 3]]);
        self.change(&what("a blinded asset"), |s| s.utxos[i].asset = blind_asset);
        self.change(&what("a blinded amount"), |s| s.utxos[i].value = blind_amount);
        if !issues {
            for issued in issuances() {
                self.change(&what("an issuance"), |s| s.tx.input[i].asset_issuance = issued);
            }
        }
    }

    /// Runs the anchor at input i over this transaction: it goes to `next`, or
    /// both atoms are burned at output 1.
    #[track_caller]
    fn anchor_agrees(&self, i: usize, next: Option<(u64, [u8; 32], [u8; 32])>) {
        let v = &self.v;
        let data = v.anchor_data();
        let (spk, cb) = covenant(&ANCHOR.cmr(), &data);
        assert_eq!(self.utxos[i].script_pubkey, spk);
        let w = [
            ("VAULT_TOKEN_ASSET", x(&v.token)),
            ("VAULT_ID", x(&v.id)),
            ("FUNDING_EPOCH", v.epoch.to_string()),
            ("PRINCIPAL_CMR_SET_HASH", x(&v.set_hash())),
            ("PRINCIPAL_CMRS", format!("({}, {}, {})", x(&VAULT.cmr()), x(&v.contests[0]), x(&v.contests[1]))),
            ("PRINCIPAL", format!("({}, {})", x(&VAULT.cmr()), x(&tagged("TapData", &[&v.data()])))),
            ("PATH", next.map_or("Right(1)".into(), |(epoch, cmr, beside)| format!("Left(({epoch}, ({}, {})))", x(&cmr), x(&beside)))),
        ];
        run(&ANCHOR, &w, &environment(&ANCHOR, &self.tx, &self.utxos, i, &cb)).unwrap_or_else(|e| panic!("anchor: {e}"));
    }

    /// Runs the escrow at input i beside the anchor at `anchor`.
    #[track_caller]
    fn escrow_agrees(&self, i: usize, anchor: usize, asset: [u8; 32]) {
        let v = &self.v;
        let (spk, cb) = covenant(&ESCROW.cmr(), &v.escrow_data(asset));
        assert_eq!(self.utxos[i].script_pubkey, spk);
        let w = [
            ("VAULT_TOKEN_ASSET", x(&v.token)),
            ("VAULT_ID", x(&v.id)),
            ("FUNDING_EPOCH", v.epoch.to_string()),
            ("ANCHOR_CMR", x(&ANCHOR.cmr())),
            ("PRINCIPAL_CMR_SET_HASH", x(&v.set_hash())),
            ("AUX_ASSET", x(&asset)),
            ("X_T", x(&v.trader)),
            ("X_L", x(&v.clearing)),
            ("PATH", format!("Left({anchor})")),
        ];
        run(&ESCROW, &w, &environment(&ESCROW, &self.tx, &self.utxos, i, &cb)).unwrap_or_else(|e| panic!("escrow: {e}"));
    }

    /// Runs the receipt at input i beside the anchor at `anchor`: it goes to
    /// output `to` by this move.
    #[track_caller]
    fn receipt_agrees(&self, i: usize, anchor: usize, to: usize, r: Receipt, step: &str) {
        let v = &self.v;
        let pledge = v.state.pledge.as_ref().unwrap();
        let (spk, cb) = covenant(&RECEIPT.cmr(), &v.receipt_data(r, 0));
        assert_eq!(self.utxos[i].script_pubkey, spk);
        let keys: Vec<String> = v.terms.keys().iter().map(|k| x(k)).collect();
        let own = pledge.witness();
        let pledge = format!("{}, {}, [{}])", &own[..own.len() - 1], x(&v.id), keys.join(", "));
        let w = [
            ("PLEDGE_STATIC_HASH", x(&r.0)),
            ("VAULT_BINDING_HASH", x(&v.binding())),
            ("BOUND_FUNDING_EPOCH_LE", x(&v.epoch.to_le_bytes())),
            ("CREDIT_EXPIRED", r.1.to_string()),
            ("SEIZE_EXPIRED", r.2.to_string()),
            ("STATUS", "0".into()),
            ("EXPECTED_SHA_OUTPUTS", x(&[0; 32])),
            ("PLEDGE", pledge),
            ("PATH", format!("Right((({}, {}, {}, {}), {anchor}, {to}, Left({step})))", x(&v.token), x(&ANCHOR.cmr()),
                x(&v.set_hash()), x(&BOND.cmr()))),
        ];
        run(&RECEIPT, &w, &environment(&RECEIPT, &self.tx, &self.utxos, i, &cb)).unwrap_or_else(|e| panic!("receipt: {e}"));
    }
}

/// The vault and its anchor, outputs 0 and 1 of one transaction, and a sponsor of
/// the network fee.
fn scene(v: &Vault, way: Way, output: Vec<TxOut>) -> Scene {
    Scene {
        v: v.clone(),
        way,
        tx: Transaction { version: 2, lock_time: LockTime::ZERO, input: vec![input("funding", 0), input("funding", 1), input("sponsor", 0)], output },
        utxos: vec![v.coin(), v.anchor(2), sponsor()],
        feed: markets(),
        opened: markets(),
        opens: [true; 3],
        state_keys: [X_T, X_L],
        tx_keys: [X_T, X_L],
        signed_state: None,
        set: vec![],
        at: 0,
        control_block: v.principal().1,
    }
}

/// Puts a coin at input `at`.
fn insert(s: &mut Scene, at: usize, label: &str, coin: TxOut) {
    s.tx.input.insert(at, input(label, 0));
    s.utxos.insert(at, coin);
}

fn append(s: &mut Scene, label: &str, coin: TxOut) {
    insert(s, s.tx.input.len(), label, coin);
}

// --- Together ---

fn close(v: &Vault) -> Scene {
    let receipt = v.pledge_token.map(|_| v.fresh());
    let mut outputs = vec![out(v.settle, v.total - v.state.fees, wallet("parties")), out(v.token, 2, op_return())];
    outputs.extend(v.pledge_token.map(|t| v.receipt(t, v.fresh(), 1)));
    if v.state.fees > 0 {
        outputs.push(drip(v, v.state.fees));
    }
    outputs.push(fee());
    let mut s = scene(v, Way::Close(receipt), outputs);
    if let Some(t) = v.pledge_token {
        insert(&mut s, 2, "receipt", v.receipt(t, v.fresh(), 0));
    }
    s
}

/// The vault one epoch on, with everything that may change changed.
fn following(v: &Vault) -> Vault {
    let mut next = v.clone();
    next.epoch += 1;
    next.data_hash = h("next terms");
    next.operator = xonly(10);
    next.expiry += 1_000;
    next.delta += 6;
    next.total += 5_000_000;
    next.exit_fee += 7;
    next.floor = if v.state.fees >= 1_441 { 0 } else { v.state.fees };
    next
}

/// On to the next epoch. A receipt is kept, or released.
fn roll(v: &Vault, release: bool) -> Scene {
    let mut next = following(v);
    let token = v.pledge_token;
    let mut outputs = vec![];
    if let Some(t) = token {
        let r = v.fresh();
        outputs.push(if release { v.receipt(t, r, 1) } else { next.receipt(t, r, 0) });
    }
    if release {
        next.pledge_token = None;
    }
    if v.state.fees >= 1_441 {
        outputs.push(drip(v, v.state.fees));
    }
    outputs.push(fee());
    outputs.splice(0..0, [next.coin(), next.anchor(2)]);
    let mut s = scene(v, Way::Roll(next.into(), token.map(|_| (v.fresh(), release))), outputs);
    if let Some(t) = token {
        insert(&mut s, 2, "receipt", v.receipt(t, v.fresh(), 0));
    }
    s
}

/// A change to the next vault that the witness and outputs 0 and 1 follow.
fn roll_to(s: &Scene, f: impl FnOnce(&mut Vault)) -> Scene {
    s.with(|s| {
        let next = match &mut s.way {
            Way::Roll(next, _) | Way::Register(next, _) => next,
            _ => unreachable!(),
        };
        f(next);
        (s.tx.output[0], s.tx.output[1]) = (next.coin(), next.anchor(2));
    })
}

fn lands_on(s: &Scene, next: &Vault) {
    s.accepted();
    s.anchor_agrees(1, Some((next.epoch, VAULT.cmr(), tagged("TapData", &[&next.data()]))));
}

fn fees(fees: u64) -> Vault {
    Vault::new().change(|v| v.state.fees = fees)
}

/// What every path reads first, and what it holds the transaction to.
#[track_caller]
fn opens_the_vault(s: &Scene, anchor: usize) {
    s.accepted();
    for (name, value) in s.witness().into_iter().take(16) {
        let other = match name {
            "PLEDGE_PRESENT" => (1 - value.parse::<u8>().unwrap()).to_string(),
            _ => {
                let mut b = unhex(&value[2..]);
                b[0] ^= 1;
                x(&b)
            }
        };
        s.change(name, |s| s.set = vec![(name, other)]);
    }
    s.change("the contests' roots in the other order", |s| s.v.contests.swap(0, 1));
    s.change("another contest's root", |s| s.set = vec![("CONTEST_CMRS", format!("({}, {})", x(&h("other")), x(&s.v.contests[1])))]);

    // The numbers are little-endian in the data.
    let v = &s.v;
    for (at, value) in [(32, v.epoch.to_be_bytes().to_vec()), (238, v.total.to_be_bytes().to_vec())] {
        let mut data = v.data();
        data[at..at + 8].copy_from_slice(&value);
        let (spk, cb) = covenant(&VAULT.cmr(), &data);
        s.change("a number big-endian", |s| (s.utxos[0].script_pubkey, s.control_block) = (spk, cb));
    }

    // The coins.
    s.change("an atom less than the vault's total", |s| s.utxos[0].value = Amount::Explicit(s.v.total - 1));
    s.change("another asset", |s| s.utxos[0].asset = asset(h("USDT")));
    s.change("not output 0 of its transaction", |s| s.tx.input[0].previous_output.vout = 2);
    s.change("an anchor of another transaction", |s| s.tx.input[anchor].previous_output = OutPoint::new(Txid::from_byte_array(h("other")), 1));
    s.change("an anchor that is not output 1", |s| s.tx.input[anchor].previous_output.vout = 2);
    s.change("no anchor", |s| s.utxos[anchor] = sponsor());
    s.change("an anchor with one atom", |s| s.utxos[anchor].value = Amount::Explicit(1));
    s.change("another token in the anchor", |s| s.utxos[anchor].asset = asset(h("USDT")));
    s.change("an earlier epoch's anchor", |s| {
        let before = Vault { epoch: s.v.epoch - 1, ..s.v.clone() };
        s.utxos[anchor] = before.anchor(2);
    });
    s.input_is_fixed(anchor, false);
    let issues = matches!(s.way, Way::Register(..));
    s.input_is_fixed(0, issues);

    // The state.
    let digest = s.v.state.digest(h("genesis"), s.v.id, s.v.epoch);
    s.with(|s| s.signed_state = Some(digest)).accepted();
    for (why, keys) in [("the trader alone", [X_T, X_T]), ("the clearing maker alone", [X_L, X_L]), ("a stranger", [STRANGER, X_L]),
        ("signatures in the other order", [X_L, X_T])] {
        s.change(&format!("the state by {why}"), |s| s.state_keys = keys);
    }
    let state = &s.v.state;
    for (why, digest) in [
        ("for another chain", state.digest(h("other"), s.v.id, s.v.epoch)),
        ("for another vault", state.digest(h("genesis"), h("other"), s.v.epoch)),
        ("for another epoch", state.digest(h("genesis"), s.v.id, s.v.epoch + 1)),
        ("with the epoch big-endian", state.digest(h("genesis"), s.v.id, s.v.epoch.swap_bytes())),
        ("later in the sequence", State { seq: state.seq + 1, ..state.clone() }.digest(h("genesis"), s.v.id, s.v.epoch)),
    ] {
        s.change(&format!("a state signed {why}"), |s| s.signed_state = Some(digest));
    }
}

#[test]
fn the_vault_ends() {
    for v in [fees(0), fees(1), fees(1_440), fees(1_441), fees(1_000_000)].map(|v| v.change(|v| v.floor = v.floor.min(v.state.fees))) {
        let s = close(&v);
        s.accepted();
        s.anchor_agrees(1, None);
    }
    let s = close(&fees(700));
    opens_the_vault(&s, 1);
    s.output_is_fixed(1);
    s.output_is_fixed(2);
    s.change("one atom burned", |s| s.tx.output[1].value = Amount::Explicit(1));
    s.change("the burn with data", |s| s.tx.output[1].script_pubkey = Script::from(vec![0x6a, 0]));
    // What the parties get is theirs to say.
    s.with(|s| s.tx.output[0] = out(h("USDT"), 9, wallet("anyone"))).accepted();

    for (why, keys) in [("the trader twice", [X_T, X_T]), ("the clearing maker twice", [X_L, X_L]), ("a stranger", [X_T, STRANGER]),
        ("the operator", [9, X_L]), ("each in the other's place", [X_L, X_T])] {
        s.change(&format!("signed by {why}"), |s| s.tx_keys = keys);
    }
    let sigs = s.witness();
    s.change("a signature over another transaction", |s| {
        s.tx.output[0].value = Amount::Explicit(1);
        s.set = sigs.into_iter().filter(|(n, _)| *n == "PATH").collect();
    });

    s.change("the vault at another input", |s| {
        s.tx.input.swap(0, 2);
        s.utxos.swap(0, 2);
        s.at = 2;
    });

    // The state's buckets make up the coin, and its fees reach the floor.
    close(&fees(20)).accepted();
    close(&fees(19)).refused("fees below the floor");
    s.change("a state of an atom more", |s| s.v.state.reserve += 1);
    s.change("a state of an atom less", |s| s.v.state.reserve -= 1);
    s.change("buckets that sum to the coin past 2^64", |s| (s.v.state.trader, s.v.state.reserve) = (s.v.total - 699, u64::MAX));
    s.change("a release bond with no pledge", |s| (s.v.state.release_bond, s.v.state.reserve) = (1, s.v.state.reserve - 1));
}

#[test]
fn a_pledge_is_released_when_the_vault_ends() {
    for f in [0, 700] {
        let v = Vault::new().with_pledge().change(|v| (v.state.fees, v.floor) = (f, 0));
        let s = close(&v);
        s.accepted();
        s.anchor_agrees(1, None);
        s.receipt_agrees(2, 1, 2, v.fresh(), "Right(None)");
        // The fees' output is where a vault with no pledge has it.
        s.change("the pledge not mentioned", |s| {
            s.way = Way::Close(None);
            s.tx.output.remove(2);
        });
    }
    let v = Vault::new().with_pledge();
    let s = close(&v);
    opens_the_vault(&s, 1);
    (1..4).for_each(|i| s.output_is_fixed(i));
    s.input_is_fixed(2, false);
    let token = v.pledge_token.unwrap();
    s.change("no receipt shown", |s| s.way = Way::Close(None));
    for (why, r, status) in [("still ACTIVE", v.fresh(), 0), ("CERTIFIED", v.fresh(), 2), ("its credit expired on the way", Receipt(v.terms.static_hash, 1, 0), 1)] {
        s.change(&format!("the receipt {why}"), |s| s.tx.output[2] = v.receipt(token, r, status));
    }
    s.change("the receipt at the next epoch", |s| s.tx.output[2] = following(&v).receipt(token, v.fresh(), 1));
    for status in [1, 2] {
        s.change("a receipt that is not ACTIVE", |s| s.utxos[2] = v.receipt(token, v.fresh(), status));
    }
    // The flags are the ones the receipt has.
    for flags in [(1, 0), (1, 1)] {
        let r = Receipt(v.terms.static_hash, flags.0, flags.1);
        let s = s.with(|s| {
            s.way = Way::Close(Some(r));
            (s.utxos[2], s.tx.output[2]) = (v.receipt(token, r, 0), v.receipt(token, r, 1));
        });
        s.accepted();
        s.receipt_agrees(2, 1, 2, r, "Right(None)");
        s.change("another flag in the witness", |s| s.way = Way::Close(Some(v.fresh())));
    }
    // A vault with no pledge has no receipt to show.
    let plain = Vault::new();
    close(&plain).change("a receipt of no pledge", |s| s.way = Way::Close(Some(plain.fresh())));
    close(&plain).change("a receipt of no asset", |s| {
        s.way = Way::Close(Some(plain.fresh()));
        insert(s, 2, "receipt", plain.receipt([0; 32], plain.fresh(), 0));
        s.tx.output.insert(2, plain.receipt([0; 32], plain.fresh(), 1));
    });
}

/// The parties may sign any state, and the vault opens only one with a pledge
/// when it has one itself, and with that one.
#[test]
fn a_state_has_the_vaults_own_pledge() {
    let pledged = Vault::new().with_pledge();
    let pledge = pledged.state.pledge.clone().unwrap();
    close(&pledged).accepted();
    close(&Vault::new()).accepted();
    close(&Vault::new().change(|v| (v.state.pledge, v.state.release_bond) = (Some(pledge.clone()), 150_000_000)))
        .refused("a state with a pledge and a vault without");
    close(&Vault::new().change(|v| {
        (v.state.pledge, v.state.release_bond) = (Some(Pledge { token: [0; 32], ..pledge.clone() }), 150_000_000);
    }))
    .refused("a state with a pledge of no asset and a vault without");
    close(&pledged.clone().change(|v| (v.state.pledge, v.state.release_bond) = (None, 0)))
        .refused("a state without the vault's pledge");
    close(&Vault::new().change(|v| v.pledge_token = Some([0; 32]))).refused("a state without the vault's pledge of no asset");
    close(&pledged.clone().change(|v| v.state.pledge.as_mut().unwrap().token = h("other"))).refused("another pledge's token");
    close(&Vault::new()).change("the token of a pledge that is not there", |s| {
        let mut data = s.v.data();
        data[287..319].copy_from_slice(&h("stray"));
        let (spk, cb) = covenant(&VAULT.cmr(), &data);
        (s.utxos[0].script_pubkey, s.control_block) = (spk, cb);
        s.set = vec![("PLEDGE_TOKEN_ASSET", x(&h("stray")))];
    });

    // A state's pledge keeps the rules on every path, not only when registered.
    let at = |f: fn(&mut Pledge)| close(&Vault::new().with_pledge_of(f));
    for f in [(|p: &mut Pledge| p.sats = 50_000) as fn(&mut Pledge), |p| p.spk = vec![0x51; 34], |p| p.least = 1,
        |p| (p.fund, p.longstop) = (499_995_679, 499_999_999)] {
        at(f).accepted();
    }
    for (why, f) in [
        ("under 50,000 satoshis", (|p: &mut Pledge| p.sats = 49_999) as fn(&mut Pledge)),
        ("more satoshis than there are", |p| p.sats = 2_100_000_000_000_001),
        ("a script of 35 bytes", |p| p.spk = vec![0x51; 35]),
        ("no release bond", |p| p.least = 0),
        ("a longstop that is a time", |p| (p.fund, p.longstop) = (499_995_680, 500_000_000)),
        ("a longstop too soon", |p| p.longstop = p.fund + 4_319),
        ("a longstop too late", |p| p.longstop = p.fund + 4_609),
        ("a longstop that wraps", |p| (p.fund, p.longstop) = (u32::MAX - 4_000, 400)),
    ] {
        at(f).refused(why);
    }
    // One auxiliary asset is the first.
    let v = Vault::new().with_aux(&[500]);
    close(&v).change("a second auxiliary asset and no first", |s| {
        let digest = v.state.digest(h("genesis"), v.id, v.epoch);
        let head = v.state.head().replace("(Some((20000000000, 500)), None)", "(None, Some((20000000000, 500)))");
        assert_ne!(head, v.state.head());
        s.set = vec![("STATE", format!("({head}, ({}, {}))", sign(X_T, digest), sign(X_L, digest)))];
    });
}

#[test]
fn the_vault_goes_on_at_the_next_epoch() {
    for v in [fees(20), fees(1_440), fees(1_441), fees(5_000_000)] {
        let s = roll(&v, false);
        let Way::Roll(next, _) = &s.way else { unreachable!() };
        lands_on(&s, next);
    }
    let s = roll(&fees(700), false);
    opens_the_vault(&s, 1);
    (0..2).for_each(|i| s.output_is_fixed(i));
    s.change("signed by one party", |s| s.tx_keys = [X_T, X_T]);

    // What may not change, and the epoch.
    for (why, f) in [
        ("the same epoch", (|n: &mut Vault| n.epoch -= 1) as fn(&mut Vault)),
        ("two epochs on", |n| n.epoch += 1),
        ("another vault", |n| n.id = h("other")),
        ("another trader", |n| n.trader = xonly(STRANGER)),
        ("another clearing maker", |n| n.clearing = xonly(STRANGER)),
        ("other contests", |n| n.contests[0] = h("other")),
        ("another settlement asset", |n| n.settle = h("USDT")),
        ("another token", |n| n.token = h("USDT")),
        ("a pledge from nowhere", |n| n.pledge_token = Some(h("pledge token"))),
        ("a lower floor", |n| n.floor -= 1),
        ("a higher floor", |n| n.floor += 1),
        ("no floor", |n| n.floor = 0),
        ("the trader as operator", |n| n.operator = n.trader),
        ("the clearing maker as operator", |n| n.operator = n.clearing),
        ("no expiry", |n| n.expiry = 0),
        ("an expiry that is a time", |n| n.expiry = 500_000_000),
        ("no exit delay", |n| n.delta = 0),
        ("no exit fee", |n| n.exit_fee = 0),
        ("coins below the floor", |n| n.total = 0),
        ("fewer coins than the floor", |n| n.total = n.floor - 1),
    ] {
        roll_to(&s, f).refused(why);
    }
    let same_party = fees(700).change(|v| v.clearing = v.trader);
    roll(&same_party, false)
        .with(|s| {
            s.state_keys = [X_T, X_T];
            s.tx_keys = [X_T, X_T];
        })
        .refused("the trader as clearing maker in check_next");
    for f in [(|n: &mut Vault| n.total = n.floor) as fn(&mut Vault), |n| n.expiry = 499_999_999, |n| n.operator = h("any"), |n| n.total = 1 << 50] {
        roll_to(&s, f).accepted();
    }
    s.change("one atom kept in the anchor", |s| s.tx.output[1].value = Amount::Explicit(1));
    s.change("the anchor left at this epoch", |s| s.tx.output[1] = s.v.anchor(2));
    let free = roll(&fees(0).change(|v| v.floor = 0), false);
    free.accepted();
    roll_to(&free, |n| n.total = 0).refused("no coins");
    let end = fees(700).change(|v| v.epoch = u64::MAX);
    roll_to(&roll(&Vault { epoch: 0, ..end.clone() }, false), |n| n.epoch = 0).change("an epoch after the last", |s| {
        s.v.epoch = u64::MAX;
        (s.utxos[0], s.utxos[1], s.control_block) = (s.v.coin(), s.v.anchor(2), s.v.principal().1);
    });
    let last = fees(700).change(|v| v.epoch = u64::MAX - 1);
    roll(&last, false).accepted();

    // From 1,441 atoms the fees are paid, all of them.
    let s = roll(&fees(1_441), false);
    s.output_is_fixed(2);
    roll_to(&s, |n| n.floor = 1_441).refused("the fees paid and still owed");
    roll_to(&s, |n| n.floor = 1_441).change("the fees kept", |s| s.tx.output[2] = fee());
    let s = roll(&fees(1_440), false);
    roll_to(&s, |n| n.floor = 0).change("the fees paid early", |s| s.tx.output.insert(2, drip(&s.v, 1_440)));
}

#[test]
fn a_receipt_follows_the_vault_or_is_released() {
    for f in [700, 1_441] {
        for release in [false, true] {
            let v = Vault::new().with_pledge().change(|v| v.state.fees = f);
            let s = roll(&v, release);
            let Way::Roll(next, _) = &s.way else { unreachable!() };
            lands_on(&s, next);
            let step = if release { "Right(None)".into() } else { format!("Left(({}, 0, 0))", next.epoch) };
            s.receipt_agrees(2, 1, 2, v.fresh(), &step);
            s.output_is_fixed(2);
            if f == 1_441 {
                s.output_is_fixed(3);
            }
        }
    }
    let v = Vault::new().with_pledge();
    let token = v.pledge_token.unwrap();
    let kept = roll(&v, false);
    opens_the_vault(&kept, 1);
    kept.input_is_fixed(2, false);
    let next = following(&v);
    kept.change("no receipt shown", |s| {
        if let Way::Roll(_, r) = &mut s.way {
            *r = None;
        }
    });
    kept.change("the receipt left at this epoch", |s| s.tx.output[2] = v.receipt(token, v.fresh(), 0));
    kept.change("the receipt two epochs on", |s| s.tx.output[2] = Vault { epoch: v.epoch + 2, ..v.clone() }.receipt(token, v.fresh(), 0));
    kept.change("the receipt released and the pledge kept", |s| s.tx.output[2] = v.receipt(token, v.fresh(), 1));
    kept.change("the receipt's credit expired on the way", |s| s.tx.output[2] = next.receipt(token, Receipt(v.terms.static_hash, 1, 0), 0));
    roll_to(&kept, |n| n.pledge_token = None).refused("the pledge dropped and its receipt kept");
    roll_to(&kept, |n| n.pledge_token = Some(h("other"))).refused("another pledge's token");
    let gone = roll_to(&kept, |n| n.pledge_token = None).with(|s| {
        if let Way::Roll(_, r) = &mut s.way {
            *r = None;
        }
        s.tx.output.remove(2);
    });
    gone.refused("the pledge dropped and not mentioned");
    let released = roll(&v, true);
    roll_to(&released, |n| n.pledge_token = Some(token)).refused("the pledge kept and its receipt released");
    released.change("the receipt still ACTIVE", |s| s.tx.output[2] = next.receipt(token, v.fresh(), 0));
}

// --- A pledge ---

/// The vault goes on with a pledge whose token input 0 issues.
fn registration(v: &Vault, f: impl FnOnce(&mut Pledge)) -> Scene {
    let coin = input("funding", 0).previous_output;
    let token = AssetId::new_issuance(coin, ContractHash::all_zeros()).into_inner().to_byte_array();
    let keys = v.terms.keys();
    let mut pledge = Pledge::new(token, (h("funding"), 0), &v.id, &keys);
    f(&mut pledge);
    let static_hash = pledge.static_hash(&v.id, &keys);
    let mut next = following(v);
    next.pledge_token = Some(token);
    next.terms.static_hash = static_hash;
    next.data_hash = sha(&[&next.terms.bytes()]);
    let statement = Script::from([&[0x6a, 0x24][..], b"SQP1", &static_hash].concat());
    let mut outputs = vec![next.coin(), next.anchor(2), next.receipt(token, Receipt(static_hash, 0, 0), 0), out(v.settle, 0, statement)];
    if v.state.fees >= 1_441 {
        outputs.push(drip(v, v.state.fees));
    }
    outputs.push(fee());
    let gate = out(h("SEQ"), 1_000, pledge.gate_spk(&v.token));
    let mut s = scene(v, Way::Register(next.into(), pledge.into()), outputs);
    s.tx.input[0].asset_issuance = issuance(Amount::Explicit(1), Amount::Null);
    insert(&mut s, 2, "gate", gate);
    s
}

#[test]
fn a_bitcoin_pledge_is_registered() {
    for f in [700, 1_441] {
        let s = registration(&fees(f), |_| ());
        let Way::Register(next, _) = &s.way else { unreachable!() };
        lands_on(&s, next);
    }
    let v = Vault::new();
    let s = registration(&v, |_| ());
    opens_the_vault(&s, 1);
    (0..4).for_each(|i| s.output_is_fixed(i));
    s.input_is_fixed(2, false);
    registration(&fees(1_441), |_| ()).output_is_fixed(4);
    s.change("signed by one party", |s| s.tx_keys = [X_L, X_L]);

    // The issuance.
    let mut wrong = issuances().split_off(1);
    wrong.push(AssetIssuance::default());
    wrong.push(issuance(Amount::Explicit(2), Amount::Null));
    wrong.push(issuance(Amount::Explicit(1), Amount::Explicit(1)));
    wrong.push(issuance(blinded(asset(h("a")), Amount::Explicit(1)).1, Amount::Null));
    wrong.push(AssetIssuance { asset_entropy: h("contract"), ..issuance(Amount::Explicit(1), Amount::Null) });
    for issued in wrong {
        s.change(&format!("{issued:?}"), |s| s.tx.input[0].asset_issuance = issued);
    }
    // A contract hash changes the token. It is refused when all else follows too.
    let coin = input("funding", 0).previous_output;
    let token = AssetId::new_issuance(coin, ContractHash::from_byte_array(h("contract"))).into_inner().to_byte_array();
    let other = registration(&v, |p| {
        p.token = token;
        p.q_vault = p.key(&h("vault"), &SIGNERS.map(xonly));
    });
    roll_to(&other, |n| n.pledge_token = Some(token)).change("a contract hash", |s| {
        s.tx.input[0].asset_issuance.asset_entropy = h("contract");
        let Way::Register(next, p) = &s.way else { unreachable!() };
        s.tx.output[2] = next.receipt(token, Receipt(p.static_hash(&s.v.id, &s.v.terms.keys()), 0, 0), 0);
    });

    // The receipt, one way to get each value wrong.
    let Way::Register(next, pledge) = &s.way else { unreachable!() };
    let (next, pledge) = (next.clone(), pledge.clone());
    let fresh = Receipt(next.terms.static_hash, 0, 0);
    for (why, coin) in [
        ("bound to the spent epoch", v.receipt(pledge.token, fresh, 0)),
        ("with its credit expired", next.receipt(pledge.token, Receipt(fresh.0, 1, 0), 0)),
        ("with both flags", next.receipt(pledge.token, Receipt(fresh.0, 1, 1), 0)),
        ("RELEASED", next.receipt(pledge.token, fresh, 1)),
        ("of another pledge", next.receipt(pledge.token, Receipt(h("other"), 0, 0), 0)),
        ("with its epoch big-endian", Vault { epoch: next.epoch.swap_bytes(), ..(*next).clone() }.receipt(pledge.token, fresh, 0)),
        ("of another vault's anchor", Vault { token: h("other"), ..(*next).clone() }.receipt(pledge.token, fresh, 0)),
    ] {
        s.change(&format!("a receipt {why}"), |s| s.tx.output[2] = coin);
    }
    let mut certified = next.receipt_data(fresh, 0);
    certified[106] = 1;
    s.change("a receipt with expected outputs", |s| s.tx.output[2].script_pubkey = covenant(&RECEIPT.cmr(), &certified).0);

    // The next vault.
    roll_to(&s, |n| n.pledge_token = None).refused("a vault without the pledge");
    roll_to(&s, |n| n.data_hash = v.data_hash).refused("the terms without the pledge's hash");
    roll_to(&s, |n| n.epoch -= 1).refused("the same epoch");
    roll_to(&s, |n| {
        n.terms.bond += 1;
        n.data_hash = sha(&[&n.terms.bytes()]);
    }).refused("another bond in the next terms");
    s.change("the statement with another tag", |s| s.tx.output[3].script_pubkey = Script::from([&[0x6a, 0x24][..], b"SQP2", &fresh.0].concat()));

    // The proof's tapscript is the whole of what the chain is asked.
    for (why, f) in [
        ("another payment", (|p: &mut Pledge| p.coin.0 = h("other")) as fn(&mut Pledge)),
        ("another output", |p| p.coin.1 += 1),
        ("another amount", |p| p.sats -= 1),
        ("another key", |p| p.q_vault = xonly(30)),
        ("another height", |p| p.fund += 1),
    ] {
        let mut claimed = (*pledge).clone();
        f(&mut claimed);
        s.change(&format!("a proof of {why}"), |s| s.utxos[2].script_pubkey = claimed.gate_spk(&s.v.token));
    }
    s.change("a proof that opens beside another vault", |s| s.utxos[2].script_pubkey = pledge.gate_spk(&h("other")));
    s.change("no proof", |s| s.utxos[2].script_pubkey = wallet("anyone"));

    // The terms are the ones the spent vault has.
    let changed = Vault::new().change(|v| v.terms.bond += 1);
    registration(&Vault { data_hash: v.data_hash, ..changed }, |_| ()).refused("other terms than the vault's");
    // A vault has one pledge, whatever its terms say.
    registration(&Vault::new().with_pledge(), |_| ()).refused("a second pledge");
    registration(&Vault::new().with_pledge().change(|v| v.terms.static_hash = [0; 32]), |_| ()).refused("a second pledge the terms hide");
}

/// `f` on the pledge, its key following.
fn rekeyed(f: fn(&mut Pledge)) -> Scene {
    registration(&Vault::new(), |p| {
        f(p);
        p.q_vault = p.key(&h("vault"), &SIGNERS.map(xonly));
    })
}

#[test]
fn a_pledge_keeps_its_rules() {
    for f in [
        (|p: &mut Pledge| p.sats = 50_000) as fn(&mut Pledge),
        |p| p.sats = 2_100_000_000_000_000,
        |p| p.spk = vec![],
        |p| p.spk = vec![0x51; 34],
        |p| p.longstop = p.fund + 4_320,
        |p| p.longstop = p.fund + 4_608,
        // A longstop of two bytes, its edges, and the last of three.
        |p| (p.fund, p.longstop) = (0, 4_320),
        |p| (p.fund, p.longstop) = (28_447, 32_767),
        |p| (p.fund, p.longstop) = (28_448, 32_768),
        |p| (p.fund, p.longstop) = (61_216, 65_536),
        |p| (p.fund, p.longstop) = (8_384_287, 8_388_607),
        |p| p.coin.1 = 0x7fff_ffff,
    ] {
        rekeyed(f).accepted();
    }
    for (why, f) in [
        ("under 50,000 satoshis", (|p: &mut Pledge| p.sats = 49_999) as fn(&mut Pledge)),
        ("more satoshis than there are", |p| p.sats = 2_100_000_000_000_001),
        ("a script of 35 bytes", |p| p.spk = vec![0x51; 35]),
        ("a longstop too soon", |p| p.longstop = p.fund + 4_319),
        ("a longstop too late", |p| p.longstop = p.fund + 4_609),
        ("a longstop before the funding", |p| p.longstop = p.fund - 1),
        ("a longstop of four bytes", |p| (p.fund, p.longstop) = (8_384_288, 8_388_608)),
        ("a release bond under $100", |p| p.least = 99_999_999),
        ("no release bond", |p| p.least = 0),
        ("an output no script number names", |p| p.coin.1 = 0x8000_0000),
        ("another registration outpoint", |p| p.registration.0 = h("other")),
        ("another output of the registration", |p| p.registration.1 = 1),
        ("another token", |p| p.token = h("other")),
    ] {
        rekeyed(f).refused(why);
    }
    let other = rekeyed(|p| p.token = h("other"));
    let Way::Register(next, p) = &other.way else { unreachable!() };
    let receipt = next.receipt(p.token, Receipt(next.terms.static_hash, 0, 0), 0);
    other.change("another token, in its receipt", |s| s.tx.output[2] = receipt);
    // The key is the one the terms give: every term of every leaf counts.
    for (why, f) in [
        ("another release hash", (|p: &mut Pledge| p.h_rel = h("other")) as fn(&mut Pledge)),
        ("another trader's key", |p| p.trader = xonly(30)),
        ("another clearing key", |p| p.clearing = xonly(30)),
        ("another longstop", |p| p.longstop += 1),
        ("another key", |p| p.q_vault = xonly(30)),
    ] {
        registration(&Vault::new(), f).refused(why);
    }
    for (why, vault, keys) in [
        ("another vault's key", h("other"), SIGNERS),
        ("two signers exchanged", h("vault"), [12, 11, 13, 14, 15, 16, 17]),
        ("another last signer", h("vault"), [11, 12, 13, 14, 15, 16, 30]),
    ] {
        registration(&Vault::new(), |p| p.q_vault = p.key(&vault, &keys.map(xonly))).refused(why);
    }
    // 8,388,608 in three bytes is a negative number, which no lock time meets.
    registration(&Vault::new(), |p| {
        (p.fund, p.longstop) = (8_384_288, 8_388_608);
        let mut scripts = p.scripts(&h("vault"), &SIGNERS.map(xonly));
        scripts[2].splice(..5, [3, 0, 0, 0x80]);
        p.q_vault = Pledge::key_of(scripts);
    })
    .refused("a longstop that is negative");
    let [reclaim, liquidate, longstop] = Pledge::new(h("a"), (h("b"), 0), &h("vault"), &SIGNERS.map(xonly)).scripts(&h("vault"), &SIGNERS.map(xonly));
    assert_eq!([reclaim.len(), liquidate.len(), longstop.len()], [69, 414, 40]);
}

// --- To a contest ---

fn exit(v: &Vault, trader: bool, auth: Auth) -> Scene {
    let floor = NOW.max(v.state.time);
    let mut outputs = vec![v.contest(), v.anchor(1), filler(), v.contest_clock(floor), filler(), filler(), filler(), filler(), fee()];
    let mut s = scene(v, Way::Exit { trader, auth }, vec![]);
    for (c, a) in v.terms.aux.iter().enumerate().filter(|(_, a)| a.balance > 0) {
        outputs[5 + 2 * c] = v.escrow(a.asset, a.balance);
        s.tx.input.push(input(&format!("escrow {c}"), 5));
        s.utxos.push(v.escrow(a.asset, a.balance));
    }
    s.tx.output = outputs;
    s.tx.lock_time = LockTime::from_consensus(NOW);
    s
}

const EXITS: [(bool, Auth); 6] = [
    (true, Auth::Party(X_T)),
    (false, Auth::Party(X_L)),
    (true, Auth::Watch([Some(3), Some(4), None])),
    (true, Auth::Watch([Some(3), Some(4), Some(5)])),
    (false, Auth::Watch([None, Some(7), Some(8)])),
    (false, Auth::Watch([Some(6), None, Some(8)])),
];

/// A portfolio of n positions, its state unchecked against any price.
fn portfolio(n: u16) -> Vec<Position> {
    let ids: Vec<u16> = markets().0.iter().map(|m| m.id).collect();
    (0..n).map(|i| Position {
        market: ids[usize::from(i)],
        quantity: (i64::from(i) + 1) * if i % 2 == 0 { 100 } else { -100 },
        entry: 1_000_000_000,
        funding: -i128::from(i),
    }).collect()
}

fn contest_outcome(v: &Vault, s: &Scene, cmr: [u8; 32], data: Vec<u8>, anchor: usize) {
    s.accepted();
    s.anchor_agrees(anchor, Some((v.epoch, cmr, tagged("TapData", &[&data]))));
    for a in v.terms.aux.iter().filter(|a| a.balance > 0) {
        let escrow = v.escrow(a.asset, a.balance);
        let i = s.utxos.iter().position(|coin| *coin == escrow).unwrap();
        s.escrow_agrees(i, anchor, a.asset);
    }
}

#[test]
fn either_side_takes_the_vault_to_a_contest() {
    for v in [Vault::new(), Vault::new().with_aux(&[500]), Vault::new().with_aux(&[500, 900]), Vault::new().with_aux(&[0, 900]),
        Vault::new().with_aux(&[500, 0]), Vault::new().with_pledge(), Vault::new().with_pledge().with_aux(&[500, 900])] {
        for (trader, auth) in EXITS {
            contest_outcome(&v, &exit(&v, trader, auth), v.contests[0], v.contest_data(), 1);
        }
    }
    for n in [0, 1, 2, 15, 16] {
        let v = Vault::new().change(|v| v.state.positions = portfolio(n));
        exit(&v, true, Auth::Party(X_T)).accepted();
    }
    // The program's list has no place for a seventeenth, and a state that has one
    // is not the one shown without it.
    let v = Vault::new().change(|v| v.state.positions = portfolio(17));
    let digest = v.state.digest(h("genesis"), v.id, v.epoch);
    let head = v.state.head();
    exit(&v.change(|v| v.state.positions = portfolio(16)), true, Auth::Party(X_T)).change("17 positions", |s| {
        s.set = vec![("STATE", format!("({head}, ({}, {}))", sign(X_T, digest), sign(X_L, digest)))];
    });

    let v = Vault::new();
    let s = exit(&v, true, Auth::Party(X_T));
    opens_the_vault(&s, 1);
    [0, 1, 3].into_iter().for_each(|i| s.output_is_fixed(i));
    s.change("both atoms in the anchor", |s| s.tx.output[1].value = Amount::Explicit(2));
    s.change("the anchor at the next epoch", |s| s.tx.output[1] = Vault { epoch: v.epoch + 1, ..v.clone() }.anchor(1));
    s.change("the liquidation's clock", |s| s.tx.output[3] = v.liq_clock(NOW, 0));
    s.change("the clock at the next epoch", |s| s.tx.output[3] = Vault { epoch: v.epoch + 1, ..v.clone() }.contest_clock(NOW));
    s.change("the clock with its epoch little-endian", |s| s.tx.output[3] = Vault { epoch: v.epoch.swap_bytes(), ..v.clone() }.contest_clock(NOW));
    s.change("the clock with its floor little-endian", |s| s.tx.output[3] = v.contest_clock(NOW.swap_bytes()));
    s.change("the liquidation contest", |s| s.tx.output[0].script_pubkey = covenant(&v.contests[1], &v.contest_data()).0);
    for (why, at) in [("another state", 327), ("hop 1", 359), ("a challenger's bond", 363), ("a challenger's script", 371), ("another vault", 0)] {
        let mut data = v.contest_data();
        data[at] ^= 1;
        s.change(&format!("a contest with {why}"), |s| s.tx.output[0].script_pubkey = covenant(&v.contests[0], &data).0);
    }
}

#[test]
fn only_a_side_initiates() {
    let v = Vault::new();
    for (why, trader, auth) in [
        ("the clearing maker for the trader", true, Auth::Party(X_L)),
        ("the trader for the clearing maker", false, Auth::Party(X_T)),
        ("the operator", true, Auth::Party(9)),
        ("a stranger", false, Auth::Party(STRANGER)),
        ("a watchtower in its party's place", true, Auth::Party(3)),
        ("no watchtower", true, Auth::Watch([None; 3])),
        ("one watchtower", true, Auth::Watch([Some(3), None, None])),
        ("one watchtower, last", false, Auth::Watch([None, None, Some(8)])),
        ("one watchtower twice", true, Auth::Watch([Some(3), Some(3), None])),
        ("two watchtowers and a bad signature", true, Auth::Watch([Some(3), Some(4), Some(40)])),
        ("the other side's watchtowers", true, Auth::Watch([Some(6), Some(7), Some(8)])),
        ("the trader's watchtowers for the clearing maker", false, Auth::Watch([Some(3), Some(4), Some(5)])),
    ] {
        exit(&v, trader, auth).refused(why);
    }
    // The signature is over the whole transaction.
    let s = exit(&v, true, Auth::Party(X_T));
    let path = s.witness().into_iter().filter(|(n, _)| *n == "PATH").collect::<Vec<_>>();
    s.change("another change output", |s| {
        s.tx.output[2].script_pubkey = wallet("thief");
        s.set = path;
    });
}

#[test]
fn the_contest_clock_starts_at_the_later_time() {
    let v = Vault::new();
    let at = |lock: u32, state: u32, floor: u32| {
        let v = v.clone().change(|v| v.state.time = state);
        exit(&v, true, Auth::Party(X_T)).with(|s| {
            s.tx.lock_time = LockTime::from_consensus(lock);
            s.tx.output[3] = v.contest_clock(floor);
        })
    };
    at(NOW, NOW - 1, NOW).accepted();
    at(NOW, NOW, NOW).accepted();
    at(NOW, NOW + 9, NOW + 9).accepted();
    at(500_000_000, 500_000_000, 500_000_000).accepted();
    at(NOW, NOW - 1, NOW - 1).refused("the state's earlier time");
    at(NOW, NOW + 9, NOW).refused("the lock's earlier time");
    at(NOW, NOW - 1, NOW + 1).refused("a later time than either");
    at(0, NOW, NOW).refused("no lock time");
    at(499_999_999, NOW, NOW).refused("a lock time that is a height");
    at(NOW, 499_999_999, NOW).refused("a state's time that is a height");
    let s = exit(&v, true, Auth::Party(X_T));
    s.change("sequences that turn the lock time off", |s| s.tx.input.iter_mut().for_each(|i| i.sequence = Sequence::MAX));
}

/// The inputs a path that anyone's coins may join must refuse.
fn refuses_other_coins(s: &Scene) {
    let v = s.v.clone();
    let join = |coin: TxOut| s.with(|s| append(s, "extra", coin));
    join(sponsor()).accepted();
    join(out(h("AAPL"), 5, wallet("anyone"))).accepted();
    for (asset, amount) in [(h("AAPL"), 1), (h("SEQ"), 7), (h("USDT"), 1), (v.settle, 1)] {
        join(v.escrow(asset, amount)).refused("another escrow of this epoch");
    }
    for a in v.terms.aux.iter() {
        join(v.escrow(a.asset, a.balance)).refused("the escrow twice");
    }
    // One of another epoch is not beside its anchor, whose program says so.
    join(Vault { epoch: v.epoch + 1, ..v.clone() }.escrow(h("AAPL"), 1)).accepted();
    if let Some(t) = v.pledge_token {
        join(v.receipt(t, v.fresh(), 0)).refused("the pledge's receipt");
        join(out(t, 1, wallet("anyone"))).refused("the pledge's token elsewhere");
    }
    let (blind, _) = blinded(asset(h("SEQ")), Amount::Explicit(50));
    join(TxOut { asset: blind, ..sponsor() }).refused("a blinded coin");
    join(sponsor()).change("an issuance at the last input", |s| {
        s.tx.input.last_mut().unwrap().asset_issuance = issuance(Amount::Explicit(1), Amount::Null);
    });
    let full = |n: usize| s.with(|s| (s.tx.input.len()..n).for_each(|i| insert(s, i, &format!("extra {i}"), sponsor())));
    full(16).accepted();
    full(17).refused("17 inputs");
}

#[test]
fn the_collateral_goes_on_whole() {
    let pledged = Vault::new().with_pledge();
    for v in [Vault::new(), pledged.clone(), pledged.with_aux(&[500, 900])] {
        refuses_other_coins(&exit(&v, true, Auth::Party(X_T)));
    }
    let v = Vault::new().with_aux(&[500, 900]);
    let s = exit(&v, true, Auth::Party(X_T));
    [5, 7].into_iter().for_each(|i| s.output_is_fixed(i));
    for (i, a) in [(3, &v.terms.aux[0]), (4, &v.terms.aux[1])] {
        s.input_is_fixed(i, false);
        s.change("an escrow with an atom less", |s| s.utxos[i].value = Amount::Explicit(a.balance - 1));
        s.change("an escrow with an atom more", |s| s.utxos[i].value = Amount::Explicit(a.balance + 1));
        s.change("the balance from a wallet", |s| s.utxos[i].script_pubkey = wallet("anyone"));
        s.change("no escrow", |s| s.utxos[i] = sponsor());
        s.change("the escrow's epoch little-endian", |s| {
            s.utxos[i] = Vault { epoch: v.epoch.swap_bytes(), ..v.clone() }.escrow(a.asset, a.balance);
        });
    }
    s.change("the escrows' outputs exchanged", |s| s.tx.output.swap(5, 7));
    s.change("an escrow's output at the next epoch", |s| {
        s.tx.output[5] = Vault { epoch: v.epoch + 1, ..v.clone() }.escrow(v.terms.aux[0].asset, 500);
    });
}

#[test]
fn the_state_keeps_its_rules() {
    let base = Vault::new().with_pledge().with_aux(&[500, 900]).change(|v| v.state.positions = portfolio(3));
    let at = |f: &dyn Fn(&mut State)| exit(&base.clone().change(|v| f(&mut v.state)), true, Auth::Party(X_T));
    const FUNDING: i128 = 100_000_000_000_000_000_000 * Q32;
    const PNL: i128 = 1_000_000_000_000_000_000;
    at(&|_| ()).accepted();
    for f in [
        (|s: &mut State| s.pnl = PNL) as fn(&mut State),
        |s| s.pnl = -PNL,
        |s| s.min_height = 499_999_999,
        |s| s.positions[0].quantity = 10_000_000_000_000_000,
        |s| s.positions[0].quantity = -10_000_000_000_000_000,
        |s| s.positions[0].quantity = 1,
        |s| s.positions[0].entry = 1,
        |s| s.positions[0].entry = 10_000_000_000_000_000,
        |s| s.positions[0].funding = FUNDING,
        |s| s.positions[0].funding = -FUNDING,
        |s| s.positions[2].market = 255,
        |s| s.aux[1].0 = 1,
        |s| s.aux[1].0 = 10_000_000_000_000_000,
        |s| s.release_bond = 100_000_000,
    ] {
        at(&f).accepted();
    }
    for (why, f) in [
        ("realized PnL above 10^18", (|s: &mut State| s.pnl = PNL + 1) as fn(&mut State)),
        ("realized PnL below -10^18", |s| s.pnl = -PNL - 1),
        ("a least height that is a time", |s| s.min_height = 500_000_000),
        ("no quantity", |s| s.positions[0].quantity = 0),
        ("a quantity above 10^16", |s| s.positions[0].quantity = 10_000_000_000_000_001),
        ("a quantity below -10^16", |s| s.positions[0].quantity = -10_000_000_000_000_001),
        ("the least quantity there is", |s| s.positions[0].quantity = i64::MIN),
        ("no entry price", |s| s.positions[0].entry = 0),
        ("an entry price above 10^16", |s| s.positions[0].entry = 10_000_000_000_000_001),
        ("entry funding too high", |s| s.positions[0].funding = FUNDING + 1),
        ("entry funding too low", |s| s.positions[0].funding = -FUNDING - 1),
        ("one market twice", |s| s.positions[1].market = s.positions[0].market),
        ("markets out of order", |s| s.positions.swap(0, 1)),
        ("a market past 255", |s| s.positions[2].market = 256),
        ("no auxiliary price", |s| s.aux[0].0 = 0),
        ("an auxiliary price above 10^16", |s| s.aux[1].0 = 10_000_000_000_000_001),
        ("another auxiliary balance", |s| s.aux[0].1 += 1),
        ("another second balance", |s| s.aux[1].1 -= 1),
        ("one auxiliary asset", |s| s.aux.truncate(1)),
        ("the auxiliary assets exchanged", |s| s.aux.swap(0, 1)),
        ("no pledge", |s| (s.pledge, s.release_bond) = (None, 0)),
        ("a release bond below the pledge's", |s| s.release_bond = 99_999_999),
        ("another pledge's token", |s| s.pledge.as_mut().unwrap().token = h("other")),
        ("a pledge of more bitcoin", |s| s.pledge.as_mut().unwrap().sats += 1),
        ("a pledge with another key", |s| s.pledge.as_mut().unwrap().q_vault = h("other")),
    ] {
        at(&f).refused(why);
    }
    at(&|s| s.count = Some(3)).accepted();
    for count in [0, 2, 4, 16] {
        at(&|s| s.count = Some(count)).refused("a count of positions that is not theirs");
    }
    exit(&Vault::new().change(|v| v.state.pledge = base.state.pledge.clone()), true, Auth::Party(X_T)).refused("a pledge the vault does not have");
}

#[test]
fn the_terms_keep_their_rules() {
    let base = Vault::new().with_pledge().with_aux(&[500, 900]);
    let at = |f: &dyn Fn(&mut Vault)| exit(&base.clone().change(|v| f(v)), true, Auth::Party(X_T));
    const ROOM: u64 = 40_000_000_000_000_000 - 1_000_000_000_000 - 327_680_000_000 - 500 - 900;
    for f in [
        (|v: &mut Vault| v.terms.bond = 100_000_000) as fn(&mut Vault),
        |v| v.terms.bond = 1_000_000_000_000_000,
        |v| v.terms.aux[0].weights = [10_000, 10_000],
        |v| v.terms.aux[0].weights = [0, 0],
        |v| (v.terms.scale, v.terms.bond, v.state.release_bond) = (100, 100_000_000, 100_000_000),
        |v| v.state.reserve = ROOM - v.terms.bond - v.state.trader - v.state.fees - v.state.release_bond,
    ] {
        at(&f).accepted();
    }
    let scale1 = Vault::new().change(|v| (v.terms.scale, v.terms.bond) = (1, 10_000_000_000));
    exit(&scale1, true, Auth::Party(X_T)).accepted();
    exit(&scale1.change(|v| v.terms.bond -= 1), true, Auth::Party(X_T)).refused("a bond under $100 at scale 1");
    for (why, f) in [
        ("a bond under $100", (|v: &mut Vault| v.terms.bond = 99_999_999) as fn(&mut Vault)),
        ("a bond above 10^15", |v| v.terms.bond = 1_000_000_000_000_001),
        ("weights out of order", |v| v.terms.aux[0].weights = [9_001, 9_000]),
        ("a weight above 100%", |v| v.terms.aux[0].weights = [9_000, 10_001]),
        ("the settlement asset as auxiliary", |v| v.terms.aux[0].asset = v.settle),
        ("the vault's token as auxiliary", |v| v.terms.aux[0].asset = v.token),
        ("the pledge's token as auxiliary", |v| v.terms.aux[1].asset = v.pledge_token.unwrap()),
        ("the same with no balance", |v| {
            (v.terms.aux[1].asset, v.terms.aux[1].balance) = (v.pledge_token.unwrap(), 0);
            v.state.aux[1].1 = 0;
        }),
        ("no asset as auxiliary", |v| {
            (v.terms.aux[1].asset, v.terms.aux[1].balance) = ([0; 32], 0);
            v.state.aux[1].1 = 0;
        }),
        ("a state's auxiliary asset that the terms do not have", |v| v.terms.aux.truncate(1)),
        ("one auxiliary asset twice", |v| v.terms.aux[1].asset = v.terms.aux[0].asset),
        ("no room for a contest's coins", |v| v.state.reserve = ROOM - v.terms.bond - v.state.trader - v.state.fees - v.state.release_bond + 1),
        ("no hash of the pledge", |v| v.terms.static_hash = [0; 32]),
        ("another pledge's hash", |v| v.terms.static_hash = h("other")),
    ] {
        at(&f).refused(why);
    }
    let plain = |f: fn(&mut Vault)| exit(&Vault::new().change(f), true, Auth::Party(X_T));
    plain(|v| v.terms.bond = 100_000_000_000).accepted();
    for (why, f) in [
        ("the hash of no pledge", (|v: &mut Vault| v.terms.static_hash = h("other")) as fn(&mut Vault)),
        ("a scale of 0", |v| (v.terms.scale, v.terms.bond) = (0, 100_000_000_000)),
        ("a scale of 10", |v| (v.terms.scale, v.terms.bond) = (10, 100_000_000_000)),
        ("a scale of 101", |v| (v.terms.scale, v.terms.bond) = (101, 100_000_000_000)),
        ("the first signer again", |v| v.terms.signers[6].0 = v.terms.signers[0].0),
        ("the fourth signer again", |v| v.terms.signers[4].0 = v.terms.signers[3].0),
    ] {
        plain(f).refused(why);
    }
    let least = |n: u64| {
        let v = Vault::new().with_pledge_of(|p| p.least = n);
        exit(&v, true, Auth::Party(X_T))
    };
    least(100_000_000).accepted();
    least(99_999_999).refused("a pledge's release bond under $100");
    // The terms are the ones the data commits.
    let s = exit(&base, true, Auth::Party(X_T));
    for f in [(|t: &mut Terms| t.fee_bps += 1) as fn(&mut Terms), |t| t.payouts[0] = h("other"), |t| t.payouts[1] = h("other"), |t| t.catalog = h("other"),
        |t| t.signers[3].1 = h("other"), |t| t.aux[0].market = 9, |t| t.aux[1].decimals = 9] {
        s.change("terms the data does not commit", |s| f(&mut s.v.terms));
    }
}

// --- To a liquidation ---

fn votes(feed: &Feed, five: [usize; 5]) -> Vec<Vote> {
    // Each signer at its own second, the last of them the earliest.
    five.iter().enumerate().map(|(i, &index)| Vote {
        index,
        time: ORACLE_TIME + 40 - 10 * i as u32,
        root: feed.signed(index)[8][0],
        seq: 900 + index as u64,
        beacon: h(&format!("beacon {index}")),
        secret: SIGNERS[index - 1],
        version: 3,
    }).collect()
}

/// A liquidation at these markets' prices, whatever they are. The beacons are
/// inputs 1 to 5, the anchor input 6, then a receipt, the escrows, the bond and a
/// sponsor.
fn liquidation(v: &Vault, feed: &Feed, auth: Auth) -> Scene {
    let receipt = v.pledge_token.map(|_| v.fresh());
    let votes = votes(feed, FIVE);
    let mut s = scene(v, Way::Liquidate { auth, votes: votes.clone(), receipt }, vec![filler(); 11]);
    (s.feed, s.opened) = (feed.clone(), feed.clone());
    for (i, a) in v.terms.aux.iter().enumerate() {
        s.opens[i] = a.balance > 0;
    }
    s.opens[2] = receipt.is_some();
    for (i, vote) in votes.iter().enumerate() {
        let coin = out(v.terms.signers[vote.index - 1].1, 1, vote.script());
        insert(&mut s, i + 1, &format!("beacon {i}"), coin.clone());
        s.tx.output[2 * i + 2] = coin;
    }
    if let (Some(t), Some(r)) = (v.pledge_token, receipt) {
        insert(&mut s, 7, "receipt", v.receipt(t, r, 0));
        s.tx.output[9] = v.receipt(t, r, 0);
    }
    for (c, a) in v.terms.aux.iter().enumerate().filter(|(_, a)| a.balance > 0) {
        let coin = v.escrow(a.asset, a.balance);
        append(&mut s, &format!("escrow {c}"), coin.clone());
        s.tx.output[5 + 2 * c] = coin;
    }
    append(&mut s, "bond", out(v.settle, v.terms.bond, wallet("clearing")));
    s.tx.output.push(fee());
    s.tx.lock_time = LockTime::from_consensus(NOW);
    s.follow();
    s
}

impl Scene {
    fn votes(&mut self) -> &mut Vec<Vote> {
        match &mut self.way {
            Way::Liquidate { votes, .. } => votes,
            _ => unreachable!(),
        }
    }

    /// Outputs 0, 1 and 3 as the votes, the receipt and the vault give them.
    fn follow(&mut self) {
        let Way::Liquidate { votes, receipt, .. } = &self.way else { unreachable!() };
        let credit = receipt.map_or(0, |r| 1 ^ r.1);
        self.tx.output[0] = self.v.liq_contest(votes, credit);
        self.tx.output[1] = self.v.anchor(1);
        self.tx.output[3] = self.v.liq_clock(votes.iter().map(|v| v.time).min().unwrap(), 0);
    }

    /// A change that the three outputs follow.
    fn following(&self, f: impl FnOnce(&mut Self)) -> Self {
        self.with(|s| {
            f(s);
            s.follow();
        })
    }

    fn breached(&self, credit: bool) -> bool {
        self.v.state.margin(&self.v.terms, &self.feed, &self.five(), credit).iter().all(|(equity, margin)| equity < margin)
    }
}

const CLEARING: Auth = Auth::Party(X_L);

fn liquidate(v: &Vault) -> Scene {
    liquidation(v, &markets(), CLEARING)
}

/// Every kind of collateral, and still below maintenance margin.
fn everything(n: u16) -> Vault {
    Vault::new().with_pledge().with_aux(&[500, 900]).change(|v| {
        v.state.positions = portfolio(n);
        v.state.pnl = -7_600 * USD;
    })
}

#[test]
fn a_breached_vault_goes_to_liquidation() {
    for v in [Vault::new(), everything(0), everything(1), everything(2), everything(16), Vault::new().with_aux(&[0, 9]),
        Vault::new().with_aux(&[5, 0])] {
        for auth in [CLEARING, Auth::Watch([Some(6), Some(7), None]), Auth::Watch([Some(6), Some(7), Some(8)])] {
            let s = liquidation(&v, &markets(), auth);
            let credit = v.pledge_token.is_some();
            assert!(s.breached(credit));
            let mut data = v.contest_data();
            s.five().iter().zip(votes(&markets(), FIVE)).for_each(|(_, t)| {
                data.push(t.index as u8);
                data.extend(t.time.to_le_bytes());
                data.extend(t.root);
            });
            data.push(u8::from(credit));
            contest_outcome(&v, &s, v.contests[1], data, 6);
            if credit {
                s.receipt_agrees(7, 6, 9, v.fresh(), &format!("Left(({}, 0, 0))", v.epoch));
            }
        }
    }
    let s = liquidate(&everything(2));
    opens_the_vault(&s, 6);
    (0..11).for_each(|i| s.output_is_fixed(i));
    (1..6).for_each(|i| s.input_is_fixed(i, false));
    refuses_other_coins(&s);
}

#[test]
fn only_the_clearing_side_liquidates() {
    for (why, auth) in [
        ("the trader", Auth::Party(X_T)),
        ("a stranger", Auth::Party(STRANGER)),
        ("one watchtower", Auth::Watch([Some(6), None, None])),
        ("the trader's watchtowers", Auth::Watch([Some(3), Some(4), Some(5)])),
    ] {
        liquidation(&Vault::new(), &markets(), auth).refused(why);
    }
}

#[test]
fn a_solvent_vault_is_refused() {
    let v = Vault::new();
    let at = |mark: u64, twap: u64| {
        let mut feed = markets();
        feed.market(0).quotes = [Quote { mark, twap, funding: 0, flags: 1 }; 7];
        liquidation(&v, &feed, CLEARING)
    };
    // One bitcoin bought at $60,000 on $1,000: equity is the margin of 2.5% at
    // $60,512.8205128..., where P - 59,000 = P / 40, rounded up.
    let edge = 6_051_282_051_282;
    for (mark, twap) in [(edge, edge), (edge - 9, edge), (1, 1), (5_900_000_000_000, edge)] {
        let s = at(mark, twap);
        assert!(s.breached(false));
        s.accepted();
    }
    for (why, mark, twap) in [
        ("margin to the unit at both", edge + 1, edge + 1),
        ("margin at the mark", edge + 1, edge),
        ("margin at the average", edge, edge + 1),
        ("a healthy price", 6_200_000_000_000, 6_200_000_000_000),
        ("a wick the average does not follow", 5_000_000_000_000, 6_200_000_000_000),
    ] {
        let s = at(mark, twap);
        assert!(!s.breached(false));
        s.refused(why);
    }
}

/// The deposit at which equity is exactly the margin, for this portfolio.
#[test]
fn margins_are_exact_to_the_unit() {
    for seed in 0..24u64 {
        let pick = |what: &str, i: u64, from: i128, to: i128| {
            let n = u128::from_be_bytes(h(&format!("{seed} {what} {i}"))[..16].try_into().unwrap());
            from + (n % (to - from + 1) as u128) as i128
        };
        let mut feed = markets();
        for m in &mut feed.0 {
            let i = u64::from(m.id);
            let price = pick("price", i, 1_000_000, 1_000_000_000_000);
            m.rates = [5_000, pick("mmr", i, 2, 4_999) as u16, 1, 0];
            for (j, q) in m.quotes.iter_mut().enumerate() {
                let j = i * 10 + j as u64;
                *q = Quote {
                    mark: pick("mark", j, price * 9 / 10, price * 11 / 10) as u64,
                    twap: pick("twap", j, price * 9 / 10, price * 11 / 10) as u64,
                    funding: pick("funding", j, -(1 << 60), 1 << 60),
                    flags: pick("flags", j, 0, 3) as u8,
                };
            }
        }
        let n = 1 + (seed % 5) as usize;
        let mut v = Vault::new().with_pledge().with_aux(&[500, 900]).change(|v| {
            v.terms.catalog = feed.catalog()[8][0];
            v.state.positions = feed.0.iter().skip(seed as usize % 7).take(n).map(|m| {
                let i = u64::from(m.id);
                let most = 10i128.pow(m.decimals.into()) * 20;
                let quantity = pick("quantity", i, 1, most) as i64 * if pick("side", i, 0, 1) == 0 { 1 } else { -1 };
                Position { market: m.id, quantity, entry: pick("entry", i, 1_000_000, 1_000_000_000_000) as u64, funding: pick("entry funding", i, -(1 << 60), 1 << 60) }
            }).collect();
        });
        // Realized PnL moves both margins alike; the edge is the tighter one.
        let gap = v.state.margin(&v.terms, &feed, &FIVE, true).map(|(equity, margin)| margin - equity).into_iter().min().unwrap();
        v = v.change(|v| v.state.pnl = gap - 1);
        let s = liquidation(&v, &feed, CLEARING);
        assert!(s.breached(true));
        s.accepted();
        let v = v.change(|v| v.state.pnl = gap);
        let s = liquidation(&v, &feed, CLEARING);
        assert!(!s.breached(true));
        s.refused("equity equal to the margin");
    }
}

#[test]
fn margins_hold_at_the_edges_of_every_range() {
    const TOP: u64 = 10_000_000_000_000_000;
    const FUNDING: i128 = 100_000_000_000_000_000_000 * Q32;
    for (quantity, price, entry, funding, entry_funding, decimals, breached) in [
        (TOP as i64, 1, TOP, FUNDING, -FUNDING, 0, true),
        (TOP as i64, TOP, 1, FUNDING, -FUNDING, 0, true),
        (TOP as i64, TOP, 1, -FUNDING, FUNDING, 0, false),
        (-(TOP as i64), TOP, 1, -FUNDING, FUNDING, 0, true),
        (-(TOP as i64), 1, TOP, FUNDING, -FUNDING, 0, false),
        (1, 1, 1, 0, 0, 12, false),
        (-1, TOP, 1, 0, 0, 12, false),
    ] {
        let mut feed = markets();
        let m = feed.market(1);
        m.decimals = decimals;
        m.quotes = [Quote { mark: price, twap: price, funding, flags: 0 }; 7];
        let positions = vec![Position { market: 1, quantity, entry, funding: entry_funding }];
        let v = Vault::new().change(|v| (v.terms.catalog, v.state.positions) = (feed.catalog()[8][0], positions));
        let s = liquidation(&v, &feed, CLEARING);
        if breached { s.accepted(); } else { s.refused("a healthy extreme") }
    }
    // Sixteen of the greatest losses sum within 128 bits.
    let mut feed = markets();
    feed.0.iter_mut().skip(1).for_each(|m| {
        m.decimals = 0;
        m.quotes = [Quote { mark: 1, twap: 1, funding: FUNDING, flags: 0 }; 7];
    });
    let positions = feed.0.iter().skip(1).take(16).map(|m| Position { market: m.id, quantity: TOP as i64, entry: TOP, funding: -FUNDING }).collect();
    let v = Vault::new().change(|v| (v.terms.catalog, v.state.positions) = (feed.catalog()[8][0], positions));
    liquidation(&v, &feed, CLEARING).accepted();
}

#[test]
fn five_fresh_signers_price_the_vault() {
    let v = Vault::new();
    let s = liquidate(&v);
    for five in [[1, 2, 3, 4, 5], [3, 4, 5, 6, 7], [1, 3, 4, 6, 7]] {
        let mut s = s.clone();
        *s.votes() = votes(&markets(), five);
        for (i, &index) in five.iter().enumerate() {
            let coin = out(v.terms.signers[index - 1].1, 1, s.votes()[i].script());
            (s.utxos[i + 1], s.tx.output[2 * i + 2]) = (coin.clone(), coin);
        }
        s.follow();
        s.accepted();
    }
    // With no position and no collateral no root is opened, and five still sign.
    let bare = liquidate(&Vault::new().change(|v| (v.state.positions, v.state.pnl) = (vec![], -1_100 * USD)));
    bare.accepted();
    let bare = bare.with(|s| {
        s.votes().pop();
        let (mut votes, v) = (s.votes().clone(), &s.v);
        let time = votes.iter().map(|v| v.time).min().unwrap();
        votes.insert(0, Vote { index: 0, time: 0, root: [0; 32], ..votes[0].clone() });
        (s.tx.output[0], s.tx.output[3]) = (v.liq_contest(&votes, 0), v.liq_clock(time, 0));
    });
    bare.refused("four signers and no root to open");

    // Times: none before the floor, and none 121 seconds from another.
    let times = |t: [u32; 5]| s.following(|s| s.votes().iter_mut().zip(t).for_each(|(v, t)| v.time = t));
    times([NOW; 5]).accepted();
    times([NOW, NOW + 120, NOW, NOW + 60, NOW + 1]).accepted();
    times([NOW, NOW + 121, NOW, NOW + 60, NOW + 1]).refused("121 seconds apart");
    times([NOW, NOW, NOW - 1, NOW, NOW]).refused("a root from before the lock time");
    let later = v.clone().change(|v| v.state.time = NOW + 5);
    let fresh = |t: u32| liquidate(&later).following(|s| s.votes().iter_mut().for_each(|v| v.time = t));
    fresh(NOW + 5).accepted();
    fresh(NOW + 4).refused("a root from before the state");

    // Four or six signers.
    let four = s.with(|s| {
        s.votes().pop();
    });
    four.refused("four signers");
    s.change("one signer twice", |s| {
        let first = s.votes()[0].clone();
        s.votes()[1] = Vote { secret: first.secret, ..s.votes()[1].clone() };
    });
    let six = s.with(|s| {
        let all = votes(&markets(), [1, 2, 3, 4, 5]);
        s.votes().insert(2, all[2].clone());
    });
    six.refused("six signers");

    for i in 0..5 {
        s.change("another root than signed", |s| s.votes()[i].root = h("other"));
        for (why, f) in [
            ("another signer's key", (|v: &mut Vote| v.secret = STRANGER) as fn(&mut Vote)),
            ("format 2", |v| v.version = 2),
            ("a beacon that is not at its input", |v| v.beacon = h("old beacon")),
        ] {
            s.following(|s| f(&mut s.votes()[i])).refused(why);
        }
        s.change("no beacon", |s| s.utxos[i + 1] = sponsor());
        s.change("another asset at the beacon", |s| s.utxos[i + 1].asset = asset(h("USDT")));
        s.change("the beacon moved", |s| s.tx.output[2 * i + 2].script_pubkey = p2tr(&h("new beacon")));
    }
    s.following(|s| {
        s.votes()[0].beacon = [0; 32];
        let coin = out(v.terms.signers[0].1, 1, p2tr(&[0; 32]));
        (s.utxos[1], s.tx.output[2]) = (coin.clone(), coin);
    }).refused("no beacon named");
    let message = s.with(|_| ());
    message.change("a signature with the time big-endian", |s| {
        let (key, vote) = (v.terms.signers[0].0, s.votes()[0].clone());
        let digest = tagged("Sequentia/oracle/perp-root", &[&[3], &key, &vote.time.to_be_bytes(), &[8], &vote.root, &vote.seq.to_le_bytes(), &vote.beacon]);
        let good = vote.witness(key);
        let sig = good[..good.len() - 2].rsplit(", ").next().unwrap().to_string();
        let path = s.witness().into_iter().find(|(n, _)| *n == "PATH").unwrap().1.replace(&sig, &sign(SIGNERS[0], digest));
        s.set = vec![("PATH", path)];
    });
}

#[test]
fn a_market_is_the_one_every_root_holds() {
    let s = liquidate(&everything(2));
    let quote = |f: fn(&mut Quote)| move |s: &mut Scene| f(&mut s.opened.market(0).quotes[0]);
    s.change("a lower mark", quote(|q| q.mark -= 1));
    s.change("another average", quote(|q| q.twap += 1));
    s.change("another funding", quote(|q| q.funding += 1));
    s.change("another flag", quote(|q| q.flags ^= 1));
    for (why, f) in [
        ("another feed", (|m: &mut Market| m.base = h("other")) as fn(&mut Market)),
        ("another quote", |m| m.quote = h("EUR")),
        ("other decimals", |m| m.decimals = 7),
        ("another initial rate", |m| m.rates[0] += 1),
        ("a higher maintenance rate", |m| m.rates[1] += 1),
        ("another penalty", |m| m.rates[2] += 1),
        ("another beta", |m| m.rates[3] += 1),
        ("another regime", |m| m.regime = 0),
    ] {
        for id in [0, 1] {
            s.change(&format!("market {id} with {why}"), |s| f(s.opened.market(id)));
        }
    }
    // One market's leaves do not stand for another's.
    s.change("another market in its place", |s| {
        let mut other = s.feed.get(2).clone();
        other.id = 1;
        s.opened.0[1] = other;
    });
    s.change("another catalog", |s| s.feed.market(5 * 13).rates[0] += 1);

    // Signed leaves and catalogs that break a rule price nothing.
    let bad = |why: &str, id: u16, f: fn(&mut Market)| {
        let mut feed = markets();
        f(feed.market(id));
        let v = everything(2).change(|v| v.terms.catalog = feed.catalog()[8][0]);
        liquidation(&v, &feed, CLEARING).refused(why);
    };
    bad("no mark", 1, |m| m.quotes[0].mark = 0);
    bad("no average", 1, |m| m.quotes[1].twap = 0);
    bad("a mark above 10^16", 1, |m| m.quotes[3].mark = 10_000_000_000_000_001);
    bad("funding out of range", 1, |m| m.quotes[4].funding = 100_000_000_000_000_000_000 * Q32 + 1);
    bad("a third flag", 1, |m| m.quotes[6].flags = 4);
    let alone = |id: u16, decimals: u8| {
        let mut feed = markets();
        feed.market(id).decimals = decimals;
        let v = Vault::new().change(|v| {
            (v.terms.catalog, v.state.positions[0].market, v.state.pnl) = (feed.catalog()[8][0], id, -1_000_000 * USD);
        });
        liquidation(&v, &feed, CLEARING)
    };
    alone(0, 8).accepted();
    alone(65, 12).accepted();
    alone(0, 7).refused("bitcoin with 7 decimals");
    alone(65, 13).refused("13 decimals");
    // Place 1 of the tree is market 1's, and not market 257's.
    let far = |id: u16| {
        let mut feed = markets();
        feed.market(1).id = id;
        let v = Vault::new().with_aux(&[500]).change(|v| (v.terms.catalog, v.terms.aux[0].market) = (feed.catalog()[8][0], id));
        liquidation(&v, &feed, CLEARING)
    };
    far(1).accepted();
    far(257).refused("an auxiliary asset's market past 255");
    bad("a stock with other decimals than its asset", 1, |m| m.decimals = 3);
    bad("no penalty", 0, |m| m.rates[2] = 0);
    bad("a penalty as great as maintenance", 0, |m| m.rates[2] = 250);
    bad("maintenance as great as initial", 0, |m| m.rates[1] = 500);
    bad("an initial rate above 50%", 0, |m| m.rates[0] = 5_001);
    // A signer outside the five may hold anything.
    let mut feed = markets();
    feed.market(1).quotes[2].mark = 0;
    liquidation(&everything(2), &feed, CLEARING).accepted();
}

#[test]
fn collateral_counts_only_when_it_is_there() {
    // With everything counted the vault is a little above margin; the collateral
    // must be shown, so leaving one out is no way to liquidate it.
    let v = Vault::new().with_pledge().with_aux(&[500, 900]).change(|v| v.state.pnl = 0);
    let s = liquidate(&v);
    assert!(!s.breached(true));
    s.refused("a vault its collateral keeps whole");
    for i in 0..3 {
        s.change("collateral left out", |s| s.opens[i] = false);
    }
    let low = liquidate(&everything(1));
    for i in 0..3 {
        low.change("collateral left out of a breached vault", |s| s.opens[i] = false);
    }
    for count in [0, 2] {
        liquidate(&everything(1).change(|v| v.state.count = Some(count))).refused("a count of positions that is not theirs");
    }
    // A balance of zero opens no market, and a market opened for nothing is no harm.
    let v = Vault::new().with_aux(&[0, 9]);
    liquidate(&v).accepted();
    liquidate(&v).with(|s| s.opens[0] = true).accepted();
    liquidate(&Vault::new()).change("bitcoin's market with no pledge", |s| s.opens[2] = true);
}

#[test]
fn expired_credit_does_not_count() {
    let v = Vault::new().with_pledge();
    let token = v.pledge_token.unwrap();
    let counted = liquidate(&v);
    assert!(!counted.breached(true) && counted.breached(false));
    counted.refused("a vault its bitcoin keeps whole");
    let expired = |seize: u8| {
        let r = Receipt(v.terms.static_hash, 1, seize);
        counted.following(|s| {
            (s.utxos[7], s.tx.output[9]) = (v.receipt(token, r, 0), v.receipt(token, r, 0));
            s.opens[2] = false;
            if let Way::Liquidate { receipt, .. } = &mut s.way {
                *receipt = Some(r);
            }
        })
    };
    for seize in [0, 1] {
        let s = expired(seize);
        s.accepted();
        s.receipt_agrees(7, 6, 9, Receipt(v.terms.static_hash, 1, seize), &format!("Left(({}, 1, {seize}))", v.epoch));
        s.output_is_fixed(9);
        s.input_is_fixed(7, false);
        s.change("the credit said to count", |s| s.tx.output[0] = v.liq_contest(&votes(&markets(), FIVE), 1));
        s.change("a market opened for an expired credit", |s| s.opens[2] = true);
    }
    let s = expired(0);
    s.change("a receipt whose credit counts, said to have expired", |s| s.utxos[7] = v.receipt(token, v.fresh(), 0));
    s.change("the receipt marked on the way", |s| s.tx.output[9] = v.receipt(token, Receipt(v.terms.static_hash, 1, 1), 0));
    s.change("the receipt released", |s| s.tx.output[9] = v.receipt(token, Receipt(v.terms.static_hash, 1, 0), 1));
    s.change("the receipt at the next epoch", |s| s.tx.output[9] = following(&v).receipt(token, Receipt(v.terms.static_hash, 1, 0), 0));
    s.change("no receipt", |s| s.utxos[7] = sponsor());
    s.change("no receipt shown", |s| {
        if let Way::Liquidate { receipt, .. } = &mut s.way {
            *receipt = None;
        }
    });
    // The pledge cannot be passed over, whatever that would do to the margin.
    s.following(|s| {
        s.utxos[7] = sponsor();
        s.tx.output[9] = filler();
        if let Way::Liquidate { receipt, .. } = &mut s.way {
            *receipt = None;
        }
    })
    .refused("the pledge not mentioned");
    s.change("the pledge's token outside its receipt", |s| s.utxos[7] = out(token, 1, wallet("anyone")));
    let shown = |v: &Vault, t: [u8; 32], r: Receipt| {
        let s = if v.pledge_token.is_some() { s.clone() } else { liquidate(v).with(|s| insert(s, 7, "receipt", sponsor())) };
        s.following(|s| {
            (s.utxos[7], s.tx.output[9]) = (v.receipt(t, r, 0), v.receipt(t, r, 0));
            if let Way::Liquidate { receipt, .. } = &mut s.way {
                *receipt = Some(r);
            }
        })
    };
    shown(&v, token, Receipt(v.terms.static_hash, 1, 0)).accepted();
    shown(&v, token, Receipt(h("other"), 1, 0)).refused("another pledge's receipt");
    shown(&v, token, Receipt(v.terms.static_hash, 2, 0)).refused("a credit flag of 2");
    shown(&Vault::new(), [0; 32], Receipt([0; 32], 1, 0)).refused("a receipt of no pledge");
    for status in [1, 2] {
        s.change("a receipt that is not ACTIVE", |s| s.utxos[7] = v.receipt(token, Receipt(v.terms.static_hash, 1, 0), status));
    }
}

#[test]
fn the_liquidation_contest_holds_what_was_proven() {
    let v = Vault::new();
    let s = liquidate(&v);
    let first = votes(&markets(), FIVE);
    let earliest = first.iter().map(|v| v.time).min().unwrap();
    s.change("no bond", |s| s.tx.output[0].value = Amount::Explicit(v.total));
    s.change("the exit's contest", |s| s.tx.output[0].script_pubkey = covenant(&v.contests[0], &v.contest_data()).0);
    for i in 0..5 {
        let mut other = first.clone();
        other[i].root = h("other");
        s.change("another root kept", |s| s.tx.output[0] = v.liq_contest(&other, 0));
        let mut other = first.clone();
        other[i].time += 1;
        s.change("another time kept", |s| s.tx.output[0] = v.liq_contest(&other, 0));
        let mut other = first.clone();
        other[i].index = 3;
        s.change("another signer kept", |s| s.tx.output[0] = v.liq_contest(&other, 0));
    }
    s.change("the roots in another order", |s| {
        let mut other = first.clone();
        other.swap(0, 1);
        s.tx.output[0] = v.liq_contest(&other, 0);
    });
    s.change("a credit that is not there", |s| s.tx.output[0] = v.liq_contest(&first, 1));
    for (why, t) in [("the latest time", first[0].time), ("a second early", earliest - 1), ("little-endian", earliest.swap_bytes())] {
        s.change(&format!("a clock with {why}"), |s| s.tx.output[3] = v.liq_clock(t, 0));
    }
    s.change("a clock that has matured", |s| s.tx.output[3] = v.liq_clock(earliest, 1));
    s.change("the exit's clock", |s| s.tx.output[3] = v.contest_clock(earliest));
    s.change("both atoms in the anchor", |s| s.tx.output[1].value = Amount::Explicit(2));
    s.change("a lock time that is a height", |s| s.tx.lock_time = LockTime::from_consensus(400_000));
    s.change("no lock time", |s| s.tx.lock_time = LockTime::ZERO);
}

// --- The bytes ---

/// Arca's covenant crate, the wallet kit's `L1BtcMarginVault`, SeqDEX's perpmath
/// package and the oracle give these for the same values.
#[test]
fn the_bytes_here_are_the_other_repositories() {
    let mut v = Vault::new();
    v.data_hash = h("terms");
    // `PerpVaultEpoch`, whose vault program has the root 06 times 32 there.
    let set = sha(&[&[6; 32], &v.contests[0], &v.contests[1]]);
    let pledged = Vault { pledge_token: Some(h("pledge token")), ..v.clone() };
    for (v, hash, script) in [
        (&v, "87673eddf00faca54571bf687ce356511e0b04e9220a63b2b492d68e272f68be",
            "5120f4159c2dd1bdc53b345e7f66f0b09caf0cbee8c404e27aae52a4335f3af25cc8"),
        (&pledged, "0043674c2daa5ea974fe7a9fa9cd46c7c07990df6d7d7b6a76644547761a2b21",
            "51209270aa3d0c95d82222ad097583df25ba5d152f923acf5ab7bd633245d41e879e"),
    ] {
        let mut data = v.data();
        data[168..200].copy_from_slice(&set);
        assert_eq!(hex(&sha(&[&data])), hash);
        assert_eq!(hex(covenant(&[6; 32], &data).0.as_bytes()), script);
    }
    assert_eq!(hex(&sha(&[&v.token, &ANCHOR.cmr(), &set, &BOND.cmr()])),
        "cca664725729975a1fcb2509ba1fb57c30ce79de513524c0a3eeeff20ccde9a9");
    let anchor = [&v.companion()[..], &set].concat();
    assert_eq!(hex(covenant(&ANCHOR.cmr(), &anchor).0.as_bytes()),
        "51204b72d54e7390eacc8f31902974c6811d123f0b8f92f869b29d94cfc896072f2c");
    let receipt = [&h("static")[..], &h("binding"), &EPOCH.to_le_bytes(), &[1, 0, 1], &[0; 32]].concat();
    assert_eq!(hex(covenant(&RECEIPT.cmr(), &receipt).0.as_bytes()),
        "5120955fe7b5831ae6eaf07ae08cd7d854bab28b73df1b27acfd463f9c7ae9d94c6a");

    // The pledge's Bitcoin key, its token and the hash the receipt and SQP1 bind.
    for (fund, longstop, key, hash) in [
        (950_000, 954_400, "4c56797067d274092e76cd5de06175429585d6686c0e6b78ec3c788ecb34ce10",
            "a25e57e056fb985e007fb7439233c79443e236eb93f88a5c3bccc739e2175b04"),
        (0, 4_320, "0d69b4d0986639bfcf3a9008aace051f32e11cb4ced6e1545f5337ebd10c3ea2",
            "87892b09f0f9519f4bdcbf33602f22b1694d4c9643d42bcbdff554907a9cc5a0"),
        (28_448, 32_768, "abe72fcb4d4fc2a3a31045b25dd6d44b06a6c25540a3d898a913e9d3cc3e01d1",
            "ca6a713425971f6d5a676dbf9e280d1ea253fa21ed54d67dc86e2de31c1d8c59"),
    ] {
        let s = registration(&v, |p| {
            (p.fund, p.longstop, p.least) = (fund, longstop, 590_500_000);
            p.q_vault = p.key(&h("vault"), &SIGNERS.map(xonly));
        });
        let Way::Register(_, p) = &s.way else { unreachable!() };
        assert_eq!(hex(&p.q_vault), key);
        assert_eq!(hex(&p.token), "74e6d52910dd32765838f17340e28a9b8ed6641e640f898603bb4acd0e88a6dc");
        assert_eq!(hex(&s.tx.output[3].script_pubkey.to_bytes()), format!("6a2453515031{hash}"));
    }

    // perpmath's canonical state, with its pledge.
    let pledge = Pledge {
        token: [1; 32],
        registration: ([2; 32], 0x0202_0202),
        sats: 50_000,
        coin: ([3; 32], 4),
        trader: [5; 32],
        clearing: [6; 32],
        spk: b"abc".to_vec(),
        h_rel: [7; 32],
        fund: 1_000,
        longstop: 5_320,
        least: 10_000_000_000,
        q_vault: [8; 32],
    };
    let position = |market, quantity, entry, funding| Position { market, quantity, entry, funding };
    let state = State {
        seq: 42,
        time: 1_798_000_000,
        min_height: 123,
        trader: 1_000_000_000,
        reserve: 2_000_000_000,
        fees: 1_441,
        release_bond: 10_000_000_000,
        pnl: -17,
        aux: vec![(100_000_001, 23)],
        pledge: Some(pledge),
        positions: vec![position(0, -3_333_333, 123_456_789, -123_456_789),
            position(22, 12_345, 7_199_634_005, 100_000_000_000_000_000_000 * Q32)],
        count: None,
    };
    assert_eq!(hex(&state.digest([9; 32], [10; 32], 11)), "5ceab7b17a5ae7e83dd9b7d47c41751630097a74d5ef5aee452b86c832e869d5");

    // The oracle's catalog row, leaf and signed root.
    let held: Value = serde_json::from_str(include_str!("../../../vectors/perp-format3.json")).unwrap();
    let bytes = |v: &Value| unhex(v.as_str().unwrap());
    let word = |b: &[u8]| -> [u8; 32] { b.try_into().unwrap() };
    let (row, leaf) = (bytes(&held["descriptor"]), bytes(&held["leaf"]));
    let u16_at = |i: usize| u16::from_le_bytes(row[i..i + 2].try_into().unwrap());
    let u64_at = |i: usize| u64::from_le_bytes(leaf[i..i + 8].try_into().unwrap());
    let quote = Quote { mark: u64_at(67), twap: u64_at(75), funding: i128::from_le_bytes(leaf[83..99].try_into().unwrap()), flags: leaf[100] };
    let market = Market {
        id: u16_at(0),
        base: word(&row[2..34]),
        quote: word(&row[34..66]),
        decimals: row[66],
        rates: [67, 69, 71, 73].map(u16_at),
        regime: row[75],
        quotes: [quote; 7],
    };
    assert_eq!(hex(&market.oracle_leaf(1)), held["leaf_hash"]);
    let climb = |leaf: [u8; 32], proof: &Value| proof.as_array().unwrap().iter().enumerate().fold(leaf, |node, (level, other)| {
        let other = word(&bytes(other));
        if market.id >> level & 1 == 1 { sha(&[&[1], &other, &node]) } else { sha(&[&[1], &node, &other]) }
    });
    assert_eq!(hex(&climb(market.catalog_leaf(), &held["catalog_proof"])), held["catalog_root"]);
    let message = bytes(&held["root"]["message"]);
    let vote = Vote {
        index: 1,
        time: u32::from_le_bytes(message[33..37].try_into().unwrap()),
        root: climb(market.oracle_leaf(1), &held["proof"]),
        seq: u64::from_le_bytes(message[70..78].try_into().unwrap()),
        beacon: word(&message[78..]),
        secret: 1,
        version: 3,
    };
    assert_eq!(hex(&vote.digest(xonly(1))), held["root"]["digest"]);
}

// --- The template ---

#[test]
fn the_covenants_here_are_the_templates() {
    let t = &*VAULT;
    t.descriptor.validate(Path::new(&t.dir)).unwrap();
    assert_eq!(t.descriptor.template["internal_key"], NUMS_KEY);
    let held: Value = serde_json::from_str(&std::fs::read_to_string(format!("{}/vectors.json", t.dir)).unwrap()).unwrap();
    let held = held["addresses"].as_array().unwrap();
    assert_eq!(held.len(), 8);
    for v in held {
        let data: Vec<u8> = t.descriptor.template["tree"]["branch"][1]["data"].as_array().unwrap().iter()
            .flat_map(|n| {
                let n = n.as_str().unwrap();
                unhex(v["params"][n].as_str().or(v["slots"][n].as_str()).unwrap())
            })
            .collect();
        assert_eq!(data.len(), 327);
        let (spk, cb) = covenant(&t.cmr(), &data);
        assert_eq!(v["script_pubkey"], hex(spk.as_bytes()));
        assert_eq!(v["leaves"]["vault"]["control_block"], hex(&cb.serialize()));
    }
    // The companions are the merged ones, whose roots the program holds.
    for (t, root) in [
        (&ANCHOR, "f416e96297125dc81095fe01ec013358b5af1650da94d68de8799a00346f272c"),
        (&CONTEST_CLOCK, "21439477aafe0d6204054b04967ed12cf636c0cd4eb020812dde7dde924011b9"),
        (&LIQ_CLOCK, "02b6fc2d81db3a4ba910e24d01ed07d948bf1184fc205546f8dac50cb7777d04"),
        (&ESCROW, "a5b951e8b1f8ca6cbac8104cd80a1028558a78f5b70c74cb57f6ccf2cc865156"),
        (&RECEIPT, "bff929f0fa17d2b14baa4fb4230e202f2380073d88d15c80c1f72a661a0d8c40"),
        (&BOND, "a784e8cde1b0f480c5109eb7d7800127a3f0515110a7d6390146851b91c719a8"),
    ] {
        assert_eq!(hex(&t.cmr()), root);
    }
    let drip = Template::load("seqdex_fee_drip").cmr();
    assert_eq!(hex(&drip), "1a176032f6cc58f8f1f99e6ff39f817d5b02599588c02fd9fb9520d2c20f5010");
    assert_eq!(hex(covenant(&drip, &1_440u64.to_be_bytes()).0.as_bytes()), DRIP_SCRIPT);
}

/// The spends the document lists.
fn measured() -> Vec<(&'static str, Scene)> {
    let pledged = || Vault::new().with_pledge();
    let size = |v: Vault, n: u16| v.change(|v| v.state.positions = portfolio(n));
    let whole = |n: u16| size(pledged().with_aux(&[500, 900]), n);
    let breached = |n: u16| size(Vault::new(), n).change(|v| v.state.pnl = -1_100 * USD);
    vec![
        ("close, 1 position", close(&Vault::new())),
        ("close, no position and no fees", close(&size(fees(0).change(|v| v.floor = 0), 0))),
        ("close, a pledge released", close(&pledged())),
        ("close, a pledge released, 16 positions", close(&size(pledged(), 16))),
        ("roll, fees carried", roll(&Vault::new(), false)),
        ("roll, fees paid", roll(&fees(1_441), false)),
        ("roll, a pledge carried", roll(&pledged(), false)),
        ("roll, a pledge released, fees paid", roll(&pledged().change(|v| v.state.fees = 1_441), true)),
        ("register", registration(&Vault::new(), |_| ())),
        ("register, fees paid, 16 positions", registration(&size(fees(1_441), 16), |_| ())),
        ("exit, a party", exit(&Vault::new(), true, Auth::Party(X_T))),
        ("exit, a party, no position", exit(&size(Vault::new(), 0), false, Auth::Party(X_L))),
        ("exit, two watchtowers", exit(&Vault::new(), true, EXITS[2].1)),
        ("exit, three watchtowers, a pledge, 2 escrows, 16 positions", exit(&whole(16), true, EXITS[3].1)),
        ("liquidation, no position", liquidate(&breached(0))),
        ("liquidation, 1 position", liquidate(&breached(1))),
        ("liquidation, 2 positions", liquidate(&breached(2))),
        ("liquidation, 8 positions", liquidate(&breached(8))),
        ("liquidation, 16 positions", liquidate(&breached(16))),
        ("liquidation, 1 escrow, 16 positions", liquidate(&size(Vault::new().with_aux(&[500]), 16).change(|v| v.state.pnl = -7_600 * USD))),
        ("liquidation, a pledge, 2 escrows, no position", liquidate(&everything(0))),
        ("liquidation, a pledge, 2 escrows, 1 position", liquidate(&everything(1))),
        ("liquidation, a pledge, 2 escrows, 8 positions", liquidate(&everything(8))),
        ("liquidation, a pledge, 2 escrows, 16 positions", liquidate(&everything(16))),
        ("liquidation, the same by three watchtowers", liquidation(&everything(16), &markets(), Auth::Watch([Some(6), Some(7), Some(8)]))),
    ]
}

#[test]
fn the_document_states_this_program() {
    let doc = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/seqdex-perp-vault.md")).unwrap();
    let n = |v: u64| {
        let digits = v.to_string();
        let groups: Vec<&str> = digits.as_bytes().rchunks(3).rev().map(|g| std::str::from_utf8(g).unwrap()).collect();
        groups.join(",")
    };
    let mut missing = Vec::new();
    let mut shown = |value: String| {
        println!("{value}");
        if !doc.contains(&value) {
            missing.push(value);
        }
    };
    let t = &*VAULT;
    shown(format!("| Root (CMR) | `{}` |", hex(&t.cmr())));
    shown(format!("| Source SHA256 | `{}` |", t.program()["source_sha256"].as_str().unwrap()));
    shown(format!("| Template hash | `{}` |", t.descriptor.template_hash));
    shown(format!("| Committed program, without witness | {} bytes |", n(t.compiled.commit().to_vec_without_witness().len() as u64)));
    shown(format!("| Cost bound, every branch kept | {} WU |", n(t.program()["max_cost_wu"].as_u64().unwrap())));
    for (name, s) in measured() {
        let ran = s.accepted();
        shown(format!("| {name} | {} | {} | {} | {} | {} | {} |", n(ran.program as u64), n(ran.witness as u64), n(ran.stack()),
            n(ran.cost_wu), n(4 * ran.stack() + 50), n(ran.cells as u64)));
    }
    assert!(missing.is_empty(), "the document does not state:\n{}", missing.join("\n"));
}
