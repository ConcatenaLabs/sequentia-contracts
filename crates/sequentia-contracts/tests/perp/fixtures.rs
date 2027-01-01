use std::path::Path;
use std::sync::{Arc, LazyLock};

use secp256k1::{Keypair, Message, Scalar, Secp256k1, SecretKey, XOnlyPublicKey};
use sequentia_contracts::descriptor::{Descriptor, NUMS_KEY};
use sequentia_contracts::elements::confidential::{Asset, Nonce, Value as Amount};
use sequentia_contracts::elements::hashes::{sha256, Hash};
use sequentia_contracts::elements::taproot::ControlBlock;
use sequentia_contracts::elements::{
    AssetId, AssetIssuance, BlockHash, LockTime, OutPoint, Script, Sequence, Transaction, TxIn,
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


impl Vault {
    /// Spend the ACTIVE receipt beside the anchor in the same transaction.
    #[track_caller]
    fn check_receipt(&self, tx: &Transaction, utxos: &[TxOut], [i, anchor, to]: [usize; 3], r: Receipt, step: &str) {
        let v = self;
        let pledge = v.state.pledge.as_ref().unwrap();
        let (spk, cb) = covenant(&RECEIPT.cmr(), &v.receipt_data(r, 0));
        assert_eq!(utxos[i].script_pubkey, spk);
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
        run(&RECEIPT, &w, &environment(&RECEIPT, tx, utxos, i, &cb)).unwrap_or_else(|e| panic!("receipt: {e}"));
    }
}
