//! `seqdex/perp-contest` (`templates/seqdex_perp_contest`), run on the Bit Machine.
//! Every byte of its data, the states, the terms and the companions' data is put
//! together here, not by the program or the descriptor, and every margin and every
//! payment by this file's own arithmetic. A transaction is signed anew after each
//! change to it, so a refusal is the covenant's and not a stale signature's. The
//! vault's own program makes the contest, and the anchor, the clock, the escrow and
//! the receipt beside it run their programs over the same transactions. The
//! liquidation contest is a script only.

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

static CONTEST: LazyLock<Template> = LazyLock::new(|| Template::load("seqdex_perp_contest"));
static VAULT: LazyLock<Template> = LazyLock::new(|| Template::load("seqdex_perp_vault"));
static ANCHOR: LazyLock<Template> = LazyLock::new(|| Template::load("seqdex_perp_principal_anchor"));
static CONTEST_CLOCK: LazyLock<Template> = LazyLock::new(|| Template::load("seqdex_perp_contest_clock"));
static LIQ_CLOCK: LazyLock<Template> = LazyLock::new(|| Template::load("seqdex_perp_liq_init_clock"));
static ESCROW: LazyLock<Template> = LazyLock::new(|| Template::load("seqdex_perp_aux_escrow"));
static RECEIPT: LazyLock<Template> = LazyLock::new(|| Template::load("seqdex_btc_pledge_receipt"));
static RELEASE: LazyLock<Template> = LazyLock::new(|| Template::load("seqdex_solvent_release_escrow"));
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

impl Pledge {
    fn new() -> Self {
        Pledge {
            token: h("pledge token"),
            registration: (h("registration"), 0),
            sats: 10_000_000,
            coin: (h("btc coin"), 3),
            trader: xonly(21),
            clearing: xonly(22),
            spk: [&[0x51, 0x20][..], &h("clearing wallet")].concat(),
            h_rel: h("h_rel"),
            fund: 950_000,
            longstop: 954_400,
            least: 100_000_000,
            q_vault: h("q_vault"),
        }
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

    /// The satoshis of each output of the one Bitcoin transaction that seizes
    /// `raw`: the clearing maker's, and the trader's if the rest is not dust.
    fn split(&self, raw: u64) -> (u64, Option<u64>) {
        match self.sats - raw {
            rest @ 330.. => (raw, Some(rest)),
            _ => (self.sats, None),
        }
    }

    /// SHA256 of those outputs as Bitcoin serializes them.
    fn sha_outputs(&self, raw: u64) -> [u8; 32] {
        let output = |sats: u64, spk: &[u8]| [&sats.to_le_bytes()[..], &[spk.len() as u8], spk].concat();
        let (seized, rest) = self.split(raw);
        let mut all = output(seized, &self.spk);
        if let Some(rest) = rest {
            // <144> OP_CHECKSEQUENCEVERIFY OP_DROP <P_trader> OP_CHECKSIG
            let script = [&[0x02, 0x90, 0x00, 0xb2, 0x75, 0x20][..], &self.trader, &[0xac]].concat();
            let leaf = tagged("TapLeaf", &[&[0xc0, script.len() as u8], &script]);
            all.extend(output(rest, &[&[0x51, 0x20][..], &nums_key(leaf, "").0].concat()));
        }
        sha(&[&all])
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

    /// What this state comes to at five signers' prices, by the specification's own
    /// formulas, in signed units of 10^-8 dollar.
    fn worth(&self, t: &Terms, feed: &Feed, five: &[usize], credit: bool) -> Worth {
        let mut worth = Worth { pnl: 0, penalty: 0, sides: [(0, 0); 2] };
        for average in [true, false] {
            let price = |m: &Market| median(five.iter().map(|&s| m.quotes[s - 1]).map(|q| if average { q.twap } else { q.mark })) as i128;
            let mut equity = i128::from(self.trader) * i128::from(t.scale);
            for a in &t.aux {
                let m = feed.get(a.market);
                equity += i128::from(a.balance) * price(m) * i128::from(a.weights[1]) / (10i128.pow(m.decimals.into()) * 10_000);
            }
            if let Some(p) = self.pledge.as_ref().filter(|_| credit) {
                equity += i128::from(p.sats) * price(feed.get(0)) * 9_500 / (USD * 10_000);
            }
            let (mut pnl, mut margin, mut penalty) = (self.pnl, 0, 0);
            for p in &self.positions {
                let m = feed.get(p.market);
                let unit = 10i128.pow(m.decimals.into());
                let funding = median(five.iter().map(|&s| m.quotes[s - 1].funding));
                // floor(q * change / (10^d * 2^32)), 32 bits at a time.
                let change = (price(m) - i128::from(p.entry)) * Q32 - (funding - p.funding);
                let (high, low) = (change.div_euclid(Q32), change.rem_euclid(Q32));
                let q = i128::from(p.quantity);
                pnl += (q * high + (q * low).div_euclid(Q32)).div_euclid(unit);
                let notional = (i128::from(p.quantity.unsigned_abs()) * price(m) + unit - 1) / unit;
                margin += (notional * i128::from(m.rates[1]) + 9_999) / 10_000;
                penalty += (notional * i128::from(m.rates[2]) + 9_999) / 10_000;
            }
            worth.sides[usize::from(average)] = (equity + pnl, margin);
            (worth.pnl, worth.penalty) = (pnl, penalty);
        }
        if !worth.breached() {
            worth.penalty = 0;
        }
        worth
    }
}

/// A state at the signers' prices: its PnL and its penalty at the mark, and its
/// (equity, maintenance margin) at the mark and at the average.
struct Worth {
    pnl: i128,
    penalty: i128,
    sides: [(i128, i128); 2],
}

impl Worth {
    fn breached(&self) -> bool {
        self.sides.iter().all(|(equity, margin)| equity < margin)
    }
}

/// What a waterfall pays: of each asset the trader's, the clearing maker's and the
/// stakers' atoms, the satoshis it would seize, and each step's take.
struct Split {
    settle: [u64; 3],
    aux: Vec<[u64; 3]>,
    raw: u64,
    taken: Taken,
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Taken([[u64; 2]; 3], u64);

impl Taken {
    fn witness(&self) -> String {
        let Taken([a, b, c], sats) = self;
        format!("(({}, {}), ({}, {}), ({}, {}), {sats})", a[0], a[1], b[0], b[1], c[0], c[1])
    }
}

/// min(most, ceil(debt * unit / price)).
fn least(debt: i128, unit: i128, price: u64, most: u64) -> u64 {
    let atoms = debt.checked_mul(unit).map(|n| (n as u128).div_ceil(u128::from(price)));
    atoms.map_or(most, |n| n.min(u128::from(most)) as u64)
}

/// Section 5.3.2 of the specification, step by step, without the release bond.
/// `prices` has each auxiliary asset's and, unless nothing can be seized, Bitcoin's.
fn waterfall(s: &State, t: &Terms, pnl: i128, penalty: i128, prices: (&[u64], Option<u64>)) -> Split {
    let scale = i128::from(t.scale);
    let (mut trader, mut clearing) = (s.trader, s.reserve);
    let (mut senior, mut slack, mut first) = (0, 0, 0);
    if pnl >= 0 {
        let gain = (pnl / scale).min(i128::from(s.reserve)) as u64;
        (trader, clearing) = (trader + gain, clearing - gain);
    } else {
        first = least(-pnl, 1, t.scale.into(), trader);
        (trader, clearing) = (trader - first, clearing + first);
        senior = (-pnl - i128::from(first) * scale).max(0);
        slack = (i128::from(first) * scale + pnl).max(0);
    }
    let mut junior = (penalty - slack).max(0);
    let second = least(junior, 1, t.scale.into(), trader);
    junior = (junior - i128::from(second) * scale).max(0);
    let fifth = |n: u64| (u128::from(n) * 2_000 / 10_000) as u64;
    let settle = [trader - second, clearing + second - fifth(second), s.fees + fifth(second)];
    let mut taken = Taken([[first, second], [0; 2], [0; 2]], 0);
    let mut aux = vec![];
    for (i, (a, &price)) in t.aux.iter().zip(prices.0).enumerate() {
        let unit = 10i128.pow(a.decimals.into());
        let worth = |n: u64| (u128::from(n) * u128::from(price) / unit as u128) as i128;
        let first = least(senior, unit, price, a.balance);
        let slack = (worth(first) - senior).max(0);
        senior = (senior - worth(first)).max(0);
        junior = (junior - slack).max(0);
        let second = least(junior, unit, price, a.balance - first);
        junior = (junior - worth(second)).max(0);
        aux.push([a.balance - first - second, first + second - fifth(second), fifth(second)]);
        taken.0[i + 1] = [first, second];
    }
    if let (Some(price), Some(p)) = (prices.1, &s.pledge) {
        taken.1 = least(senior + junior, USD, price, p.sats);
    }
    Split { settle, aux, raw: taken.1, taken }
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
            payouts: ["trader payout", "clearing payout"].map(|who| sha(&[wallet(who).as_bytes()])),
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
            contests: [CONTEST.cmr(), h("perp-liq-contest")],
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
            let mut pledge = Pledge::new();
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

    fn contest_clock_data(&self, floor: u32) -> Vec<u8> {
        let data = [&self.companion()[..], &ANCHOR.cmr(), &self.set_hash(), &LIQ_CLOCK.cmr(), &self.trader, &self.clearing,
            &self.terms.watch_t.concat(), &self.terms.watch_l.concat(), &floor.to_be_bytes()].concat();
        assert_eq!(data.len(), 428);
        data
    }

    fn contest_clock(&self, floor: u32) -> TxOut {
        let data = self.contest_clock_data(floor);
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

    fn receipt_data(&self, r: Receipt, status: u8, expected: [u8; 32]) -> Vec<u8> {
        [&r.0[..], &self.binding(), &self.epoch.to_le_bytes(), &[r.1, r.2, status], &expected].concat()
    }

    fn receipt(&self, token: [u8; 32], r: Receipt, status: u8) -> TxOut {
        out(token, 1, covenant(&RECEIPT.cmr(), &self.receipt_data(r, status, [0; 32])).0)
    }

    fn fresh(&self) -> Receipt {
        Receipt(self.terms.static_hash, 0, 0)
    }

    /// seqdex/solvent-release-escrow with the whole release bond.
    fn release(&self) -> TxOut {
        let [trader, clearing] = self.terms.payouts;
        let h_rel = self.state.pledge.as_ref().unwrap().h_rel;
        let data = [self.settle, h_rel, clearing, trader].concat();
        out(self.settle, self.state.release_bond, covenant(&RELEASE.cmr(), &data).0)
    }
}

/// A contest of a vault, whose state is the vault's: the hop, the last
/// challenger's bond and output key, and the floor of its clock.
#[derive(Clone)]
struct Contest {
    v: Vault,
    hop: u32,
    bond: u64,
    refund: [u8; 32],
    floor: u32,
}

impl Contest {
    fn new(v: Vault) -> Self {
        Contest { v, hop: 0, bond: 0, refund: [0; 32], floor: NOW }
    }

    /// The same at a later hop, with the bond a challenge leaves there.
    fn at_hop(mut self, hop: u32) -> Self {
        (self.hop, self.bond) = (hop, bond(hop, self.v.terms.scale));
        self.refund = if self.bond > 0 { h("challenger") } else { [0; 32] };
        self
    }

    fn challenger(&self) -> [u8; 32] {
        if self.bond > 0 { sha(&[p2tr(&self.refund).as_bytes()]) } else { [0; 32] }
    }

    fn data(&self) -> Vec<u8> {
        let v = &self.v;
        let digest = v.state.digest(h("genesis"), v.id, v.epoch);
        let b = [&v.data()[..], &digest, &self.hop.to_le_bytes(), &self.bond.to_le_bytes(), &self.challenger()].concat();
        assert_eq!(b.len(), 403);
        b
    }

    fn principal(&self) -> (Script, ControlBlock) {
        covenant(&self.v.contests[0], &self.data())
    }

    fn coin(&self) -> TxOut {
        out(self.v.settle, self.v.total + self.bond, self.principal().0)
    }

    fn clock(&self) -> TxOut {
        self.v.contest_clock(self.floor)
    }

    fn liq_data(&self, votes: &[Vote], credit: u8) -> Vec<u8> {
        let mut data = self.data();
        for v in votes {
            data.push(v.index as u8);
            data.extend(v.time.to_le_bytes());
            data.extend(v.root);
        }
        data.push(credit);
        assert_eq!(data.len(), 589);
        data
    }

    fn liq_contest(&self, votes: &[Vote], credit: u8) -> TxOut {
        let amount = self.v.total + self.bond + self.v.terms.bond;
        out(self.v.settle, amount, covenant(&self.v.contests[1], &self.liq_data(votes, credit)).0)
    }

    fn payback(&self) -> TxOut {
        out(self.v.settle, self.bond, p2tr(&self.refund))
    }
}

/// The bond of hop `hop` in atoms: $10 to hop 2, and twice as much each hop to 16.
fn bond(hop: u32, scale: u8) -> u64 {
    match hop {
        0 | 1 => 0,
        _ => (1_000_000_000u64 << (hop.min(16) - 2)).div_ceil(scale.into()),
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
    /// The contest's own state, and the key the new bond goes back to.
    Challenge { held: Box<State>, refund: [u8; 32] },
    Liquidate { auth: Auth, votes: Vec<Vote>, receipt: Option<Receipt> },
    Finalize { votes: Vec<Vote>, receipt: Option<Receipt>, taken: Taken },
    Recover { receipt: Option<Receipt>, taken: Taken },
}

/// A spend of the contest, signed when it runs.
#[derive(Clone)]
struct Scene {
    c: Contest,
    /// The state the witness shows.
    state: State,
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
    /// Witness values in place of the contest's own.
    set: Vec<(&'static str, String)>,
    /// The contest's input.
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
        environment(&CONTEST, &self.tx, &self.utxos, self.at, &self.control_block)
    }

    fn sighash(&self) -> [u8; 32] {
        self.env().c_tx_env().sighash_all().to_byte_array()
    }

    fn votes(&mut self) -> &mut Vec<Vote> {
        match &mut self.way {
            Way::Liquidate { votes, .. } | Way::Finalize { votes, .. } => votes,
            _ => unreachable!(),
        }
    }

    fn taken(&mut self) -> &mut Taken {
        match &mut self.way {
            Way::Finalize { taken, .. } | Way::Recover { taken, .. } => taken,
            _ => unreachable!(),
        }
    }

    fn receipt(&self) -> Option<Receipt> {
        match &self.way {
            Way::Liquidate { receipt, .. } | Way::Finalize { receipt, .. } | Way::Recover { receipt, .. } | Way::Close(receipt) => *receipt,
            Way::Roll(_, receipt) => receipt.map(|r| r.0),
            Way::Challenge { .. } => None,
        }
    }

    /// The receipt a path that one side or anyone runs says there is.
    fn shown(&mut self) -> &mut Option<Receipt> {
        match &mut self.way {
            Way::Liquidate { receipt, .. } | Way::Finalize { receipt, .. } | Way::Recover { receipt, .. } => receipt,
            _ => unreachable!(),
        }
    }

    /// The signers each market is opened for: the first five to vote.
    fn five(&self) -> Vec<usize> {
        match &self.way {
            Way::Liquidate { votes, .. } | Way::Finalize { votes, .. } => votes.iter().map(|v| v.index).chain([7; 5]).take(5).collect(),
            _ => vec![],
        }
    }

    fn opening(&self, id: u16) -> String {
        self.feed.opening(id, self.opened.get(id), &self.five())
    }

    fn path(&self) -> String {
        let digest = self.sighash();
        let v = &self.c.v;
        let shown = self.signed_state.unwrap_or_else(|| self.state.digest(h("genesis"), v.id, v.epoch));
        let both = |keys: [u8; 2], digest| format!("({}, {})", sign(keys[0], digest), sign(keys[1], digest));
        let together = |way: String| format!("Left(({}, {}, {}, {way}))", self.state.positions(), both(self.state_keys, shown), both(self.tx_keys, digest));
        let alone = |step: String| format!("Right(({}, {step}))", v.terms.witness());
        let given = |votes: &[Vote]| {
            let keys = v.terms.keys();
            let votes: Vec<String> = (1..=7).map(|i| votes.iter().find(|v| v.index == i)
                .map_or("None".into(), |v| v.witness(keys[i - 1]))).collect();
            format!("{}, [{}]", self.c.floor, votes.join(", "))
        };
        let shows = |r: &Option<Receipt>| optional(*r, |r| r.witness());
        match &self.way {
            Way::Close(receipt) => together(format!("Left({})", shows(receipt))),
            Way::Roll(next, receipt) => together(format!("Right((({}, {}, {}, {}, {}, {}), {}))", x(&next.data_hash), x(&next.operator),
                next.expiry, next.delta, next.total, next.exit_fee, optional(*receipt, |(r, release)| format!("({}, {release})", r.witness())))),
            Way::Challenge { held, refund } => alone(format!("Left(({}, {}, ({}, {}), {}, {}))", self.state.positions(),
                both(self.state_keys, shown), held.head(), held.positions(), x(refund), self.c.floor)),
            Way::Liquidate { auth, votes, receipt } => alone(format!("Right(Left(({}, {}, Left({}))))", given(votes), shows(receipt), auth.witness(digest))),
            Way::Finalize { votes, receipt, taken } => alone(format!("Right(Left(({}, {}, Right({}))))", given(votes), shows(receipt), taken.witness())),
            Way::Recover { receipt, taken } => alone(format!("Right(Right(({}, {}, {})))", self.state.positions(), shows(receipt), taken.witness())),
        }
    }

    fn witness(&self) -> Vec<(&'static str, String)> {
        let (c, v) = (&self.c, &self.c.v);
        let priced = matches!(self.way, Way::Liquidate { .. } | Way::Finalize { .. });
        let market = |open: bool, id: Option<u16>| match id {
            Some(id) if open && priced => format!("Some({})", self.opening(id)),
            _ => "None".into(),
        };
        let aux = |i: usize| v.terms.aux.get(i).map(|a| a.market);
        let book = if priced {
            self.state.positions.iter().map(|p| format!("({}, {})", p.witness(), self.opening(p.market))).collect()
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
            ("STATE_DIGEST", x(&v.state.digest(h("genesis"), v.id, v.epoch))),
            ("HOP_LE", x(&c.hop.to_le_bytes())),
            ("CHALLENGER_BOND_LE", x(&c.bond.to_le_bytes())),
            ("CHALLENGER_SPK_HASH", x(&c.challenger())),
            ("PRINCIPAL_CMRS", format!("({}, {})", x(&VAULT.cmr()), x(&v.contests[1]))),
            ("STATE", self.state.head()),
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
        run(&CONTEST, &self.witness(), &self.env())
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
        self.change(&what("a blinded amount"), |s| s.tx.output[i].value = blind_amount);
        self.change(&what("an atom less"), |s| s.tx.output[i].value = Amount::Explicit(atoms - 1));
        self.change(&what("an atom more"), |s| s.tx.output[i].value = Amount::Explicit(atoms + 1));
        self.change(&what("another asset"), |s| s.tx.output[i].asset = asset(h("USDT")));
        self.change(&what("a nonce"), |s| s.tx.output[i].nonce = nonce());
        self.change(&what("another script"), |s| s.tx.output[i].script_pubkey = wallet("thief"));
        self.change(&what("missing"), |s| s.tx.output.truncate(i));
    }

    /// The program reads input i, which is exactly this coin, explicit, with no
    /// annex and no issuance.
    #[track_caller]
    fn input_is_fixed(&self, i: usize) {
        let held = self.utxos[i].clone();
        let (blind_asset, blind_amount) = blinded(held.asset, held.value);
        let what = |w: &str| format!("input {i}: {w}");
        self.change(&what("an annex"), |s| s.tx.input[i].witness.script_witness = vec![vec![], vec![0x50, 1, 2, 3]]);
        self.change(&what("a blinded asset"), |s| s.utxos[i].asset = blind_asset);
        self.change(&what("a blinded amount"), |s| s.utxos[i].value = blind_amount);
        for issued in issuances() {
            self.change(&what("an issuance"), |s| s.tx.input[i].asset_issuance = issued);
        }
    }

    /// Input i is exactly this coin, and no other amount, asset or script.
    #[track_caller]
    fn coin_is_fixed(&self, i: usize) {
        self.input_is_fixed(i);
        let Amount::Explicit(atoms) = self.utxos[i].value else { panic!() };
        let what = |w: &str| format!("input {i}: {w}");
        self.change(&what("an atom more"), |s| s.utxos[i].value = Amount::Explicit(atoms + 1));
        self.change(&what("another asset"), |s| s.utxos[i].asset = asset(h("USDT")));
        self.change(&what("another script"), |s| s.utxos[i].script_pubkey = wallet("anyone"));
    }

    /// The input that holds this coin.
    #[track_caller]
    fn holds(&self, coin: &TxOut) -> usize {
        self.utxos.iter().position(|c| c == coin).unwrap()
    }

    fn vault_values(&self) -> Vec<(&'static str, String)> {
        let v = &self.c.v;
        vec![("VAULT_TOKEN_ASSET", x(&v.token)), ("VAULT_ID", x(&v.id)), ("FUNDING_EPOCH", v.epoch.to_string()),
            ("PRINCIPAL_CMR_SET_HASH", x(&v.set_hash()))]
    }

    /// Runs the companions beside the contest over this transaction, each in its
    /// own program: the anchor goes to `next`, or burns both atoms at `burn`, and
    /// the clock takes the outcome that goes with it.
    #[track_caller]
    fn companions_agree(&self, next: Result<(u64, [u8; 32], Vec<u8>), u32>, clock: &str) {
        let (c, v) = (&self.c, &self.c.v);
        let anchor = self.holds(&v.anchor(1));
        let (_, cb) = covenant(&ANCHOR.cmr(), &v.anchor_data());
        let mut w = self.vault_values();
        w.extend([
            ("PRINCIPAL_CMRS", format!("({}, {}, {})", x(&VAULT.cmr()), x(&v.contests[0]), x(&v.contests[1]))),
            ("PRINCIPAL", format!("({}, {})", x(&v.contests[0]), x(&tagged("TapData", &[&c.data()])))),
            ("PATH", match next {
                Ok((epoch, cmr, data)) => format!("Left(({epoch}, ({}, {})))", x(&cmr), x(&tagged("TapData", &[&data]))),
                Err(burn) => format!("Right({burn})"),
            }),
        ]);
        run(&ANCHOR, &w, &environment(&ANCHOR, &self.tx, &self.utxos, anchor, &cb)).unwrap_or_else(|e| panic!("anchor: {e}"));

        let i = self.holds(&c.clock());
        let (_, cb) = covenant(&CONTEST_CLOCK.cmr(), &v.contest_clock_data(c.floor));
        let mut w = self.vault_values();
        w.extend([("ANCHOR_CMR", x(&ANCHOR.cmr())), ("LIQ_INIT_CLOCK_CMR", x(&LIQ_CLOCK.cmr())), ("X_T", x(&v.trader)), ("X_L", x(&v.clearing))]);
        w.extend(["WT_T_1", "WT_T_2", "WT_T_3"].into_iter().zip(v.terms.watch_t.iter().map(|k| x(k))));
        w.extend(["WT_L_1", "WT_L_2", "WT_L_3"].into_iter().zip(v.terms.watch_l.iter().map(|k| x(k))));
        w.extend([("T_FLOOR", c.floor.to_string()), ("PATH", format!("Right(({anchor}, {clock}))"))]);
        run(&CONTEST_CLOCK, &w, &environment(&CONTEST_CLOCK, &self.tx, &self.utxos, i, &cb)).unwrap_or_else(|e| panic!("clock: {e}"));

        for a in v.terms.aux.iter().filter(|a| a.balance > 0) {
            let coin = v.escrow(a.asset, a.balance);
            let Some(i) = self.utxos.iter().position(|c| *c == coin) else { continue };
            let (_, cb) = covenant(&ESCROW.cmr(), &v.escrow_data(a.asset));
            let mut w = self.vault_values();
            w.extend([("ANCHOR_CMR", x(&ANCHOR.cmr())), ("AUX_ASSET", x(&a.asset)), ("X_T", x(&v.trader)), ("X_L", x(&v.clearing)),
                ("PATH", format!("Left({anchor})"))]);
            run(&ESCROW, &w, &environment(&ESCROW, &self.tx, &self.utxos, i, &cb)).unwrap_or_else(|e| panic!("escrow: {e}"));
        }
    }

    /// Runs the receipt over this transaction: it goes to output `to` by this move.
    #[track_caller]
    fn receipt_agrees(&self, to: usize, step: &str) {
        let v = &self.c.v;
        let r = self.receipt().unwrap();
        let (i, anchor) = (self.holds(&v.receipt(v.pledge_token.unwrap(), r, 0)), self.holds(&v.anchor(1)));
        let (_, cb) = covenant(&RECEIPT.cmr(), &v.receipt_data(r, 0, [0; 32]));
        let keys: Vec<String> = v.terms.keys().iter().map(|k| x(k)).collect();
        let own = v.state.pledge.as_ref().unwrap().witness();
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

    // --- What an end pays ---

    /// What this spend's waterfall comes to.
    fn split(&self) -> Split {
        let v = &self.c.v;
        let receipt = self.receipt();
        match &self.way {
            Way::Finalize { .. } => {
                let worth = v.state.worth(&v.terms, &self.feed, &self.five(), receipt.is_some_and(|r| r.1 == 0));
                let mark = |id: u16| median(self.five().iter().map(|&s| self.feed.get(id).quotes[s - 1].mark));
                let prices: Vec<u64> = v.terms.aux.iter().map(|a| mark(a.market)).collect();
                waterfall(&v.state, &v.terms, worth.pnl, worth.penalty, (&prices, receipt.filter(|r| r.2 == 0).map(|_| mark(0))))
            }
            _ => {
                let prices: Vec<u64> = v.state.aux.iter().map(|a| a.0).collect();
                waterfall(&v.state, &v.terms, v.state.pnl, 0, (&prices, None))
            }
        }
    }

    /// Every payment after the burn, in order.
    fn payments(&self, split: &Split) -> Vec<TxOut> {
        let (c, v) = (&self.c, &self.c.v);
        let drip = Script::from(unhex(DRIP_SCRIPT));
        let shares = |id: [u8; 32], atoms: [u64; 3]| {
            let to = [wallet("trader payout"), wallet("clearing payout"), drip.clone()];
            atoms.into_iter().zip(to).map(|(n, to)| out(id, n, to)).collect::<Vec<_>>()
        };
        let mut all = vec![];
        let mut settle = split.settle;
        let mut release = None;
        if let Some(r) = self.receipt() {
            let pledge = v.state.pledge.as_ref().unwrap();
            let seized = split.raw >= 330;
            let data = if seized { v.receipt_data(r, 2, pledge.sha_outputs(split.raw)) } else { v.receipt_data(r, 1, [0; 32]) };
            all.push(out(pledge.token, 1, covenant(&RECEIPT.cmr(), &data).0));
            if seized { settle[1] += v.state.release_bond } else { release = Some(v.release()) }
        }
        all.extend(shares(v.settle, settle));
        all.extend(release);
        all.push(c.payback());
        v.terms.aux.iter().zip(&split.aux).for_each(|(a, &split)| all.extend(shares(a.asset, split)));
        all.retain(|o| o.value != Amount::Explicit(0));
        // Nothing of the vault's is made or lost.
        let paid: u64 = all.iter().filter(|o| o.asset == asset(v.settle)).map(|o| o.value.explicit().unwrap()).sum();
        assert_eq!(paid, v.total + c.bond);
        all
    }

    /// The outputs as the witness, the prices and the contest give them.
    fn follow(&mut self) {
        let v = self.c.v.clone();
        if let Way::Finalize { .. } | Way::Recover { .. } = self.way {
            let split = self.split();
            *self.taken() = split.taken;
            let burn = out(v.token, 2, op_return());
            self.tx.output = match self.way {
                Way::Recover { .. } => [burn].into_iter().chain(self.payments(&split)).collect(),
                _ => {
                    let mut all = vec![filler(); 11];
                    all[0] = burn;
                    (1..6).for_each(|i| all[2 * i] = self.utxos[i].clone());
                    for (i, payment) in self.payments(&split).into_iter().enumerate() {
                        match i {
                            0..5 => all[2 * i + 1] = payment,
                            _ => all.push(payment),
                        }
                    }
                    all
                }
            };
            self.tx.output.push(fee());
        }
        if let Way::Liquidate { votes, receipt, .. } = &self.way {
            let credit = receipt.map_or(0, |r| 1 ^ r.1);
            self.tx.output[0] = self.c.liq_contest(votes, credit);
            self.tx.output[1] = v.anchor(1);
            self.tx.output[3] = v.liq_clock(votes.iter().map(|v| v.time).min().unwrap(), 0);
            if let Some(r) = *receipt {
                self.tx.output[9] = v.receipt(v.pledge_token.unwrap(), r, 0);
            }
            (1..6).for_each(|i| self.tx.output[2 * i] = self.utxos[i].clone());
        }
    }

    /// A change that the outputs follow.
    fn following(&self, f: impl FnOnce(&mut Self)) -> Self {
        self.with(|s| {
            f(s);
            s.follow();
        })
    }
}

/// The contest and its anchor, outputs 0 and 1 of one transaction, its clock and a
/// sponsor of the network fee.
fn scene(c: &Contest, way: Way, output: Vec<TxOut>) -> Scene {
    Scene {
        c: c.clone(),
        state: c.v.state.clone(),
        way,
        tx: Transaction { version: 2, lock_time: LockTime::ZERO, input: vec![input("exit", 0), input("exit", 1), input("exit", 3), input("sponsor", 0)], output },
        utxos: vec![c.coin(), c.v.anchor(1), c.clock(), sponsor()],
        feed: markets(),
        opened: markets(),
        opens: [true; 3],
        state_keys: [X_T, X_L],
        tx_keys: [X_T, X_L],
        signed_state: None,
        set: vec![],
        at: 0,
        control_block: c.principal().1,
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

/// The blocks input 0 has waited, as its sequence states them.
fn wait(s: &mut Scene, blocks: u16) {
    s.tx.input[0].sequence = Sequence::from_consensus(blocks.into());
}

// --- The paths ---

fn close(c: &Contest) -> Scene {
    let v = &c.v;
    let token = v.pledge_token;
    let mut outputs = vec![out(v.settle, v.total - v.state.fees, wallet("parties")), out(v.token, 2, op_return())];
    outputs.extend(token.map(|t| v.receipt(t, v.fresh(), 1)));
    outputs.extend([drip(v, v.state.fees), c.payback()].into_iter().filter(|o| o.value != Amount::Explicit(0)));
    outputs.push(fee());
    let mut s = scene(c, Way::Close(token.map(|_| v.fresh())), outputs);
    if let Some(t) = token {
        insert(&mut s, 3, "receipt", v.receipt(t, v.fresh(), 0));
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
fn roll(c: &Contest, release: bool) -> Scene {
    let v = &c.v;
    let mut next = following(v);
    let mut outputs = vec![];
    if let Some(t) = v.pledge_token {
        outputs.push(if release { v.receipt(t, v.fresh(), 1) } else { next.receipt(t, v.fresh(), 0) });
        if release {
            next.pledge_token = None;
        }
    }
    if v.state.fees >= 1_441 {
        outputs.push(drip(v, v.state.fees));
    }
    if c.bond > 0 {
        outputs.push(c.payback());
    }
    outputs.push(fee());
    outputs.splice(0..0, [next.coin(), next.anchor(2)]);
    let mut s = scene(c, Way::Roll(next.into(), v.pledge_token.map(|_| (v.fresh(), release))), outputs);
    if let Some(t) = v.pledge_token {
        insert(&mut s, 3, "receipt", v.receipt(t, v.fresh(), 0));
    }
    s
}

/// What a higher state leaves the contest as.
fn raised(c: &Contest, state: State, refund: [u8; 32]) -> Contest {
    let hop = c.hop.saturating_add(1);
    let floor = c.floor.max(state.time);
    let mut v = c.v.clone();
    v.state = state;
    Contest { v, hop, bond: bond(hop, c.v.terms.scale), refund, floor }
}

fn challenge(c: &Contest, state: State) -> Scene {
    let refund = h("new challenger");
    let next = raised(c, state.clone(), refund);
    let slashed = if c.bond > 0 { drip(&c.v, c.bond) } else { filler() };
    let outputs = vec![next.coin(), next.v.anchor(1), slashed, next.clock(), fee()];
    let mut s = scene(c, Way::Challenge { held: c.v.state.clone().into(), refund }, outputs);
    s.state = state;
    if next.bond > 0 {
        append(&mut s, "bond", out(c.v.settle, next.bond, wallet("challenger")));
    }
    s
}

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

/// A spend at these markets' prices: the beacons at inputs 1 to 5, the anchor, the
/// clock, a receipt and the escrows. Nothing says yet where it goes.
fn priced(c: &Contest, feed: &Feed, flags: Option<Receipt>, way: impl FnOnce(Vec<Vote>, Option<Receipt>) -> Way) -> Scene {
    let v = &c.v;
    let receipt = v.pledge_token.map(|_| flags.unwrap_or(v.fresh()));
    let votes = votes(feed, FIVE);
    let mut s = scene(c, way(votes.clone(), receipt), vec![filler(); 11]);
    (s.feed, s.opened) = (feed.clone(), feed.clone());
    for (i, a) in v.terms.aux.iter().enumerate() {
        s.opens[i] = a.balance > 0;
    }
    let liquidates = matches!(s.way, Way::Liquidate { .. });
    s.opens[2] = receipt.is_some_and(|r| if liquidates { r.1 == 0 } else { r.2 == 0 });
    for (i, vote) in votes.iter().enumerate() {
        insert(&mut s, i + 1, &format!("beacon {i}"), out(v.terms.signers[vote.index - 1].1, 1, vote.script()));
    }
    collateral(&mut s);
    s
}

/// The receipt and the escrows, as the last inputs.
fn collateral(s: &mut Scene) {
    let v = s.c.v.clone();
    if let (Some(t), Some(r)) = (v.pledge_token, s.receipt()) {
        append(s, "receipt", v.receipt(t, r, 0));
    }
    for (c, a) in v.terms.aux.iter().enumerate().filter(|(_, a)| a.balance > 0) {
        append(s, &format!("escrow {c}"), v.escrow(a.asset, a.balance));
    }
}

fn liquidation(c: &Contest, feed: &Feed, auth: Auth) -> Scene {
    liquidation_with(c, feed, auth, None)
}

fn liquidation_with(c: &Contest, feed: &Feed, auth: Auth, flags: Option<Receipt>) -> Scene {
    let v = &c.v;
    let mut s = priced(c, feed, flags, |votes, receipt| Way::Liquidate { auth, votes, receipt });
    for (c, a) in v.terms.aux.iter().enumerate().filter(|(_, a)| a.balance > 0) {
        s.tx.output[5 + 2 * c] = v.escrow(a.asset, a.balance);
    }
    append(&mut s, "bond", out(v.settle, v.terms.bond, wallet("clearing")));
    s.tx.output.push(fee());
    s.tx.lock_time = LockTime::from_consensus(NOW);
    s.follow();
    s
}

fn finalization(c: &Contest, feed: &Feed) -> Scene {
    finalization_with(c, feed, None)
}

fn finalization_with(c: &Contest, feed: &Feed, flags: Option<Receipt>) -> Scene {
    let mut s = priced(c, feed, flags, |votes, receipt| Way::Finalize { votes, receipt, taken: Taken([[0; 2]; 3], 0) });
    wait(&mut s, [120, 60, 30][c.hop.min(2) as usize]);
    s.follow();
    s
}

fn finalize(c: &Contest) -> Scene {
    finalization(c, &markets())
}

fn recovery(c: &Contest) -> Scene {
    recovery_with(c, None)
}

fn recovery_with(c: &Contest, flags: Option<Receipt>) -> Scene {
    let receipt = c.v.pledge_token.map(|_| flags.unwrap_or(c.v.fresh()));
    let mut s = scene(c, Way::Recover { receipt, taken: Taken([[0; 2]; 3], 0) }, vec![]);
    collateral(&mut s);
    wait(&mut s, 7_200);
    s.follow();
    s
}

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

/// Every kind of collateral, n positions, and this realized PnL.
fn everything(n: u16, pnl: i128) -> Contest {
    Contest::new(Vault::new().with_pledge().with_aux(&[500, 900]).change(|v| {
        v.state.positions = portfolio(n);
        v.state.pnl = pnl;
    }))
}

const CLEARING: Auth = Auth::Party(X_L);

fn plain() -> Contest {
    Contest::new(Vault::new())
}

fn higher(c: &Contest) -> State {
    State { seq: c.v.state.seq + 1, ..c.v.state.clone() }
}

fn fees(fees: u64) -> Contest {
    Contest::new(Vault::new().change(|v| v.state.fees = fees))
}

/// A contest whose state is far above its margin.
fn solvent() -> Contest {
    Contest::new(Vault::new().with_pledge().with_aux(&[500, 900]).change(|v| v.state.trader = 50_000_000_000))
}

fn sets(s: &Scene, name: &'static str) -> Vec<(&'static str, String)> {
    s.witness().into_iter().filter(|(n, _)| *n == name).collect()
}

// --- From the vault ---

/// The vault's own program makes this contest, with the clock and the anchor this
/// one is spent beside.
#[test]
fn the_vault_makes_this_contest() {
    for v in [Vault::new(), Vault::new().with_pledge()] {
        let c = Contest::new(v.clone());
        let (spk, cb) = covenant(&VAULT.cmr(), &v.data());
        let coin = out(v.settle, v.total, spk);
        let (tx, utxos) = (
            Transaction {
                version: 2,
                lock_time: LockTime::from_consensus(NOW),
                input: vec![input("funding", 0), input("funding", 1), input("sponsor", 0)],
                output: vec![c.coin(), v.anchor(1), filler(), c.clock(), fee()],
            },
            vec![coin, v.anchor(2), sponsor()],
        );
        let env = environment(&VAULT, &tx, &utxos, 0, &cb);
        let digest = v.state.digest(h("genesis"), v.id, v.epoch);
        let mut w: Vec<_> = close(&c).witness().into_iter().take(16).collect();
        w.extend([
            ("CONTEST_CMRS", format!("({}, {})", x(&CONTEST.cmr()), x(&v.contests[1]))),
            ("STATE", format!("({}, ({}, {}))", v.state.head(), sign(X_T, digest), sign(X_L, digest))),
            ("PATH", format!("Right(Left(({}, {}, Left({}))))", v.state.positions(), v.terms.witness(),
                Auth::Party(X_T).witness(env.c_tx_env().sighash_all().to_byte_array()))),
            ("COLLATERAL", "(None, None, None)".into()),
            ("BOOK", sixteen(vec![])),
        ]);
        run(&VAULT, &w, &env).unwrap_or_else(|e| panic!("vault: {e}"));
        finalize(&c).accepted();
    }
}

// --- What every path reads first ---

/// The data, the coin, and the anchor at input `anchor`.
#[track_caller]
fn opens_the_contest(s: &Scene, anchor: usize) {
    s.accepted();
    for (name, value) in s.witness().into_iter().take(20) {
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
    let (vault, liq) = (VAULT.cmr(), s.c.v.contests[1]);
    for (why, a, b) in [("the roots in the other order", liq, vault), ("another vault's root", h("other"), liq), ("another liquidation's root", vault, h("other"))] {
        s.change(why, |s| s.set = vec![("PRINCIPAL_CMRS", format!("({}, {})", x(&a), x(&b)))]);
    }
    // A set that has this program in another place, whose coin is otherwise right.
    s.change("a set with this program first", |s| {
        let mut data = s.c.data();
        let set = sha(&[&CONTEST.cmr(), &VAULT.cmr(), &s.c.v.contests[1]]);
        data[168..200].copy_from_slice(&set);
        (s.utxos[0].script_pubkey, s.control_block) = covenant(&CONTEST.cmr(), &data);
        s.set = vec![("CMR_SET_HASH", x(&set))];
    });
    // The numbers are little-endian in the data.
    for at in [32..40, 200..204, 204..206, 238..246, 246..254, 319..327, 359..363, 363..371] {
        let mut data = s.c.data();
        data[at.clone()].reverse();
        if data != s.c.data() {
            s.change(&format!("bytes {at:?} the other way"), |s| (s.utxos[0].script_pubkey, s.control_block) = covenant(&CONTEST.cmr(), &data));
        }
    }

    let held = s.c.v.total + s.c.bond;
    s.change("a coin of an atom less", |s| s.utxos[0].value = Amount::Explicit(held - 1));
    s.change("a coin of an atom more", |s| s.utxos[0].value = Amount::Explicit(held + 1));
    s.change("a coin of another asset", |s| s.utxos[0].asset = asset(h("USDT")));
    s.change("a contest that is not output 0", |s| s.tx.input[0].previous_output.vout = 2);
    s.change("an anchor of another transaction", |s| s.tx.input[anchor].previous_output = OutPoint::new(Txid::from_byte_array(h("other")), 1));
    s.change("an anchor that is not output 1", |s| s.tx.input[anchor].previous_output.vout = 2);
    s.change("no anchor", |s| s.utxos[anchor] = sponsor());
    s.change("an anchor with both atoms", |s| s.utxos[anchor].value = Amount::Explicit(2));
    s.change("another token in the anchor", |s| s.utxos[anchor].asset = asset(h("USDT")));
    s.change("an earlier epoch's anchor", |s| s.utxos[anchor] = Vault { epoch: s.c.v.epoch - 1, ..s.c.v.clone() }.anchor(1));
    s.input_is_fixed(anchor);
    s.input_is_fixed(0);
    let end = s.tx.input.len() - 1;
    s.change("the contest at another input", |s| {
        s.tx.input.swap(0, end);
        s.utxos.swap(0, end);
        // What input 0 holds looks the same.
        s.utxos[0] = out(s.c.v.settle, held, wallet("anyone"));
        s.at = end;
    });
}

/// The clock at input i is the contest's own.
#[track_caller]
fn reads_the_clock(s: &Scene, i: usize) {
    s.coin_is_fixed(i);
    let c = s.c.clone();
    s.change("a clock with an earlier floor", |s| s.utxos[i] = Contest { floor: NOW - 1, ..c.clone() }.clock());
    s.change("a floor the clock does not have", |s| s.c.floor -= 1);
    s.change("the next epoch's clock", |s| s.utxos[i] = Vault { epoch: c.v.epoch + 1, ..c.v.clone() }.contest_clock(c.floor));
    s.change("the liquidation's clock", |s| s.utxos[i] = c.v.liq_clock(c.floor, 0));
}

/// The inputs a path that anyone's coins may join must refuse. `moves` says
/// whether the collateral is spent here.
fn refuses_other_coins(s: &Scene, moves: bool) {
    let v = s.c.v.clone();
    let join = |coin: TxOut| s.with(|s| append(s, "extra", coin));
    join(sponsor()).accepted();
    join(out(h("AAPL"), 5, wallet("anyone"))).accepted();
    for (asset, amount) in [(h("AAPL"), 1), (h("SEQ"), 7), (h("USDT"), 1), (v.settle, 1)] {
        join(v.escrow(asset, amount)).refused("another escrow of this epoch");
    }
    for a in &v.terms.aux {
        join(v.escrow(a.asset, a.balance)).refused("an escrow once more");
    }
    join(Vault { epoch: v.epoch + 1, ..v.clone() }.escrow(h("AAPL"), 1)).accepted();
    if let Some(t) = v.pledge_token {
        join(v.receipt(t, v.fresh(), 0)).refused("the receipt once more");
        join(out(t, 1, wallet("anyone"))).refused("the pledge's token elsewhere");
    }
    let (blind, _) = blinded(asset(h("SEQ")), Amount::Explicit(50));
    join(TxOut { asset: blind, ..sponsor() }).refused("a blinded coin");
    join(sponsor()).change("an issuance at the last input", |s| {
        s.tx.input.last_mut().unwrap().asset_issuance = issuance(Amount::Explicit(1), Amount::Null);
    });
    let full = |n: usize| s.with(|s| (s.tx.input.len()..n).for_each(|i| append(s, &format!("extra {i}"), sponsor())));
    full(16).accepted();
    full(17).refused("17 inputs");
    if !moves {
        return;
    }
    for a in v.terms.aux.iter().filter(|a| a.balance > 0) {
        let i = s.holds(&v.escrow(a.asset, a.balance));
        s.coin_is_fixed(i);
        s.change("an escrow with an atom less", |s| s.utxos[i].value = Amount::Explicit(a.balance - 1));
        s.change("no escrow", |s| s.utxos[i] = sponsor());
        s.change("the escrow's epoch little-endian", |s| s.utxos[i] = Vault { epoch: v.epoch.swap_bytes(), ..v.clone() }.escrow(a.asset, a.balance));
    }
    if let Some(t) = v.pledge_token {
        let i = s.holds(&v.receipt(t, s.receipt().unwrap(), 0));
        s.coin_is_fixed(i);
        s.change("no receipt", |s| s.utxos[i] = sponsor());
        s.change("a receipt that was released", |s| s.utxos[i] = v.receipt(t, v.fresh(), 1));
        s.change("a receipt of the next epoch", |s| s.utxos[i] = following(&v).receipt(t, v.fresh(), 0));
        s.change("a receipt whose credit expired, said to count", |s| s.utxos[i] = v.receipt(t, Receipt(v.terms.static_hash, 1, 0), 0));
        s.change("a receipt whose seizure expired, said not to have", |s| s.utxos[i] = v.receipt(t, Receipt(v.terms.static_hash, 1, 1), 0));
        // The outputs follow these, so that only the receipt is wrong.
        let other = Receipt(h("other"), 0, 0);
        s.following(|s| {
            s.utxos[i] = v.receipt(t, other, 0);
            *s.shown() = Some(other);
        })
        .refused("another pledge's receipt");
        s.change("the receipt not mentioned", |s| *s.shown() = None);
        let without = s.with(|s| {
            s.tx.input.remove(i);
            s.utxos.remove(i);
            *s.shown() = None;
        });
        match s.way {
            Way::Liquidate { .. } => without.following(|s| (s.opens[2], s.tx.output[9]) = (false, filler())),
            _ => without.with(|s| s.tx.output.retain(|o| o.asset != asset(t) && *o != v.release())),
        }
        .refused("the receipt nowhere");
    }
}

/// A state both signed, for this vault and epoch.
#[track_caller]
fn both_sign_the_state(s: &Scene) {
    let (v, state) = (&s.c.v, &s.state);
    for (why, keys) in [("the trader alone", [X_T, X_T]), ("the clearing maker alone", [X_L, X_L]), ("a stranger", [STRANGER, X_L]),
        ("signatures in the other order", [X_L, X_T])] {
        s.change(&format!("the state by {why}"), |s| s.state_keys = keys);
    }
    for (why, digest) in [
        ("for another chain", state.digest(h("other"), v.id, v.epoch)),
        ("for another vault", state.digest(h("genesis"), h("other"), v.epoch)),
        ("for another epoch", state.digest(h("genesis"), v.id, v.epoch + 1)),
        ("with the epoch big-endian", state.digest(h("genesis"), v.id, v.epoch.swap_bytes())),
        ("later in the sequence", State { seq: state.seq + 1, ..state.clone() }.digest(h("genesis"), v.id, v.epoch)),
    ] {
        s.change(&format!("a state signed {why}"), |s| s.signed_state = Some(digest));
    }
}

// --- Together ---

fn burned(s: &Scene, i: u32) {
    s.accepted();
    s.companions_agree(Err(i), &format!("Right(Right({i}))"));
}

#[test]
fn the_parties_end_it() {
    for f in [0, 1, 1_440, 1_441] {
        for hop in [0, 1, 2, 7] {
            let mut c = fees(f).at_hop(hop);
            c.v.floor = c.v.floor.min(f);
            let s = close(&c);
            burned(&s, 1);
            // The drip and then the challenger, each at the next output.
            let bond = 2 + usize::from(f > 0);
            assert_eq!(s.tx.output[bond] == c.payback(), hop >= 2);
        }
    }
    let s = close(&fees(700).at_hop(2));
    opens_the_contest(&s, 1);
    both_sign_the_state(&s);
    (1..4).for_each(|i| s.output_is_fixed(i));
    s.change("one atom burned", |s| s.tx.output[1].value = Amount::Explicit(1));
    s.change("the bond before the drip", |s| s.tx.output.swap(2, 3));
    s.with(|s| s.tx.output[0] = out(h("USDT"), 9, wallet("anyone"))).accepted();
    // No wait, whatever the sequence says.
    s.with(|s| s.tx.input[0].sequence = Sequence::MAX).accepted();
    for (why, keys) in [("the trader twice", [X_T, X_T]), ("the clearing maker twice", [X_L, X_L]), ("a stranger", [X_T, STRANGER]),
        ("the operator", [9, X_L]), ("each in the other's place", [X_L, X_T])] {
        s.change(&format!("signed by {why}"), |s| s.tx_keys = keys);
    }
    let path = sets(&s, "PATH");
    s.change("a signature over another transaction", |s| {
        s.tx.output[0].value = Amount::Explicit(1);
        s.set = path;
    });
    close(&fees(20)).accepted();
    close(&fees(19)).refused("fees below the floor");
}

/// The parties end it with any state they signed, whatever the contest's.
#[test]
fn the_parties_end_it_with_any_state() {
    let c = plain().at_hop(3);
    for seq in [0, 40, 41, 42, u64::MAX] {
        let s = close(&c).with(|s| {
            s.state = State { seq, fees: 900, reserve: s.state.reserve - 200, ..s.state.clone() };
            s.tx.output[2] = drip(&s.c.v, 900);
        });
        burned(&s, 1);
    }
    let s = close(&c);
    s.change("a state of an atom more", |s| s.state.reserve += 1);
    s.change("a state of an atom less", |s| s.state.reserve -= 1);
    s.change("buckets that sum to the coin past 2^64", |s| (s.state.trader, s.state.reserve) = (s.c.v.total - 699, u64::MAX));
    s.change("the challenger's bond among the buckets", |s| s.state.reserve += s.c.bond);
}

#[test]
fn a_pledge_is_released_when_they_end_it() {
    let c = Contest::new(Vault::new().with_pledge()).at_hop(2);
    let (v, token) = (c.v.clone(), c.v.pledge_token.unwrap());
    let s = close(&c);
    opens_the_contest(&s, 1);
    burned(&s, 1);
    s.receipt_agrees(2, "Right(None)");
    (1..5).for_each(|i| s.output_is_fixed(i));
    s.coin_is_fixed(3);
    s.change("no receipt shown", |s| s.way = Way::Close(None));
    for (why, r, status) in [("still ACTIVE", v.fresh(), 0), ("CERTIFIED", v.fresh(), 2), ("its credit expired on the way", Receipt(v.terms.static_hash, 1, 0), 1)] {
        s.change(&format!("the receipt {why}"), |s| s.tx.output[2] = v.receipt(token, r, status));
    }
    s.change("the receipt at the next epoch", |s| s.tx.output[2] = following(&v).receipt(token, v.fresh(), 1));
    s.change("a receipt that is not ACTIVE", |s| s.utxos[3] = v.receipt(token, v.fresh(), 1));
    let expired = Receipt(v.terms.static_hash, 1, 1);
    s.with(|s| {
        s.way = Way::Close(Some(expired));
        (s.utxos[3], s.tx.output[2]) = (v.receipt(token, expired, 0), v.receipt(token, expired, 1));
    })
    .accepted();
    let p = plain();
    close(&p).change("a receipt of no pledge", |s| s.way = Way::Close(Some(p.v.fresh())));
    // The state has the vault's own pledge, and only when it has one.
    s.change("a state without the pledge", |s| {
        (s.state.pledge, s.state.reserve, s.state.release_bond) = (None, s.state.reserve + s.state.release_bond, 0);
    });
    s.change("a state with another pledge's token", |s| s.state.pledge.as_mut().unwrap().token = h("other"));
    s.change("a vault whose data denies the pledge it names", |s| {
        let mut data = s.c.data();
        data[286] = 0;
        (s.utxos[0].script_pubkey, s.control_block) = covenant(&CONTEST.cmr(), &data);
        s.set = vec![("PLEDGE_PRESENT", "0".into())];
        s.way = Way::Close(None);
        s.tx.output.remove(2);
    });
    close(&p).change("a state with a pledge and a vault without", |s| {
        s.state.pledge = v.state.pledge.clone();
        (s.state.reserve, s.state.release_bond) = (s.state.reserve - 150_000_000, 150_000_000);
    });
}

fn lands_on(s: &Scene, next: &Vault) {
    s.accepted();
    s.companions_agree(Ok((next.epoch, VAULT.cmr(), next.data())), &format!("Right(Left({}))", next.epoch));
}

/// A change to the next vault that the witness and outputs 0 and 1 follow.
fn roll_to(s: &Scene, f: impl FnOnce(&mut Vault)) -> Scene {
    s.with(|s| {
        let Way::Roll(next, _) = &mut s.way else { unreachable!() };
        f(next);
        (s.tx.output[0], s.tx.output[1]) = (next.coin(), next.anchor(2));
    })
}

#[test]
fn the_vault_goes_on() {
    for f in [20, 1_440, 1_441, 5_000_000] {
        for hop in [0, 2] {
            let s = roll(&fees(f).at_hop(hop), false);
            let Way::Roll(next, _) = &s.way else { unreachable!() };
            lands_on(&s, next);
        }
    }
    let s = roll(&fees(700).at_hop(2), false);
    opens_the_contest(&s, 1);
    both_sign_the_state(&s);
    (0..3).for_each(|i| s.output_is_fixed(i));
    s.change("signed by one party", |s| s.tx_keys = [X_T, X_T]);
    for (why, f) in [
        ("the same epoch", (|n: &mut Vault| n.epoch -= 1) as fn(&mut Vault)),
        ("two epochs on", |n| n.epoch += 1),
        ("another vault", |n| n.id = h("other")),
        ("another trader", |n| n.trader = xonly(STRANGER)),
        ("another clearing maker", |n| n.clearing = xonly(STRANGER)),
        ("other contests", |n| n.contests[1] = h("other")),
        ("another settlement asset", |n| n.settle = h("USDT")),
        ("another token", |n| n.token = h("USDT")),
        ("a pledge from nowhere", |n| n.pledge_token = Some(h("pledge token"))),
        ("a lower floor", |n| n.floor -= 1),
        ("a higher floor", |n| n.floor += 1),
        ("the trader as operator", |n| n.operator = n.trader),
        ("the clearing maker as operator", |n| n.operator = n.clearing),
        ("no expiry", |n| n.expiry = 0),
        ("an expiry that is a time", |n| n.expiry = 500_000_000),
        ("no exit delay", |n| n.delta = 0),
        ("no exit fee", |n| n.exit_fee = 0),
        ("fewer coins than the floor", |n| n.total = n.floor - 1),
    ] {
        roll_to(&s, f).refused(why);
    }
    roll_to(&s, |n| n.total = n.floor).accepted();
    roll_to(&s, |n| n.expiry = 499_999_999).accepted();
    let same_party = Contest::new(Vault::new().change(|v| v.clearing = v.trader));
    roll(&same_party, false)
        .with(|s| (s.state_keys, s.tx_keys) = ([X_T; 2], [X_T; 2]))
        .refused("the trader as clearing maker");
    let mut free = fees(0);
    free.v.floor = 0;
    roll(&free, false).accepted();
    roll_to(&roll(&free, false), |n| n.total = 0).refused("no coins");
    s.change("one atom in the anchor", |s| s.tx.output[1].value = Amount::Explicit(1));
    s.change("the anchor left at this epoch", |s| s.tx.output[1] = s.c.v.anchor(2));
    s.change("the coins in the contest again", |s| s.tx.output[0].script_pubkey = s.c.principal().0);

    let s = roll(&fees(1_441).at_hop(2), false);
    (2..4).for_each(|i| s.output_is_fixed(i));
    roll_to(&s, |n| n.floor = 1_441).refused("the fees paid and still owed");
}

#[test]
fn a_receipt_goes_on_or_is_released() {
    let c = Contest::new(Vault::new().with_pledge()).at_hop(2);
    for release in [false, true] {
        let s = roll(&c, release);
        let Way::Roll(next, _) = &s.way else { unreachable!() };
        lands_on(&s, next);
        s.receipt_agrees(2, &if release { "Right(None)".into() } else { format!("Left(({}, 0, 0))", next.epoch) });
        (0..4).for_each(|i| s.output_is_fixed(i));
        s.coin_is_fixed(3);
        s.change("not mentioned", |s| {
            let Way::Roll(_, receipt) = &mut s.way else { unreachable!() };
            *receipt = None;
        });
        s.change("the other way", |s| {
            let Way::Roll(_, Some((_, release))) = &mut s.way else { unreachable!() };
            *release = !*release;
        });
    }
}

// --- A higher state ---

/// The contest a challenge leaves, and its companions.
#[track_caller]
fn stands(s: &Scene, next: &Contest) -> Ran {
    assert_eq!(s.tx.output[0], next.coin());
    let ran = s.accepted();
    s.companions_agree(Ok((next.v.epoch, CONTEST.cmr(), next.data())), &format!("Left(Left(({}, {})))", next.v.epoch, next.floor));
    ran
}

#[test]
fn a_higher_state_takes_its_place_at_every_hop() {
    for hop in (0..=17).chain([1_000_000, u32::MAX - 1, u32::MAX]) {
        let c = plain().at_hop(hop);
        let s = challenge(&c, higher(&c));
        let next = raised(&c, higher(&c), h("new challenger"));
        stands(&s, &next);
        assert_eq!(next.hop, if hop == u32::MAX { hop } else { hop + 1 });
        // The last bond to the stakers, all of it.
        if c.bond > 0 {
            assert_eq!(s.tx.output[2], drip(&c.v, c.bond));
        }
    }
    // $10, doubled from hop 2, and $163,840 from hop 16 on, in atoms of $0.000001.
    let bonds = [1, 2, 3, 4, 15, 16, 17, 1_000, u32::MAX].map(|hop| bond(hop, 100) / 1_000_000);
    assert_eq!(bonds, [0, 10, 20, 40, 81_920, 163_840, 163_840, 163_840, 163_840]);
}

/// A chain of challenges, each from the contest the last one left.
#[test]
fn each_challenge_starts_from_the_last() {
    let mut c = plain();
    for seq in [42, 50, 51, 9_000, u64::MAX] {
        let state = State { seq, time: c.v.state.time + 45, fees: c.v.state.fees + 1, reserve: c.v.state.reserve - 1, ..c.v.state.clone() };
        stands(&challenge(&c, state.clone()), &raised(&c, state.clone(), h("new challenger")));
        c = raised(&c, state, h("new challenger"));
    }
    challenge(&c, c.v.state.clone()).refused("nothing is above the highest sequence");
    assert_eq!((c.hop, c.bond), (5, 80_000_000));
    finalization(&c, &markets()).with(|s| s.votes().iter_mut().for_each(|v| v.time = c.floor)).following(|_| ()).accepted();
}

#[test]
fn only_a_higher_state_both_signed_challenges() {
    for hop in [0, 2] {
        let c = plain().at_hop(hop);
        let s = challenge(&c, higher(&c));
        opens_the_contest(&s, 1);
        both_sign_the_state(&s);
        reads_the_clock(&s, 2);
        for seq in [0, 40, 41] {
            challenge(&c, State { seq, ..higher(&c) }).refused("a sequence that is not higher");
        }
        // The state it says stands is the one that does.
        s.change("another standing state", |s| {
            let Way::Challenge { held, .. } = &mut s.way else { unreachable!() };
            held.seq -= 1;
        });
        s.change("a standing state with another position", |s| {
            let Way::Challenge { held, .. } = &mut s.way else { unreachable!() };
            held.positions[0].quantity += 1;
        });
    }
}

#[test]
fn a_challenge_keeps_the_coins_and_pays_the_bond() {
    for hop in [0, 1, 2, 16] {
        let c = plain().at_hop(hop);
        let s = challenge(&c, higher(&c));
        let next = raised(&c, higher(&c), h("new challenger"));
        for i in [0, 1, 3].into_iter().chain((hop >= 2).then_some(2)) {
            s.output_is_fixed(i);
        }
        let to = |f: &dyn Fn(&mut Contest)| {
            let mut n = next.clone();
            f(&mut n);
            s.with(|s| s.tx.output[0] = n.coin())
        };
        to(&|n| n.hop -= 1).refused("the same hop");
        to(&|n| n.hop += 1).refused("two hops on");
        to(&|n| n.bond += 1).refused("a bond of an atom more");
        to(&|n| n.v.state = c.v.state.clone()).refused("the state that stood");
        to(&|n| n.v.epoch += 1).refused("the next epoch");
        if next.bond > 0 {
            to(&|n| n.bond -= 1).refused("a bond of an atom less");
            to(&|n| n.bond = 0).refused("no bond");
            to(&|n| n.refund = h("other")).refused("another challenger");
            s.change("another challenger's key", |s| {
                let Way::Challenge { refund, .. } = &mut s.way else { unreachable!() };
                *refund = h("other");
            });
        } else {
            // With no bond there is no challenger to pay back.
            s.change("a challenger with no bond", |s| {
                let mut data = next.data();
                data[371..].copy_from_slice(&sha(&[p2tr(&h("new challenger")).as_bytes()]));
                s.tx.output[0].script_pubkey = covenant(&CONTEST.cmr(), &data).0;
            });
        }
        s.change("both atoms in the anchor", |s| s.tx.output[1].value = Amount::Explicit(2));
        s.change("the liquidation's clock", |s| s.tx.output[3] = c.v.liq_clock(NOW, 0));
    }
    // The stakers get the old bond and never the new one.
    let c = plain().at_hop(3);
    let s = challenge(&c, higher(&c));
    s.change("the old bond back to its challenger", |s| s.tx.output[2] = c.payback());
    s.change("half of the old bond", |s| s.tx.output[2] = drip(&c.v, c.bond / 2));
    // The schedule at one unit an atom.
    for hop in [1, 2, 15, 16] {
        let c = Contest::new(Vault::new().change(|v| (v.terms.scale, v.terms.bond) = (1, 10_000_000_000))).at_hop(hop);
        stands(&challenge(&c, higher(&c)), &raised(&c, higher(&c), h("new challenger")));
    }
    assert_eq!([2, 16].map(|hop| bond(hop, 1)), [1_000_000_000, 16_384_000_000_000]);
}

#[test]
fn the_clock_never_goes_back() {
    let at = |floor: u32, time: u32, next: u32| {
        let c = Contest { floor, ..plain() };
        challenge(&c, State { time, ..higher(&c) }).with(|s| s.tx.output[3] = c.v.contest_clock(next))
    };
    at(NOW, NOW - 50, NOW).accepted();
    at(NOW, NOW + 9, NOW + 9).accepted();
    at(NOW, NOW, NOW).accepted();
    at(NOW, NOW - 50, NOW - 50).refused("the state's earlier time");
    at(NOW, NOW + 9, NOW).refused("the clock's earlier floor");
    at(NOW, NOW, NOW + 1).refused("a floor later than either");
    at(NOW, 499_999_999, NOW).refused("a state's time that is a height");
}

#[test]
fn a_challenge_leaves_the_collateral() {
    for v in [Vault::new(), Vault::new().with_pledge().with_aux(&[500, 900])] {
        let c = Contest::new(v).at_hop(1);
        let s = challenge(&c, higher(&c));
        stands(&s, &raised(&c, higher(&c), h("new challenger")));
        refuses_other_coins(&s, false);
    }
}

/// Someone's higher state cannot stand if nothing could settle it.
#[test]
fn a_higher_state_keeps_the_vaults_terms() {
    let c = Contest::new(Vault::new().with_pledge().with_aux(&[500, 900]).change(|v| v.state.positions = portfolio(3)));
    let at = |f: &dyn Fn(&mut State)| {
        let mut state = higher(&c);
        f(&mut state);
        challenge(&c, state)
    };
    at(&|_| ()).accepted();
    at(&|s| s.positions = portfolio(16)).accepted();
    at(&|s| s.positions.clear()).accepted();
    at(&|s| s.pnl = -1_000_000_000_000_000_000).accepted();
    at(&|s| (s.trader, s.reserve) = (s.trader + s.reserve, 0)).accepted();
    for (why, f) in [
        ("an atom more", (|s: &mut State| s.reserve += 1) as fn(&mut State)),
        ("fees below the floor", |s| (s.fees, s.reserve) = (19, s.reserve + 681)),
        ("another auxiliary balance", |s| s.aux[0].1 += 1),
        ("one auxiliary asset", |s| s.aux.truncate(1)),
        ("no auxiliary price", |s| s.aux[1].0 = 0),
        ("another pledge's key", |s| s.pledge.as_mut().unwrap().q_vault = h("other")),
        ("no pledge", |s| (s.pledge, s.reserve, s.release_bond) = (None, s.reserve + s.release_bond, 0)),
        ("a release bond below the pledge's", |s| (s.release_bond, s.reserve) = (99_999_999, s.reserve + 50_000_001)),
        ("realized PnL below -10^18", |s| s.pnl = -1_000_000_000_000_000_001),
        ("no quantity", |s| s.positions[0].quantity = 0),
        ("one market twice", |s| s.positions[1].market = s.positions[0].market),
        ("a market past 255", |s| s.positions[2].market = 256),
        ("a count that is not theirs", |s| s.count = Some(2)),
    ] {
        at(&f).refused(why);
    }
    // The terms are the ones the data commits.
    at(&|_| ()).change("other terms", |s| s.c.v.terms.payouts[0] = h("other"));
}

// --- To a liquidation ---

#[track_caller]
fn goes_to_liquidation(s: &Scene) -> Ran {
    let Way::Liquidate { votes, receipt, .. } = &s.way else { unreachable!() };
    let credit = receipt.map_or(0, |r| 1 ^ r.1);
    let ran = s.accepted();
    let v = &s.c.v;
    let min_t0 = votes.iter().map(|v| v.time).min().unwrap();
    let clock = [&v.companion()[..], &ANCHOR.cmr(), &v.set_hash(), &CONTEST_CLOCK.cmr(), &v.trader, &v.terms.watch_t.concat(),
        &min_t0.to_be_bytes(), &[0]].concat();
    s.companions_agree(Ok((v.epoch, v.contests[1], s.c.liq_data(votes, credit))), &format!("Left(Right({}))", x(&tagged("TapData", &[&clock]))));
    if let Some(r) = receipt {
        s.receipt_agrees(9, &format!("Left(({}, {}, {}))", v.epoch, r.1, r.2));
    }
    ran
}

#[test]
fn a_breached_contest_goes_to_liquidation() {
    for c in [plain(), plain().at_hop(1), plain().at_hop(9), everything(0, -7_600 * USD), everything(2, -7_600 * USD).at_hop(2)] {
        for auth in [CLEARING, Auth::Watch([Some(6), None, Some(8)]), Auth::Watch([Some(6), Some(7), Some(8)])] {
            goes_to_liquidation(&liquidation(&c, &markets(), auth));
        }
    }
    let s = liquidation(&everything(2, -7_600 * USD).at_hop(3), &markets(), CLEARING);
    (0..11).for_each(|i| s.output_is_fixed(i));
    (1..6).for_each(|i| s.input_is_fixed(i));
    // The state, the hop and the challenger are the contest's.
    for at in [327, 359, 363, 371, 403, 588] {
        s.change(&format!("other data at {at}"), |s| {
            let Way::Liquidate { votes, .. } = &s.way else { unreachable!() };
            let mut data = s.c.liq_data(votes, 1);
            data[at] ^= 1;
            s.tx.output[0].script_pubkey = covenant(&s.c.v.contests[1], &data).0;
        });
    }
    let short = s.c.v.total + s.c.v.terms.bond;
    s.change("the challenger's bond left out", |s| s.tx.output[0].value = Amount::Explicit(short));
    s.change("another state in the witness", |s| s.state.seq += 1);
}

#[test]
fn a_liquidation_reads_the_contest() {
    let s = liquidation(&everything(1, -7_600 * USD).at_hop(2), &markets(), CLEARING);
    opens_the_contest(&s, 6);
    reads_the_clock(&s, 7);
}

#[test]
fn a_liquidation_moves_all_collateral() {
    refuses_other_coins(&liquidation(&everything(1, -7_600 * USD).at_hop(2), &markets(), CLEARING), true);
}

#[test]
fn only_the_clearing_side_liquidates() {
    for (why, auth) in [
        ("the trader", Auth::Party(X_T)),
        ("a stranger", Auth::Party(STRANGER)),
        ("no watchtower", Auth::Watch([None; 3])),
        ("one watchtower", Auth::Watch([Some(6), None, None])),
        ("one watchtower twice", Auth::Watch([Some(6), Some(6), None])),
        ("two watchtowers and a bad signature", Auth::Watch([Some(6), Some(7), Some(40)])),
        ("the trader's watchtowers", Auth::Watch([Some(3), Some(4), Some(5)])),
    ] {
        liquidation(&plain(), &markets(), auth).refused(why);
    }
    let s = liquidation(&plain(), &markets(), CLEARING);
    let path = sets(&s, "PATH");
    s.change("a signature over another transaction", |s| {
        s.tx.output[5].script_pubkey = wallet("thief");
        s.set = path;
    });
}

fn at_price(c: &Contest, mark: u64, twap: u64, flags: u8) -> Feed {
    let mut feed = markets();
    feed.market(c.v.state.positions[0].market).quotes = [Quote { mark, twap, funding: 0, flags }; 7];
    feed
}

#[test]
fn a_solvent_contest_is_not_liquidated() {
    let c = plain();
    // One bitcoin bought at $60,000 on $1,000: equity is the margin of 2.5% at
    // $60,512.8205128..., where P - 59,000 = P / 40, rounded up.
    let edge = 6_051_282_051_282;
    for (mark, twap, breached) in [(edge, edge, true), (1, 1, true), (edge + 1, edge + 1, false), (edge + 1, edge, false), (edge, edge + 1, false),
        (5_000_000_000_000, 6_200_000_000_000, false)] {
        let s = liquidation(&c, &at_price(&c, mark, twap, 1), CLEARING);
        assert_eq!(c.v.state.worth(&c.v.terms, &s.feed, &FIVE, false).breached(), breached);
        if breached { s.accepted(); } else { s.refused("no breach at both prices") }
    }
    // Credit that expired does not count.
    let c = Contest::new(Vault::new().with_pledge());
    liquidation(&c, &markets(), CLEARING).refused("solvent with the pledge's credit");
    goes_to_liquidation(&liquidation_with(&c, &markets(), CLEARING, Some(Receipt(c.v.terms.static_hash, 1, 0))));
}

/// A state's collateral and positions cannot be left out to make it look worse.
#[test]
fn nothing_of_the_state_is_left_out() {
    let c = everything(2, -7_600 * USD);
    for s in [liquidation(&c, &markets(), CLEARING), finalize(&c)] {
        s.accepted();
        for i in 0..3 {
            s.change("a market of collateral not opened", |s| s.opens[i] = false);
        }
        s.change("a position left out", |s| s.state.positions.truncate(1));
    }
    let other = |f: &dyn Fn(&mut Vault)| Contest::new(c.v.clone().change(|v| f(v)));
    for (why, c) in [
        ("an asset of other decimals than its market's", other(&|v| v.terms.aux[0].decimals = 3)),
        ("a count of one position more", other(&|v| v.state.count = Some(3))),
        ("a count of one position less", other(&|v| v.state.count = Some(1))),
    ] {
        liquidation(&c, &markets(), CLEARING).refused(why);
        finalize(&c).refused(why);
    }
    recovery(&other(&|v| v.state.count = Some(3))).refused("a count of one position more");
    // None has no balance, and then its market is not opened.
    let c = Contest::new(Vault::new().with_aux(&[0, 900]));
    liquidation(&c, &markets(), CLEARING).accepted();
    ends(&finalize(&c));
}

#[test]
fn a_liquidation_is_at_fresh_prices() {
    let s = liquidation(&plain(), &markets(), CLEARING);
    let at = |lock: u32, state: u32, floor: u32, oracle: u32| {
        let mut c = Contest { floor, ..plain() };
        c.v.state.time = state;
        liquidation(&c, &markets(), CLEARING).following(|s| {
            s.tx.lock_time = LockTime::from_consensus(lock);
            s.votes().iter_mut().for_each(|v| v.time = oracle);
        })
    };
    at(NOW, NOW - 9, NOW - 9, NOW).accepted();
    at(NOW - 9, NOW, NOW - 9, NOW).accepted();
    at(NOW - 9, NOW - 9, NOW, NOW).accepted();
    at(NOW, NOW - 9, NOW - 9, NOW - 1).refused("before the lock time");
    at(NOW - 9, NOW, NOW - 9, NOW - 1).refused("before the state");
    at(NOW - 9, NOW - 9, NOW, NOW - 1).refused("before the clock's floor");
    at(499_999_999, NOW, NOW, NOW).refused("a lock time that is a height");
    at(0, NOW, NOW, NOW).refused("no lock time");
    s.change("sequences that turn the lock time off", |s| s.tx.input.iter_mut().for_each(|i| i.sequence = Sequence::MAX));
}

// --- To the end ---

/// A finalization or a recovery that ends the vault, all of its companions with it.
#[track_caller]
fn ends(s: &Scene) -> Ran {
    let ran = s.accepted();
    s.companions_agree(Err(0), "Right(Right(0))");
    if s.receipt().is_some() {
        let raw = s.split().raw;
        s.receipt_agrees(1, &match raw {
            330.. => format!("Right(Some({}))", x(&s.c.v.state.pledge.as_ref().unwrap().sha_outputs(raw))),
            _ => "Right(None)".into(),
        });
    }
    ran
}

#[test]
fn the_wait_is_120_60_and_30_blocks() {
    for (hop, blocks) in [(0, 120), (1, 60), (2, 30), (16, 30), (u32::MAX, 30)] {
        let s = finalize(&plain().at_hop(hop));
        let at = |n: u16| s.with(|s| wait(s, n));
        at(blocks).accepted();
        at(u16::MAX).accepted();
        at(blocks - 1).refused("a block too soon");
        at(0).refused("no wait");
        if hop <= 2 {
            waits_by_its_own_sequence(&s, blocks);
        }
    }
}

/// The wait is this input's own, in blocks, and one that consensus enforces.
fn waits_by_its_own_sequence(s: &Scene, blocks: u16) {
    let at = |n: u32| s.with(|s| s.tx.input[0].sequence = Sequence::from_consensus(n));
    at(u32::from(blocks) | 1 << 22).refused("units of 512 seconds");
    at(u32::from(blocks) | 1 << 31).refused("a sequence that is no lock");
    at(u32::MAX).refused("a final sequence");
    s.with(|s| s.tx.version = 3).accepted();
    s.change("a transaction of version 1", |s| s.tx.version = 1);
    s.change("an old coin at every other input", |s| {
        s.tx.input.iter_mut().for_each(|i| i.sequence = Sequence::from_consensus(u16::MAX.into()));
        wait(s, blocks - 1);
    });
}

#[test]
fn anyone_finalizes_at_fresh_prices() {
    for c in [plain(), plain().at_hop(1), plain().at_hop(2), solvent(), everything(0, 0), everything(2, -7_600 * USD).at_hop(5)] {
        ends(&finalize(&c));
    }
    let times = |floor: u32, state: u32, t: [u32; 5]| {
        let mut c = Contest { floor, ..plain() };
        c.v.state.time = state;
        finalize(&c).following(|s| s.votes().iter_mut().zip(t).for_each(|(v, t)| v.time = t))
    };
    times(NOW, NOW - 9, [NOW; 5]).accepted();
    times(NOW - 9, NOW, [NOW; 5]).accepted();
    times(NOW, NOW, [NOW, NOW + 120, NOW, NOW + 60, NOW]).accepted();
    times(NOW, NOW, [NOW, NOW + 121, NOW, NOW + 60, NOW]).refused("121 seconds apart");
    times(NOW, NOW - 9, [NOW, NOW, NOW - 1, NOW, NOW]).refused("before the clock's floor");
    times(NOW - 9, NOW, [NOW, NOW, NOW - 1, NOW, NOW]).refused("before the state");
    // The lock time has no part in it.
    finalize(&plain()).with(|s| s.tx.lock_time = LockTime::from_consensus(5)).accepted();
}

#[test]
fn a_finalization_reads_the_contest() {
    let s = finalize(&everything(1, -7_600 * USD).at_hop(2));
    opens_the_contest(&s, 6);
    reads_the_clock(&s, 7);
    s.change("another state in the witness", |s| s.state.seq += 1);
    s.change("other terms", |s| s.c.v.terms.payouts[1] = h("other"));
}

#[test]
fn a_finalization_ends_all_collateral() {
    refuses_other_coins(&finalize(&everything(1, -7_600 * USD).at_hop(2)), true);
}

#[test]
fn a_finalization_takes_five_signers() {
    let s = finalize(&plain());
    (1..6).for_each(|i| s.coin_is_fixed(i));
    for five in [[1, 2, 3, 4, 5], [3, 4, 5, 6, 7], [1, 3, 4, 6, 7]] {
        s.with(|s| {
            *s.votes() = votes(&markets(), five);
            for (i, &index) in five.iter().enumerate() {
                s.utxos[i + 1] = out(s.c.v.terms.signers[index - 1].1, 1, s.votes()[i].script());
            }
            s.follow();
        })
        .accepted();
    }
    s.change("four signers", |s| {
        s.votes().pop();
    });
    s.change("a signature by another key", |s| s.votes()[2].secret = STRANGER);
    s.change("a message of another version", |s| s.votes()[2].version = 2);
    s.change("another root", |s| s.votes()[2].root = h("other"));
    s.change("a beacon that is not at its input", |s| s.utxos.swap(1, 2));
    // A market is the one the catalog and every root hold.
    for (why, f) in [
        ("another price", (|m: &mut Market| m.quotes[3].mark -= 1) as fn(&mut Market)),
        ("another average", |m| m.quotes[0].twap += 1),
        ("another funding", |m| m.quotes[6].funding += 1),
        ("other flags", |m| m.quotes[4].flags = 3),
        ("another penalty rate", |m| m.rates[2] += 1),
        ("another maintenance rate", |m| m.rates[1] += 1),
        ("other decimals", |m| m.decimals = 7),
    ] {
        s.change(why, |s| f(s.opened.market(0)));
    }
    s.change("the market left out", |s| s.set = vec![("BOOK", sixteen(vec![]))]);
}

// --- Open or halted ---

#[test]
fn every_market_is_open_or_halted() {
    let flags = |flags: [u8; 5]| {
        let mut feed = markets();
        for (signer, f) in FIVE.into_iter().zip(flags) {
            feed.market(0).quotes[signer - 1].flags = f;
        }
        finalization(&plain(), &feed)
    };
    for given in [[1; 5], [2; 5], [3; 5], [1, 1, 1, 0, 0], [0, 0, 1, 1, 1], [1, 0, 1, 0, 1], [2, 2, 2, 0, 0], [0, 2, 0, 2, 2], [3, 1, 2, 2, 0], [0, 3, 3, 0, 3]] {
        flags(given).accepted();
    }
    for given in [[0; 5], [1, 1, 0, 0, 0], [0, 0, 0, 2, 2], [0, 0, 0, 1, 1], [1, 1, 2, 2, 0], [2, 1, 2, 1, 0], [3, 3, 0, 0, 0]] {
        flags(given).refused("neither open nor halted");
    }
    // Every way the five may say it.
    for n in 0..32u8 {
        let bit = |i: u8| n >> i & 1;
        for flag in [1, 2] {
            let s = flags([0, 1, 2, 3, 4].map(|i| flag * bit(i)));
            assert_eq!(s.run().is_ok(), n.count_ones() >= 3, "{n:05b} {flag}");
        }
    }
    // A liquidation does not ask.
    liquidation(&plain(), &at_price(&plain(), 5_905_000_000_000, 5_905_000_000_000, 0), CLEARING).accepted();
}

#[test]
fn one_closed_market_stops_it_and_collateral_does_not() {
    let c = everything(16, 0);
    let ids: Vec<u16> = c.v.state.positions.iter().map(|p| p.market).collect();
    for at in [0, 1, 7, 15] {
        let mut feed = markets();
        feed.market(ids[at]).quotes.iter_mut().for_each(|q| q.flags = 0);
        finalization(&c, &feed).refused("one closed market");
        feed.market(ids[at]).quotes.iter_mut().for_each(|q| q.flags = 2);
        finalization(&c, &feed).accepted();
    }
    // The stock, SEQ and Bitcoin are collateral here and no position's market.
    let mut c = everything(0, -7_600 * USD);
    c.v = c.v.change(|v| v.state.positions = vec![Position { market: 39, quantity: 100, entry: 1_000, funding: 0 }]);
    let mut feed = markets();
    [0, 1, 2].into_iter().for_each(|id| feed.market(id).quotes.iter_mut().for_each(|q| q.flags = 0));
    ends(&finalization(&c, &feed));
}

// --- The waterfall ---

/// The steps' takes are the spender's to give and not to choose.
#[track_caller]
fn takes_are_exact(s: &Scene) {
    let taken = &s.clone().taken().clone();
    let split = s.split();
    for i in 0..7 {
        let of = |t: &Taken| if i < 6 { t.0[i / 2][i % 2] } else { t.1 };
        for by in [-1i64, 1] {
            let other = of(taken).wrapping_add_signed(by);
            let s = s.with(|s| {
                let t = s.taken();
                if i < 6 { t.0[i / 2][i % 2] = other } else { t.1 = other }
            });
            // A take the step does not use, because it is all there is, is free and
            // changes nothing.
            if s.run().is_ok() {
                let all = match i {
                    6 => split.raw == s.c.v.state.pledge.as_ref().map_or(0, |p| p.sats) || s.receipt().is_none_or(|r| r.2 == 1)
                        || matches!(s.way, Way::Recover { .. }),
                    _ if i >= 2 => s.c.v.terms.aux.get(i / 2 - 1).is_none_or(|a| a.balance == split.taken.0[i / 2][0] + split.taken.0[i / 2][1]),
                    _ => split.settle[0] == 0,
                };
                assert!(all, "take {i} by {by}");
            }
        }
    }
}

#[test]
fn a_gain_is_paid_from_the_reserve() {
    // $0.000001 an atom, so a gain's last 99 units stay with the clearing maker.
    for (pnl, paid) in [(0, 0), (99, 0), (100, 1), (199, 1), (1_000 * USD, 1_000_000_000), (2_000 * USD, 2_000_000_000), (2_000 * USD + 100, 2_000_000_000),
        (1_000_000_000_000_000_000, 2_000_000_000)] {
        let c = Contest::new(Vault::new().change(|v| (v.state.pnl, v.state.positions) = (pnl, vec![])));
        for s in [finalize(&c), recovery(&c)] {
            assert_eq!(s.split().settle, [1_000_000_000 + paid, 2_000_000_000 - paid, 700]);
            ends(&s);
        }
    }
}

#[test]
fn a_loss_is_taken_from_settlement_then_stock_then_seq_then_bitcoin() {
    // $1,000, 500 hundredths of a share at $200.00000003, 900 of 10^8 SEQ at
    // $3.00000003, and 0.1 BTC at $59,050.00000003. In units of 10^-8 dollar the
    // stock is worth 100,000,000,015 and the SEQ 2,700, each rounded down.
    let (stock, both) = (1_000 * USD + 100_000_000_015, 1_000 * USD + 100_000_000_015 + 2_700);
    for (loss, settle, aux, raw) in [
        (1, [999_999_999, 2_000_000_001, 700], [[500, 0, 0], [900, 0, 0]], 0),
        (100, [999_999_999, 2_000_000_001, 700], [[500, 0, 0], [900, 0, 0]], 0),
        (101, [999_999_998, 2_000_000_002, 700], [[500, 0, 0], [900, 0, 0]], 0),
        (1_000 * USD, [0, 3_000_000_000, 700], [[500, 0, 0], [900, 0, 0]], 0),
        (1_000 * USD + 1, [0, 3_000_000_000, 700], [[499, 1, 0], [900, 0, 0]], 0),
        (1_002 * USD, [0, 3_000_000_000, 700], [[499, 1, 0], [900, 0, 0]], 0),
        (1_002 * USD + 1, [0, 3_000_000_000, 700], [[498, 2, 0], [900, 0, 0]], 0),
        (stock, [0, 3_000_000_000, 700], [[0, 500, 0], [900, 0, 0]], 0),
        (stock + 3, [0, 3_000_000_000, 700], [[0, 500, 0], [899, 1, 0]], 0),
        (stock + 4, [0, 3_000_000_000, 700], [[0, 500, 0], [898, 2, 0]], 0),
        (both, [0, 3_000_000_000, 700], [[0, 500, 0], [0, 900, 0]], 0),
        (both + 1, [0, 3_000_000_000, 700], [[0, 500, 0], [0, 900, 0]], 1),
        (both + 330 * 59_050, [0, 3_000_000_000, 700], [[0, 500, 0], [0, 900, 0]], 330),
        (both + 330 * 59_050 + 1, [0, 3_000_000_000, 700], [[0, 500, 0], [0, 900, 0]], 331),
    ] {
        let c = Contest::new(Vault::new().with_pledge().with_aux(&[500, 900]).change(|v| (v.state.pnl, v.state.positions) = (-loss, vec![])));
        let s = finalize(&c);
        let split = s.split();
        assert_eq!((split.settle, &split.aux[..], split.raw), (settle, &aux[..], raw), "{loss}");
        ends(&s);
        if [101, 1_002 * USD + 1, stock + 3, both + 1].contains(&loss) {
            takes_are_exact(&s);
        }
    }
}

#[test]
fn the_penalty_comes_after_the_loss_and_a_fifth_is_the_stakers() {
    // One bitcoin long at $60,000 on $1,000, marked at $59,050: a loss of $950, and
    // a penalty of 1%, $590.50, of which $50 is there.
    let c = plain();
    let at = |mark: u64| finalization(&c, &at_price(&c, mark, mark, 1));
    let s = at(5_905_000_000_000);
    let split = s.split();
    assert_eq!(split.taken, Taken([[950_000_000, 50_000_000], [0; 2], [0; 2]], 0));
    assert_eq!(split.settle, [0, 2_950_000_000 + 40_000_000, 700 + 10_000_000]);
    ends(&s);
    takes_are_exact(&s);
    // At $59,900 it is still below margin, and all of the penalty is there.
    let s = at(5_990_000_000_000);
    assert_eq!(s.split().settle, [301_000_000, 2_100_000_000 + 479_200_000, 700 + 119_800_000]);
    ends(&s);
    takes_are_exact(&s);
    // Above margin there is none.
    let s = at(6_060_000_000_000);
    assert_eq!(s.split().settle, [1_600_000_000, 1_400_000_000, 700]);
    ends(&s);
    // Nor when the average is not below it.
    let s = finalization(&c, &at_price(&c, 5_990_000_000_000, 6_100_000_000_000, 1));
    assert_eq!(s.split().settle, [900_000_000, 2_100_000_000, 700]);
    ends(&s);
}

/// What the last atom of a step is worth past the loss counts toward the penalty.
#[test]
fn a_loss_rounded_up_pays_toward_the_penalty() {
    let mut c = Contest::new(Vault::new().with_aux(&[500, 900]).change(|v| v.state.pnl = -1_050 * USD));
    c.v.state.positions[0].entry = 5_905_000_000_003;
    c.v.settle_up();
    let s = finalization(&c, &at_price(&c, 5_905_000_000_003, 5_905_000_000_003, 1));
    // $50 of loss is left for the stock, a little less than 25 hundredths of a
    // share. What the last of them is worth past that is the penalty's.
    let split = s.split();
    assert_eq!(split.taken.0[0], [1_000_000_000, 0]);
    assert!(split.taken.0[1][0] > 0 && split.taken.0[1][1] > 0);
    ends(&s);
    takes_are_exact(&s);
}

/// The wallet kit's own case, from the specification's reference arithmetic: every
/// amount here is a value that repository gives.
#[test]
fn the_waterfall_is_the_wallet_kits() {
    let notional = 35_246_494_940_000;
    let mut feed = markets();
    for (id, decimals, mark) in [(0, 8, 12_899_580_617_910), (1, 8, 4_951_554_823), (2, 6, 37_727_310_999), (39, 0, notional)] {
        let m = feed.market(id);
        (m.decimals, m.quotes) = (decimals, [Quote { mark, twap: mark, funding: 0, flags: 1 }; 7]);
    }
    feed.market(39).rates = [5_000, 4_999, 1, 0];
    let c = Contest::new(Vault::new().with_pledge_of(|p| p.sats = 50_000).with_aux(&[0, 1]).change(|v| {
        (v.terms.aux[0].decimals, v.terms.aux[1].decimals) = (8, 6);
        (v.state.trader, v.state.reserve, v.state.fees, v.state.release_bond, v.floor) = (1_441, 0, 0, 4_722_514_931, 0);
        v.state.pnl = 2_213_640_843_042;
        v.state.positions = vec![Position { market: 39, quantity: 1, entry: notional, funding: 0 }];
        v.terms.catalog = feed.catalog()[8][0];
    }));
    let s = finalization(&c, &feed);
    let worth = c.v.state.worth(&c.v.terms, &feed, &FIVE, true);
    assert_eq!((worth.pnl, worth.penalty), (2_213_640_843_042, 3_524_649_494));
    let split = s.split();
    assert_eq!((split.settle[0], split.settle[1] + c.v.state.release_bond, split.settle[2]), (0, 4_722_516_084, 288));
    assert_eq!((split.taken.0[2], split.aux[1]), ([0, 1], [0, 1, 0]));
    assert_eq!(c.v.state.pledge.as_ref().unwrap().split(split.raw), (27_323, Some(22_677)));
    ends(&s);
    takes_are_exact(&s);
}

fn random(seed: u64) -> (Contest, Feed) {
    let pick = |what: &str, i: u64, from: i128, to: i128| {
        let n = u128::from_be_bytes(h(&format!("{seed} {what} {i}"))[..16].try_into().unwrap());
        from + (n % (to - from + 1) as u128) as i128
    };
    let mut feed = markets();
    for m in &mut feed.0 {
        let i = u64::from(m.id);
        let price = pick("price", i, 1_000_000, 1_000_000_000_000);
        // Rates high enough to bring most of a portfolio down, or hardly any.
        m.rates = [5_000, pick("mmr", i, 2, if seed % 2 == 0 { 4_999 } else { 200 }) as u16, 1, 0];
        m.rates[2] = pick("penalty", i, 1, (i128::from(m.rates[1]) - 1).min(if seed % 4 < 2 { 4_999 } else { 20 })) as u16;
        for (j, q) in m.quotes.iter_mut().enumerate() {
            let j = i * 10 + j as u64;
            *q = Quote {
                mark: pick("mark", j, price * 9 / 10, price * 11 / 10) as u64,
                twap: pick("twap", j, price * 9 / 10, price * 11 / 10) as u64,
                funding: pick("funding", j, -(1 << 60), 1 << 60),
                flags: 1 + pick("flags", j, 0, 2) as u8,
            };
        }
    }
    let n = (seed % 6) as usize;
    // None, or up to about $1,500 of it.
    let balance = |i: u64| {
        let m = feed.get(i as u16 + 1);
        let most = 1_500 * USD * 10i128.pow(m.decimals.into()) / i128::from(m.quotes[0].mark) + 1;
        if pick("empty", i, 0, 3) == 0 { 0 } else { pick("balance", i, 1, most) as u64 }
    };
    let mut v = Vault::new();
    if seed % 3 > 0 {
        v = v.with_pledge_of(|p| p.sats = pick("sats", 0, 50_000, 10_000_000) as u64);
    }
    v = v.with_aux(&[balance(0), balance(1)][..(seed % 4).min(2) as usize]).change(|v| {
        v.terms.catalog = feed.catalog()[8][0];
        (v.state.trader, v.state.reserve) = (pick("trader", 0, 0, if seed % 2 == 0 { 1_000_000_000 } else { 100_000_000 }) as u64, pick("reserve", 0, 0, 1_000_000_000) as u64);
        v.state.positions = feed.0.iter().skip(seed as usize % 7).take(n).map(|m| {
            let i = u64::from(m.id);
            let most = 10i128.pow(m.decimals.into()) * 20;
            let quantity = pick("quantity", i, 1, most) as i64 * if pick("side", i, 0, 1) == 0 { 1 } else { -1 };
            Position { market: m.id, quantity, entry: pick("entry", i, 1_000_000, 1_000_000_000_000) as u64, funding: pick("entry funding", i, -(1 << 60), 1 << 60) }
        }).collect();
    });
    // Realized PnL puts the total anywhere from a gain to past all the collateral.
    let c = Contest::new(v).at_hop((seed % 5) as u32);
    let pnl = c.v.state.worth(&c.v.terms, &feed, &FIVE, true).pnl;
    let target = pick("target", 0, -4_000 * USD, 1_500 * USD);
    (Contest { v: c.v.change(|v| v.state.pnl = target - pnl), ..c }, feed)
}

fn random_ends(seeds: std::ops::Range<u64>) {
    for seed in seeds {
        let (c, feed) = random(seed);
        let s = finalization(&c, &feed);
        ends(&s);
        if seed % 4 == 3 {
            takes_are_exact(&s);
        }
        ends(&recovery(&c));
    }
}

/// Each of these is a test of its own, so that they run side by side.
macro_rules! random_ends {
    ($($name:ident: $seeds:expr),*) => { $(#[test] fn $name() { random_ends($seeds) })* };
}

random_ends! {
    payments_are_exact_to_the_atom_1: 0..6, payments_are_exact_to_the_atom_2: 6..12, payments_are_exact_to_the_atom_3: 12..18,
    payments_are_exact_to_the_atom_4: 18..24, payments_are_exact_to_the_atom_5: 24..30, payments_are_exact_to_the_atom_6: 30..36,
    payments_are_exact_to_the_atom_7: 36..42, payments_are_exact_to_the_atom_8: 42..48
}

/// Between them those cases reach every part of the waterfall.
#[test]
fn the_random_cases_reach_every_part() {
    let mut reached = [0; 8];
    for seed in 0..48 {
        let (c, feed) = random(seed);
        let s = finalization(&c, &feed);
        let (split, worth) = (s.split(), c.v.state.worth(&c.v.terms, &feed, &FIVE, s.receipt().is_some()));
        let later = |j: usize| split.taken.0[1][j] + split.taken.0[2][j] > 0;
        for (i, part) in [worth.pnl > 0, worth.pnl < 0, worth.penalty > 0, later(0), later(1), split.raw >= 330,
            c.v.pledge_token.is_some() && split.raw < 330, split.settle[0] > 0].into_iter().enumerate() {
            reached[i] += usize::from(part);
        }
    }
    assert!(reached.iter().all(|&n| n >= 3), "{reached:?}");
}

#[test]
fn the_extremes_do_not_overflow() {
    const TOP: u64 = 10_000_000_000_000_000;
    const FUNDING: i128 = 100_000_000_000_000_000_000 * Q32;
    let full = |n: usize, quantity: i64, price: u64, entry: u64, funding: i128| {
        let mut feed = markets();
        feed.0.iter_mut().skip(3).for_each(|m| {
            m.decimals = 0;
            m.rates = [5_000, 4_999, 4_998, 0];
            m.quotes = [Quote { mark: price, twap: price, funding, flags: 1 }; 7];
        });
        // The dearest and the cheapest collateral there may be.
        for (id, decimals, mark) in [(0, 8, 1), (1, 12, 1), (2, 0, TOP)] {
            let m = feed.market(id);
            (m.decimals, m.quotes) = (decimals, [Quote { mark, twap: mark, funding: 0, flags: 1 }; 7]);
        }
        let positions = feed.0.iter().skip(3).take(n).map(|m| Position { market: m.id, quantity, entry, funding: -funding }).collect();
        let c = Contest::new(Vault::new().with_pledge().with_aux(&[TOP, 900]).change(|v| {
            (v.terms.aux[0].decimals, v.terms.aux[1].decimals) = (12, 0);
            (v.terms.catalog, v.state.positions) = (feed.catalog()[8][0], positions);
            v.state.pnl = if quantity > 0 { -1_000_000_000_000_000_000 } else { 1_000_000_000_000_000_000 };
        }));
        (c, feed)
    };
    for n in [1, 16] {
        for (quantity, price, entry, funding) in [(TOP as i64, 1, TOP, FUNDING), (TOP as i64, TOP, 1, FUNDING), (-(TOP as i64), TOP, 1, -FUNDING), (-(TOP as i64), 1, TOP, FUNDING)] {
            let (c, feed) = full(n, quantity, price, entry, funding);
            ends(&finalization(&c, &feed));
        }
    }
}

// --- The pledge ---

/// A contest that is this many satoshis short, with a satoshi worth one unit.
fn short_of(sats: u64, flags: Receipt) -> (Contest, Feed, Receipt) {
    let mut feed = markets();
    feed.market(0).quotes = [Quote { mark: 100_000_000, twap: 100_000_000, funding: 0, flags: 1 }; 7];
    let c = Contest::new(Vault::new().with_pledge_of(|p| p.sats = 50_000).change(|v| {
        v.state.positions.clear();
        v.state.pnl = -1_000 * USD - i128::from(sats);
    }));
    let r = Receipt(c.v.terms.static_hash, flags.1, flags.2);
    (c, feed, r)
}

#[test]
fn bitcoin_is_seized_from_330_satoshis_on() {
    let live = Receipt([0; 32], 0, 0);
    for (raw, seized) in [(0, None), (1, None), (329, None), (330, Some((330, Some(49_670)))), (49_670, Some((49_670, Some(330)))),
        (49_671, Some((50_000, None))), (50_000, Some((50_000, None))), (50_001, Some((50_000, None))), (9_000_000, Some((50_000, None)))] {
        let (c, feed, r) = short_of(raw, live);
        let s = finalization_with(&c, &feed, Some(r));
        let split = s.split();
        assert_eq!(split.raw, raw.min(50_000));
        assert_eq!((split.raw >= 330).then(|| c.v.state.pledge.as_ref().unwrap().split(split.raw)), seized);
        ends(&s);
        takes_are_exact(&s);
        // The release bond is the clearing maker's, or the escrow's.
        let own = s.tx.output[3].value.explicit().unwrap();
        assert_eq!(own, 3_000_000_000 + if seized.is_some() { 150_000_000 } else { 0 });
        let escrow = s.tx.output.iter().any(|o| *o == c.v.release());
        assert_eq!(escrow, seized.is_none());
        // What the receipt certifies is this split.
        let token = c.v.pledge_token.unwrap();
        for (why, status, expected) in [("released", 1, [0; 32]), ("still ACTIVE", 0, [0; 32]), ("for another split", 2, h("other"))] {
            let other = out(token, 1, covenant(&RECEIPT.cmr(), &c.v.receipt_data(r, status, expected)).0);
            if other != s.tx.output[1] {
                s.change(&format!("a receipt {why}"), |s| s.tx.output[1] = other);
            }
        }
    }
    // A seizure that expired takes nothing, and Bitcoin's market is not read.
    for raw in [0, 330, 50_000] {
        let (c, feed, r) = short_of(raw, Receipt([0; 32], 1, 1));
        let s = finalization_with(&c, &feed, Some(r));
        assert_eq!(s.split().raw, 0);
        ends(&s);
        s.change("the market opened all the same", |s| s.opens[2] = true);
        assert!(s.tx.output.contains(&c.v.release()));
    }
    // With its credit expired and its seizure not, it is still seized.
    let (c, feed, r) = short_of(4_000, Receipt([0; 32], 1, 0));
    let s = finalization_with(&c, &feed, Some(r));
    assert_eq!(s.split().raw, 4_000);
    ends(&s);
    s.change("the market left out", |s| s.opens[2] = false);
}

#[test]
fn the_certified_outputs_are_the_wallet_kits() {
    // Every length of script, and a split or the whole.
    for spk in [vec![0x51], vec![0x51; 22], vec![0x51; 34]] {
        for raw in [330, 49_671] {
            let (mut c, feed, _) = short_of(raw, Receipt([0; 32], 0, 0));
            c.v = c.v.change(|v| {
                let pledge = v.state.pledge.as_mut().unwrap();
                pledge.spk = spk.clone();
                v.terms.static_hash = pledge.static_hash(&v.id, &v.terms.keys());
            });
            ends(&finalization(&c, &feed));
        }
    }
}

// --- The outputs ---

#[test]
fn every_payment_is_fixed() {
    let c = everything(1, -1_200 * USD).at_hop(3);
    let s = finalize(&c);
    ends(&s);
    let paid = s.payments(&s.split()).len();
    let places: Vec<usize> = [0, 1, 3, 5, 7, 9, 11, 12, 13, 14, 15, 16].into_iter().take(1 + paid).chain([2, 4, 6, 8, 10]).collect();
    assert!(paid >= 7, "{paid}");
    places.into_iter().for_each(|i| s.output_is_fixed(i));
    s.change("the trader's share to the clearing maker", |s| s.tx.output[5].script_pubkey = s.tx.output[3].script_pubkey.clone());
    s.change("the bond to the stakers", |s| {
        let bond = s.c.payback();
        let i = s.tx.output.iter().position(|o| *o == bond).unwrap();
        s.tx.output[i].script_pubkey = Script::from(unhex(DRIP_SCRIPT));
    });
}

/// Payments of nothing leave no gap, and pass over the beacons' outputs.
#[test]
fn payments_take_the_next_free_output() {
    // No trader's share: the clearing maker's is the first, and then the drip.
    let s = finalize(&plain().at_hop(2));
    assert_eq!(s.split().settle[0], 0);
    assert_eq!(s.tx.output[5], s.c.payback());
    ends(&s);
    s.change("a gap left for it", |s| {
        s.tx.output[7] = s.tx.output[5].clone();
        s.tx.output[5] = s.tx.output[3].clone();
        s.tx.output[3] = s.tx.output[1].clone();
        s.tx.output[1] = filler();
    });
    // No fees and no penalty: no drip.
    let mut c = Contest::new(Vault::new().change(|v| (v.state.fees, v.state.positions, v.floor) = (0, vec![], 0)));
    c = c.at_hop(2);
    let s = finalize(&c);
    assert_eq!((&s.tx.output[5], s.tx.output[7] == filler()), (&c.payback(), true));
    ends(&s);
    // A recovery has no beacons, so its payments are one after another.
    let s = recovery(&c);
    assert_eq!(s.tx.output[3], c.payback());
    ends(&s);
}

// --- With no oracle ---

#[test]
fn a_recovery_waits_7200_blocks() {
    for hop in [0, 1, 2, 16] {
        let s = recovery(&plain().at_hop(hop));
        ends(&s);
        s.change("a block too soon", |s| wait(s, 7_199));
        s.change("the wait of a finalization", |s| wait(s, 120));
        if hop == 0 {
            s.with(|s| wait(s, u16::MAX)).accepted();
            waits_by_its_own_sequence(&s, 7_200);
        }
    }
}

#[test]
fn a_recovery_settles_realized_pnl_alone() {
    // Positions whose losses at any price would use up the coin count for nothing.
    for pnl in [0, 150 * USD, -1_050 * USD - 7, -5_000 * USD] {
        let s = recovery(&everything(16, pnl).at_hop(2));
        let split = s.split();
        assert_eq!(split.raw, 0);
        assert!(split.taken.0.iter().all(|t| t[1] == 0));
        ends(&s);
        if pnl < 0 {
            takes_are_exact(&s);
        }
        // The stakers get no penalty.
        assert_eq!(split.settle[2], 700);
        // The bitcoin goes back to the trader, whatever is still owed.
        assert!(s.tx.output.contains(&s.c.v.release()));
    }
    // The auxiliary assets are at the prices both signed.
    let c = everything(0, -1_050 * USD);
    let s = recovery(&c);
    let cheaper = recovery(&Contest { v: c.v.clone().change(|v| v.state.aux[0].0 /= 2), ..c });
    assert_eq!((s.split().taken.0[1][0], cheaper.split().taken.0[1][0]), (25, 50));
    ends(&cheaper);
}

#[test]
fn a_recovery_reads_the_contest() {
    let c = everything(2, -1_050 * USD).at_hop(2);
    let s = recovery(&c);
    opens_the_contest(&s, 1);
    s.change("another state in the witness", |s| s.state.seq += 1);
    s.change("another position", |s| s.state.positions[0].quantity += 1);
    s.change("a better realized PnL", |s| s.state.pnl += 1);
    s.change("other terms", |s| s.c.v.terms.payouts[0] = h("other"));
    (0..s.tx.output.len() - 1).for_each(|i| s.output_is_fixed(i));
    for credit in [0, 1] {
        ends(&recovery_with(&c, Some(Receipt(c.v.terms.static_hash, 1, credit))));
    }
    // The clock's atom may be at any input but the ones read, and is burned.
    s.change("one atom burned", |s| s.tx.output[0].value = Amount::Explicit(1));
    s.with(|s| {
        let clock = (s.tx.input.remove(2), s.utxos.remove(2));
        s.tx.input.push(clock.0);
        s.utxos.push(clock.1);
    })
    .accepted();
}

#[test]
fn a_recovery_ends_all_collateral() {
    refuses_other_coins(&recovery(&everything(2, -1_050 * USD).at_hop(2)), true);
}

// --- The template ---

#[test]
fn the_covenants_here_are_the_templates() {
    let t = &*CONTEST;
    t.descriptor.validate(Path::new(&t.dir)).unwrap();
    assert_eq!(t.descriptor.template["internal_key"], NUMS_KEY);
    let held: Value = serde_json::from_str(&std::fs::read_to_string(format!("{}/vectors.json", t.dir)).unwrap()).unwrap();
    let held = held["addresses"].as_array().unwrap();
    assert_eq!(held.len(), 8);
    let mut seen = std::collections::BTreeSet::new();
    for v in held {
        let data: Vec<u8> = t.descriptor.template["tree"]["branch"][1]["data"].as_array().unwrap().iter()
            .flat_map(|n| {
                let n = n.as_str().unwrap();
                unhex(v["params"][n].as_str().or(v["slots"][n].as_str()).unwrap())
            })
            .collect();
        assert_eq!(data.len(), 403);
        let (spk, cb) = covenant(&t.cmr(), &data);
        assert_eq!(v["script_pubkey"], hex(spk.as_bytes()));
        assert_eq!(v["leaves"]["contest"]["control_block"], hex(&cb.serialize()));
        let data_first = tagged("TapData", &[&data]) < tagged("TapLeaf/elements", &[&[0xbe, 32], &t.cmr()]);
        let parity = cb.serialize()[0] & 1;
        seen.insert((data_first, parity));
        let name = v["name"].as_str().unwrap();
        let order = if data_first { "data leaf first" } else { "program first" };
        assert!(name.starts_with(&format!("{order}, output key parity {parity}")), "{name}");
    }
    assert_eq!(seen.len(), 4, "both orders of the leaves and both parities");
    // The companions are the merged ones, whose roots the program holds.
    for (t, root) in [
        (&VAULT, "de373bcf6547ef01954533d51abaa50f5d0ac9067ab5bff283fc799b8f0366d3"),
        (&ANCHOR, "f416e96297125dc81095fe01ec013358b5af1650da94d68de8799a00346f272c"),
        (&CONTEST_CLOCK, "21439477aafe0d6204054b04967ed12cf636c0cd4eb020812dde7dde924011b9"),
        (&LIQ_CLOCK, "02b6fc2d81db3a4ba910e24d01ed07d948bf1184fc205546f8dac50cb7777d04"),
        (&ESCROW, "a5b951e8b1f8ca6cbac8104cd80a1028558a78f5b70c74cb57f6ccf2cc865156"),
        (&RECEIPT, "bff929f0fa17d2b14baa4fb4230e202f2380073d88d15c80c1f72a661a0d8c40"),
        (&RELEASE, "a42318be9f7224681887495857e48e818b08f1a18d72a2e376d356d1ca4e1a83"),
        (&BOND, "a784e8cde1b0f480c5109eb7d7800127a3f0515110a7d6390146851b91c719a8"),
    ] {
        assert_eq!(hex(&t.cmr()), root);
    }
    let drip = Template::load("seqdex_fee_drip").cmr();
    assert_eq!(hex(covenant(&drip, &1_440u64.to_be_bytes()).0.as_bytes()), DRIP_SCRIPT);
}

/// The spends the document lists.
fn measured() -> Vec<(&'static str, Scene)> {
    let pledged = || Contest::new(Vault::new().with_pledge());
    let size = |n: u16| Contest::new(Vault::new().change(|v| (v.state.positions, v.state.pnl) = (portfolio(n), -1_100 * USD)));
    let breached = |n: u16| everything(n, -7_600 * USD).at_hop(2);
    let raise = |c: &Contest| challenge(c, higher(c));
    let bare = Contest::new(Vault::new().change(|v| (v.state.positions, v.state.fees, v.floor) = (vec![], 0, 0)));
    let three = Auth::Watch([Some(6), Some(7), Some(8)]);
    vec![
        ("close, 1 position", close(&plain())),
        ("close, a pledge, a challenger, 16 positions", close(&breached(16))),
        ("roll, fees carried", roll(&plain(), false)),
        ("roll, a pledge carried, a challenger", roll(&pledged().at_hop(2), false)),
        ("roll, a pledge released, fees paid, a challenger, 16 positions", roll(&Contest { v: breached(16).v.change(|v| v.state.fees = 1_441), ..breached(16) }, true)),
        ("challenge to hop 1", raise(&plain())),
        ("challenge to hop 2", raise(&plain().at_hop(1))),
        ("challenge to hop 3", raise(&plain().at_hop(2))),
        ("challenge to hop 3, a pledge, 2 escrows, 16 positions", raise(&breached(16))),
        ("liquidation, no position", liquidation(&size(0), &markets(), CLEARING)),
        ("liquidation, 1 position", liquidation(&size(1), &markets(), CLEARING)),
        ("liquidation, 8 positions", liquidation(&size(8), &markets(), CLEARING)),
        ("liquidation, 16 positions", liquidation(&size(16), &markets(), CLEARING)),
        ("liquidation, a pledge, 2 escrows, a challenger, 16 positions", liquidation(&breached(16), &markets(), CLEARING)),
        ("liquidation, the same by three watchtowers", liquidation(&breached(16), &markets(), three)),
        ("finalization, no position", finalize(&bare)),
        ("finalization, 1 position", finalize(&size(1))),
        ("finalization, 8 positions", finalize(&size(8))),
        ("finalization, 16 positions", finalize(&size(16))),
        ("finalization, a pledge released, 2 escrows, a challenger, 16 positions", finalize(&everything(16, 0).at_hop(2))),
        ("finalization, a pledge seized, 2 escrows, a challenger, no position", finalize(&breached(0))),
        ("finalization, a pledge seized, 2 escrows, a challenger, 1 position", finalize(&breached(1))),
        ("finalization, a pledge seized, 2 escrows, a challenger, 8 positions", finalize(&breached(8))),
        ("finalization, a pledge seized, 2 escrows, a challenger, 16 positions", finalize(&breached(16))),
        ("recovery, no position", recovery(&bare)),
        ("recovery, 1 position", recovery(&plain())),
        ("recovery, a pledge, 2 escrows, a challenger, 16 positions", recovery(&everything(16, -1_050 * USD).at_hop(2))),
    ]
}

#[test]
fn the_document_states_this_program() {
    let doc = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/seqdex-perp-contest.md")).unwrap();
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
    let t = &*CONTEST;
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
