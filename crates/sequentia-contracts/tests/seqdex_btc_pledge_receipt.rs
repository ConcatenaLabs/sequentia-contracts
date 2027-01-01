//! `seqdex/btc-pledge-receipt` (`templates/seqdex_btc_pledge_receipt`): the one
//! atom that holds a Bitcoin pledge's state, run on the Bit Machine, and beside
//! `seqdex/oracle-bond-v2` in one transaction. Scripts, data leaves and the
//! tapscript gate are put together here and not by the program. Every refusal
//! is one change away from a spend that is accepted, and each of the program's
//! checks is removed in turn to show which refusal it makes.

use std::path::Path;
use std::sync::{Arc, LazyLock};

use secp256k1::{Keypair, Message, Scalar, Secp256k1, SecretKey, XOnlyPublicKey};
use sequentia_contracts::descriptor::{Descriptor, NUMS_KEY};
use sequentia_contracts::elements::bitcoin;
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

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../templates/seqdex_btc_pledge_receipt");
const BOND_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../templates/seqdex_oracle_bond_2");
/// The root of `seqdex/principal-anchor`.
const ANCHOR_CMR: &str = "f416e96297125dc81095fe01ec013358b5af1650da94d68de8799a00346f272c";
/// A receipt's status.
const ACTIVE: u8 = 0;
const RELEASED: u8 = 1;
const CERTIFIED: u8 = 2;
const EPOCH: u64 = 0x0102_0304_0506_0708;
const LONGSTOP: u32 = 954_400;
const TRADER: u8 = 39;
const CLEARING: u8 = 40;

fn expanded(dir: &str, name: &str) -> String {
    sequentia_contracts::expand(&std::fs::read_to_string(format!("{dir}/{name}.simf")).unwrap()).unwrap()
}

/// A compiled program and its root.
struct Program {
    code: CompiledProgram,
    cmr: [u8; 32],
}

impl Program {
    fn of(source: &str) -> Self {
        let code = sequentia_contracts::compile(source, Default::default()).unwrap();
        let cmr = code.commit().cmr().as_ref().try_into().unwrap();
        Program { code, cmr }
    }
}

static SOURCE: LazyLock<String> = LazyLock::new(|| expanded(DIR, "seqdex_btc_pledge_receipt"));
static PROGRAM: LazyLock<Program> = LazyLock::new(|| Program::of(&SOURCE));
static BOND: LazyLock<Program> = LazyLock::new(|| Program::of(&expanded(BOND_DIR, "seqdex_oracle_bond_2")));
static DESCRIPTOR: LazyLock<Descriptor> =
    LazyLock::new(|| Descriptor::load(Path::new(&format!("{DIR}/descriptor.json"))).unwrap());
static BOND_DESCRIPTOR: LazyLock<Descriptor> =
    LazyLock::new(|| Descriptor::load(Path::new(&format!("{BOND_DIR}/descriptor.json"))).unwrap());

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

fn asset(id: [u8; 32]) -> Asset {
    Asset::Explicit(AssetId::from_slice(&id).unwrap())
}

/// `P2TR(NUMS, root)`, and the parity of its key.
fn nums_output(root: [u8; 32]) -> (Script, u8) {
    let nums = unhex(NUMS_KEY);
    let tweak = tagged("TapTweak/elements", &[&nums, &root]);
    let (output, parity) = XOnlyPublicKey::from_slice(&nums)
        .unwrap()
        .add_tweak(&Secp256k1::new(), &Scalar::from_be_bytes(tweak).unwrap())
        .unwrap();
    (Script::from([&[0x51, 0x20][..], &output.serialize()].concat()), parity.to_u8())
}

/// `P2TR(NUMS, TapBranch(TapLeaf_0xbe(cmr), H_TapData(data)))`.
fn covenant(cmr: &[u8; 32], data: &[u8]) -> (Script, ControlBlock) {
    let leaf = tagged("TapLeaf/elements", &[&[0xbe, 32], cmr]);
    let sibling = tagged("TapData", &[data]);
    let root = tagged("TapBranch/elements", &[&leaf.min(sibling), &leaf.max(sibling)]);
    let (spk, parity) = nums_output(root);
    let cb = [&[0xbe | parity][..], &unhex(NUMS_KEY), &sibling].concat();
    (spk, ControlBlock::from_slice(&cb).unwrap())
}

/// The gate's 48 bytes, each opcode by its number in the node's
/// `src/script/script.h`.
fn gate(token: &[u8; 32], floor: u32) -> Vec<u8> {
    let mut s = vec![
        0x00, // OP_0
        0xc8, // OP_INSPECTINPUTASSET: the 32 bytes, then the prefix on top
        0x51, // OP_1, the prefix of an explicit asset
        0x88, // OP_EQUALVERIFY
        0x20,
    ];
    s.extend(token);
    s.extend([0x88, 0x04]); // OP_EQUALVERIFY, a push of 4
    s.extend(floor.to_le_bytes());
    s.extend([
        0xe2, // OP_LE32TOLE64
        0xe1, // OP_LE64TOSCRIPTNUM
        0xe7, // OP_CHECKANCHORHEIGHTVERIFY
        0x75, // OP_DROP
        0x51, // OP_1
    ]);
    assert_eq!(s.len(), 48);
    s
}

/// The script of a taproot output whose one leaf is a tapscript.
fn tapscript_output(version: u8, script: &[u8]) -> Script {
    nums_output(tagged("TapLeaf/elements", &[&[version, script.len() as u8], script])).0
}

fn gate_output(token: &[u8; 32], floor: u32) -> Script {
    tapscript_output(0xc4, &gate(token, floor))
}

// --- The pledge, the vault and the bond ---

#[derive(Clone)]
struct Pledge {
    asset: [u8; 32],
    registration: ([u8; 32], u32),
    sats: u64,
    coin: ([u8; 32], u32),
    trader: [u8; 32],
    clearing: [u8; 32],
    clearing_spk: Vec<u8>,
    h_rel: [u8; 32],
    fund: u32,
    longstop: u32,
    bond: u64,
    q_vault: [u8; 32],
    vault: [u8; 32],
    keys: [[u8; 32]; 7],
}

impl Pledge {
    /// The pledge of `tests/seqdex_oracle_bond_2.rs`.
    fn new() -> Self {
        Pledge {
            asset: h("pledge token"),
            registration: (h("registration"), 1),
            sats: 250_000,
            coin: (h("btc coin"), 3),
            trader: h("trader"),
            clearing: xonly(CLEARING),
            clearing_spk: [&[0x51, 0x20][..], &h("clearing wallet")].concat(),
            h_rel: h("h_rel"),
            fund: 950_000,
            longstop: LONGSTOP,
            bond: 10_000_000_000,
            q_vault: xonly(41),
            vault: h("vault"),
            keys: std::array::from_fn(|i| xonly(i as u8 + 1)),
        }
    }

    fn hash(&self) -> [u8; 32] {
        let mut m = vec![1u8];
        m.extend(self.asset);
        m.extend(self.registration.0);
        m.extend(self.registration.1.to_le_bytes());
        m.extend(self.sats.to_le_bytes());
        m.extend(self.coin.0);
        m.extend(self.coin.1.to_le_bytes());
        m.extend(self.trader);
        m.extend(self.clearing);
        m.push(self.clearing_spk.len() as u8);
        m.extend(&self.clearing_spk);
        m.extend(self.h_rel);
        m.extend(self.fund.to_le_bytes());
        m.extend(self.longstop.to_le_bytes());
        m.extend(self.bond.to_le_bytes());
        m.extend(self.q_vault);
        m.extend(self.vault);
        self.keys.iter().for_each(|k| m.extend(k));
        sha(&[&m])
    }

    fn witness(&self) -> String {
        let spk: Vec<String> = self.clearing_spk.iter().map(u8::to_string).collect();
        let keys: Vec<String> = self.keys.iter().map(|k| x(k)).collect();
        format!("({}, ({}, {}), {}, ({}, {}), ({}, {}), list![{}], {}, ({}, {}), {}, {}, {}, [{}])",
            x(&self.asset), x(&self.registration.0), self.registration.1, self.sats, x(&self.coin.0), self.coin.1,
            x(&self.trader), x(&self.clearing), spk.join(", "), x(&self.h_rel), self.fund, self.longstop,
            self.bond, x(&self.q_vault), x(&self.vault), keys.join(", "))
    }
}

/// What `vault_binding_hash` is over.
#[derive(Clone)]
struct Binding {
    token: [u8; 32],
    anchor_cmr: [u8; 32],
    principals: [u8; 32],
    bond_cmr: [u8; 32],
}

impl Binding {
    fn new() -> Self {
        Binding {
            token: h("vault token"),
            anchor_cmr: unhex(ANCHOR_CMR).try_into().unwrap(),
            principals: h("principals"),
            bond_cmr: BOND.cmr,
        }
    }

    fn hash(&self) -> [u8; 32] {
        sha(&[&self.token, &self.anchor_cmr, &self.principals, &self.bond_cmr])
    }

    fn witness(&self) -> String {
        format!("({}, {}, {}, {})", x(&self.token), x(&self.anchor_cmr), x(&self.principals), x(&self.bond_cmr))
    }

    /// The script of the vault's anchor at `epoch`, which is big-endian there.
    fn anchor(&self, vault: &[u8; 32], epoch: u64) -> Script {
        covenant(&self.anchor_cmr, &[&self.token[..], vault, &epoch.to_be_bytes(), &self.principals].concat()).0
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
struct State {
    epoch: u64,
    credit: u8,
    seize: u8,
    status: u8,
    expected: [u8; 32],
}

impl State {
    fn active() -> Self {
        State { epoch: EPOCH, credit: 0, seize: 0, status: ACTIVE, expected: [0; 32] }
    }

    fn flags(credit: u8, seize: u8) -> Self {
        State { credit, seize, ..Self::active() }
    }

    fn released(self) -> Self {
        State { status: RELEASED, expected: [0; 32], ..self }
    }

    fn certified(self, expected: [u8; 32]) -> Self {
        State { status: CERTIFIED, expected, ..self }
    }

    /// Every state a receipt may hold, at one epoch.
    fn all() -> Vec<Self> {
        [(0, 0), (1, 0), (1, 1)].into_iter().flat_map(|(c, s)| {
            let a = Self::flags(c, s);
            [a, a.released(), a.certified(h("outputs"))]
        }).collect()
    }
}

/// A bond of `seqdex/oracle-bond-v2`.
#[derive(Clone)]
struct Bond {
    oracle: [u8; 32],
    asset: [u8; 32],
    notice: u32,
    receipt_cmr: [u8; 32],
    state: u8,
}

impl Bond {
    fn of(n: u8, receipt_cmr: [u8; 32]) -> Self {
        Bond { oracle: xonly(n), asset: h("SEQ"), notice: 0x0040_049e, receipt_cmr, state: 0 }
    }

    fn script(&self, cmr: &[u8; 32]) -> (Script, ControlBlock) {
        covenant(cmr, &[&self.oracle[..], &self.asset, &self.notice.to_be_bytes(), &self.receipt_cmr, &[self.state]].concat())
    }
}

// --- One spend ---

#[derive(Clone)]
enum Move {
    Rebind(u64, u8, u8),
    Release,
    Certify([u8; 32]),
}

#[derive(Clone)]
enum Route {
    Slash { binding: Binding, at: u32, bond: Bond },
    Expire { seize: bool },
    Anchored { binding: Binding, at: u32, out: u32, step: Move },
    Splice { binding: Binding, at: u32, out: u32, rebind: Option<(u64, u8, u8)>, signers: (u8, u8) },
}

/// A receipt: the program that runs, and the values of its data leaf.
#[derive(Clone)]
struct Receipt {
    program: &'static Program,
    static_hash: [u8; 32],
    binding_hash: [u8; 32],
    state: State,
}

impl Receipt {
    fn data(&self) -> Vec<u8> {
        let s = &self.state;
        [&self.static_hash[..], &self.binding_hash, &s.epoch.to_le_bytes(), &[s.credit, s.seize, s.status], &s.expected].concat()
    }

    fn script(&self) -> Script {
        covenant(&self.program.cmr, &self.data()).0
    }

    fn at(&self, state: State) -> Self {
        Receipt { state, ..self.clone() }
    }
}

#[derive(Clone)]
struct Spend {
    receipt: Receipt,
    pledge: Pledge,
    route: Route,
    tx: Transaction,
    utxos: Vec<TxOut>,
    k: usize,
    /// The output the receipt goes to.
    to: usize,
    control_block: ControlBlock,
}

fn out(id: [u8; 32], amount: u64, script_pubkey: Script) -> TxOut {
    TxOut {
        asset: asset(id),
        value: Amount::Explicit(amount),
        nonce: Nonce::Null,
        script_pubkey,
        witness: TxOutWitness::default(),
    }
}

fn input(label: &str) -> TxIn {
    TxIn {
        previous_output: OutPoint::new(Txid::from_byte_array(h(label)), 5),
        is_pegin: false,
        script_sig: Script::new(),
        sequence: Sequence::from_consensus(0xffff_fffd),
        asset_issuance: AssetIssuance::default(),
        witness: TxInWitness::default(),
    }
}

fn wallet(label: &str) -> Script {
    Script::from([&[0x51, 0x20][..], &h(label)].concat())
}

fn nonce() -> Nonce {
    let sk = ZkpSecretKey::from_slice(&h("nonce")).unwrap();
    Nonce::Confidential(ZkpPublicKey::from_secret_key(&Default::default(), &sk))
}

fn blinded(id: [u8; 32], amount: u64) -> (Asset, Amount) {
    let secp = sequentia_contracts::elements::secp256k1_zkp::Secp256k1::new();
    let blind = Tweak::from_inner(h("blind")).unwrap();
    let generator = Generator::new_blinded(&secp, AssetTag::from(id), blind);
    (Asset::Confidential(generator), Amount::Confidential(PedersenCommitment::new(&secp, amount, blind, generator)))
}

fn issuances() -> Vec<AssetIssuance> {
    let none = AssetIssuance::default();
    vec![
        AssetIssuance { amount: Amount::Explicit(1), ..none },
        AssetIssuance { inflation_keys: Amount::Explicit(1), ..none },
        AssetIssuance {
            amount: Amount::Explicit(1),
            asset_blinding_nonce: Tweak::from_inner(h("reissue")).unwrap(),
            asset_entropy: h("entropy"),
            ..none
        },
    ]
}

/// The pledge, the vault and the state a spend starts from, and the program.
#[derive(Clone)]
struct Setup {
    program: &'static Program,
    pledge: Pledge,
    binding: Binding,
    state: State,
}

impl Setup {
    fn new(program: &'static Program) -> Self {
        Setup { program, pledge: Pledge::new(), binding: Binding::new(), state: State::active() }
    }

    fn with(mut self, change: impl FnOnce(&mut Self)) -> Self {
        change(&mut self);
        self
    }

    fn state(self, state: State) -> Self {
        self.with(|s| s.state = state)
    }

    fn receipt(&self) -> Receipt {
        Receipt { program: self.program, static_hash: self.pledge.hash(), binding_hash: self.binding.hash(), state: self.state }
    }

    /// The receipt at input `k` and, in state `next`, at output `to`. Every
    /// place not given is another wallet's coin.
    fn spend(&self, route: Route, k: usize, to: usize, next: State, ins: &[(usize, TxOut)], outs: &[(usize, TxOut)]) -> Spend {
        let receipt = self.receipt();
        let token = |r: &Receipt| out(self.pledge.asset, 1, r.script());
        let n = ins.iter().map(|i| i.0).max().unwrap_or(0).max(k) + 1;
        let m = outs.iter().map(|o| o.0).max().unwrap_or(0).max(to) + 1;
        let mut utxos: Vec<TxOut> = (0..n).map(|_| out(h("SEQ"), 500, wallet("a wallet"))).collect();
        let mut output: Vec<TxOut> = (0..m).map(|_| out(h("SEQ"), 300, wallet("another wallet"))).collect();
        ins.iter().for_each(|(i, o)| utxos[*i] = o.clone());
        outs.iter().for_each(|(i, o)| output[*i] = o.clone());
        utxos[k] = token(&receipt);
        output[to] = token(&receipt.at(next));
        Spend {
            control_block: covenant(&self.program.cmr, &receipt.data()).1,
            receipt,
            pledge: self.pledge.clone(),
            route,
            tx: Transaction {
                version: 2,
                lock_time: LockTime::ZERO,
                input: (0..n).map(|i| input(&format!("input {i}"))).collect(),
                output,
            },
            utxos,
            k,
            to,
        }
    }

    /// Beside `bond` at input `at`.
    fn slash_at(&self, bond: Bond, at: usize, k: usize) -> Spend {
        let coin = out(bond.asset, 1_000_000, bond.script(&self.binding.bond_cmr).0);
        let burn = out(bond.asset, 950_000, Script::from(vec![0x6a]));
        let route = Route::Slash { binding: self.binding.clone(), at: at as u32, bond };
        self.spend(route, k, 2 * k, self.state, &[(at, coin)], &[(2 * at, burn)])
    }

    fn slash(&self) -> Spend {
        self.slash_at(Bond::of(1, self.program.cmr), 0, 1)
    }

    fn expire(&self, seize: bool) -> Spend {
        let next = State { credit: 1, seize: u8::from(seize), ..self.state };
        let floor = self.pledge.longstop.wrapping_sub(if seize { 288 } else { 1_008 });
        let gate = out(h("SEQ"), 700, gate_output(&self.pledge.asset, floor));
        self.spend(Route::Expire { seize }, 0, 0, next, &[(1, gate)], &[(1, out(h("SEQ"), 600, wallet("fee payer")))])
    }

    /// The principal at input 0, the anchor at 1 and the receipt at 2, to output
    /// 5.
    fn anchored(&self, step: Move) -> Spend {
        let next = match step {
            Move::Rebind(epoch, credit, seize) => State { epoch, credit, seize, ..self.state },
            Move::Release => self.state.released(),
            Move::Certify(outputs) => self.state.certified(outputs),
        };
        self.anchored_to(step, next)
    }

    fn anchored_to(&self, step: Move, next: State) -> Spend {
        let anchor = |epoch| out(self.binding.token, 2, self.binding.anchor(&self.pledge.vault, epoch));
        let route = Route::Anchored { binding: self.binding.clone(), at: 1, out: 5, step };
        self.spend(route, 2, 5, next, &[(1, anchor(self.state.epoch))], &[(1, anchor(next.epoch))])
    }

    /// The example pledge uses a hash for the trader. Give it a signing key
    /// here, leaving the pledge shared with the bond's vectors unchanged.
    fn splice(&self, rebind: Option<(u64, u8, u8)>) -> Spend {
        let s = self.clone().with(|s| s.pledge.trader = xonly(TRADER));
        let next = match rebind {
            Some((epoch, credit, seize)) => State { epoch, credit, seize, ..State::active() },
            None => self.state.released(),
        };
        let route = Route::Splice { binding: s.binding.clone(), at: 1, out: 3, rebind, signers: (TRADER, CLEARING) };
        let vault = |label| out(s.binding.token, 2, wallet(label));
        s.spend(route, 2, 3, next, &[(1, vault("vault"))], &[(1, vault("next vault"))])
    }
}

struct Ran {
    program: usize,
    witness: usize,
    cost_wu: u64,
}

impl Ran {
    /// The serialized witness stack: witness, program, root, control block.
    fn stack(&self) -> u64 {
        let item = |n: usize| (n + if n < 253 { 1 } else { 3 }) as u64;
        1 + item(self.witness) + item(self.program) + item(32) + item(65)
    }
}

/// The types of a template's witness, by name.
fn witness_types(d: &Descriptor) -> Vec<(String, String)> {
    let list = d.template["tree"]["branch"][0]["simplicity"]["witness"].as_array().unwrap();
    let text = |v: &Value| v.as_str().unwrap().to_string();
    list.iter().map(|w| (text(&w["name"]), text(&w["type"]))).collect()
}

fn environment(program: &Program, tx: &Transaction, utxos: &[TxOut], k: usize, cb: &ControlBlock) -> ElementsEnv<Arc<Transaction>> {
    ElementsEnv::new(
        Arc::new(tx.clone()),
        utxos.iter().cloned().map(ElementsUtxo::from).collect(),
        k as u32,
        program.code.commit().cmr(),
        cb.clone(),
        None,
        BlockHash::from_byte_array(h("genesis")),
    )
}

/// Runs one input's program with these witness values, in its witness's order.
fn run(program: &Program, d: &Descriptor, values: &[String], env: &ElementsEnv<Arc<Transaction>>) -> Result<Ran, String> {
    let types = witness_types(d);
    assert_eq!(types.len(), values.len());
    let mut w = Map::new();
    for ((name, ty), value) in types.into_iter().zip(values) {
        w.insert(name, json!({"value": value, "type": ty}));
    }
    // A witness that does not parse is a broken test, not a refusal.
    let wv: WitnessValues = serde_json::from_str(&Value::Object(w).to_string()).unwrap();
    let node = program.code.satisfy_with_env(wv, Some(env)).map_err(|e| e.to_string())?.redeem().clone();
    let mut mac = BitMachine::for_program(&node).map_err(|e| e.to_string())?;
    mac.exec(&node, env).map_err(|e| e.to_string())?;
    let milli: u64 = node.bounds().cost.to_string().parse().unwrap();
    let (program, witness) = node.to_vec_with_witness();
    Ok(Ran { program: program.len(), witness: witness.len(), cost_wu: milli.div_ceil(1000) })
}

impl Spend {
    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut s = self.clone();
        change(&mut s);
        s
    }

    /// The same coin, its receipt and its pledge told otherwise.
    fn told(&self, change: impl FnOnce(&mut Receipt, &mut Pledge)) -> Self {
        self.with(|s| change(&mut s.receipt, &mut s.pledge))
    }

    fn to_state(&self, state: State) -> Self {
        self.with(|s| s.tx.output[s.to].script_pubkey = s.receipt.at(state).script())
    }

    fn binding(&self, change: impl FnOnce(&mut Binding)) -> Self {
        self.with(|s| match &mut s.route {
            Route::Slash { binding, .. } | Route::Anchored { binding, .. } | Route::Splice { binding, .. } => change(binding),
            Route::Expire { .. } => unreachable!(),
        })
    }

    /// The bond, anchor or vault coin the witness names.
    fn names(&self, i: u32) -> Self {
        self.with(|s| match &mut s.route {
            Route::Slash { at, .. } | Route::Anchored { at, .. } | Route::Splice { at, .. } => *at = i,
            Route::Expire { .. } => unreachable!(),
        })
    }

    fn signed_by(&self, trader: u8, clearing: u8) -> Self {
        self.with(|s| {
            let Route::Splice { signers, .. } = &mut s.route else { unreachable!() };
            *signers = (trader, clearing);
        })
    }

    fn path(&self, env: &ElementsEnv<Arc<Transaction>>) -> String {
        match &self.route {
            Route::Slash { binding, at, bond } => format!("Left(Left(({}, {at}, ({}, {}, {}, {}))))", binding.witness(),
                x(&bond.oracle), x(&bond.asset), bond.notice, bond.state),
            Route::Expire { seize } => format!("Left(Right({seize}))"),
            Route::Anchored { binding, at, out, step } => {
                let step = match step {
                    Move::Rebind(epoch, credit, seize) => format!("Left(({epoch}, {credit}, {seize}))"),
                    Move::Release => "Right(None)".into(),
                    Move::Certify(outputs) => format!("Right(Some({}))", x(outputs)),
                };
                format!("Right(({}, {at}, {out}, Left({step})))", binding.witness())
            }
            Route::Splice { binding, at, out, rebind, signers } => {
                let step = match rebind {
                    Some((epoch, credit, seize)) => format!("Some(({epoch}, {credit}, {seize}))"),
                    None => "None".into(),
                };
                // Sign after every mutation so other refusals have two valid signatures.
                let msg = Message::from_digest(env.c_tx_env().sighash_all().to_byte_array());
                let sign = |n| x(&Secp256k1::new().sign_schnorr_no_aux_rand(&msg, &signer(n)).serialize());
                format!("Right(({}, {at}, {out}, Right(({step}, {}, {}))))", binding.witness(), sign(signers.0), sign(signers.1))
            }
        }
    }

    fn run(&self) -> Result<Ran, String> {
        let (r, s) = (&self.receipt, &self.receipt.state);
        let env = environment(r.program, &self.tx, &self.utxos, self.k, &self.control_block);
        let values = [
            x(&r.static_hash),
            x(&r.binding_hash),
            x(&s.epoch.to_le_bytes()),
            s.credit.to_string(),
            s.seize.to_string(),
            s.status.to_string(),
            x(&s.expected),
            self.pledge.witness(),
            self.path(&env),
        ];
        run(r.program, &DESCRIPTOR, &values, &env)
    }

    #[track_caller]
    fn accepted(&self) -> Ran {
        self.run().unwrap_or_else(|e| panic!("refused: {e}"))
    }

    #[track_caller]
    fn refused(&self, why: &str) {
        assert!(self.run().is_err(), "accepted: {why}");
    }
}

fn setup() -> Setup {
    Setup::new(&PROGRAM)
}

fn outputs() -> [u8; 32] {
    h("certified outputs")
}

/// One spend of each kind, all accepted.
fn every_path(s: &Setup) -> Vec<(&'static str, Spend)> {
    vec![
        ("`slash_passthrough`", s.slash()),
        ("`expire_btc_credit`", s.expire(false)),
        ("`expire_btc_seize`", s.expire(true)),
        ("`co_spend_with_anchor`, `rebind_epoch`", s.anchored(Move::Rebind(EPOCH + 1, 0, 0))),
        ("`co_spend_with_anchor`, `release`", s.anchored(Move::Release)),
        ("`co_spend_with_anchor`, `certify`", s.anchored(Move::Certify(outputs()))),
        ("`co_spend_vtxo_splice`, `rebind`", s.splice(Some((EPOCH + 1, 0, 0)))),
        ("`co_spend_vtxo_splice`, `release`", s.splice(None)),
    ]
}

// --- The template ---

#[test]
fn the_covenants_here_are_the_templates() {
    DESCRIPTOR.validate(Path::new(DIR)).unwrap();
    assert_eq!(DESCRIPTOR.template["internal_key"], NUMS_KEY);
    let held: Value = serde_json::from_str(&std::fs::read_to_string(format!("{DIR}/vectors.json")).unwrap()).unwrap();
    let held = held["addresses"].as_array().unwrap();
    assert_eq!(held.len(), 8);
    for v in held {
        let slot = |n: &str| unhex(v["slots"][n].as_str().unwrap());
        let r = Receipt {
            program: &PROGRAM,
            static_hash: Pledge::new().hash(),
            binding_hash: Binding::new().hash(),
            state: State {
                epoch: u64::from_le_bytes(slot("BOUND_FUNDING_EPOCH_LE").try_into().unwrap()),
                credit: slot("CREDIT_EXPIRED")[0],
                seize: slot("SEIZE_EXPIRED")[0],
                status: slot("STATUS")[0],
                expected: slot("EXPECTED_SHA_OUTPUTS").try_into().unwrap(),
            },
        };
        assert_eq!(v["params"]["PLEDGE_STATIC_HASH"], hex(&r.static_hash));
        assert_eq!(v["params"]["VAULT_BINDING_HASH"], hex(&r.binding_hash));
        assert!(v["name"].as_str().unwrap().ends_with(&format!("epoch {}", r.state.epoch)));
        assert_eq!(r.data().len(), 107);
        assert_eq!(v["leaves"]["terms"]["data"], hex(&r.data()));
        let (spk, cb) = covenant(&PROGRAM.cmr, &r.data());
        assert_eq!(v["script_pubkey"], hex(spk.as_bytes()));
        assert_eq!(v["leaves"]["receipt"]["control_block"], hex(&cb.serialize()));
    }
}

#[test]
fn the_document_states_this_program() {
    let doc = std::fs::read_to_string(
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/seqdex-btc-pledge-receipt.md")).unwrap();
    let n = |v: u64| if v < 1_000 { v.to_string() } else { format!("{},{:03}", v / 1_000, v % 1_000) };
    let mut missing = Vec::new();
    let mut shown = |what: &str, value: String| {
        println!("{what}: {value}");
        if !doc.contains(&value) {
            missing.push(value);
        }
    };
    let program = &DESCRIPTOR.template["tree"]["branch"][0]["simplicity"];
    shown("CMR", hex(&PROGRAM.cmr));
    shown("bond CMR", hex(&BOND.cmr));
    shown("anchor CMR", ANCHOR_CMR.into());
    shown("template hash", DESCRIPTOR.template_hash.clone());
    shown("source hash", program["source_sha256"].as_str().unwrap().into());
    shown("size", format!("| {} bytes |", n(PROGRAM.code.commit().to_vec_without_witness().len() as u64)));
    shown("cost bound", format!("| {} WU |", n(program["max_cost_wu"].as_u64().unwrap())));
    let (s, token) = (setup(), Pledge::new().asset);
    shown("pledge_static_hash", hex(&s.pledge.hash()));
    shown("vault_binding_hash", hex(&s.binding.hash()));
    shown("receipt script", hex(s.receipt().script().as_bytes()));
    shown("anchor script", hex(s.binding.anchor(&s.pledge.vault, EPOCH).as_bytes()));
    shown("credit gate", hex(&gate(&token, LONGSTOP - 1_008)));
    shown("credit gate script", hex(gate_output(&token, LONGSTOP - 1_008).as_bytes()));
    shown("seize gate", hex(&gate(&token, LONGSTOP - 288)));
    shown("seize gate script", hex(gate_output(&token, LONGSTOP - 288).as_bytes()));
    for (name, s) in every_path(&s) {
        let ran = s.accepted();
        // A node gives 4 weight units a byte of the stack, and 50 more.
        assert!(ran.cost_wu <= 4 * ran.stack() + 50, "{name} needs an annex");
        shown(name, format!("| {name} | {} | {} | {} | {} |", n(ran.program as u64), n(ran.witness as u64),
            n(ran.stack()), n(ran.cost_wu)));
    }
    assert!(missing.is_empty(), "the document does not state:\n{}", missing.join("\n"));
}

/// Golden vectors of `templates/seqdex_perp_principal_anchor`, whose program is
/// not run here: the vault's id, its epoch and the anchor's script.
#[test]
fn the_anchor_here_is_the_companions() {
    let binding = Binding {
        token: unhex("b29fdf410159ecb6feaa5a2df99ae685c060973e10e14840bb8cd12f85187a3d").try_into().unwrap(),
        principals: unhex("37d0a8f6f470f69cc20b223ea4be656c902df55c4837c84834b8225dd79a2039").try_into().unwrap(),
        ..Binding::new()
    };
    for (vault, epoch, script) in [
        ("b22ec14dcfbb9574a27245bbe56a23aafc0784066b94483391e0c85bbf1804a0", 0,
            "5120ba284db0149f648ce2b85b33ec748aa95b859e4327128648e7ca1761b433eb3a"),
        ("5d7c1751dec44567f11c93915eaa87c43d58a4d7403cee4e585465148e2add90", EPOCH,
            "51206729efd8e60f12295d521d1d73ce2018ae0bd059ee45f77ff9bc74813782f8e8"),
        ("fdd56bd2f3a3e0456bece24f6d5504ee1fb5fdbad75a1ea062e6b0c7f8d827e5", EPOCH,
            "5120873068868f0b4adb99b48b13f8a92c0fd23f93f1983aa8f4a9995ed24068486e"),
    ] {
        let vault: [u8; 32] = unhex(vault).try_into().unwrap();
        assert_eq!(hex(binding.anchor(&vault, epoch).as_bytes()), script);
        // And the program finds the anchor at that very script.
        let s = setup().with(|s| {
            s.pledge.vault = vault;
            s.binding = binding.clone();
            s.state.epoch = epoch;
        });
        let ok = s.anchored(Move::Release);
        assert_eq!(hex(ok.utxos[1].script_pubkey.as_bytes()), script);
        ok.accepted();
    }
}

// --- Every path ---

#[test]
fn every_spend_is_explicit_and_clean() {
    for (name, ok) in every_path(&setup()) {
        ok.accepted();
        let token = ok.pledge.asset;
        // The receipt, and the input each path reads beside it.
        let beside = match ok.route {
            Route::Slash { at, .. } | Route::Anchored { at, .. } | Route::Splice { at, .. } => at as usize,
            Route::Expire { .. } => 1,
        };
        for (i, id, amount) in [(ok.k, token, 1), (beside, h("vault token"), 2)] {
            ok.with(|s| s.tx.input[i].witness.script_witness = vec![vec![], vec![0x50, 1, 2, 3]])
                .refused(&format!("{name}: an annex on input {i}"));
            for issuance in issuances() {
                ok.with(|s| s.tx.input[i].asset_issuance = issuance).refused(&format!("{name}: an issuance on input {i}"));
            }
            let (blind_asset, blind_amount) = blinded(id, amount);
            ok.with(|s| s.utxos[i].asset = blind_asset).refused(&format!("{name}: input {i}'s asset blinded"));
            ok.with(|s| s.utxos[i].value = blind_amount).refused(&format!("{name}: input {i}'s amount blinded"));
        }
        for n in [0u64, 2, u64::MAX] {
            ok.with(|s| s.utxos[s.k].value = Amount::Explicit(n)).refused(&format!("{name}: {n} atoms in"));
            ok.with(|s| s.tx.output[s.to].value = Amount::Explicit(n)).refused(&format!("{name}: {n} atoms out"));
        }
        ok.with(|s| s.utxos[s.k].asset = asset(h("other"))).refused(&format!("{name}: another asset in"));
        ok.with(|s| s.tx.output[s.to].asset = asset(h("other"))).refused(&format!("{name}: another asset out"));
        let (blind_asset, blind_amount) = blinded(token, 1);
        ok.with(|s| s.tx.output[s.to].asset = blind_asset).refused(&format!("{name}: a blinded asset out"));
        ok.with(|s| s.tx.output[s.to].value = blind_amount).refused(&format!("{name}: a blinded amount out"));
        ok.with(|s| s.tx.output[s.to].nonce = nonce()).refused(&format!("{name}: a nonce"));
        ok.with(|s| s.tx.output[s.to].script_pubkey = wallet("thief")).refused(&format!("{name}: the atom taken"));
        ok.with(|s| s.tx.output.truncate(s.to)).refused(&format!("{name}: no such output"));
        ok.with(|s| {
            let o = s.tx.output[s.to].clone();
            s.tx.output.insert(s.to, out(h("SEQ"), 1, wallet("x")));
            s.tx.output[s.to + 1] = o;
        }).refused(&format!("{name}: the output after"));
        // What the program does not read is free.
        ok.with(|s| {
            s.tx.input.push(input("sponsor"));
            s.tx.input.last_mut().unwrap().asset_issuance = issuances().remove(0);
            s.utxos.push(out(h("USDT"), 9, wallet("sponsor")));
            s.tx.output.push(TxOut { nonce: nonce(), ..out(h("USDT"), 9, wallet("sponsor")) });
        }).accepted();
    }
}

#[test]
fn every_field_of_the_receipt_is_opened() {
    type Change = fn(&mut Receipt, &mut Pledge);
    let changes: [(&str, Change); 24] = [
        ("pledge_static_hash", |r, _| r.static_hash = h("other")),
        ("vault_binding_hash", |r, _| r.binding_hash = h("other")),
        ("epoch", |r, _| r.state.epoch += 1),
        ("epoch's byte order", |r, _| r.state.epoch = r.state.epoch.swap_bytes()),
        ("credit_expired", |r, _| r.state.credit = 1),
        ("seize_expired", |r, _| (r.state.credit, r.state.seize) = (1, 1)),
        ("status", |r, _| r.state.status = RELEASED),
        ("expected_sha_outputs", |r, _| r.state = r.state.certified(h("other"))),
        ("token", |_, p| p.asset = h("other")),
        ("registration txid", |_, p| p.registration.0 = h("other")),
        ("registration vout", |_, p| p.registration.1 = 2),
        ("satoshis", |_, p| p.sats += 1),
        ("coin", |_, p| p.coin.1 = 0),
        ("trader key", |_, p| p.trader = h("other")),
        ("clearing key", |_, p| p.clearing = h("other")),
        ("clearing script", |_, p| p.clearing_spk[5] ^= 1),
        ("a shorter script", |_, p| p.clearing_spk.truncate(33)),
        ("release hash", |_, p| p.h_rel = h("other")),
        ("funding height", |_, p| p.fund += 1),
        ("longstop", |_, p| p.longstop += 1),
        ("release bond", |_, p| p.bond += 1),
        ("output key", |_, p| p.q_vault = h("other")),
        ("vault", |_, p| p.vault = h("other")),
        ("signers", |_, p| p.keys[3] = h("other")),
    ];
    for (name, ok) in every_path(&setup()) {
        for (why, change) in changes {
            ok.told(change).refused(&format!("{name}: another {why}"));
        }
    }
    // A pledge told with its own hash, which is not the coin's.
    setup().expire(false).told(|r, p| {
        p.longstop = 2_000;
        r.static_hash = p.hash();
    }).refused("another pledge's hash");
    // Every length of the clearing maker's script.
    for n in [0, 22, 34, 63] {
        setup().with(|s| s.pledge.clearing_spk = vec![7; n]).anchored(Move::Release).accepted();
    }
}

#[test]
fn a_state_no_receipt_may_hold_cannot_move() {
    let a = State::active();
    let bad = [
        ("status 3", State { status: 3, ..a }),
        ("status 3 with outputs", State { status: 3, expected: outputs(), ..a }),
        ("status 255", State { status: 255, ..a }),
        ("credit_expired 2", State { credit: 2, ..a }),
        ("both flags 2", State { credit: 2, seize: 2, ..a }),
        ("seize_expired alone", State { seize: 1, ..a }),
        ("seize_expired 2", State { credit: 1, seize: 2, ..a }),
        ("active with outputs", State { expected: outputs(), ..a }),
        ("released with outputs", State { expected: outputs(), ..a.released() }),
        ("certified past its seizure and seize_expired alone", State { seize: 1, ..a.certified(outputs()) }),
    ];
    for (why, state) in bad {
        for (name, s) in every_path(&setup().state(state)) {
            s.refused(&format!("{name}: {why}"));
        }
    }
}

#[test]
fn a_status_but_active_is_final() {
    for state in State::all().into_iter().filter(|s| s.status != ACTIVE) {
        let s = setup().state(state);
        for (name, spend) in every_path(&s) {
            // The slash alone still passes, and changes nothing.
            assert_eq!(spend.run().is_ok(), name == "`slash_passthrough`", "{name}, {state:?}");
        }
        s.anchored_to(Move::Rebind(EPOCH, state.credit, state.seize), State { status: ACTIVE, expected: [0; 32], ..state })
            .refused("back to active");
        s.anchored_to(Move::Certify(h("other")), state.certified(h("other"))).refused("certified anew");
    }
}

// --- The slash ---

#[test]
fn a_slash_passes_the_receipt_unchanged_in_every_state() {
    for state in State::all() {
        let ok = setup().state(state).slash();
        ok.accepted();
        for other in State::all().into_iter().filter(|o| *o != state) {
            ok.to_state(other).refused("another state");
        }
        ok.to_state(State { epoch: EPOCH + 1, ..state }).refused("another epoch");
    }
}

#[test]
fn the_receipt_goes_to_twice_its_index() {
    let s = setup();
    let bond = || Bond::of(1, PROGRAM.cmr);
    for k in 0..7 {
        for at in (0..7).filter(|at| *at != k) {
            s.slash_at(bond(), at, k).accepted();
        }
        let ok = s.slash_at(bond(), (k + 1) % 7, k);
        for to in (0..14).filter(|to| *to != 2 * k) {
            ok.with(|s| {
                s.tx.output.resize(14, out(h("SEQ"), 1, wallet("x")));
                s.tx.output.swap(2 * k, to);
            }).refused("another output");
        }
    }
}

#[test]
fn a_slash_is_beside_a_bond_of_this_pledges_committee() {
    let s = setup();
    for n in 1..=7 {
        s.slash_at(Bond::of(n, PROGRAM.cmr), 0, 1).accepted();
    }
    // Any asset, notice and state: the bond's own program reads them.
    for bond in [
        Bond { asset: h("USDC"), ..Bond::of(2, PROGRAM.cmr) },
        Bond { notice: 0x0040_0001, ..Bond::of(2, PROGRAM.cmr) },
        Bond { state: 1, ..Bond::of(2, PROGRAM.cmr) },
    ] {
        s.slash_at(bond, 0, 1).accepted();
    }
    s.slash_at(Bond::of(8, PROGRAM.cmr), 0, 1).refused("a stranger's bond");
    s.slash_at(Bond { oracle: s.pledge.clearing, ..Bond::of(1, PROGRAM.cmr) }, 0, 1).refused("the clearing maker's bond");
    s.slash_at(Bond::of(1, h("other")), 0, 1).refused("a bond that reads another program's receipts");

    let ok = s.slash();
    ok.with(|s| s.utxos[0].script_pubkey = wallet("x")).refused("no bond");
    ok.with(|s| s.utxos[0].script_pubkey = Bond::of(1, PROGRAM.cmr).script(&h("other")).0).refused("another program's bond");
    ok.with(|s| s.utxos[0].script_pubkey = Bond::of(2, PROGRAM.cmr).script(&BOND.cmr).0).refused("another signer's bond");
    for i in [1, 2, 1 << 31, u32::MAX] {
        ok.names(i).refused("another input named");
    }
    // The bond's root is the one the receipt binds.
    type Change = fn(&mut Binding);
    let changes: [(&str, Change); 4] = [
        ("bond root", |b| b.bond_cmr = h("other")),
        ("vault token", |b| b.token = h("other")),
        ("anchor root", |b| b.anchor_cmr = h("other")),
        ("principals", |b| b.principals = h("other")),
    ];
    for (why, change) in changes {
        ok.binding(change).refused(why);
        ok.binding(change).with(|s| {
            let Route::Slash { binding, bond, .. } = &s.route else { unreachable!() };
            s.utxos[0].script_pubkey = bond.script(&binding.bond_cmr).0;
        }).refused(&format!("{why}, with a bond to match"));
    }
}

// --- The expiries ---

/// Every opcode of the gate the crate's library knows is the one used here.
#[test]
fn the_gate_is_elements_tapscript() {
    use sequentia_contracts::elements::opcodes::all::*;
    let g = gate(&h("t"), 0x0a0b_0c0d);
    let op = |i: usize| g[i];
    assert_eq!(op(1), OP_INSPECTINPUTASSET.into_u8());
    assert_eq!(op(2), OP_PUSHNUM_1.into_u8());
    assert_eq!((op(3), op(37)), (OP_EQUALVERIFY.into_u8(), OP_EQUALVERIFY.into_u8()));
    assert_eq!(g[38..43], [4, 0x0d, 0x0c, 0x0b, 0x0a]);
    assert_eq!(op(43), OP_LE32TOLE64.into_u8());
    assert_eq!(op(44), OP_LE64TOSCRIPTNUM.into_u8());
    assert_eq!(op(46), OP_DROP.into_u8());
}

#[test]
fn credit_then_seizure_expire_and_never_come_back() {
    let (fresh, late, gone) = (State::active(), State::flags(1, 0), State::flags(1, 1));
    setup().expire(false).accepted();
    setup().expire(true).accepted();
    setup().state(late).expire(true).accepted();
    setup().state(late).expire(false).refused("credit expired twice");
    setup().state(gone).expire(false).refused("credit after seizure");
    setup().state(gone).expire(true).refused("seizure expired twice");
    for (seize, next) in [(false, late), (true, gone)] {
        let ok = setup().expire(seize);
        for other in [fresh, late, gone, next.released(), next.certified(outputs()), next.certified([0; 32]),
            State { epoch: EPOCH + 1, ..next }, State { expected: outputs(), ..next }] {
            assert_eq!(ok.to_state(other).run().is_ok(), other == next, "{other:?}");
        }
        // The other path's name does not open this gate.
        ok.with(|s| s.route = Route::Expire { seize: !seize }).refused("the other expiry");
        ok.to_state(if seize { late } else { gone }).with(|s| s.route = Route::Expire { seize: !seize })
            .refused("the other expiry and its state");
    }
}

#[test]
fn an_expiry_is_beside_exactly_its_gate() {
    for (seize, before) in [(false, 1_008), (true, 288)] {
        let ok = setup().expire(seize);
        let token = ok.pledge.asset;
        let floor = LONGSTOP - before;
        let script = gate(&token, floor);
        let beside = |spk: Script| ok.with(|s| s.utxos[1].script_pubkey = spk);
        beside(tapscript_output(0xc4, &script)).accepted();
        ok.with(|s| (s.utxos[1].asset, s.utxos[1].value) = (asset(h("USDT")), Amount::Explicit(1))).accepted();
        for (why, other) in [
            ("one block early", floor - 1),
            ("one block late", floor + 1),
            ("the longstop", LONGSTOP),
            ("the other cutoff", LONGSTOP - (1_296 - before)),
            ("height 0", 0),
            ("the height big-endian", floor.swap_bytes()),
        ] {
            beside(gate_output(&token, other)).refused(why);
        }
        beside(gate_output(&h("other"), floor)).refused("another token's gate");
        beside(tapscript_output(0xc0, &script)).refused("a leaf of version 0xc0");
        beside(tapscript_output(0xbe, &script)).refused("a leaf of version 0xbe");
        beside(wallet("x")).refused("no gate");
        for i in 0..script.len() {
            let mut other = script.clone();
            other[i] ^= 1;
            beside(tapscript_output(0xc4, &other)).refused(&format!("byte {i}"));
        }
        // A gate with a key that opens it, or with a second leaf.
        let leaf = tagged("TapLeaf/elements", &[&[0xc4, 48], &script]);
        let key = XOnlyPublicKey::from_slice(&xonly(9)).unwrap()
            .add_tweak(&Secp256k1::new(), &Scalar::from_be_bytes(tagged("TapTweak/elements", &[&xonly(9), &leaf])).unwrap())
            .unwrap().0;
        beside(Script::from([&[0x51, 0x20][..], &key.serialize()].concat())).refused("a gate with a key path");
        let data = tagged("TapData", &[b"x"]);
        let root = tagged("TapBranch/elements", &[&leaf.min(data), &leaf.max(data)]);
        beside(nums_output(root).0).refused("a gate with another leaf");
    }
}

#[test]
fn an_expiry_is_at_input_0_with_its_gate_at_1() {
    for seize in [false, true] {
        let ok = setup().expire(seize);
        // The whole move one input later: the gate would read another's asset.
        let later = ok.with(|s| {
            s.tx.input.insert(0, input("first"));
            s.utxos.insert(0, out(h("SEQ"), 5, wallet("first")));
            s.k = 1;
        });
        later.refused("the receipt at input 1");
        later.with(|s| s.utxos[2] = s.utxos[1].clone()).refused("no gate");
        ok.with(|s| {
            s.tx.input.insert(1, input("first"));
            s.utxos.insert(1, out(h("SEQ"), 5, wallet("first")));
        }).refused("the gate at input 2");
        ok.with(|s| {
            s.tx.input.swap(0, 1);
            s.utxos.swap(0, 1);
            s.k = 1;
        }).refused("the two swapped");
        ok.with(|s| {
            s.tx.input.truncate(1);
            s.utxos.truncate(1);
        }).refused("no second input");
    }
}

#[test]
fn a_cutoff_is_a_height_a_script_can_state() {
    const MAX: u32 = 0x7fff_ffff;
    for (seize, before) in [(false, 1_008u32), (true, 288)] {
        for (longstop, ok) in [
            (0, false),
            (before - 1, false),
            (before, true),
            (before + 1, true),
            (MAX, true),
            (MAX + before, true),
            (MAX + before + 1, false),
            (u32::MAX, false),
        ] {
            let s = setup().with(|s| s.pledge.longstop = longstop).expire(seize);
            assert_eq!(s.run().is_ok(), ok, "seize {seize}, longstop {longstop}");
        }
    }
}

// --- Beside the anchor ---

fn rebind(from: State, epoch: u64, credit: u8, seize: u8) -> Spend {
    setup().state(from).anchored(Move::Rebind(epoch, credit, seize))
}

#[test]
fn an_epoch_moves_on_and_flags_are_never_cleared() {
    for (from, ok) in [(0, true), (1, true), (EPOCH, true), (u64::MAX - 1, true), (u64::MAX, false)] {
        let from = State { epoch: from, ..State::active() };
        assert_eq!(rebind(from, from.epoch.wrapping_add(1), 0, 0).run().is_ok(), ok, "{}", from.epoch);
        rebind(from, from.epoch, 0, 0).accepted();
        rebind(from, u64::MAX, 0, 0).accepted();
        if from.epoch > 0 {
            rebind(from, from.epoch - 1, 0, 0).refused("an epoch lower");
            rebind(from, 0, 0, 0).refused("epoch 0 again");
        }
    }
    // Compared as numbers and not as their little-endian bytes.
    let at = |epoch| State { epoch, ..State::active() };
    rebind(at(0xff), 0x100, 0, 0).accepted();
    rebind(at(0x100), 0xff, 0, 0).refused("an epoch lower, its first byte higher");

    let flags = [(0, 0), (1, 0), (1, 1), (0, 1), (2, 0), (2, 1), (2, 2), (1, 2), (255, 255)];
    for (i, from) in flags[..3].iter().enumerate() {
        for (j, to) in flags.iter().enumerate() {
            let s = rebind(State::flags(from.0, from.1), EPOCH + 1, to.0, to.1);
            assert_eq!(s.run().is_ok(), (i..3).contains(&j), "{from:?} to {to:?}");
        }
    }
    let ok = rebind(State::active(), EPOCH + 1, 0, 0);
    let next = State { epoch: EPOCH + 1, ..State::active() };
    for other in [State::active(), State { epoch: EPOCH + 2, ..next }, State { credit: 1, ..next }, next.released(),
        next.certified(outputs()), State { expected: outputs(), ..next }] {
        ok.to_state(other).refused("another state than the one named");
    }
}

#[test]
fn a_release_changes_the_status_alone() {
    for (credit, seize) in [(0, 0), (1, 0), (1, 1)] {
        let from = State::flags(credit, seize);
        let ok = setup().state(from).anchored(Move::Release);
        ok.accepted();
        for other in [from, State { epoch: EPOCH + 1, ..from.released() }, State { expected: outputs(), ..from.released() },
            from.certified([0; 32]), from.certified(outputs()), State { credit: credit ^ 1, ..from.released() },
            State { seize: seize ^ 1, ..from.released() }] {
            ok.to_state(other).refused("another state");
        }
    }
}

#[test]
fn a_certificate_names_its_outputs_before_the_seizure_expires() {
    for (credit, seize) in [(0, 0), (1, 0), (1, 1)] {
        let from = State::flags(credit, seize);
        let ok = setup().state(from).anchored(Move::Certify(outputs()));
        assert_eq!(ok.run().is_ok(), seize == 0, "seize_expired {seize}");
        if seize == 0 {
            for other in [from, from.released(), from.certified(h("other")), from.certified([0; 32]),
                State { epoch: EPOCH + 1, ..from.certified(outputs()) }, State { credit: credit ^ 1, ..from.certified(outputs()) }] {
                ok.to_state(other).refused("another state");
            }
        }
    }
}

fn every_move(s: &Setup) -> Vec<Spend> {
    [Move::Rebind(EPOCH + 1, 1, 0), Move::Release, Move::Certify(outputs())].map(|m| s.anchored(m)).to_vec()
}

#[test]
fn only_this_vaults_anchor_at_this_epoch_moves_the_receipt() {
    let s = setup();
    for ok in every_move(&s) {
        ok.accepted();
        let (b, vault) = (&s.binding, &s.pledge.vault);
        ok.with(|s| s.utxos[1].value = Amount::Explicit(1)).accepted();
        for n in [0, 3, u64::MAX] {
            ok.with(|s| s.utxos[1].value = Amount::Explicit(n)).refused("neither one atom nor two");
        }
        ok.with(|s| s.utxos[1].asset = asset(h("other"))).refused("a coin of another asset at the anchor's script");
        ok.with(|s| s.utxos[1].asset = asset(s.pledge.asset)).refused("the pledge's own token");
        let beside = |spk: Script| ok.with(|s| s.utxos[1].script_pubkey = spk);
        beside(b.anchor(vault, EPOCH)).accepted();
        beside(b.anchor(vault, EPOCH.swap_bytes())).refused("the epoch little-endian in the anchor");
        beside(b.anchor(vault, EPOCH + 1)).refused("a later epoch");
        beside(b.anchor(vault, EPOCH - 1)).refused("an earlier epoch");
        beside(b.anchor(&h("other"), EPOCH)).refused("another vault");
        beside(Binding { principals: h("other"), ..b.clone() }.anchor(vault, EPOCH)).refused("other principals");
        beside(Binding { anchor_cmr: h("other"), ..b.clone() }.anchor(vault, EPOCH)).refused("another program");
        beside(wallet("x")).refused("no anchor");
        for i in [0, 2, 3, u32::MAX] {
            ok.names(i).refused("another input named");
        }
        // The anchor is never input 0, where the principal is.
        ok.names(0).with(|s| s.utxos[0] = s.utxos[1].clone()).refused("an anchor at input 0");
    }
    // A later input, and the receipt before it.
    s.anchored(Move::Release).names(6).with(|s| {
        s.tx.input.extend((3..7).map(|i| input(&format!("input {i}"))));
        s.utxos.extend((3..7).map(|_| out(h("SEQ"), 5, wallet("x"))));
        s.utxos.swap(1, 6);
    }).accepted();
}

/// What a 75-byte receipt allowed: an anchor of a token, a program or a set of
/// principals the spender made up, told in the witness.
#[test]
fn a_forged_anchor_moves_nothing() {
    type Change = fn(&mut Binding);
    let changes: [(&str, Change); 5] = [
        ("a token of the forger's", |b| b.token = h("forged token")),
        ("a program of the forger's", |b| b.anchor_cmr = h("forged program")),
        ("principals of the forger's", |b| b.principals = h("forged principals")),
        ("another bond program", |b| b.bond_cmr = h("forged bond")),
        ("token and program swapped", |b| std::mem::swap(&mut b.token, &mut b.anchor_cmr)),
    ];
    let s = setup();
    for ok in every_move(&s) {
        for (why, change) in changes {
            let forged = ok.binding(change).with(|s| {
                let Route::Anchored { binding, .. } = &s.route else { unreachable!() };
                let script = binding.anchor(&s.pledge.vault, EPOCH);
                s.utxos[1] = out(binding.token, 2, script);
            });
            forged.refused(why);
            // The coin would move if it bound the forgery.
            let Route::Anchored { binding, .. } = &forged.route else { unreachable!() };
            let bound = s.clone().with(|s| s.binding = binding.clone());
            bound.anchored(Move::Release).accepted();
        }
    }
}

#[test]
fn the_spender_names_the_output() {
    for ok in every_move(&setup()) {
        for to in [0u32, 1, 2, 5, 6] {
            let moved = ok.with(|s| {
                s.tx.output.resize(7, out(h("SEQ"), 1, wallet("x")));
                s.tx.output.swap(5, to as usize);
            });
            assert_eq!(moved.run().is_ok(), to == 5);
            moved.with(|s| {
                let Route::Anchored { out, .. } = &mut s.route else { unreachable!() };
                *out = to;
            }).accepted();
        }
    }
}

// --- Cooperative VTXO splice ---

#[test]
fn a_splice_needs_both_pledge_keys_and_both_atoms_in_one_input() {
    let s = setup();
    for ok in [s.splice(Some((EPOCH + 1, 0, 0))), s.splice(None)] {
        ok.accepted();
        ok.signed_by(42, CLEARING).refused("another trader");
        ok.signed_by(TRADER, 42).refused("another clearing maker");
        ok.signed_by(CLEARING, TRADER).refused("signatures reversed");
        ok.with(|s| s.utxos[1].asset = asset(h("other"))).refused("another asset");
        ok.binding(|b| b.token = h("other")).with(|s| s.utxos[1].asset = asset(h("other")))
            .refused("another asset and a binding to match");
        ok.binding(|b| b.principals = h("other")).refused("another principal set");
        for n in [0, 1, 3, u64::MAX] {
            ok.with(|s| s.utxos[1].value = Amount::Explicit(n)).refused("not exactly two atoms");
        }
        let split = ok.with(|s| {
            s.utxos[0] = out(h("vault token"), 1, wallet("clock"));
            s.utxos[1] = out(h("vault token"), 1, wallet("anchor"));
        });
        split.refused("only the anchor atom");
        split.names(0).refused("only the clock atom");
        for i in [0, ok.k as u32, 3, u32::MAX] {
            ok.names(i).refused("another input named");
        }
        ok.names(0).with(|s| s.utxos.swap(0, 1)).accepted();
        ok.names(2).with(|s| {
            s.utxos.swap(1, 2);
            s.k = 1;
        }).accepted();
        let moved = ok.with(|s| s.tx.output.swap(s.to, 0));
        moved.refused("another output");
        moved.with(|s| {
            let Route::Splice { out, .. } = &mut s.route else { unreachable!() };
            *out = 0;
        }).accepted();
    }
}

#[test]
fn a_splice_can_only_rebind_or_release_an_active_receipt() {
    for (credit, seize) in [(0, 0), (1, 0), (1, 1)] {
        let from = State::flags(credit, seize);
        let s = setup().state(from);
        let rebind = |epoch, c, z| s.splice(Some((epoch, c, z)));
        rebind(EPOCH, credit, seize).accepted();
        rebind(EPOCH - 1, credit, seize).refused("epoch regressed");
        for (c, z) in [(0, 0), (1, 0), (1, 1), (0, 1), (2, 0), (1, 2)] {
            let valid = credit <= c && seize <= z && z <= c && c <= 1;
            assert_eq!(rebind(EPOCH + 1, c, z).run().is_ok(), valid, "{from:?} to ({c}, {z})");
        }
        let next = State { epoch: EPOCH + 1, ..from };
        for (ok, state) in [(rebind(next.epoch, credit, seize), next), (s.splice(None), from.released())] {
            ok.accepted();
            for other in [from, from.certified([0; 32]), from.certified(outputs()), State { expected: outputs(), ..state },
                State { epoch: state.epoch + 1, ..state }, State { credit: credit ^ 1, ..state },
                State { seize: seize ^ 1, ..state }] {
                ok.to_state(other).refused("wrong splice state");
            }
        }
        for final_state in [from.released(), from.certified(outputs())] {
            let ended = setup().state(final_state);
            ended.splice(Some((EPOCH + 1, credit, seize))).refused("back to active");
            ended.splice(None).refused("release after a final status");
        }
    }
}

// --- Beside the bond's own program ---

/// A signature by oracle `n` that spends the pledge through `L_liquidate`, in the
/// one shape a receipt certifies: the bond's witness for it and its
/// `sha_outputs`.
struct Seizure {
    digest: String,
    message: [u8; 32],
    sha_outputs: [u8; 32],
}

impl Seizure {
    fn new(p: &Pledge) -> Self {
        use bitcoin::consensus::serialize;
        use bitcoin::opcodes::all::*;
        use bitcoin::script::Builder;
        use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
        let size_64 = |b: Builder| b.push_opcode(OP_SIZE).push_int(64).push_opcode(OP_EQUALVERIFY);
        let maybe = |b: Builder| {
            size_64(b.push_opcode(OP_SIZE).push_opcode(OP_0NOTEQUAL).push_opcode(OP_IF)).push_opcode(OP_ENDIF)
        };
        let b = Builder::new().push_slice(p.vault).push_opcode(OP_DROP).push_slice(p.asset).push_opcode(OP_DROP);
        let b = size_64(b).push_slice(p.clearing).push_opcode(OP_CHECKSIGVERIFY);
        let mut b = maybe(b).push_slice(p.keys[0]).push_opcode(OP_CHECKSIG);
        for k in &p.keys[1..] {
            b = maybe(b.push_opcode(OP_SWAP)).push_opcode(OP_SWAP).push_slice(k).push_opcode(OP_CHECKSIGADD);
        }
        let script = b.push_int(5).push_opcode(OP_GREATERTHANOREQUAL).into_script();
        let leaf = bitcoin::TapLeafHash::from_script(&script, bitcoin::taproot::LeafVersion::TapScript);

        let pay = |sats: u64, spk: Vec<u8>| bitcoin::TxOut { value: bitcoin::Amount::from_sat(sats), script_pubkey: spk.into() };
        let tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version(3),
            lock_time: bitcoin::absolute::LockTime::from_consensus(p.longstop - 288),
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint::new(bitcoin::Txid::from_byte_array(p.coin.0), p.coin.1),
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: bitcoin::Sequence(0xffff_fffd),
                witness: bitcoin::Witness::new(),
            }],
            output: vec![pay(200_000, p.clearing_spk.clone()), pay(50_000, wallet("csv 144").into_bytes())],
        };
        let coin = pay(p.sats, [&[0x51, 0x20][..], &p.q_vault].concat());
        let message = SighashCache::new(&tx)
            .taproot_signature_hash(0, &Prevouts::All(std::slice::from_ref(&coin)), None, Some((leaf, 0xffff_ffff)), TapSighashType::Default)
            .unwrap()
            .to_byte_array();
        let sha_outputs = sha(&[&tx.output.iter().flat_map(serialize).collect::<Vec<_>>()]);
        let digest = format!("(0, 3, {}, Left(({}, {}, {}, {}, 0)), None, Some({}))", p.longstop - 288,
            x(&sha(&[&serialize(&tx.input[0].previous_output)])), x(&sha(&[&serialize(&coin.value)])),
            x(&sha(&[&serialize(&coin.script_pubkey)])), x(&sha(&[&serialize(&tx.input[0].sequence)])), x(&sha_outputs));
        Seizure { digest, message, sha_outputs }
    }

    fn signed(&self, n: u8) -> String {
        let sig = Secp256k1::new()
            .sign_schnorr_with_aux_rand(&Message::from_digest(self.message), &signer(n), &[0; 32])
            .serialize();
        x(&sig)
    }
}

/// One transaction that slashes the bonds of `who` beside the receipt at input
/// `at`. The receipt's spend, and each bond's by its index.
fn joint(s: &Setup, at: usize, who: &[u8]) -> (Spend, Vec<(u8, usize)>) {
    let amount = |n: u8| 1_000_000 + u64::from(n) * 20;
    let places: Vec<(u8, usize)> = who.iter().copied().zip((0..).filter(|i| *i != at)).collect();
    let (mut ins, mut outs) = (vec![], vec![]);
    for (n, i) in &places {
        let (c, bond) = (amount(*n), Bond::of(*n, s.program.cmr));
        ins.push((*i, out(bond.asset, c, bond.script(&BOND.cmr).0)));
        outs.push((2 * i, out(bond.asset, c * 95 / 100, Script::from(vec![0x6a]))));
        outs.push((2 * i + 1, out(bond.asset, c - c * 95 / 100, wallet("presenter"))));
    }
    let (n, i) = places[0];
    let route = Route::Slash { binding: s.binding.clone(), at: i as u32, bond: Bond::of(n, s.program.cmr) };
    (s.spend(route, at, 2 * at, s.state, &ins, &outs), places)
}

/// The bond program at input `i` of the receipt's transaction, showing this
/// seizure beside the receipt.
fn slash_tapsighash(s: &Spend, seizure: &Seizure, n: u8, i: usize) -> Result<Ran, String> {
    let bond = Bond::of(n, s.receipt.program.cmr);
    let st = &s.receipt.state;
    let held = format!("({}, {}, {}, {}, {}, {})", x(&s.receipt.binding_hash), st.epoch, st.credit, st.seize, st.status, x(&st.expected));
    let values = [
        x(&bond.oracle),
        x(&bond.asset),
        bond.notice.to_string(),
        x(&bond.receipt_cmr),
        bond.state.to_string(),
        format!("Right(Right(Right(({}, {}, {held}, {}, {}))))", s.k, s.pledge.witness(), seizure.digest, seizure.signed(n)),
    ];
    let env = environment(&BOND, &s.tx, &s.utxos, i, &bond.script(&BOND.cmr).1);
    run(&BOND, &BOND_DESCRIPTOR, &values, &env)
}

#[test]
fn a_bond_and_its_receipt_run_in_one_transaction() {
    let seizure = Seizure::new(&Pledge::new());
    // The receipt certified nothing, released the pledge, or certified another
    // split. Both programs accept the one transaction, before and after expiry.
    for state in State::all() {
        let (s, bonds) = joint(&setup().state(state), 1, &[3]);
        s.accepted();
        slash_tapsighash(&s, &seizure, 3, bonds[0].1).unwrap();
        // Neither lets the receipt change or leave.
        for other in [s.to_state(State { epoch: EPOCH + 1, ..state }), s.with(|s| s.tx.output[2].script_pubkey = wallet("thief"))] {
            other.refused("the receipt changed");
            assert!(slash_tapsighash(&other, &seizure, 3, bonds[0].1).is_err());
        }
    }
    // The receipt passes beside an honest signer's bond, and the bond does not.
    let honest = setup().state(State::active().certified(seizure.sha_outputs));
    let (s, bonds) = joint(&honest, 1, &[3]);
    s.accepted();
    assert!(slash_tapsighash(&s, &seizure, 3, bonds[0].1).is_err());
}

#[test]
fn five_signers_are_slashed_beside_one_receipt() {
    let seizure = Seizure::new(&Pledge::new());
    for at in [0, 2, 5] {
        let (s, bonds) = joint(&setup(), at, &[1, 2, 4, 6, 7]);
        assert_eq!((s.tx.input.len(), bonds.len()), (6, 5));
        for (n, i) in &bonds {
            slash_tapsighash(&s, &seizure, *n, *i).unwrap();
            // The receipt's program needs one of them, and any will do.
            s.with(|s| {
                let Route::Slash { at, bond, .. } = &mut s.route else { unreachable!() };
                (*at, bond.oracle) = (*i as u32, xonly(*n));
            }).accepted();
        }
    }
}

/// The vectors' pledge hash is the bond's own example, and a receipt of another
/// vault is another coin to the bond.
#[test]
fn both_programs_read_one_layout() {
    let doc = std::fs::read_to_string(
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/seqdex-oracle-bond-v2.md")).unwrap();
    for value in [Pledge::new().hash(), Binding::new().hash(), BOND.cmr] {
        assert!(doc.contains(&hex(&value)));
    }
    let seizure = Seizure::new(&Pledge::new());
    let (s, bonds) = joint(&setup(), 1, &[1]);
    slash_tapsighash(&s, &seizure, 1, bonds[0].1).unwrap();
    let other = s.told(|r, _| r.binding_hash = h("other"));
    assert!(slash_tapsighash(&other, &seizure, 1, bonds[0].1).is_err());
}

// --- Each check on its own ---

/// Each row takes one check out of the program and gives a spend of the program
/// without it. The spend is accepted there, and the same spend of the real
/// program is refused, so the check is what refuses it.
///
/// Five checks have no row. The bond and anchor have different scripts from
/// the receipt and the splice input has a different amount. A cutoff wrapping
/// below 0 would exceed 2^31. No transaction has enough inputs for twice an
/// input's index to overflow.
#[test]
fn every_check_refuses_something() {
    type Build = fn(&Setup) -> Spend;
    const VAULT_BINDING: &str = "assert!(jet::eq_256(binding_hash(terms), binding));\n            assert!(jet::eq_8(status, 0));";
    const VAULT_ACTIVE: &str = "assert!(jet::eq_8(status, 0));\n            let move";
    fn slash(s: &Setup) -> Spend { s.slash() }
    fn release(s: &Setup) -> Spend { s.anchored(Move::Release) }
    fn in_state(s: &Setup, credit: u8, seize: u8, status: u8, expected: [u8; 32]) -> Setup {
        s.clone().state(State { epoch: EPOCH, credit, seize, status, expected })
    }
    let rows: Vec<(&str, &str, &str, Build)> = vec![
        ("the annex", "assert!(is_none::<u256>(unwrap(jet::input_annex_hash(i))));", "", |s|
            slash(s).with(|s| s.tx.input[1].witness.script_witness = vec![vec![1], vec![0x50]])),
        ("the issuance", "assert!(is_none::<bool>(unwrap(jet::issuance(i))));", "", |s|
            slash(s).with(|s| s.tx.input[1].asset_issuance = issuances().remove(0))),
        ("the coin's own cleanliness", "    clean_input(k);\n", "", |s|
            slash(s).with(|s| s.tx.input[1].witness.script_witness = vec![vec![1], vec![0x50]])),
        ("the other input's cleanliness", "    clean_input(i);\n", "", |s|
            slash(s).with(|s| s.tx.input[0].witness.script_witness = vec![vec![1], vec![0x50]])),
        ("the other input's script", "assert!(jet::eq_256(unwrap(jet::input_script_hash(i)), script));", "", |s|
            release(s).with(|s| s.utxos[1].script_pubkey = wallet("x"))),
        ("the data leaf", "assert!(jet::eq_256(receipt_data(static_hash, binding, state), unwrap(jet::tappath(0))));", "", |s|
            s.expire(false).told(|r, _| r.state.epoch += 1).with(|s| {
                s.tx.output[0].script_pubkey = s.receipt.at(State { credit: 1, ..s.receipt.state }).script();
            })),
        ("the state's shape", "    check_state(state);\n", "", |s| in_state(s, 0, 0, RELEASED, outputs()).slash()),
        ("credit_expired is a bit", "assert!(jet::le_8(credit_expired, 1));", "", |s| in_state(s, 2, 0, ACTIVE, [0; 32]).slash()),
        ("seizure after credit", "assert!(jet::le_8(seize_expired, credit_expired));", "", |s| in_state(s, 0, 1, ACTIVE, [0; 32]).slash()),
        ("the status's range", "assert!(jet::le_8(status, 2));", "", |s| in_state(s, 0, 0, 3, [0; 32]).slash()),
        ("no outputs but certified", "assert!(jet::eq_1(jet::or_1(certified, zero), 1));", "", |s|
            in_state(s, 0, 0, ACTIVE, outputs()).slash()),
        ("the pledge's hash", "assert!(jet::eq_256(pledge_hash(pledge), static_hash));", "", |s|
            s.expire(false).told(|_, p| p.longstop = 2_000).with(|s| s.utxos[1].script_pubkey = gate_output(&s.pledge.asset, 992))),
        ("the token", "assert!(jet::eq_256(held, asset));\n    assert!(jet::eq_64(atoms, 1));", "assert!(jet::eq_64(atoms, 1));", |s|
            slash(s).with(|s| s.utxos[1].asset = asset(h("other")))),
        ("the one atom", "    assert!(jet::eq_64(atoms, 1));\n\n", "", |s| slash(s).with(|s| s.utxos[1].value = Amount::Explicit(2))),
        ("the bond's oracle", "assert!(jet::eq_1(found, 1));", "", |s| s.slash_at(Bond::of(8, s.program.cmr), 0, 1)),
        ("the bond's receipts", "jet::script_cmr()", "0", |s| s.slash_at(Bond::of(1, [0; 32]), 0, 1)),
        ("the binding, at a slash", "                assert!(jet::eq_256(binding_hash(terms), binding));\n", "", |s|
            slash(s).binding(|b| b.bond_cmr = h("forged")).with(|s| {
                s.utxos[0].script_pubkey = Bond::of(1, s.receipt.program.cmr).script(&h("forged")).0;
            })),
        ("the binding, at the anchor", VAULT_BINDING, "assert!(jet::eq_8(status, 0));", |s|
            release(s).binding(|b| b.token = h("forged")).with(|s| {
                let Route::Anchored { binding, .. } = &s.route else { unreachable!() };
                let script = binding.anchor(&s.pledge.vault, EPOCH);
                s.utxos[1] = out(binding.token, 2, script);
            })),
        ("active, at an expiry", "                assert!(jet::eq_8(status, 0));\n                assert!(jet::eq_8(seize_expired, 0));", "                assert!(jet::eq_8(seize_expired, 0));", |s| {
            let released = s.clone().state(State::active().released()).expire(false);
            released.to_state(State::flags(1, 0))
        }),
        ("seizure expires once", "                assert!(jet::eq_8(seize_expired, 0));\n                match seize", "                match seize", |s|
            s.clone().state(State::flags(1, 1)).expire(true)),
        ("credit expires once", "assert!(jet::eq_8(credit_expired, 0));", "", |s| s.clone().state(State::flags(1, 0)).expire(false)),
        ("the expiry at input 0", "assert!(jet::eq_32(k, 0));", "", |s| s.expire(false).with(|s| {
            // The receipt at input 2, with its gate still at input 1.
            s.tx.input.push(input("third"));
            s.utxos.push(s.utxos[0].clone());
            s.utxos[0] = out(h("SEQ"), 1, wallet("x"));
            s.k = 2;
        })),
        ("the floor's most", "assert!(jet::le_32(floor, 0x7fffffff));", "", |s|
            s.clone().with(|s| s.pledge.longstop = 0x8000_0000 + 1_008).expire(false)),
        ("the anchor is not input 0", "    is_not(i, 0);\n", "", |s| release(s).names(0).with(|s| s.utxos.swap(0, 1))),
        ("the anchor's token", "assert!(jet::eq_256(held, token));", "", |s| release(s).with(|s| s.utxos[1].asset = asset(h("x")))),
        ("the anchor's atoms", "assert!(jet::eq_1(jet::or_1(one, both), 1));", "", |s|
            release(s).with(|s| s.utxos[1].value = Amount::Explicit(3))),
        ("active, at the anchor", VAULT_ACTIVE, "let move", |s|
            s.clone().state(State::active().certified(h("outputs"))).anchored(Move::Release)),
        ("splice after release", VAULT_ACTIVE, "let move", |s|
            s.clone().state(State::active().released()).splice(Some((EPOCH + 1, 0, 0)))),
        ("splice after certification", VAULT_ACTIVE, "let move", |s|
            s.clone().state(State::active().certified(outputs())).splice(None)),
        ("the binding, at a splice", VAULT_BINDING, "assert!(jet::eq_8(status, 0));", |s|
            s.splice(None).binding(|b| b.token = h("other")).with(|s| s.utxos[1].asset = asset(h("other")))),
        ("the splice's token", "assert!(jet::eq_256(vault_asset, token));", "", |s|
            s.splice(None).with(|s| s.utxos[1].asset = asset(h("other")))),
        ("both atoms in a splice", "assert!(jet::eq_64(atoms, 2));", "", |s|
            s.splice(None).with(|s| s.utxos[1].value = Amount::Explicit(1))),
        ("the trader's signature", "jet::bip_0340_verify((trader, jet::sig_all_hash()), sig_t);", "", |s|
            s.splice(None).signed_by(42, CLEARING)),
        ("the clearing maker's signature", "jet::bip_0340_verify((clearing, jet::sig_all_hash()), sig_l);", "", |s|
            s.splice(None).signed_by(TRADER, 42)),
        ("no certification by splice", "None => Right(None),", "None => Right(Some(0)),", |s|
            s.splice(None).to_state(State::active().certified([0; 32]))),
        ("splice to an earlier epoch", "assert!(jet::le_64(epoch, next_epoch));", "", |s|
            s.splice(Some((EPOCH - 1, 0, 0)))),
        ("splice restoring credit", "assert!(jet::le_8(credit_expired, next_credit));", "", |s|
            s.clone().state(State::flags(1, 0)).splice(Some((EPOCH + 1, 0, 0)))),
        ("splice restoring seizure", "assert!(jet::le_8(seize_expired, next_seize));", "", |s|
            s.clone().state(State::flags(1, 1)).splice(Some((EPOCH + 1, 1, 0)))),
        ("the next epoch", "assert!(jet::le_64(epoch, next_epoch));", "", |s| s.anchored(Move::Rebind(EPOCH - 1, 0, 0))),
        ("the next credit flag", "assert!(jet::le_8(credit_expired, next_credit));", "", |s|
            s.clone().state(State::flags(1, 0)).anchored(Move::Rebind(EPOCH, 0, 0))),
        ("the next seizure flag", "assert!(jet::le_8(seize_expired, next_seize));", "", |s|
            s.clone().state(State::flags(1, 1)).anchored(Move::Rebind(EPOCH, 1, 0))),
        ("the next flags' shape", "            check_flags(next_credit, next_seize);\n", "", |s| s.anchored(Move::Rebind(EPOCH, 0, 1))),
        ("certified before the cutoff", "                assert!(jet::eq_8(seize_expired, 0));\n                (epoch", "                (epoch", |s|
            s.clone().state(State::flags(1, 1)).anchored(Move::Certify(outputs()))),
        ("where the atom goes", "out_require(at, asset, 1, script);", "", |s|
            slash(s).with(|s| s.tx.output[2].script_pubkey = wallet("thief"))),
        ("the anchor's epoch is big-endian", "add_8(ctx, epoch);\n    jet::sha_256_ctx_8_finalize(jet::sha_256_ctx_8_add_32(ctx, principals))", "add_8(ctx, att_le64(epoch));\n    jet::sha_256_ctx_8_finalize(jet::sha_256_ctx_8_add_32(ctx, principals))", |s|
            release(s).with(|s| s.utxos[1].script_pubkey = Binding::new().anchor(&s.pledge.vault, EPOCH.swap_bytes()))),
    ];
    std::thread::scope(|scope| {
        for chunk in rows.chunks(rows.len().div_ceil(8)) {
            scope.spawn(move || for (name, from, to, build) in chunk {
                assert_eq!(SOURCE.matches(from).count(), 1, "{name}: not one place");
                let weaker: &'static Program = Box::leak(Box::new(Program::of(&SOURCE.replace(from, to))));
                assert_ne!(weaker.cmr, PROGRAM.cmr, "{name}");
                build(&Setup::new(&PROGRAM)).refused(name);
                if let Err(e) = build(&Setup::new(weaker)).run() {
                    panic!("{name}: still refused without its check: {e}");
                }
            });
        }
    });
}
