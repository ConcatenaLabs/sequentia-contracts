//! The passive Bitcoin order (`seqdex/paylock-covenant` version 1) and its
//! credit vault (`seqdex/paylock-credit-vault` version 1) on the Bit Machine,
//! each reservation judged by every program its transaction spends. The lock,
//! the two escrows and the verifier are put together here, opcode by opcode,
//! and not by the program; their leaves then run on a model of the node's
//! opcodes, on the very outputs the program accepted. Every refusal is one
//! change away from a spend that is accepted, and a changed term is changed
//! everywhere it appears, so that only the check under test can refuse it.

use std::path::Path;
use std::sync::{Arc, LazyLock};

use secp256k1::{Keypair, Message, Parity, PublicKey, Scalar, Secp256k1, SecretKey, XOnlyPublicKey};
use sequentia_contracts::descriptor::{Descriptor, NUMS_KEY, SEQUENTIA_BUDGET};
use sequentia_contracts::elements::confidential::{Asset, Nonce, Value as Amount};
use sequentia_contracts::elements::hashes::{hash160, sha256, Hash};
use sequentia_contracts::elements::secp256k1_zkp::{
    Generator, PedersenCommitment, PublicKey as ZkpPublicKey, Secp256k1 as Zkp,
    SecretKey as ZkpSecretKey, Tweak,
};
use sequentia_contracts::elements::taproot::ControlBlock;
use sequentia_contracts::elements::{
    AssetId, AssetIssuance, BlockHash, LockTime, OutPoint, Script, Sequence, Transaction, TxIn,
    TxInWitness, TxOut, TxOutWitness, Txid,
};
use sequentia_contracts::simplicity::jet::elements::{ElementsEnv, ElementsUtxo};
use sequentia_contracts::simplicity::{BitMachine, RedeemNode};
use sequentia_contracts::simplicityhl::{CompiledProgram, WitnessValues};
use serde_json::{json, Map, Value};

const TEMPLATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../templates");
const DOC: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/seqdex-paylock-covenant.md");

const PREPAID: u8 = 0;
const DRIP: u8 = 1;
const ZERO: H32 = [0; 32];
const MAX_BTC: u64 = 2_100_000_000_000_000;
const MAX_HEIGHT: u32 = 500_000_000;

type H32 = [u8; 32];

static ORDER: LazyLock<CompiledProgram> = LazyLock::new(|| compiled("seqdex_paylock_covenant"));
static VAULT: LazyLock<CompiledProgram> = LazyLock::new(|| compiled("seqdex_paylock_credit_vault"));

fn compiled(name: &str) -> CompiledProgram {
    let text = sequentia_contracts::expand(&source(name)).unwrap();
    sequentia_contracts::compile(&text, Default::default()).unwrap()
}

fn source(name: &str) -> String {
    std::fs::read_to_string(format!("{TEMPLATES}/{name}/{name}.simf")).unwrap()
}

fn descriptor(name: &str) -> Descriptor {
    Descriptor::load(Path::new(&format!("{TEMPLATES}/{name}/descriptor.json"))).unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn sha(parts: &[&[u8]]) -> H32 {
    sha256::Hash::hash(&parts.concat()).to_byte_array()
}

fn h(label: &str) -> H32 {
    sha(&[label.as_bytes()])
}

fn tagged(tag: &str, parts: &[&[u8]]) -> H32 {
    sha(&[&h(tag), &h(tag), &parts.concat()])
}

fn key(label: &str) -> Keypair {
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&h(label)).unwrap())
}

fn xonly(label: &str) -> H32 {
    key(label).x_only_public_key().0.serialize()
}

fn cmr(program: &CompiledProgram) -> H32 {
    unhex(&sequentia_contracts::cmr_hex(program)).try_into().unwrap()
}

fn nums() -> H32 {
    unhex(NUMS_KEY).try_into().unwrap()
}

// --- Taproot outputs ---

fn leaf_hash(version: u8, script: &[u8]) -> H32 {
    let n = script.len();
    let size = if n < 253 { vec![n as u8] } else { [&[0xfd][..], &(n as u16).to_le_bytes()].concat() };
    tagged("TapLeaf/elements", &[&[version], &size, script])
}

fn branch(a: H32, b: H32) -> H32 {
    tagged("TapBranch/elements", &[&a.min(b), &a.max(b)])
}

/// (output key, parity) of NUMS over `root`.
fn tweaked(root: &H32) -> (H32, u8) {
    let tweak = tagged("TapTweak/elements", &[&nums(), root]);
    let (output, parity) = XOnlyPublicKey::from_slice(&nums())
        .unwrap()
        .add_tweak(&Secp256k1::new(), &Scalar::from_be_bytes(tweak).unwrap())
        .unwrap();
    (output.serialize(), parity.to_u8())
}

fn p2tr(program: &H32) -> Script {
    Script::from([&[0x51, 0x20][..], program].concat())
}

fn spk_hash(spk: &Script) -> H32 {
    sha(&[spk.as_bytes()])
}

/// `P2TR(NUMS, TapBranch(TapLeaf_0xbe(cmr), H_TapData(data)))`.
fn covenant(cmr: &H32, data: &[u8]) -> (Script, ControlBlock) {
    let sibling = tagged("TapData", &[data]);
    let (output, parity) = tweaked(&branch(leaf_hash(0xbe, cmr), sibling));
    let cb = [&[0xbe | parity][..], &nums(), &sibling].concat();
    (p2tr(&output), ControlBlock::from_slice(&cb).unwrap())
}

fn p2wpkh(label: &str) -> Script {
    Script::from([&[0x00, 0x14][..], &h(label)[..20]].concat())
}

// --- The order ---

/// terms_base and the state, but CREDIT_COV_HASH, which follows from them
/// unless `credit_hash` says otherwise.
#[derive(Clone, Debug)]
struct Order {
    asset: H32,
    num: u64,
    den: u64,
    min_lot: u64,
    bond_asset: H32,
    bond_min: u64,
    maker_spk: Script,
    parity: u8,
    seller_x: H32,
    maker_key: H32,
    mode: u8,
    bps: u32,
    fee_script: Script,
    credit: H32,
    btc_genesis: u32,
    salt: H32,
    total: u64,
    credit_hash: Option<H32>,
}

impl Order {
    fn terms(&self) -> Vec<u8> {
        [
            &self.asset[..],
            &self.num.to_be_bytes(),
            &self.den.to_be_bytes(),
            &self.min_lot.to_be_bytes(),
            &self.bond_asset,
            &self.bond_min.to_be_bytes(),
            &spk_hash(&self.maker_spk),
            &[self.parity],
            &self.seller_x,
            &self.maker_key,
            &[self.mode],
            &self.bps.to_be_bytes(),
            &spk_hash(&self.fee_script),
            &self.credit,
            &self.btc_genesis.to_be_bytes(),
        ]
        .concat()
    }

    fn state_hash(&self) -> H32 {
        sha(&[&self.terms(), &self.salt, &self.total.to_be_bytes()])
    }

    fn vault_data(&self) -> Vec<u8> {
        [&self.maker_key[..], &spk_hash(&self.maker_spk), &self.state_hash(), &cmr(&ORDER)].concat()
    }

    fn vault(&self) -> (Script, ControlBlock) {
        covenant(&cmr(&VAULT), &self.vault_data())
    }

    fn credit_hash(&self) -> H32 {
        self.credit_hash.unwrap_or_else(|| if self.mode == PREPAID { spk_hash(&self.vault().0) } else { ZERO })
    }

    fn data(&self) -> Vec<u8> {
        [&self.terms()[..], &self.salt, &self.total.to_be_bytes(), &self.credit_hash()].concat()
    }

    fn coin(&self) -> (Script, ControlBlock) {
        covenant(&cmr(&ORDER), &self.data())
    }

    fn script(&self) -> Script {
        self.coin().0
    }

    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut o = self.clone();
        change(&mut o);
        o
    }

    /// The order at rest again with `total` atoms.
    fn resting(&self, salt: H32, total: u64) -> Order {
        self.with(|o| (o.salt, o.total, o.credit_hash) = (if o.mode == PREPAID { salt } else { ZERO }, total, None))
    }

    fn price_of(&self, atoms: u64) -> u64 {
        let p = u128::from(atoms) * u128::from(self.num);
        u64::try_from(p.div_ceil(u128::from(self.den).max(1))).unwrap_or(u64::MAX)
    }

    fn fee(&self, x: u64) -> u64 {
        (u128::from(x) * u128::from(self.bps) / 10_000) as u64
    }

    fn g(&self, x: u64) -> u64 {
        x + self.fee(x)
    }
}

fn prepaid() -> Order {
    let maker = key("maker");
    let (x, parity) = maker.x_only_public_key();
    Order {
        asset: h("asset A"),
        num: 7,
        den: 3,
        min_lot: 1_000,
        bond_asset: h("bond"),
        bond_min: 50,
        maker_spk: p2wpkh("maker"),
        parity: if parity == Parity::Odd { 3 } else { 2 },
        seller_x: x.serialize(),
        maker_key: x.serialize(),
        mode: PREPAID,
        bps: 5,
        fee_script: p2tr(&h("fee drip")),
        credit: h("BtcFeeCredit"),
        btc_genesis: 840_000,
        salt: h("salt"),
        total: 100_000,
        credit_hash: None,
    }
}

/// A commission of 5 bps on lots of 2,000 atoms, so that the least fee is 1.
fn drip() -> Order {
    prepaid().with(|o| (o.mode, o.salt, o.min_lot) = (DRIP, ZERO, 2_000))
}

fn free() -> Order {
    drip().with(|o| o.bps = 0)
}

// --- The tapscripts ---

fn push(data: &[u8]) -> Vec<u8> {
    [&[data.len() as u8][..], data].concat()
}

fn script_number(n: u32) -> Vec<u8> {
    [&push(&n.to_le_bytes())[..], &[0xe2, 0xe1]].concat()
}

/// The opcode that pushes `n`.
fn small(n: u32) -> u8 {
    if n == 0 { 0 } else { 0x50 + n as u8 }
}

/// What a lock's leaves commit to.
#[derive(Clone, Debug)]
struct Lock {
    mode: u8,
    asset: H32,
    /// What the lock holds, and how much of it is the fee.
    total: u64,
    drip: u64,
    fee_script: Script,
    coin: (H32, u32),
    w: H32,
    price: u64,
    r_long: u32,
    buyer: H32,
    buyer_spk: H32,
    bond_asset: H32,
    bond: u64,
    credit: H32,
    /// The order and the vault its refund puts back, and the maker's script.
    order: Script,
    vault: Script,
    maker_spk: H32,
}

fn outpoint(coin: &(H32, u32)) -> Vec<u8> {
    [&coin.0[..], &coin.1.to_le_bytes()].concat()
}

/// `<at> INSPECTOUTPUTASSET 1 EQUALVERIFY <asset> EQUALVERIFY`, the same for the
/// value, then no nonce, then the script.
fn holds(at: u32, asset: &H32, value: u64, at_least: bool) -> Vec<u8> {
    let n = small(at);
    let compare: &[u8] = if at_least { &[0xdf, 0x69] } else { &[0x88] };
    [&[n, 0xce, 0x51, 0x88][..], &push(asset), &[0x88, n, 0xcf, 0x51, 0x88], &push(&value.to_le_bytes()), compare,
        &[n, 0xd0, 0x00, 0x88, n, 0xd1]].concat()
}

fn is_p2tr(spk: &Script) -> Vec<u8> {
    let program = &spk.as_bytes()[2..];
    [&[0x51, 0x88][..], &push(program), &[0x88]].concat()
}

fn has_hash(hash: &H32) -> Vec<u8> {
    [
        // DUP 1NEGATE EQUAL IF DROP ELSE
        &[0x76, 0x4f, 0x87, 0x63, 0x75, 0x67][..],
        // DUP 0NOTEQUAL IF <50> ADD ELSE DROP <00> ENDIF
        &[0x76, 0x92, 0x63, 0x01, 0x50, 0x93, 0x67, 0x75, 0x01, 0x00, 0x68],
        // SWAP SIZE SWAP CAT CAT SHA256 ENDIF
        &[0x7c, 0x82, 0x7c, 0x7e, 0x7e, 0xa8, 0x68],
        &push(hash),
        &[0x88],
    ]
    .concat()
}

/// Inputs 0 to n - 1 are outputs 0 to n - 1 of one transaction.
fn together(n: u32) -> Vec<u8> {
    let mut s = Vec::new();
    for i in 0..n {
        s.extend([small(i), 0xc7, 0x75]);
        s.extend(push(&i.to_le_bytes()));
        s.push(0x88);
    }
    if n == 3 {
        s.extend([0x78, 0x88]);
    }
    s.push(0x88);
    s
}

const FIRST_INPUT: [u8; 7] = [0xcd, 0x00, 0x88, 0x00, 0xcc, 0x00, 0x88];

impl Lock {
    fn spends_coin(&self) -> Vec<u8> {
        // INSPECTBTCPAYMENT 2DROP 1 INSPECTBTCTX CAT <U_BTC> EQUALVERIFY
        [&FIRST_INPUT[..], &[0xe5, 0x6d, 0x51, 0xe6, 0x7e], &push(&outpoint(&self.coin)), &[0x88]].concat()
    }

    fn bond_at(&self) -> u32 {
        if self.mode == PREPAID { 2 } else { 1 }
    }

    fn claim(&self) -> Vec<u8> {
        let price = push(&self.price.to_le_bytes());
        let mut s = [&self.spends_coin()[..], &[0x00, 0x00, 0xe6, 0x00, 0x88], &push(&self.w), &[0x88], &price,
            &[0xdf, 0x69], &together(self.bond_at() + 1)].concat();
        let bond_to = if self.mode == PREPAID {
            s.extend([&holds(1, &self.credit, self.price, false)[..], &[0x4f, 0x88], &push(&sha(&[&[0x6a]])), &[0x88]].concat());
            2
        } else if self.drip > 0 {
            s.extend([holds(1, &self.asset, self.drip, true), has_hash(&spk_hash(&self.fee_script))].concat());
            2
        } else {
            1
        };
        s.extend([&holds(bond_to, &self.bond_asset, self.bond, false)[..], &has_hash(&self.buyer_spk),
            &push(&self.buyer), &[0xac]].concat());
        s
    }

    fn rests(&self) -> Vec<u8> {
        let b = self.bond_at();
        let mut s = [together(b + 1), holds(0, &self.asset, self.total, false), is_p2tr(&self.order)].concat();
        if self.mode == PREPAID {
            s.extend([holds(1, &self.credit, self.price, false), is_p2tr(&self.vault)].concat());
        }
        s.extend([&holds(b, &self.bond_asset, self.bond, false)[..], &has_hash(&self.maker_spk), &[0x51]].concat());
        s
    }

    fn refund(&self) -> Vec<u8> {
        [&self.spends_coin()[..],
            // 0 0 INSPECTBTCTX 0 EQUAL SWAP <W> EQUAL BOOLAND SWAP <P> GTE64 BOOLAND NOT VERIFY
            &[0x00, 0x00, 0xe6, 0x00, 0x87, 0x7c], &push(&self.w), &[0x87, 0x9a, 0x7c], &push(&self.price.to_le_bytes()),
            &[0xdf, 0x9a, 0x91, 0x69], &self.rests()].concat()
    }

    fn emergency(&self) -> Vec<u8> {
        [&FIRST_INPUT[..], &script_number(self.r_long), &[0xe7, 0x75], &self.rests()].concat()
    }

    fn script(&self) -> Script {
        let [claim, refund, emergency] = [self.claim(), self.refund(), self.emergency()].map(|s| leaf_hash(0xc4, &s));
        p2tr(&tweaked(&branch(claim, branch(refund, emergency))).0)
    }

    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut l = self.clone();
        change(&mut l);
        l
    }
}

fn one_leaf(script: &[u8]) -> Script {
    p2tr(&tweaked(&leaf_hash(0xc4, script)).0)
}

/// Input b is output b of the transaction whose output 0 is input 0.
fn beside_the_lock(b: u32) -> Vec<u8> {
    let n = small(b);
    [&[0xcd, n, 0x88, n, 0xcc, 0x00, 0x88, 0x00, 0xc7, 0x75][..], &push(&[0; 4]), &[0x88, n, 0xc7, 0x75],
        &push(&b.to_le_bytes()), &[0x88, 0x87]].concat()
}

fn bond_escrow(lock_id: &H32, buyer_spk: &H32, maker_spk: &H32, b: u32) -> Vec<u8> {
    [&push(lock_id)[..], &[0x75], &push(buyer_spk), &push(maker_spk), &[0x6d], &beside_the_lock(b)].concat()
}

/// The coin of Bitcoin a buyer pays with.
#[derive(Clone)]
struct Verifier {
    f_res: u32,
    coin: (H32, u32),
    price: u64,
    key: H32,
    lowest: u32,
}

impl Verifier {
    fn script(&self) -> Vec<u8> {
        let vout = self.coin.1;
        [
            // <F_RES> CHECKANCHORHEIGHTVERIFY DROP INSPECTBTCPAYMENT DROP DUP
            &script_number(self.f_res)[..],
            &[0xe7, 0x75, 0xe5, 0x75, 0x76],
            // <lowest> GREATERTHANOREQUAL VERIFY <F_RES> LESSTHANOREQUAL VERIFY
            &script_number(self.lowest),
            &[0xa2, 0x69],
            &script_number(self.f_res),
            &[0xa1, 0x69],
            // 2 INSPECTBTCTX <vout> CAT <U_BTC> EQUALVERIFY
            &[0x52, 0xe6],
            &push(&vout.to_le_bytes()),
            &[0x7e],
            &push(&outpoint(&self.coin)),
            &[0x88],
            // <vout> 0 INSPECTBTCTX
            &script_number(vout),
            &[0x00, 0xe6],
            // IF <X> EQUALVERIFY ELSE 2 ROLL
            &[0x63],
            &push(&self.key),
            &[0x88, 0x67, 0x52, 0x7a],
            // DUP 2 EQUAL OVER 3 EQUAL BOOLOR VERIFY <X> CAT HASH160 EQUALVERIFY ENDIF
            &[0x76, 0x52, 0x87, 0x78, 0x53, 0x87, 0x9b, 0x69],
            &push(&self.key),
            &[0x7e, 0xa9, 0x88, 0x68],
            // <P_SAT> GREATERTHANOREQUAL64 VERIFY <X> CHECKSIG
            &push(&self.price.to_le_bytes()),
            &[0xdf, 0x69],
            &push(&self.key),
            &[0xac],
        ]
        .concat()
    }

    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut v = self.clone();
        change(&mut v);
        v
    }
}

// --- One spend ---

/// The program an input runs, by its witness.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Runs {
    Order,
    Vault,
}

#[derive(Clone)]
struct Program {
    runs: Runs,
    at: usize,
    witness: Map<String, Value>,
    control_block: ControlBlock,
    /// What signs for this program: the witness value and the key.
    signs: Option<(&'static str, Keypair)>,
}

/// What a reservation asks for.
#[derive(Clone)]
struct Ask {
    fill: u64,
    price: u64,
    bond: u64,
    f_res: u32,
    coin: (H32, u32),
    btc: Keypair,
    buyer: H32,
    buyer_spk: Script,
    /// The order's own outpoint, and the credit its vault holds.
    outpoint: (H32, u32),
    credits: u64,
}

#[derive(Clone)]
struct Spend {
    order: Order,
    ask: Ask,
    lock: Lock,
    lock_id: H32,
    tx: Transaction,
    utxos: Vec<TxOut>,
    programs: Vec<Program>,
    annexes: Vec<(usize, Vec<u8>)>,
}

struct Ran {
    program: Vec<u8>,
    witness: Vec<u8>,
    cost_wu: u64,
}

impl Ran {
    /// The serialized witness stack: witness, program, root, control block.
    fn stack(&self) -> u64 {
        let item = |n: usize| (n + if n < 253 { 1 } else { 3 }) as u64;
        1 + item(self.witness.len()) + item(self.program.len()) + item(32) + item(65)
    }
}

fn id(asset: &H32) -> AssetId {
    AssetId::from_slice(asset).unwrap()
}

fn out(asset: &H32, value: u64, script_pubkey: Script) -> TxOut {
    TxOut {
        asset: Asset::Explicit(id(asset)),
        value: Amount::Explicit(value),
        nonce: Nonce::Null,
        script_pubkey,
        witness: TxOutWitness::default(),
    }
}

fn input(txid: H32, vout: u32) -> TxIn {
    TxIn {
        previous_output: OutPoint::new(Txid::from_byte_array(txid), vout),
        is_pegin: false,
        script_sig: Script::new(),
        sequence: Sequence::MAX,
        asset_issuance: AssetIssuance::default(),
        witness: TxInWitness::default(),
    }
}

fn word(b: &[u8]) -> String {
    format!("0x{}", hex(b))
}

fn put(w: &mut Map<String, Value>, name: &str, value: String, ty: &str) {
    w.insert(name.into(), json!({"value": value, "type": ty}));
}

/// The terms and the state as a witness names them.
fn terms_witness(o: &Order) -> Map<String, Value> {
    let mut w = Map::new();
    for (name, value, ty) in [
        ("ASSET_A", word(&o.asset), "u256"),
        ("PRICE_SAT_NUM", o.num.to_string(), "u64"),
        ("PRICE_SAT_DEN", o.den.to_string(), "u64"),
        ("MIN_LOT", o.min_lot.to_string(), "u64"),
        ("BOND_ASSET", word(&o.bond_asset), "u256"),
        ("B_MIN_RES", o.bond_min.to_string(), "u64"),
        ("MAKER_SPK_HASH", word(&spk_hash(&o.maker_spk)), "u256"),
        ("P_SELLER_PARITY", o.parity.to_string(), "u8"),
        ("P_SELLER_X", word(&o.seller_x), "u256"),
        ("MAKER_KEY", word(&o.maker_key), "Pubkey"),
        ("FEE_MODE", o.mode.to_string(), "u8"),
        ("B_MIN", o.bps.to_string(), "u32"),
        ("FEE_SCRIPT_HASH", word(&spk_hash(&o.fee_script)), "u256"),
        ("CREDIT_ASSET", word(&o.credit), "u256"),
        ("BTC_GENESIS_HEIGHT", o.btc_genesis.to_string(), "u32"),
        ("PAIR_SALT", word(&o.salt), "u256"),
        ("EXPECTED_N_TOTAL", o.total.to_string(), "u64"),
    ] {
        put(&mut w, name, value, ty);
    }
    w
}

fn order_program(o: &Order, ask: Option<&Ask>) -> Program {
    let mut w = terms_witness(o);
    put(&mut w, "CREDIT_COV_HASH", word(&o.credit_hash()), "u256");
    put(&mut w, "PATH", if ask.is_some() { "Left(())" } else { "Right(())" }.into(), "Either<(), ()>");
    let none = ask0(o);
    let a = ask.unwrap_or(&none);
    for (name, value, ty) in [
        ("FILL", a.fill.to_string(), "u64"),
        ("P_SAT", a.price.to_string(), "u64"),
        ("F_RES", a.f_res.to_string(), "u32"),
        ("U_BTC_TXID", word(&a.coin.0), "u256"),
        ("U_BTC_VOUT", a.coin.1.to_string(), "u32"),
        ("X_BTC", word(&a.btc.x_only_public_key().0.serialize()), "Pubkey"),
        ("P_BUYER", word(&a.buyer), "Pubkey"),
        ("BUYER_BOND_SPK_HASH", word(&spk_hash(&a.buyer_spk)), "u256"),
        ("BTC_OWNER_SIG", word(&[0; 64]), "Signature"),
        ("MAKER_SIG", word(&[0; 64]), "Signature"),
    ] {
        put(&mut w, name, value, ty);
    }
    let signs = Some(if ask.is_some() { ("BTC_OWNER_SIG", a.btc) } else { ("MAKER_SIG", key("maker")) });
    Program { runs: Runs::Order, at: 0, witness: w, control_block: o.coin().1, signs }
}

fn vault_program(o: &Order, coupled: bool) -> Program {
    let mut w = terms_witness(o);
    put(&mut w, "TERMS_STATE_HASH", word(&o.state_hash()), "u256");
    put(&mut w, "COVENANT_CMR", word(&cmr(&ORDER)), "u256");
    put(&mut w, "PATH", if coupled { "Left(())" } else { "Right(())" }.into(), "Either<(), ()>");
    put(&mut w, "MAKER_SIG", word(&[0; 64]), "Signature");
    let signs = (!coupled).then(|| ("MAKER_SIG", key("maker")));
    Program { runs: Runs::Vault, at: 1, witness: w, control_block: o.vault().1, signs }
}

fn ask0(o: &Order) -> Ask {
    Ask {
        fill: o.total,
        price: 0,
        bond: o.bond_min,
        f_res: 900_000,
        coin: (h("btc funding"), 3),
        btc: key("buyer btc"),
        buyer: xonly("buyer ephemeral"),
        buyer_spk: p2tr(&h("buyer bond")),
        outpoint: (h("order funding"), 0x0102_0304),
        credits: 0,
    }
}

/// A plain reservation of `fill`: the exact price, and a vault with no slack.
fn ask(o: &Order, fill: u64) -> Ask {
    let price = o.price_of(fill);
    let rest = if fill < o.total { o.price_of(o.total - fill) } else { 0 };
    Ask { fill, price, credits: price.saturating_add(rest), ..ask0(o) }
}

impl Ask {
    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut a = self.clone();
        change(&mut a);
        a
    }
}

fn lock_id(coin: &(H32, u32), own: &(H32, u32)) -> H32 {
    sha(&[b"SeqDEX/paylock", &outpoint(coin), &outpoint(own)])
}

/// The maker's Bitcoin key for a lock, 33 bytes.
fn seller_key(o: &Order, lock_id: &H32) -> Option<[u8; 33]> {
    let seller = PublicKey::from_slice(&[&[o.parity][..], &o.maker_key].concat()).ok()?;
    // The digest is below the group order but for a chance of 2^-128.
    let tweak = Scalar::from_be_bytes(tagged("SeqDEX/paylock-tweak", &[lock_id])).unwrap();
    Some(seller.add_exp_tweak(&Secp256k1::new(), &tweak).unwrap().serialize())
}

fn w_script(key: &[u8; 33]) -> Vec<u8> {
    [&push(key)[..], &[0xad, 0x51, 0xb2]].concat()
}

/// (what stays in the lock, its fee, what rests) for a fill, by the rule as the
/// whitepaper writes it, over integers that do not overflow.
fn split(o: &Order, fill: u64) -> (u64, u64, u64) {
    if o.mode == PREPAID {
        return (fill, 0, o.total.wrapping_sub(fill));
    }
    let left = o.total.wrapping_sub(o.g(fill));
    if left >= o.g(o.min_lot) { (o.g(fill), o.fee(fill), left) } else { (o.total, o.fee(fill).wrapping_add(left), 0) }
}

fn lowest(btc_genesis: u32) -> u32 {
    btc_genesis.saturating_sub(2_016)
}

fn reserve(o: &Order, a: &Ask) -> Spend {
    let lock_id = lock_id(&a.coin, &a.outpoint);
    let (kept, drip, rest) = split(o, a.fill);
    let back = o.resting(sha(&[b"SeqDEX/child", &lock_id]), kept);
    let maker_spk = spk_hash(&o.maker_spk);
    let buyer_spk = spk_hash(&a.buyer_spk);
    let lock = Lock {
        mode: o.mode,
        asset: o.asset,
        total: kept,
        drip,
        fee_script: o.fee_script.clone(),
        coin: a.coin,
        w: sha(&[&w_script(&seller_key(o, &lock_id).unwrap_or([2; 33]))]),
        price: a.price,
        r_long: a.f_res.wrapping_add(300),
        buyer: a.buyer,
        buyer_spk,
        bond_asset: o.bond_asset,
        bond: a.bond,
        credit: o.credit,
        order: back.script(),
        vault: back.vault().0,
        maker_spk,
    };
    let verifier = Verifier {
        f_res: a.f_res,
        coin: a.coin,
        price: a.price,
        key: a.btc.x_only_public_key().0.serialize(),
        lowest: lowest(o.btc_genesis),
    };
    let sats = h("SEQ");
    let mut tx = Transaction { version: 2, lock_time: LockTime::ZERO, input: vec![input(a.outpoint.0, a.outpoint.1)],
        output: vec![out(&o.asset, kept, lock.script())] };
    let mut utxos = vec![out(&o.asset, o.total, o.script())];
    let mut programs = vec![order_program(o, Some(a))];
    let b = lock.bond_at();
    if o.mode == PREPAID {
        tx.input.push(input(h("vault funding"), 1));
        utxos.push(out(&o.credit, a.credits, o.vault().0));
        programs.push(vault_program(o, true));
        tx.output.push(out(&o.credit, a.price, one_leaf(&beside_the_lock(1))));
    }
    tx.input.push(input(h("verifier"), 0));
    utxos.push(out(&sats, 700, one_leaf(&verifier.script())));
    tx.output.push(out(&o.bond_asset, a.bond, one_leaf(&bond_escrow(&lock_id, &buyer_spk, &maker_spk, b))));
    let left = a.credits.wrapping_sub(a.price);
    if rest > 0 {
        let next = o.resting(sha(&[b"SeqDEX/rem", &lock_id]), rest);
        tx.output.push(out(&o.asset, rest, next.script()));
        if o.mode == PREPAID {
            tx.output.push(out(&o.credit, left, next.vault().0));
        }
    } else if o.mode == PREPAID && left > 0 {
        tx.output.push(out(&o.credit, left, o.maker_spk.clone()));
    }
    tx.input.push(input(h("funding"), 7));
    utxos.push(out(&sats, 9_000, p2wpkh("buyer")));
    tx.output.push(out(&sats, 9_200, p2wpkh("change")));
    tx.output.push(out(&sats, 500, Script::new()));
    Spend { order: o.clone(), ask: a.clone(), lock, lock_id, tx, utxos, programs, annexes: vec![] }
}

fn reserved(o: &Order, fill: u64) -> Spend {
    reserve(o, &ask(o, fill))
}

/// The maker takes the order, its vault, or both.
fn withdraw(o: &Order, order: bool, vault: bool) -> Spend {
    let mut s = reserved(o, o.total);
    (s.tx.input, s.tx.output, s.utxos, s.programs) = (vec![], vec![], vec![], vec![]);
    for (wanted, mut p, coin) in [
        (order, order_program(o, None), out(&o.asset, o.total, o.script())),
        (vault, vault_program(o, false), out(&o.credit, 77_777, o.vault().0)),
    ] {
        if wanted {
            p.at = s.tx.input.len();
            s.tx.input.push(input(h("coin"), p.at as u32));
            s.tx.output.push(TxOut { script_pubkey: p2wpkh("anywhere"), ..coin.clone() });
            s.utxos.push(coin);
            s.programs.push(p);
        }
    }
    s.tx.input.push(input(h("funding"), 7));
    s.utxos.push(out(&h("SEQ"), 500, p2wpkh("maker fees")));
    s.tx.output.push(out(&h("SEQ"), 500, Script::new()));
    s
}

/// One accepted reservation of each shape, by the name of its pruned program.
static SHAPES: LazyLock<Vec<(&'static str, Spend)>> = LazyLock::new(|| {
    let (p, d, f) = (prepaid(), drip(), free());
    // 99,950 + fee(99,950) = 99,999, and 99,951 takes 100,000 whole.
    let all = vec![
        ("prepaid partial", reserved(&p, 40_000)),
        ("prepaid whole", reserved(&p, 100_000)),
        ("prepaid whole, credit left", reserve(&p, &ask(&p, 100_000).with(|a| a.credits += 3))),
        ("drip partial", reserved(&d, 40_000)),
        ("drip terminal", reserved(&d, 99_951)),
        ("free partial", reserved(&f, 40_000)),
        ("free terminal", reserved(&f, 100_000)),
    ];
    for (name, s) in &all {
        s.accepted(name);
    }
    all
});

fn shapes() -> Vec<(&'static str, Spend)> {
    SHAPES.clone()
}

/// The shapes of these names: one for each way the program goes through the code
/// under test, where the others would only run the same code again.
fn some(names: &[&str]) -> Vec<(&'static str, Spend)> {
    let some: Vec<_> = shapes().into_iter().filter(|(name, _)| names.contains(name)).collect();
    assert_eq!(some.len(), names.len());
    some
}

/// One shape of each mode.
const MODES: [&str; 2] = ["prepaid partial", "drip partial"];

impl Spend {
    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut s = self.clone();
        change(&mut s);
        s
    }

    fn env(&self, p: &Program) -> ElementsEnv<Arc<Transaction>> {
        let program = match p.runs { Runs::Order => &*ORDER, Runs::Vault => &*VAULT };
        let annex = self.annexes.iter().find(|(at, _)| *at == p.at).map(|(_, a)| a.clone());
        ElementsEnv::new(
            Arc::new(self.tx.clone()),
            self.utxos.iter().cloned().map(ElementsUtxo::from).collect(),
            p.at as u32,
            program.commit().cmr(),
            p.control_block.clone(),
            annex,
            BlockHash::from_byte_array(h("chain")),
        )
    }

    /// The program as a spend carries it, pruned to what runs.
    fn pruned(&self, i: usize) -> Ran {
        let (node, env) = self.satisfied(&self.programs[i]);
        let node = node.prune(&env).unwrap();
        BitMachine::for_program(&node).unwrap().exec(&node, &env).unwrap();
        let milli: u64 = node.bounds().cost.to_string().parse().unwrap();
        let (program, witness) = node.to_vec_with_witness();
        Ran { program, witness, cost_wu: milli.div_ceil(1000) }
    }

    fn satisfied(&self, p: &Program) -> (Arc<RedeemNode>, ElementsEnv<Arc<Transaction>>) {
        let env = self.env(p);
        let mut w = p.witness.clone();
        if let Some((name, key)) = &p.signs {
            let message = Message::from_digest(env.c_tx_env().sighash_all().to_byte_array());
            let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&message, key).serialize();
            put(&mut w, name, word(&sig), "Signature");
        }
        let program = match p.runs { Runs::Order => &*ORDER, Runs::Vault => &*VAULT };
        let values: WitnessValues = serde_json::from_str(&Value::Object(w).to_string()).unwrap();
        (program.satisfy(values).unwrap().redeem().clone(), env)
    }

    /// What program `i` of this spend says.
    fn verdict(&self, i: usize) -> Result<(), String> {
        let (node, env) = self.satisfied(&self.programs[i]);
        let mut mac = BitMachine::for_program(&node).map_err(|e| e.to_string())?;
        mac.exec(&node, &env).map(|_| ()).map_err(|e| e.to_string())
    }

    #[track_caller]
    fn accepted(&self, why: &str) {
        for i in 0..self.programs.len() {
            self.verdict(i).unwrap_or_else(|e| panic!("{why}: {:?} refused: {e}", self.programs[i].runs));
        }
    }

    fn pruned_all(&self) -> Vec<Ran> {
        (0..self.programs.len()).map(|i| self.pruned(i)).collect()
    }

    /// The order's program refuses, which is enough to refuse the transaction.
    #[track_caller]
    fn refused(&self, why: &str) {
        assert!(self.verdict(0).is_err(), "accepted: {why}");
    }

    #[track_caller]
    fn vault_refuses(&self, why: &str) {
        assert!(self.verdict(1).is_err(), "the vault accepted: {why}");
    }

    /// The index of output `i` counted after the lock and the escrows.
    fn bond_at(&self) -> usize {
        self.lock.bond_at() as usize
    }

    /// The same spend with the lock's script made of other values.
    fn locking(&self, change: impl FnOnce(&mut Lock)) -> Self {
        let script = self.lock.with(change).script();
        assert_ne!(script, self.tx.output[0].script_pubkey);
        self.with(|s| s.tx.output[0].script_pubkey = script)
    }
}

fn nonce() -> Nonce {
    let sk = ZkpSecretKey::from_slice(&h("nonce")).unwrap();
    Nonce::Confidential(ZkpPublicKey::from_secret_key(&Default::default(), &sk))
}

/// `coin` with its asset, its amount, or both behind commitments.
fn blinded(coin: &TxOut, asset: bool, amount: bool) -> TxOut {
    let secp = Zkp::new();
    let blind = Tweak::from_slice(&h("blind")).unwrap();
    let generator = Generator::new_blinded(&secp, coin.asset.explicit().unwrap().into_tag(), blind);
    let mut c = coin.clone();
    if amount {
        c.value = Amount::Confidential(PedersenCommitment::new(&secp, coin.value.explicit().unwrap(), blind, generator));
    }
    if asset {
        c.asset = Asset::Confidential(generator);
    }
    c
}

const HIDDEN: [(bool, bool); 3] = [(true, false), (false, true), (true, true)];

// --- The templates ---

/// The instances of `vectors.json`: every mode, and both parities of the output
/// key with both orders of the leaves.
fn example_orders() -> Vec<(String, Order)> {
    [
        ("PREPAID_CREDIT", prepaid(), 0, true),
        ("PREPAID_CREDIT", prepaid(), 1, false),
        ("SEQ_DRIP", drip(), 1, true),
        ("SEQ_DRIP without commission", free(), 0, false),
    ]
    .map(|(name, base, parity, data_first)| {
        let o = first(&base, &ORDER, parity, data_first, |o| (o.coin().1, o.data()));
        let order = if data_first { "terms" } else { "program" };
        (format!("{name}, {} atoms, parity {parity}, {order} first", o.total), o)
    })
    .into()
}

/// The orders whose vaults are the instances of the vault's `vectors.json`.
fn example_vaults() -> Vec<(String, Order)> {
    [(0, true), (0, false), (1, true), (1, false)]
        .map(|(parity, data_first)| {
            let o = first(&prepaid(), &VAULT, parity, data_first, |o| (o.vault().1, o.vault_data()));
            let order = if data_first { "terms" } else { "program" };
            (format!("the vault of {} atoms, parity {parity}, {order} first", o.total), o)
        })
        .into()
}

/// The smallest coin of this order whose output has this parity and leaf order.
fn first(base: &Order, program: &CompiledProgram, parity: u8, data_first: bool, of: impl Fn(&Order) -> (ControlBlock, Vec<u8>)) -> Order {
    let leaf = leaf_hash(0xbe, &cmr(program));
    (base.total..)
        .map(|total| base.with(|o| o.total = total))
        .find(|o| {
            let (cb, data) = of(o);
            cb.serialize()[0] & 1 == parity && (tagged("TapData", &[&data]) < leaf) == data_first
        })
        .unwrap()
}

fn order_fields(o: &Order) -> (Value, Value) {
    (
        json!({"ASSET_A": hex(&o.asset), "PRICE_SAT_NUM": hex(&o.num.to_be_bytes()), "PRICE_SAT_DEN": hex(&o.den.to_be_bytes()),
            "MIN_LOT": hex(&o.min_lot.to_be_bytes()), "BOND_ASSET": hex(&o.bond_asset), "B_MIN_RES": hex(&o.bond_min.to_be_bytes()),
            "MAKER_SPK_HASH": hex(&spk_hash(&o.maker_spk)), "P_SELLER_PARITY": hex(&[o.parity]), "P_SELLER_X": hex(&o.seller_x),
            "MAKER_KEY": hex(&o.maker_key), "FEE_MODE": hex(&[o.mode]), "B_MIN": hex(&o.bps.to_be_bytes()),
            "FEE_SCRIPT_HASH": hex(&spk_hash(&o.fee_script)), "CREDIT_ASSET": hex(&o.credit),
            "BTC_GENESIS_HEIGHT": hex(&o.btc_genesis.to_be_bytes())}),
        json!({"PAIR_SALT": hex(&o.salt), "EXPECTED_N_TOTAL": hex(&o.total.to_be_bytes()), "CREDIT_COV_HASH": hex(&o.credit_hash())}),
    )
}

/// `vectors.json` names these instances, and its addresses are the ones made here.
/// `UPDATE_PAYLOCK_VECTORS=1` writes the names and values, for `seqc descriptor
/// vectors` to derive the rest.
fn check_vectors(name: &str, title: &str, leaf: &str, wanted: Vec<(String, Value, Value, Script, ControlBlock, Vec<u8>)>) {
    let dir = format!("{TEMPLATES}/{name}");
    let d = descriptor(name);
    d.validate(Path::new(&dir)).unwrap();
    assert_eq!((&d.template["name"], &d.template["version"]), (&json!(title), &json!(1)));
    assert_eq!(d.template["internal_key"], NUMS_KEY);
    let file = format!("{dir}/vectors.json");
    if std::env::var("UPDATE_PAYLOCK_VECTORS").as_deref() == Ok("1") {
        let all: Vec<Value> = wanted
            .iter()
            .map(|(name, params, slots, ..)| {
                json!({"name": name, "params": params, "slots": slots, "address": {}, "leaves": {}, "merkle_root": "",
                    "output_key": "", "output_key_parity": 0, "script_pubkey": "", "tweak": ""})
            })
            .collect();
        let v = json!({"vectors": 2, "template_hash": d.template_hash, "addresses": all});
        std::fs::write(&file, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
        return;
    }
    let held: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    let held = held["addresses"].as_array().unwrap();
    assert_eq!(held.len(), wanted.len());
    for (v, (name, params, slots, spk, cb, data)) in held.iter().zip(wanted) {
        assert_eq!((&v["name"], &v["params"], &v["slots"]), (&json!(name), &params, &slots));
        assert_eq!(v["script_pubkey"], hex(spk.as_bytes()), "{name}");
        assert_eq!(v["leaves"][leaf]["control_block"], hex(&cb.serialize()));
        assert_eq!(v["leaves"]["terms"]["data"], hex(&data));
    }
}

#[test]
fn the_covenants_here_are_the_templates() {
    let orders = example_orders();
    check_vectors("seqdex_paylock_covenant", "seqdex/paylock-covenant", "order", orders
        .iter()
        .map(|(name, o)| {
            assert_eq!((o.terms().len(), o.data().len()), (266, 338));
            let ((params, slots), (spk, cb)) = (order_fields(o), o.coin());
            (name.clone(), params, slots, spk, cb, o.data())
        })
        .collect());
    check_vectors("seqdex_paylock_credit_vault", "seqdex/paylock-credit-vault", "vault", example_vaults()
        .iter()
        .map(|(name, o)| {
            assert_eq!(o.vault_data().len(), 128);
            let (spk, cb) = o.vault();
            (name.clone(),
                json!({"MAKER_KEY": hex(&o.maker_key), "MAKER_SPK_HASH": hex(&spk_hash(&o.maker_spk)), "COVENANT_CMR": hex(&cmr(&ORDER))}),
                json!({"TERMS_STATE_HASH": hex(&o.state_hash())}), spk, cb, o.vault_data())
        })
        .collect());
}

#[test]
fn the_source_holds_the_constants_it_names() {
    let order = source("seqdex_paylock_covenant");
    for (what, value) in [
        ("the vault's root", cmr(&VAULT)),
        ("the tweak's tag", h("SeqDEX/paylock-tweak")),
        ("the tapleaf tag", h("TapLeaf/elements")),
        ("the internal key", nums()),
        ("the hash of OP_RETURN", sha(&[&[0x6a]])),
        ("the credit escrow's script", spk_hash(&one_leaf(&beside_the_lock(1)))),
    ] {
        assert_eq!(order.matches(&word(&value)).count(), 1, "{what}");
    }
    for text in [order, source("seqdex_paylock_credit_vault")] {
        for banned in ["lbtc_asset", "check_lock", "tx_lock_d", "broken_do_not_use"] {
            assert!(!text.contains(banned), "{banned}");
        }
    }
    // The scripts are as long as the source says.
    let sizes = |s: &Spend| [s.lock.claim().len(), s.lock.refund().len(), s.lock.emergency().len()];
    assert_eq!(sizes(&reserved(&prepaid(), 40_000)), [374, 440, 351]);
    assert_eq!(sizes(&reserved(&drip(), 40_000)), [386, 335, 246]);
    assert_eq!(sizes(&reserved(&free(), 40_000)), [269, 335, 246]);
    assert_eq!(bond_escrow(&ZERO, &ZERO, &ZERO, 2).len(), 127);
}

// --- What a reservation pays ---

#[test]
fn every_shape_is_accepted_and_every_output_is_held_to_it() {
    for (name, s) in shapes() {
        // The outputs the order owns are all but the change and the fee.
        let owned = s.tx.output.len() - 2;
        let wanted = match name {
            "prepaid partial" => 5,
            "prepaid whole, credit left" => 4,
            "prepaid whole" | "drip partial" | "free partial" => 3,
            _ => 2,
        };
        assert_eq!(owned, wanted, "{name}");
        for i in 0..owned {
            let value = s.tx.output[i].value.explicit().unwrap();
            let is = |why: &str| format!("{name}: output {i}, {why}");
            // A shape that adds no output of its own repeats only the amounts.
            let again = ["prepaid whole", "free partial", "free terminal"].contains(&name) || name.ends_with("credit left") && i < 3;
            if again {
                s.with(|s| s.tx.output[i].value = Amount::Explicit(value - 1)).refused(&is("an atom less"));
                s.with(|s| s.tx.output[i].script_pubkey = p2wpkh("thief")).refused(&is("another script"));
                continue;
            }
            for v in [value - 1, value + 1, 0] {
                s.with(|s| s.tx.output[i].value = Amount::Explicit(v)).refused(&is("another amount"));
            }
            s.with(|s| s.tx.output[i].asset = Asset::Explicit(id(&h("other")))).refused(&is("another asset"));
            s.with(|s| s.tx.output[i].script_pubkey = p2wpkh("thief")).refused(&is("another script"));
            s.with(|s| s.tx.output[i].script_pubkey = Script::new()).refused(&is("as a fee"));
            s.with(|s| s.tx.output[i].nonce = nonce()).refused(&is("with a nonce"));
            for (a, v) in HIDDEN {
                s.with(|s| s.tx.output[i] = blinded(&s.tx.output[i], a, v)).refused(&is("blinded"));
            }
            s.with(|s| { s.tx.output.remove(i); }).refused(&is("missing"));
            s.with(|s| s.tx.output.insert(i, out(&h("SEQ"), 1, p2wpkh("change")))).refused(&is("one place on"));
        }
        s.with(|s| s.tx.output.truncate(owned)).accepted(name);
        s.with(|s| s.tx.output.push(out(&h("SEQ"), 1, p2wpkh("another")))).accepted(name);
        s.with(|s| s.tx.output.clear()).refused("no outputs");
    }
}

#[test]
fn a_remainder_cannot_be_left_out_or_kept_by_the_buyer() {
    // Each rest paid to the buyer, with the order otherwise whole.
    for (name, s) in shapes() {
        for i in s.bond_at() + 1..s.tx.output.len() - 2 {
            s.with(|s| s.tx.output[i].script_pubkey = s.ask.buyer_spk.clone()).refused(name);
        }
    }
    // The rest under the salt it had, under the lock's, or as the order it was.
    let p = prepaid();
    let s = reserved(&p, 40_000);
    for salt in [p.salt, sha(&[b"SeqDEX/child", &s.lock_id]), s.lock_id, ZERO] {
        let next = p.resting(salt, 60_000);
        s.with(|s| s.tx.output[3].script_pubkey = next.script()).refused("another salt");
        s.with(|s| s.tx.output[4].script_pubkey = next.vault().0).refused("another vault's salt");
        s.with(|s| {
            s.tx.output[3].script_pubkey = next.script();
            s.tx.output[4].script_pubkey = next.vault().0;
        }).refused("another pair's salt");
    }
    let next = p.resting(sha(&[b"SeqDEX/rem", &s.lock_id]), 60_001);
    s.with(|s| s.tx.output[3].script_pubkey = next.script()).refused("a rest that says it holds more");
    let d = drip();
    let s = reserved(&d, 40_000);
    let salted = d.with(|o| (o.salt, o.total) = (sha(&[b"SeqDEX/rem", &s.lock_id]), 59_980));
    s.with(|s| s.tx.output[2].script_pubkey = salted.script()).refused("a salt under SEQ_DRIP");
}

#[test]
fn the_lock_commits_to_every_value() {
    for (name, s) in some(&["prepaid partial", "drip terminal", "free terminal"]) {
        type Change = fn(&mut Lock);
        let changes: [(&str, Change); 13] = [
            ("the coin's txid", |l| l.coin.0[0] ^= 1),
            ("the coin's index", |l| l.coin.1 ^= 1),
            ("the coin's index, high byte first", |l| l.coin.1 = l.coin.1.swap_bytes()),
            ("the maker's Bitcoin script", |l| l.w[31] ^= 1),
            ("the price", |l| l.price -= 1),
            ("the time", |l| l.r_long -= 1),
            ("the buyer's key", |l| l.buyer = xonly("thief")),
            ("where the bond returns", |l| l.buyer_spk[0] ^= 1),
            ("the bond's asset", |l| l.bond_asset[0] ^= 1),
            ("the bond", |l| l.bond -= 1),
            ("the asset", |l| l.asset[5] ^= 1),
            ("the amount", |l| l.total -= 1),
            ("the maker's script", |l| l.maker_spk[9] ^= 1),
        ];
        for (why, change) in changes {
            s.locking(change).refused(&format!("{name}: {why}"));
        }
        s.locking(|l| l.order = p2tr(&h("thief"))).refused("a refund elsewhere");
        s.locking(|l| std::mem::swap(&mut l.buyer_spk, &mut l.maker_spk)).refused("the bonds swapped");
        if s.order.mode == PREPAID {
            s.locking(|l| l.vault = p2tr(&h("thief"))).refused("a credit refund elsewhere");
            s.locking(|l| l.credit[0] ^= 1).refused("another credit");
            s.locking(|l| l.mode = DRIP).refused("the lock of the other mode");
            for salt in [s.order.salt, sha(&[b"SeqDEX/rem", &s.lock_id]), ZERO] {
                let back = s.order.resting(salt, s.ask.fill);
                s.locking(|l| (l.order, l.vault) = (back.script(), back.vault().0)).refused("a refund under another salt");
            }
        } else {
            s.locking(|l| l.mode = PREPAID).refused("the lock of the other mode");
            if s.lock.drip > 0 {
                s.locking(|l| l.drip -= 1).refused("a smaller fee");
                s.locking(|l| l.drip = 0).refused("no fee");
                s.locking(|l| l.fee_script = p2wpkh("thief")).refused("a fee elsewhere");
            } else {
                s.locking(|l| l.drip = 1).refused("a fee nobody owes");
            }
        }
        let back = s.order.resting(sha(&[b"SeqDEX/child", &s.lock_id]), s.lock.total - 1);
        s.locking(|l| l.order = back.script()).refused("a refund that says it holds less");

        // The tree: each leaf alone, a fourth leaf, the claim inside.
        let [c, r, e] = [s.lock.claim(), s.lock.refund(), s.lock.emergency()].map(|x| leaf_hash(0xc4, &x));
        let root = |why: &str, root: H32| {
            s.with(|s| s.tx.output[0].script_pubkey = p2tr(&tweaked(&root).0)).refused(why)
        };
        for leaf in [c, r, e] {
            root("one leaf", leaf);
        }
        root("another tree", branch(r, branch(c, e)));
        root("another tree", branch(e, branch(r, c)));
        root("no emergency", branch(c, r));
        root("a leaf more", branch(branch(c, branch(r, e)), leaf_hash(0xc4, &[0x51])));
        let wrong_version = leaf_hash(0xc0, &s.lock.claim());
        root("another leaf version", branch(wrong_version, branch(r, e)));
    }
}

#[test]
fn the_bond_is_enough_and_in_its_escrow() {
    for (name, s) in some(&MODES) {
        let (o, a) = (&s.order, &s.ask);
        for bond in [o.bond_min, o.bond_min + 1, 1 << 50] {
            reserve(o, &a.with(|a| a.bond = bond)).accepted("a bond over the least");
        }
        for bond in [o.bond_min - 1, 1, 0] {
            reserve(o, &a.with(|a| a.bond = bond)).refused("a bond under the least");
        }
        let (buyer, maker, b) = (spk_hash(&a.buyer_spk), spk_hash(&o.maker_spk), s.lock.bond_at());
        let escrow = |why: &str, script: Vec<u8>| {
            s.with(|s| { let i = s.bond_at(); s.tx.output[i].script_pubkey = one_leaf(&script); }).refused(&format!("{name}: {why}"))
        };
        escrow("another lock's escrow", bond_escrow(&h("other"), &buyer, &maker, b));
        escrow("another buyer's escrow", bond_escrow(&s.lock_id, &maker, &maker, b));
        escrow("another maker's escrow", bond_escrow(&s.lock_id, &buyer, &buyer, b));
        escrow("the other mode's escrow", bond_escrow(&s.lock_id, &buyer, &maker, 3 - b));
        escrow("the credit's escrow", beside_the_lock(1));
        escrow("an open escrow", vec![0x51]);
    }
    for o in [prepaid(), drip()] {
        reserved(&o.with(|o| o.bond_min = 0), 40_000).refused("an order that asks for no bond");
        reserved(&o.with(|o| o.bond_min = 1), 40_000).accepted("a bond of one atom");
    }
}

// --- The price ---

#[test]
fn the_price_is_the_exact_ceiling() {
    for (num, den) in [(7, 3), (1, 1), (3, 7), (1_000_003, 999_983), (546, 1), (1, 1_000)] {
        for base in [prepaid(), free()] {
            let o = base.with(|o| (o.num, o.den, o.min_lot, o.total) = (num, den, 600_000, 9_000_000));
            for fill in [600_001, 1_234_567] {
                let s = reserved(&o, fill);
                s.accepted("the exact price");
                let p = s.ask.price;
                for price in [p - 1, p + 1] {
                    reserve(&o, &s.ask.with(|a| (a.price, a.credits) = (price, a.credits + p))).refused("another price");
                }
            }
        }
    }
}

#[test]
fn the_price_is_compared_at_128_bits() {
    // Products past 2^64 on both sides; a 64-bit product would pass or fail here
    // by its low half alone.
    let big = 4_000_000_000_000_000_000u64;
    for base in [prepaid(), free()] {
        let o = base.with(|o| (o.num, o.den, o.min_lot, o.total) = (1_000_000_007, 3_000_000_000_000, 2_000_000_000_000, big));
        let fill = 3_999_999_000_000_000_001u64.min(big - 2_000_000_000_000);
        let s = reserved(&o, fill);
        assert!(u128::from(fill) * u128::from(o.num) > u128::from(u64::MAX));
        s.accepted("a product past 64 bits");
        for price in [s.ask.price - 1, s.ask.price + 1] {
            reserve(&o, &s.ask.with(|a| a.price = price)).refused("another price");
        }
    }
    // 2^64 * k more satoshi-units than the price: equal low halves, unequal products.
    let o = free().with(|o| (o.num, o.den, o.min_lot, o.total) = (1 << 32, 1 << 32, 1 << 20, 1 << 40));
    let s = reserved(&o, 1 << 33);
    s.accepted("a price of one");
    reserve(&o, &s.ask.with(|a| a.price += 1 << 32)).refused("a price 2^64 off in the product");
}

#[test]
fn every_lot_and_every_rest_pays_546_satoshis() {
    // ceil(MIN_LOT * num / den) against 546, with fills far above it.
    for base in [prepaid(), free()] {
        for (min_lot, num, den, fine) in [
            (546, 1, 1, true), (545, 1, 1, false), (2, 273, 1, true), (2, 272, 1, false), (1_091, 1, 2, true),
            (1_090, 1, 2, false), (3, 1_636, 9, true), (3, 1_635, 9, false), (u64::MAX / 2, 1, u64::MAX / 2, false),
            (1_000, 0, 1, false), (1_000, 7, 0, false), (1_000, 0, 0, false),
        ] {
            let o = base.with(|o| (o.min_lot, o.num, o.den) = (min_lot, num, den));
            let total = min_lot.saturating_mul(4).min(1 << 62).max(min_lot);
            let s = reserved(&o.with(|o| o.total = total), if fine { 2 * min_lot } else { total });
            if fine {
                assert!(o.price_of(min_lot) >= 546);
                s.accepted("a lot at the floor");
                reserved(&o.with(|o| o.total = total), min_lot).accepted("the least lot");
            } else {
                s.refused("a lot under the floor");
            }
        }
        // A lot of one atom leaves a fill and a rest that no split of it has.
        for (min_lot, fine) in [(2, true), (1, false), (0, false)] {
            let o = base.with(|o| (o.min_lot, o.num, o.den, o.total) = (min_lot, 1_000, 1, 10));
            let s = reserved(&o, 4);
            if fine { s.accepted("lots of two") } else { s.refused("lots under two") };
        }
    }
}

#[test]
fn a_price_is_at_most_every_bitcoin_there_is() {
    // Above 2^63 a tapscript reads P_SAT as negative, and any payment would do.
    let at = |base: &Order, price: u64| {
        let o = base.with(|o| (o.num, o.den, o.min_lot, o.total) = (1, 1, 1 << 20, price));
        reserved(&o, price)
    };
    for base in [prepaid(), free()] {
        at(&base, MAX_BTC).accepted("all the bitcoin");
        for price in [MAX_BTC + 1, (1 << 63) - 1, 1 << 63, u64::MAX] {
            at(&base, price).refused("more than all the bitcoin");
        }
    }
}

// --- Conservation ---

#[test]
fn a_prepaid_fill_leaves_nothing_or_a_lot() {
    let o = prepaid();
    for fill in [1_000, 1_001, 50_000, 98_999, 99_000, 100_000] {
        reserved(&o, fill).accepted("a fill that leaves a lot or nothing");
    }
    for fill in [99_001, 99_500, 99_999, 999, 1, 0, 100_001, u64::MAX] {
        reserved(&o, fill).refused("a fill out of range");
    }
    let all = o.with(|o| o.total = 1_000);
    reserved(&all, 1_000).accepted("the last lot");
}

#[test]
fn the_credit_covers_the_fill_and_the_rest() {
    // A price of 1/3 sat an atom: the split of 30,000 into 10,001 and 19,999
    // rounds up twice and needs a satoshi of slack.
    let o = prepaid().with(|o| (o.num, o.den, o.min_lot, o.total) = (1, 3, 3_000, 30_000));
    let with = |fill: u64, credits: u64| reserve(&o, &ask(&o, fill).with(|a| a.credits = credits));
    assert_eq!((o.price_of(30_000), o.price_of(10_001) + o.price_of(19_999)), (10_000, 10_001));
    with(10_001, 10_001).accepted("a satoshi of slack");
    with(10_001, 10_000).refused("no slack for a split that needs it");
    with(9_999, 10_000).accepted("a split that needs none");
    with(9_999, 9_999).refused("a satoshi short");
    with(10_001, 10_500).accepted("slack left for the next split");
    with(30_000, 10_000).accepted("the whole with no slack");
    with(30_000, 9_999).refused("less credit than the price");
    with(30_000, 0).refused("no credit");
    // Leftover credit is the maker's.
    let s = with(30_000, 10_007);
    s.accepted("leftover credit to the maker");
    assert_eq!(s.tx.output[3], out(&o.credit, 7, o.maker_spk.clone()));
    s.with(|s| { s.tx.output.remove(3); }).refused("leftover credit kept");
}

#[test]
fn a_drip_fill_leaves_a_lot_or_at_most_one_atom() {
    // Every fill of small orders, against the rule as the whitepaper has it.
    for (bps, min_lot) in [(0, 2), (5_000, 2), (9_999, 2), (3_333, 4)] {
        let base = drip().with(|o| (o.bps, o.min_lot, o.num, o.den) = (bps, min_lot, 300, 1));
        for total in base.g(min_lot)..base.g(min_lot) + 7 {
            let o = base.with(|o| o.total = total);
            for fill in min_lot - 1..=total.min(min_lot + 5) {
                let taken = o.g(fill);
                let partial = taken <= total && total - taken >= o.g(min_lot);
                let terminal = taken <= total && total < o.g(fill + 1);
                assert!(!(partial && terminal));
                let s = reserved(&o, fill);
                if fill >= min_lot && (partial || terminal) {
                    s.accepted("a fill the rule allows");
                    assert_eq!(s.lock.total + if partial { total - taken } else { 0 }, total);
                    assert!(s.lock.drip - o.fee(fill) <= u64::from(terminal));
                } else {
                    s.refused("a fill the rule does not allow");
                }
            }
        }
    }
}

#[test]
fn a_terminal_drip_takes_the_last_atom() {
    let o = drip();
    // g(99,951) = 100,000 and g(99,950) = 99,999, which leaves one atom but is
    // not maximal; g jumps by two where the fee rounds up.
    assert_eq!((o.g(99_950), o.g(99_951)), (99_999, 100_000));
    reserved(&o, 99_951).accepted("the maximal fill");
    reserved(&o, 99_950).refused("a fill one short of it");
    let jump = o.with(|o| o.total = o.g(3_999) + 1);
    assert_eq!((jump.g(3_999), jump.g(4_000)), (4_000, 4_002));
    let s = reserved(&jump, 3_999);
    s.accepted("a slack of one atom");
    assert_eq!((s.lock.drip, s.lock.total), (2, 4_001));
    // The slack is the fee's. It is not the buyer's nor the maker's.
    s.locking(|l| l.drip = 1).refused("the slack left out of the fee");
    s.with(|s| {
        s.tx.output[0] = out(&jump.asset, 4_000, s.lock.with(|l| (l.total, l.drip) = (4_000, 1)).script());
    }).refused("the slack left out of the lock");
    // The dead zone.
    for fill in [98_000, 99_000, 99_949] {
        reserved(&o, fill).refused("a rest too small to fill");
    }
    // The least rest is g(MIN_LOT), and one atom less is the dead zone.
    let edge = o.with(|o| o.total = o.g(40_000) + o.g(2_000));
    reserved(&edge, 40_000).accepted("the least rest");
    reserved(&edge.with(|o| o.total -= 1), 40_000).refused("a rest one atom too small");
}

#[test]
fn a_drip_lot_pays_a_fee() {
    for (bps, min_lot, fine) in [(5, 2_000, true), (5, 1_999, false), (1, 10_000, true), (1, 9_999, false),
        (9_999, 2, true), (4_999, 2, false), (0, 1_000, true), (10_000, 2_000, false), (65_536, 2_000, false), (u32::MAX, 2_000, false)]
    {
        let o = drip().with(|o| (o.bps, o.min_lot, o.num, o.den) = (bps, min_lot, 300, 1));
        let s = if bps > 9_999 { reserved(&o.with(|o| o.total = 1 << 40), 40_000) } else { reserved(&o, 40_000) };
        if fine { s.accepted("a lot that pays a fee") } else { s.refused("a lot that pays none") };
    }
    // The commission is bounded under PREPAID_CREDIT too, and otherwise unused.
    reserved(&prepaid().with(|o| o.bps = 10_000), 40_000).refused("a commission of all");
    reserved(&prepaid().with(|o| o.bps = 0), 40_000).accepted("no commission");
}

#[test]
fn a_drip_fee_is_exact_past_64_bits() {
    // fill * bps does not fit in 64 bits, and the fee still has no atom off.
    for bps in [1, 5, 7_777, 9_999] {
        let base = drip().with(|o| (o.bps, o.min_lot, o.num, o.den) = (bps, 10_000_000, 1, 10_000));
        for fill in [3_999_999_999_999_999_999u64, 2_000_000_000_010_000] {
            let o = base.with(|o| o.total = o.g(fill) + o.g(10_000_000) + 5);
            let s = reserved(&o, fill);
            s.accepted("a large fee");
            for off in [-1i64, 1] {
                let s2 = s.locking(|l| l.drip = l.drip.wrapping_add_signed(off));
                s2.refused("a fee an atom off");
            }
        }
    }
    // Sums past 64 bits are refused, and do not wrap.
    let o = drip().with(|o| (o.bps, o.num, o.den, o.total) = (9_999, 1, 1_000_000, u64::MAX));
    let huge = o.with(|o| o.min_lot = 1_000_000_000);
    let a = ask0(&huge).with(|a| (a.fill, a.price) = (u64::MAX - 1, huge.price_of(u64::MAX - 1)));
    let s = reserve(&prepaid(), &ask(&prepaid(), 40_000));
    let wrapped = s.with(|s| {
        s.programs = vec![order_program(&huge, Some(&a))];
        s.utxos[0] = out(&huge.asset, huge.total, huge.script());
    });
    wrapped.refused("a fill and its fee past 2^64");
}

// --- The terms and the state ---

#[test]
fn terms_no_order_may_have_are_refused_but_can_be_withdrawn() {
    type Change = fn(&mut Order);
    let changes: [(&str, Change); 10] = [
        ("another seller's point", |o| o.seller_x = xonly("thief")),
        ("no parity", |o| o.parity = 0),
        ("an uncompressed point", |o| o.parity = 4),
        ("a parity with other bits", |o| o.parity = 0x82),
        ("a third mode", |o| o.mode = 2),
        ("a mode with other bits", |o| o.mode = 0x81),
        ("lots of one atom", |o| (o.min_lot, o.num, o.den) = (1, 1_000, 1)),
        ("no bond", |o| o.bond_min = 0),
        ("lots under 546 satoshis", |o| o.min_lot = 200),
        ("a commission of all", |o| o.bps = 10_000),
    ];
    for base in [prepaid(), drip()] {
        for (why, change) in changes {
            let o = base.with(change);
            // In the mode it had, where the change is to the mode.
            let s = reserved(&o.with(|o| o.mode = base.mode), 40_000).with(|s| {
                let credit_hash = base.with(change).with(|o| o.mode = base.mode).credit_hash();
                let held = o.with(|o| o.credit_hash = Some(credit_hash));
                s.programs[0] = order_program(&held, Some(&s.ask));
                s.utxos[0].script_pubkey = held.script();
            });
            s.refused(why);
            withdraw(&o, true, false).accepted(why);
        }
    }
    // The other parity is another point, and the lock pays that one.
    for base in [prepaid(), drip()] {
        for parity in [2, 3] {
            reserved(&base.with(|o| o.parity = parity), 40_000).accepted("either parity");
        }
        let (s, other) = (reserved(&base, 40_000), base.with(|o| o.parity ^= 1));
        let w = sha(&[&w_script(&seller_key(&other, &s.lock_id).unwrap())]);
        s.locking(|l| l.w = w).refused("the point of the other parity");
    }
    // A maker's key that is no point's x has no Bitcoin key either.
    let none = (1u8..).map(|n| { let mut b = ZERO; b[31] = n; b }).find(|b| XOnlyPublicKey::from_slice(b).is_err()).unwrap();
    for base in [prepaid(), drip()] {
        reserved(&base.with(|o| (o.maker_key, o.seller_x) = (none, none)), 40_000).refused("no point");
    }
}

#[test]
fn a_drip_order_has_no_vault() {
    let d = drip();
    for change in [(|o: &mut Order| o.salt[31] = 1) as fn(&mut Order), |o| o.salt = h("salt"),
        |o| o.credit_hash = Some(h("vault")), |o| o.credit_hash = Some({ let mut x = ZERO; x[0] = 1; x })]
    {
        let o = d.with(change);
        let s = reserved(&o, 40_000);
        s.refused("a SEQ_DRIP order with a vault or a salt");
        withdraw(&o, true, false).accepted("the maker's all the same");
    }
}

#[test]
fn the_witness_states_the_coins_own_terms() {
    type Change = fn(&mut Order);
    let changes: [(&str, Change); 16] = [
        ("a lower price", |o| o.num -= 1),
        ("a lower price", |o| o.den += 1),
        ("the price turned over", |o| std::mem::swap(&mut o.num, &mut o.den)),
        ("smaller lots", |o| o.min_lot -= 1),
        ("another bond asset", |o| o.bond_asset = h("dust")),
        ("a smaller bond", |o| o.bond_min -= 1),
        ("another maker's script", |o| o.maker_spk = p2wpkh("thief")),
        ("the other parity", |o| o.parity ^= 1),
        ("another maker's key", |o| { o.maker_key = xonly("thief"); o.seller_x = o.maker_key; }),
        ("the other mode", |o| o.mode ^= 1),
        ("another commission", |o| o.bps += 1),
        ("another fee script", |o| o.fee_script = p2wpkh("thief")),
        ("another credit", |o| o.credit = h("dust")),
        ("another Bitcoin start", |o| o.btc_genesis -= 1),
        ("another salt", |o| o.salt[0] ^= 1),
        ("another amount", |o| o.total -= 1),
    ];
    for base in [prepaid(), drip().with(|o| o.min_lot = 2_500)] {
        let ok = reserved(&base, 40_000);
        ok.accepted("the coin's own terms");
        for (why, change) in changes {
            // A spend built whole from the other terms, and only the coin holds these.
            let o = base.with(change);
            let lie = reserved(&o, 40_000).with(|s| {
                s.utxos[0].script_pubkey = base.script();
                s.programs[0].control_block = base.coin().1;
            });
            lie.refused(why);
        }
        for (why, change) in [("another asset", (|o: &mut Order| o.asset = h("other")) as Change),
            ("another vault", |o| o.credit_hash = Some(h("other")))]
        {
            reserved(&base.with(change), 40_000).with(|s| {
                s.utxos[0].script_pubkey = base.script();
                s.programs[0].control_block = base.coin().1;
            }).refused(why);
        }
    }
}

// --- The coin ---

#[test]
fn the_coin_is_input_0_and_holds_what_it_says() {
    for (name, s) in some(&MODES) {
        for v in [s.order.total - 1, s.order.total + 1, 0] {
            s.with(|s| s.utxos[0].value = Amount::Explicit(v)).refused("a coin of another size");
        }
        s.with(|s| s.utxos[0].asset = Asset::Explicit(id(&h("other")))).refused("a coin of another asset");
        for (a, v) in HIDDEN {
            s.with(|s| s.utxos[0] = blinded(&s.utxos[0], a, v)).refused("a blinded coin");
        }
        s.with(|s| {
            s.tx.input.insert(0, input(h("first"), 0));
            s.utxos.insert(0, out(&h("SEQ"), 5, p2wpkh("relayer")));
            s.programs[0].at = 1;
        }).refused("the coin at input 1");
        s.with(|s| {
            s.annexes = vec![(0, vec![1, 2, 3])];
            s.tx.input[0].witness.script_witness = vec![vec![], vec![0x50, 1, 2, 3]];
        }).refused("an annex");
        let cb = s.programs[0].control_block.serialize();
        let tree = |cb: &[u8]| s.with(|s| s.programs[0].control_block = ControlBlock::from_slice(cb).unwrap());
        tree(&[&cb[..], &h("leaf")].concat()).refused("another leaf in its tree");
        tree(&[&cb[..1], &xonly("owner"), &cb[33..]].concat()).refused("another internal key");
        tree(&cb[..33]).refused("no data leaf");
        assert!(!name.is_empty());
    }
}

#[test]
fn every_input_is_clean() {
    let issue = |s: &mut Spend, i: usize| s.tx.input[i].asset_issuance.amount = Amount::Explicit(1);
    let reissue = |s: &mut Spend, i: usize| {
        let nonce = Tweak::from_slice(&h("nonce")).unwrap();
        s.tx.input[i].asset_issuance = AssetIssuance { asset_blinding_nonce: nonce, asset_entropy: h("entropy"),
            amount: Amount::Explicit(1), inflation_keys: Amount::Null };
    };
    for (_, s) in some(&MODES) {
        for i in 0..s.tx.input.len() {
            s.with(|s| issue(s, i)).refused("an issuance");
            s.with(|s| reissue(s, i)).refused("a reissuance");
            if i > 0 {
                s.with(|s| s.tx.input[i].witness.script_witness = vec![vec![1], vec![0x50, 7]]).refused("an annex");
                s.with(|s| s.tx.input[i].witness.script_witness = vec![vec![1], vec![0x51, 7]]).accepted("no annex");
            }
        }
        let filled = |n: usize| s.with(|s| {
            while s.tx.input.len() < n {
                s.tx.input.push(input(h("extra"), s.tx.input.len() as u32));
                s.utxos.push(out(&h("SEQ"), 1, p2wpkh("relayer")));
            }
        });
        filled(16).accepted("16 inputs");
        filled(17).refused("17 inputs");
        filled(16).with(|s| issue(s, 15)).refused("an issuance, last");
        filled(16).with(|s| s.tx.input[15].witness.script_witness = vec![vec![1], vec![0x50]]).refused("an annex, last");
        // A funding coin may be confidential: consensus balances it.
        let last = s.tx.input.len() - 1;
        s.with(|s| s.utxos[last] = blinded(&s.utxos[last], true, true)).accepted("a confidential funding coin");
    }
}

// --- The Bitcoin coin and its verifier ---

fn verifier_of(s: &Spend) -> Verifier {
    Verifier { f_res: s.ask.f_res, coin: s.ask.coin, price: s.ask.price,
        key: s.ask.btc.x_only_public_key().0.serialize(), lowest: lowest(s.order.btc_genesis) }
}

#[test]
fn the_verifier_is_pinned_byte_for_byte() {
    for (name, s) in some(&MODES) {
        let (v, at) = (verifier_of(&s), s.bond_at());
        assert_eq!(v.script().len(), 213);
        assert_eq!(s.utxos[at].script_pubkey, one_leaf(&v.script()));
        let spk = |why: &str, spk: Script| s.with(|s| s.utxos[at].script_pubkey = spk).refused(&format!("{name}: {why}"));
        let with = |why: &str, v: Verifier| spk(why, one_leaf(&v.script()));
        with("another anchor", v.with(|v| v.f_res -= 1));
        with("another anchor", v.with(|v| v.f_res += 1));
        with("the anchor high byte first", v.with(|v| v.f_res = v.f_res.swap_bytes()));
        with("another txid", v.with(|v| v.coin.0[0] ^= 1));
        with("another output", v.with(|v| v.coin.1 ^= 1));
        with("the output high byte first", v.with(|v| v.coin.1 = v.coin.1.swap_bytes()));
        with("a smaller coin", v.with(|v| v.price -= 1));
        with("another owner", v.with(|v| v.key = xonly("thief")));
        with("an older coin", v.with(|v| v.lowest -= 1));
        with("no age", v.with(|v| v.lowest = 0));
        let script = v.script();
        spk("a byte more", one_leaf(&[&script[..], &[0x61]].concat()));
        spk("a byte less", one_leaf(&script[..212]));
        spk("an open leaf", one_leaf(&[0x51]));
        spk("another leaf version", p2tr(&tweaked(&leaf_hash(0xc0, &script)).0));
        spk("a second leaf", p2tr(&tweaked(&branch(leaf_hash(0xc4, &script), h("leaf"))).0));
        spk("a wallet", p2wpkh("buyer"));
        for (a, v) in HIDDEN {
            s.with(|s| s.utxos[at] = blinded(&s.utxos[at], a, v)).refused("a blinded verifier");
        }
        s.with(|s| { s.tx.input.swap(at, at + 1); s.utxos.swap(at, at + 1); }).refused("the verifier one place on");
        s.with(|s| { s.tx.input.remove(at); s.utxos.remove(at); }).refused("no verifier");
        s.with(|s| s.utxos[at] = out(&h("any"), 1, s.utxos[at].script_pubkey.clone())).accepted("any coin at its script");
    }
}

#[test]
fn heights_are_bitcoin_heights() {
    for o in [prepaid(), drip()] {
        let at = |f_res: u32| reserve(&o, &ask(&o, 40_000).with(|a| a.f_res = f_res));
        for f_res in [0, 1, 900_000, MAX_HEIGHT - 301] {
            at(f_res).accepted("an anchor height");
        }
        for f_res in [MAX_HEIGHT - 300, MAX_HEIGHT, 0x7fff_ffff, u32::MAX - 300, u32::MAX - 299, u32::MAX] {
            at(f_res).refused("a time, or a height past the end");
        }
        // max(0, BTC_GENESIS_HEIGHT - 2,016), with no wrap below it.
        for (genesis, floor) in [(0, 0), (1, 0), (2_015, 0), (2_016, 0), (2_017, 1), (840_000, 837_984), (u32::MAX, u32::MAX - 2_016)] {
            assert_eq!(lowest(genesis), floor);
            reserved(&o.with(|o| o.btc_genesis = genesis), 40_000).accepted("any start");
        }
    }
}

#[test]
fn the_coins_owner_signs_the_whole_transaction() {
    for (_, s) in some(&MODES) {
        s.with(|s| s.programs[0].signs = Some(("BTC_OWNER_SIG", key("thief")))).refused("another signer");
        s.with(|s| s.programs[0].signs = Some(("BTC_OWNER_SIG", key("maker")))).refused("the maker");
        s.with(|s| s.programs[0].signs = None).refused("no signature");
        // A signature over this transaction, in any other.
        let env = s.env(&s.programs[0]);
        let message = Message::from_digest(env.c_tx_env().sighash_all().to_byte_array());
        let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&message, &s.ask.btc).serialize();
        let fixed = s.with(|s| {
            s.programs[0].signs = None;
            put(&mut s.programs[0].witness, "BTC_OWNER_SIG", word(&sig), "Signature");
        });
        fixed.accepted("the same transaction");
        fixed.with(|s| s.tx.lock_time = LockTime::from_consensus(7)).refused("another lock time");
        fixed.with(|s| { s.tx.output.pop(); }).refused("an output less");
        let last = s.tx.output.len() - 2;
        fixed.with(|s| s.tx.output[last].script_pubkey = p2wpkh("thief")).refused("the change elsewhere");
        fixed.with(|s| { s.tx.input.last_mut().unwrap().previous_output.vout ^= 1; }).refused("another funding coin");
    }
}

#[test]
fn a_lock_belongs_to_one_outpoint() {
    for o in [prepaid(), drip()] {
        let s = reserved(&o, 40_000);
        s.accepted("the outpoint it was made for");
        // The same reservation of another coin with the same script.
        s.with(|s| s.tx.input[0].previous_output.vout ^= 1).refused("another index");
        s.with(|s| s.tx.input[0].previous_output.vout = s.ask.outpoint.1.swap_bytes()).refused("the index high byte first");
        s.with(|s| s.tx.input[0].previous_output.txid = Txid::from_byte_array(h("other"))).refused("another transaction");
        // One Bitcoin coin in two reservations asks for two scripts.
        let twin = reserve(&o, &s.ask.with(|a| a.outpoint.1 ^= 1));
        twin.accepted("the same Bitcoin coin again");
        assert_ne!((twin.lock_id, twin.lock.w), (s.lock_id, s.lock.w));
        assert_eq!(s.lock_id, sha(&[b"SeqDEX/paylock", &s.ask.coin.0, &3u32.to_le_bytes(), &h("order funding"), &[4, 3, 2, 1]]));
    }
}

#[test]
fn the_maker_can_sign_for_the_script_the_lock_names() {
    // Both parities of the tweaked key, each from both parities of the maker's.
    let mut seen = std::collections::BTreeSet::new();
    for n in 0..40u32 {
        let o = drip().with(|o| o.parity = 2 + (n % 2) as u8);
        let s = reserve(&o, &ask(&o, 40_000).with(|a| a.coin.1 = n));
        let point = seller_key(&o, &s.lock_id).unwrap();
        if !seen.insert((o.parity, point[0])) {
            continue;
        }
        s.accepted("the tweaked key");
        // The maker's secret, with the sign its parity asks for, plus the tweak.
        let secp = Secp256k1::new();
        let mut sk = key("maker").secret_key();
        if sk.public_key(&secp).serialize()[0] != o.parity {
            sk = sk.negate();
        }
        let tweak = Scalar::from_be_bytes(tagged("SeqDEX/paylock-tweak", &[&s.lock_id])).unwrap();
        assert_eq!(sk.add_tweak(&tweak).unwrap().public_key(&secp).serialize(), point);
        let mut flipped = point;
        flipped[0] ^= 1;
        s.locking(|l| l.w = sha(&[&w_script(&flipped)])).refused("the key's other parity");
        let untweaked: [u8; 33] = [&[o.parity][..], &o.maker_key].concat().try_into().unwrap();
        s.locking(|l| l.w = sha(&[&w_script(&untweaked)])).refused("the key with no tweak");
    }
    assert_eq!(seen.len(), 4);
}

// --- The credit vault ---

#[test]
fn a_prepaid_order_spends_its_own_vault() {
    let o = prepaid();
    let s = reserved(&o, 40_000);
    s.accepted("the pair");
    s.with(|s| s.utxos[1].asset = Asset::Explicit(id(&h("dust")))).refused("another asset for credit");
    for v in [s.ask.credits - 1, s.ask.credits + 1] {
        s.with(|s| s.utxos[1].value = Amount::Explicit(v)).refused("credit that does not add up");
    }
    for (a, v) in HIDDEN {
        let s = s.with(|s| s.utxos[1] = blinded(&s.utxos[1], a, v));
        s.refused("blinded credit");
        s.vault_refuses("blinded credit");
    }
    // Every other order's vault, and the order that names it.
    for other in [o.with(|o| o.salt = h("another")), o.with(|o| o.total += 1), o.with(|o| o.num -= 1),
        o.with(|o| o.maker_spk = p2wpkh("thief"))]
    {
        let vault = other.vault().0;
        let s2 = s.with(|s| {
            s.utxos[1].script_pubkey = vault.clone();
            s.programs[1] = vault_program(&other, true);
        });
        s2.refused("another order's vault");
        s2.vault_refuses("another order beside it");
        // An order that names a vault which is not its own.
        let odd = o.with(|o| o.credit_hash = Some(spk_hash(&vault)));
        let s3 = reserved(&odd, 40_000).with(|s| s.utxos[1].script_pubkey = vault.clone());
        s3.refused("an order that names another's vault");
    }
    let open = p2wpkh("anyone");
    reserved(&o.with(|o| o.credit_hash = Some(spk_hash(&open))), 40_000)
        .with(|s| s.utxos[1].script_pubkey = open.clone())
        .refused("an order whose credit is no vault");
}

#[test]
fn the_vault_opens_beside_its_order_alone() {
    let o = prepaid();
    for s in [reserved(&o, 40_000), reserved(&o, 100_000)] {
        s.accepted("the pair");
        s.with(|s| s.utxos[0].script_pubkey = p2wpkh("anyone")).vault_refuses("no order");
        // A descriptor with other terms, built whole around this vault's script.
        type Change = fn(&mut Order);
        let changes: [(&str, Change); 13] = [
            ("a lower price", |o| o.num = 1),
            ("another unit", |o| o.den += 1),
            ("smaller lots", |o| o.min_lot = 2),
            ("another asset", |o| o.asset = h("dust")),
            ("another bond", |o| o.bond_asset = h("dust")),
            ("a smaller bond", |o| o.bond_min = 1),
            ("the other parity", |o| o.parity ^= 1),
            ("the other mode", |o| o.mode = DRIP),
            ("another commission", |o| o.bps += 1),
            ("another fee script", |o| o.fee_script = p2wpkh("thief")),
            ("another credit", |o| o.credit = h("dust")),
            ("another Bitcoin start", |o| o.btc_genesis += 1),
            ("fewer atoms", |o| o.total = 1_000),
        ];
        let vault = spk_hash(&o.vault().0);
        for (why, change) in changes {
            let forged = o.with(change).with(|o| o.credit_hash = Some(vault));
            let coin = s.with(|s| s.utxos[0].script_pubkey = forged.script());
            coin.vault_refuses(why);
            // The witness naming the forged terms, or the true ones.
            coin.with(|s| {
                let mut w = terms_witness(&forged);
                let held = s.programs[1].witness.clone();
                for name in ["TERMS_STATE_HASH", "COVENANT_CMR", "PATH", "MAKER_SIG"] {
                    w.insert(name.into(), held[name].clone());
                }
                s.programs[1].witness = w;
            }).vault_refuses(why);
        }
        // The order, naming another vault.
        let other = o.with(|o| o.credit_hash = Some(h("other")));
        s.with(|s| s.utxos[0].script_pubkey = other.script()).vault_refuses("an order with another vault");
        // Not at input 1, and not beside a program of another root.
        s.with(|s| {
            s.tx.input.swap(1, 2);
            s.utxos.swap(1, 2);
            s.programs[1].at = 2;
        }).vault_refuses("the vault at input 2");
        let fake = covenant(&h("another program"), &o.data()).0;
        s.with(|s| s.utxos[0].script_pubkey = fake.clone()).vault_refuses("another program");
        for i in [0, 1] {
            s.with(|s| s.tx.input[i].asset_issuance.amount = Amount::Explicit(1)).vault_refuses("an issuance");
        }
        for (a, v) in HIDDEN {
            s.with(|s| s.utxos[0] = blinded(&s.utxos[0], a, v)).vault_refuses("a blinded order");
        }
        s.with(|s| s.tx.input[0].witness.script_witness = vec![vec![1], vec![0x50]]).vault_refuses("an annex at input 0");
        s.with(|s| {
            s.annexes = vec![(1, vec![1])];
            s.tx.input[1].witness.script_witness = vec![vec![1], vec![0x50, 1]];
        }).vault_refuses("an annex");
        let cb = s.programs[1].control_block.serialize();
        let tree = |cb: &[u8]| s.with(|s| s.programs[1].control_block = ControlBlock::from_slice(cb).unwrap());
        tree(&[&cb[..], &h("leaf")].concat()).vault_refuses("another leaf in its tree");
        tree(&[&cb[..1], &xonly("owner"), &cb[33..]].concat()).vault_refuses("another internal key");
        tree(&cb[..33]).vault_refuses("no data leaf");
    }
}

#[test]
fn a_vault_with_seq_drip_terms_never_opens() {
    // Terms under SEQ_DRIP whose state hash the vault holds: only the mode's own
    // check is left to refuse them.
    let o = prepaid();
    let s = reserved(&o, 40_000);
    for mode in [1, 2, 0x80] {
        let odd = o.with(|o| o.mode = mode);
        let odd = odd.with(|o| o.credit_hash = Some(spk_hash(&o.vault().0)));
        s.with(|s| {
            s.utxos[0].script_pubkey = odd.script();
            s.utxos[1].script_pubkey = odd.vault().0;
            s.programs[1] = vault_program(&odd, true);
        }).vault_refuses("a mode with no vault");
    }
}

#[test]
fn a_small_coin_at_the_orders_script_does_not_open_the_vault() {
    // Anyone may pay an atom to the order's script. With it at input 0 the vault
    // would open, and the order's program refuses.
    let o = prepaid();
    for atoms in [1, 1_000, 99_999] {
        let s = reserved(&o, 40_000).with(|s| {
            s.utxos[0].value = Amount::Explicit(atoms);
            s.tx.input[0].previous_output = OutPoint::new(Txid::from_byte_array(h("dust")), 0);
        });
        assert!(s.verdict(1).is_ok());
        s.refused("a coin smaller than the order");
        // Nor does it lend itself as an order of its own size.
        let small = o.with(|o| o.total = atoms);
        let s = reserved(&small, atoms.max(1_000)).with(|s| {
            s.utxos[0].script_pubkey = o.script();
            s.programs[0].control_block = o.coin().1;
        });
        s.refused("a witness of its own size");
    }
}

// --- The maker ---

#[test]
fn the_maker_withdraws_either_coin_or_both() {
    for o in [prepaid(), drip()] {
        let mut all = vec![withdraw(&o, true, false)];
        if o.mode == PREPAID {
            all.extend([withdraw(&o, false, true), withdraw(&o, true, true)]);
        }
        for s in all {
            s.accepted("the maker");
            for i in 0..s.programs.len() {
                let bad = |why: &str, s: Spend| assert!(s.verdict(i).is_err(), "accepted: {why}");
                bad("another signer", s.with(|s| s.programs[i].signs = Some(("MAKER_SIG", key("thief")))));
                bad("no signature", s.with(|s| s.programs[i].signs = None));
                // A signature is for one transaction.
                let p = &s.programs[i];
                let message = Message::from_digest(s.env(p).c_tx_env().sighash_all().to_byte_array());
                let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&message, &key("maker")).serialize();
                let fixed = s.with(|s| {
                    s.programs[i].signs = None;
                    put(&mut s.programs[i].witness, "MAKER_SIG", word(&sig), "Signature");
                });
                assert!(fixed.verdict(i).is_ok());
                bad("the coin elsewhere", fixed.with(|s| s.tx.output[0].script_pubkey = p2wpkh("thief")));
                let at = p.at;
                bad("an annex", s.with(|s| {
                    s.annexes = vec![(at, vec![1])];
                    s.tx.input[at].witness.script_witness = vec![vec![], vec![0x50, 1]];
                }));
                bad("an issuance", s.with(|s| s.tx.input[at].asset_issuance.amount = Amount::Explicit(1)));
            }
            // At any input, and whatever the coins hold.
            s.with(|s| {
                s.tx.input.insert(0, input(h("first"), 0));
                s.utxos.insert(0, out(&h("SEQ"), 5, p2wpkh("maker fees")));
                for p in &mut s.programs { p.at += 1; }
            }).accepted("at another input");
            s.with(|s| s.utxos[0] = out(&h("gift"), 1, s.utxos[0].script_pubkey.clone())).accepted("another asset");
            s.with(|s| s.utxos[0] = blinded(&s.utxos[0], true, true)).accepted("a blinded coin");
        }
    }
}

// --- The tapscripts, run by the rules of the node's opcodes ---

/// A Bitcoin transaction as its proof shows it.
#[derive(Clone)]
struct Payment {
    height: u32,
    txid: H32,
    inputs: Vec<(H32, u32)>,
    outputs: Vec<(u64, Vec<u8>)>,
}

/// One input of a Sequentia transaction that runs a leaf of version 0xc4.
struct Vm<'a> {
    tx: &'a Transaction,
    utxos: &'a [TxOut],
    at: usize,
    payment: Option<&'a Payment>,
    floor: Option<u32>,
}

fn script_num(n: i64) -> Vec<u8> {
    let mut v = Vec::new();
    let mut left = n.unsigned_abs();
    while left > 0 {
        v.push(left as u8);
        left >>= 8;
    }
    match v.last().copied() {
        Some(top) if top & 0x80 != 0 => v.push(if n < 0 { 0x80 } else { 0 }),
        Some(_) if n < 0 => *v.last_mut().unwrap() |= 0x80,
        _ => {}
    }
    v
}

fn read_num(b: &[u8]) -> Result<i64, &'static str> {
    if b.len() > 4 {
        return Err("a script number over 4 bytes");
    }
    let n = b.iter().enumerate().fold(0i64, |n, (i, x)| n | i64::from(*x) << (8 * i));
    let n = match b.last() {
        Some(top) if top & 0x80 != 0 => -(n & !(0x80 << (8 * (b.len() - 1)))),
        _ => n,
    };
    if script_num(n) == b { Ok(n) } else { Err("a script number not minimal") }
}

fn truth(b: bool) -> Vec<u8> {
    if b { vec![1] } else { vec![] }
}

fn is_true(b: &[u8]) -> bool {
    b.iter().enumerate().any(|(i, x)| *x != 0 && !(i == b.len() - 1 && *x == 0x80))
}

/// What stands for `key`'s signature of the transaction at hand.
fn stub_sig(key: &H32) -> Vec<u8> {
    [&h("signature")[..], key].concat()
}

fn push_script(stack: &mut Vec<Vec<u8>>, spk: &[u8]) {
    match spk {
        [v @ (0 | 0x51..=0x60), n @ 2..=40, program @ ..] if program.len() == usize::from(*n) => {
            stack.push(program.to_vec());
            stack.push(script_num(i64::from(if *v == 0 { 0 } else { v - 0x50 })));
        }
        _ => {
            stack.push(sha(&[spk]).to_vec());
            stack.push(script_num(-1));
        }
    }
}

impl Vm<'_> {
    /// Runs `script` on `stack`; the spend stands when one true item is left.
    /// The opcodes are the ones these leaves hold, as `src/script/interpreter.cpp`
    /// of the node gives them.
    fn run(&self, script: &[u8], mut stack: Vec<Vec<u8>>) -> Result<(), &'static str> {
        let mut at = 0;
        let mut branches: Vec<bool> = Vec::new();
        while at < script.len() {
            let op = script[at];
            at += 1;
            let live = branches.iter().all(|b| *b);
            if let 0x01..=0x4b = op {
                let item = script.get(at..at + usize::from(op)).ok_or("a short push")?;
                at += usize::from(op);
                if live {
                    stack.push(item.to_vec());
                }
                continue;
            }
            match op {
                0x63 => {
                    let mut taken = false;
                    if live {
                        let x = stack.pop().ok_or("an empty stack")?;
                        if !(x.is_empty() || x == [1]) {
                            return Err("OP_IF on neither 0 nor 1");
                        }
                        taken = !x.is_empty();
                    }
                    branches.push(taken);
                    continue;
                }
                0x67 => {
                    let b = branches.last_mut().ok_or("OP_ELSE alone")?;
                    *b = !*b;
                    continue;
                }
                0x68 => {
                    branches.pop().ok_or("OP_ENDIF alone")?;
                    continue;
                }
                _ if !live => continue,
                _ => {}
            }
            self.step(op, &mut stack)?;
        }
        if !branches.is_empty() {
            return Err("OP_IF left open");
        }
        if stack.len() == 1 && is_true(&stack[0]) { Ok(()) } else { Err("the stack is not one true item") }
    }

    fn step(&self, op: u8, stack: &mut Vec<Vec<u8>>) -> Result<(), &'static str> {
        fn pop(stack: &mut Vec<Vec<u8>>) -> Result<Vec<u8>, &'static str> {
            stack.pop().ok_or("an empty stack")
        }
        fn index(stack: &mut Vec<Vec<u8>>, n: usize) -> Result<usize, &'static str> {
            let i = usize::try_from(read_num(&pop(stack)?)?).map_err(|_| "a negative index")?;
            if i < n { Ok(i) } else { Err("an index out of range") }
        }
        let eight = |x: Vec<u8>| -> Result<[u8; 8], &'static str> { x.try_into().map_err(|_| "not 8 bytes") };
        match op {
            0x00 => stack.push(vec![]),
            0x4f => stack.push(vec![0x81]),
            0x51..=0x60 => stack.push(vec![op - 0x50]),
            0x69 => {
                if !is_true(&pop(stack)?) {
                    return Err("OP_VERIFY");
                }
            }
            0x6d => {
                pop(stack)?;
                pop(stack)?;
            }
            0x75 => {
                pop(stack)?;
            }
            0x76 => stack.push(stack.last().ok_or("an empty stack")?.clone()),
            0x78 => stack.push(stack.iter().rev().nth(1).ok_or("a short stack")?.clone()),
            0x7a => {
                let n = index(stack, stack.len())?;
                let i = stack.len().checked_sub(n + 1).ok_or("a short stack")?;
                let x = stack.remove(i);
                stack.push(x);
            }
            0x7c => {
                let (b, a) = (pop(stack)?, pop(stack)?);
                stack.extend([b, a]);
            }
            0x7e => {
                let (b, a) = (pop(stack)?, pop(stack)?);
                stack.push([a, b].concat());
            }
            0x82 => {
                let n = stack.last().ok_or("an empty stack")?.len();
                stack.push(script_num(n as i64));
            }
            0x87 | 0x88 => {
                let same = pop(stack)? == pop(stack)?;
                if op == 0x87 {
                    stack.push(truth(same));
                } else if !same {
                    return Err("OP_EQUALVERIFY");
                }
            }
            0x91 => { let n = read_num(&pop(stack)?)?; stack.push(truth(n == 0)) }
            0x92 => { let n = read_num(&pop(stack)?)?; stack.push(truth(n != 0)) }
            0x93 | 0x9a | 0x9b | 0xa1 | 0xa2 => {
                let b = read_num(&pop(stack)?)?;
                let a = read_num(&pop(stack)?)?;
                stack.push(match op {
                    0x93 => script_num(a + b),
                    0x9a => truth(a != 0 && b != 0),
                    0x9b => truth(a != 0 || b != 0),
                    0xa1 => truth(a <= b),
                    _ => truth(a >= b),
                });
            }
            0xa8 => { let x = pop(stack)?; stack.push(sha(&[&x]).to_vec()) }
            0xa9 => { let x = pop(stack)?; stack.push(hash160::Hash::hash(&x).to_byte_array().to_vec()) }
            0xac => {
                let key: H32 = pop(stack)?.try_into().map_err(|_| "not a 32-byte key")?;
                let sig = pop(stack)?;
                if !sig.is_empty() && sig != stub_sig(&key) {
                    return Err("OP_CHECKSIG");
                }
                stack.push(truth(!sig.is_empty()));
            }
            0xc7 => {
                let i = index(stack, self.tx.input.len())?;
                let input = &self.tx.input[i];
                stack.push(input.previous_output.txid.to_byte_array().to_vec());
                stack.push(input.previous_output.vout.to_le_bytes().to_vec());
                stack.push(vec![if input.has_issuance() { 0x80 } else { 0 }]);
            }
            0xcc => {
                let i = index(stack, self.tx.input.len())?;
                let issued = &self.tx.input[i].asset_issuance;
                if self.tx.input[i].has_issuance() {
                    // The amounts under it are not read by any leaf here.
                    stack.push(issued.asset_entropy.to_vec());
                    stack.push(issued.asset_blinding_nonce.as_ref().to_vec());
                } else {
                    stack.push(vec![]);
                }
            }
            0xcd => stack.push(script_num(self.at as i64)),
            0xce..=0xd1 => {
                let i = index(stack, self.tx.output.len())?;
                let o = &self.tx.output[i];
                match op {
                    0xce => match o.asset {
                        Asset::Explicit(a) => stack.extend([a.into_inner().0.to_vec(), vec![1]]),
                        _ => stack.extend([vec![7; 32], vec![0x0a]]),
                    },
                    0xcf => match o.value {
                        Amount::Explicit(v) => stack.extend([v.to_le_bytes().to_vec(), vec![1]]),
                        _ => stack.extend([vec![7; 32], vec![0x08]]),
                    },
                    0xd0 => stack.push(if o.nonce == Nonce::Null { vec![] } else { vec![2; 33] }),
                    _ => push_script(stack, o.script_pubkey.as_bytes()),
                }
            }
            0xdf => {
                let b = i64::from_le_bytes(eight(pop(stack)?)?);
                let a = i64::from_le_bytes(eight(pop(stack)?)?);
                stack.push(truth(a >= b));
            }
            0xe1 => {
                let n = script_num(i64::from_le_bytes(eight(pop(stack)?)?));
                if n.len() > 4 {
                    return Err("OP_LE64TOSCRIPTNUM");
                }
                stack.push(n);
            }
            0xe2 => {
                let x: [u8; 4] = pop(stack)?.try_into().map_err(|_| "not 4 bytes")?;
                stack.push(u64::from(u32::from_le_bytes(x)).to_le_bytes().to_vec());
            }
            0xe5 => {
                let p = self.payment.ok_or("no payment proof")?;
                stack.push(script_num(i64::from(p.height)));
                stack.push(script_num(899_000));
            }
            0xe6 => {
                let p = self.payment.ok_or("no payment proof")?;
                match read_num(&pop(stack)?)? {
                    0 => {
                        let (value, spk) = &p.outputs[index(stack, p.outputs.len())?];
                        stack.push(value.to_le_bytes().to_vec());
                        push_script(stack, spk);
                    }
                    1 => {
                        let (txid, vout) = p.inputs[index(stack, p.inputs.len())?];
                        stack.push(txid.to_vec());
                        stack.push(vout.to_le_bytes().to_vec());
                    }
                    2 => stack.push(p.txid.to_vec()),
                    _ => return Err("a selector no leaf here uses"),
                }
            }
            0xe7 => {
                let n = read_num(stack.last().ok_or("an empty stack")?)?;
                if n < 0 || self.floor.map(i64::from) != Some(n) {
                    return Err("OP_CHECKANCHORHEIGHTVERIFY");
                }
            }
            _ => return Err("an opcode this model has not"),
        }
        Ok(())
    }
}

/// The lock of an accepted reservation, its escrows and what spends them.
#[derive(Clone)]
struct Settle {
    s: Spend,
    tx: Transaction,
    utxos: Vec<TxOut>,
    payment: Option<Payment>,
    floor: Option<u32>,
    signer: H32,
    i_btc: i64,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Leaf {
    Claim,
    Refund,
    Emergency,
}

/// The maker is paid in full, by the third input of a transaction.
fn pays(s: &Spend) -> Payment {
    Payment {
        height: 900_010,
        txid: h("payment"),
        inputs: vec![(h("elsewhere"), 0), (h("elsewhere"), 1), s.ask.coin],
        outputs: vec![(s.ask.price, [&[0x00, 0x20][..], &s.lock.w].concat())],
    }
}

fn settle(s: &Spend, leaf: Leaf) -> Settle {
    let (o, l, b) = (&s.order, &s.lock, s.bond_at());
    let txid = s.tx.txid().to_byte_array();
    let mut tx = Transaction { version: 2, lock_time: LockTime::ZERO,
        input: (0..=b as u32).map(|i| input(txid, i)).collect(), output: vec![] };
    let mut utxos = s.tx.output[..=b].to_vec();
    let bond = |spk: &Script| out(&o.bond_asset, s.ask.bond, spk.clone());
    if leaf == Leaf::Claim {
        tx.output.push(out(&o.asset, l.total - l.drip, p2wpkh("buyer")));
        if o.mode == PREPAID {
            tx.output.push(out(&o.credit, s.ask.price, Script::from(vec![0x6a])));
        } else if l.drip > 0 {
            tx.output.push(out(&o.asset, l.drip, o.fee_script.clone()));
        }
        tx.output.push(bond(&s.ask.buyer_spk));
    } else {
        tx.output.push(out(&o.asset, l.total, l.order.clone()));
        if o.mode == PREPAID {
            tx.output.push(out(&o.credit, s.ask.price, l.vault.clone()));
        }
        tx.output.push(bond(&o.maker_spk));
    }
    tx.input.push(input(h("sponsor"), 0));
    utxos.push(out(&h("SEQ"), 500, p2wpkh("sponsor")));
    tx.output.push(out(&h("SEQ"), 500, Script::new()));
    let mut elsewhere = pays(s);
    elsewhere.outputs[0].1 = p2wpkh("buyer").into_bytes();
    let payment = match leaf { Leaf::Claim => Some(pays(s)), Leaf::Refund => Some(elsewhere), Leaf::Emergency => None };
    let floor = (leaf == Leaf::Emergency).then_some(l.r_long);
    Settle { s: s.clone(), tx, utxos, payment, floor, signer: s.ask.buyer, i_btc: 2 }
}

impl Settle {
    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut s = self.clone();
        change(&mut s);
        s
    }

    fn vm(&self, at: usize) -> Vm<'_> {
        let lock = at == 0;
        Vm { tx: &self.tx, utxos: &self.utxos, at, payment: self.payment.as_ref().filter(|_| lock), floor: self.floor.filter(|_| lock) }
    }

    /// Every input but the sponsor's: the lock by `leaf`, then the escrows.
    fn run(&self, leaf: Leaf) -> Result<(), &'static str> {
        let l = &self.s.lock;
        let i = script_num(self.i_btc);
        let (script, stack) = match leaf {
            Leaf::Claim => (l.claim(), vec![stub_sig(&self.signer), i]),
            Leaf::Refund => (l.refund(), vec![i]),
            Leaf::Emergency => (l.emergency(), vec![]),
        };
        assert_eq!(self.vm(0).utxos.len(), self.tx.input.len());
        self.vm(0).run(&script, stack)?;
        let b = self.s.bond_at();
        if b == 2 {
            self.vm(1).run(&beside_the_lock(1), vec![])?;
        }
        let bond = bond_escrow(&self.s.lock_id, &l.buyer_spk, &l.maker_spk, b as u32);
        self.vm(b).run(&bond, vec![])
    }

    #[track_caller]
    fn only(&self, leaf: Leaf) {
        self.run(leaf).unwrap_or_else(|e| panic!("{leaf:?} refused: {e}"));
    }
}

const LEAVES: [Leaf; 3] = [Leaf::Claim, Leaf::Refund, Leaf::Emergency];

#[test]
fn a_lock_settles_by_each_of_its_leaves_and_every_output_is_held() {
    for (name, s) in shapes() {
        for leaf in LEAVES {
            let ok = settle(&s, leaf);
            ok.only(leaf);
            let bad = |why: &str, t: Settle| assert!(t.run(leaf).is_err(), "{name}, {leaf:?}: {why}");
            let owned = ok.tx.output.len() - 1;
            // Output 0 of a claim is the buyer's signature's to name.
            for i in usize::from(leaf == Leaf::Claim)..owned {
                let value = ok.tx.output[i].value.explicit().unwrap();
                bad("an atom less", ok.with(|t| t.tx.output[i].value = Amount::Explicit(value - 1)));
                let over = ok.with(|t| t.tx.output[i].value = Amount::Explicit(value + 1));
                // The fee alone may be more than it must.
                if leaf == Leaf::Claim && i == 1 && s.lock.drip > 0 { over.only(leaf) } else { bad("an atom more", over) }
                bad("another asset", ok.with(|t| t.tx.output[i].asset = Asset::Explicit(id(&h("dust")))));
                bad("another script", ok.with(|t| t.tx.output[i].script_pubkey = p2wpkh("thief")));
                bad("a fee", ok.with(|t| t.tx.output[i].script_pubkey = Script::new()));
                bad("a nonce", ok.with(|t| t.tx.output[i].nonce = nonce()));
                for (a, v) in HIDDEN {
                    bad("blinded", ok.with(|t| t.tx.output[i] = blinded(&t.tx.output[i], a, v)));
                }
                bad("missing", ok.with(|t| { t.tx.output.remove(i); }));
            }
            // The three coins of one transaction, each at its own index.
            let b = s.bond_at();
            for i in 0..=b {
                bad("another transaction's coin", ok.with(|t| t.tx.input[i].previous_output.txid = Txid::from_byte_array(h("other"))));
                bad("another output's coin", ok.with(|t| t.tx.input[i].previous_output.vout += 1));
                bad("an issuance", ok.with(|t| t.tx.input[i].asset_issuance.amount = Amount::Explicit(1)));
            }
            bad("the coins swapped", ok.with(|t| t.tx.input.swap(b, b - 1)));
            bad("one place on", ok.with(|t| {
                t.tx.input.insert(0, input(h("first"), 0));
                t.utxos.insert(0, out(&h("SEQ"), 1, p2wpkh("sponsor")));
            }));
        }
    }
}

#[test]
fn a_provable_spend_opens_the_claim_or_the_refund_and_never_both() {
    for (name, s) in shapes() {
        let (claim, refund) = (settle(&s, Leaf::Claim), settle(&s, Leaf::Refund));
        let w = [&[0x00, 0x20][..], &s.lock.w].concat();
        let p = s.ask.price;
        let mut other_w = w.clone();
        other_w[33] ^= 1;
        // The outputs of the Bitcoin transaction, and whether they pay.
        type Paid = (Vec<(u64, Vec<u8>)>, bool);
        let outputs: Vec<Paid> = vec![
            (vec![(p, w.clone())], true),
            (vec![(p + 1, w.clone())], true),
            (vec![(MAX_BTC, w.clone())], true),
            (vec![(p, w.clone()), (5, w.clone())], true),
            (vec![(p - 1, w.clone())], false),
            (vec![(0, w.clone())], false),
            (vec![(p, other_w)], false),
            // The same program as P2TR, as a script of its own, and by its hash.
            (vec![(p, [&[0x51, 0x20][..], &s.lock.w].concat())], false),
            (vec![(p, [&[0x60, 0x20][..], &s.lock.w].concat())], false),
            (vec![(p, vec![0x6a])], false),
            (vec![(p, p2wpkh("buyer").into_bytes())], false),
            // Paid at output 1, which does not count.
            (vec![(1_000, vec![0x51]), (p, w.clone())], false),
        ];
        for (outputs, paid) in outputs {
            let with = |t: &Settle| t.with(|t| t.payment.as_mut().unwrap().outputs = outputs.clone());
            assert_eq!(with(&claim).run(Leaf::Claim).is_ok(), paid, "{name}");
            assert_eq!(with(&refund).run(Leaf::Refund).is_ok(), !paid, "{name}");
        }
        for (t, leaf) in [(&claim, Leaf::Claim), (&refund, Leaf::Refund)] {
            let bad = |why: &str, t: Settle| assert!(t.run(leaf).is_err(), "{name}, {leaf:?}: {why}");
            bad("no proof", t.with(|t| t.payment = None));
            bad("another input", t.with(|t| t.i_btc = 1));
            bad("no such input", t.with(|t| t.i_btc = 3));
            bad("a negative input", t.with(|t| t.i_btc = -1));
            bad("another coin", t.with(|t| t.payment.as_mut().unwrap().inputs[2].1 ^= 1));
            bad("another coin", t.with(|t| t.payment.as_mut().unwrap().inputs[2].0[0] ^= 1));
            bad("a time for a proof", t.with(|t| (t.payment, t.floor) = (None, Some(s.lock.r_long))));
            // No height is asked of a spend, before R_LONG or after.
            for height in [1, s.ask.f_res, s.lock.r_long + 5_000] {
                t.with(|t| t.payment.as_mut().unwrap().height = height).only(leaf);
            }
        }
        // The claim is the buyer's, and nothing else of it is signed for.
        assert!(claim.with(|t| t.signer = xonly("thief")).run(Leaf::Claim).is_err());
        let late = settle(&s, Leaf::Emergency);
        for floor in [None, Some(s.lock.r_long - 1), Some(s.lock.r_long + 1), Some(s.ask.f_res)] {
            assert!(late.with(|t| t.floor = floor).run(Leaf::Emergency).is_err());
        }
    }
}

#[test]
fn a_refunded_lock_is_an_order_again() {
    // Out to a lock, back to rest by either refund, and out again: the coins the
    // refund leaves are the order and the vault this file derives for them.
    for (name, s) in shapes() {
        for leaf in [Leaf::Refund, Leaf::Emergency] {
            let back = settle(&s, leaf);
            back.only(leaf);
            let o = s.order.resting(sha(&[b"SeqDEX/child", &s.lock_id]), s.lock.total);
            assert_eq!(back.tx.output[0], out(&o.asset, o.total, o.script()), "{name}");
            // Whole, for which its credit is exactly enough.
            let mut fill = o.total;
            while o.mode == DRIP && o.g(fill) > o.total {
                fill -= 1;
            }
            let own = (back.tx.txid().to_byte_array(), 0);
            let again = reserve(&o, &ask(&o, fill).with(|a| a.outpoint = own));
            again.accepted("the refunded order, whole");
            if o.mode == PREPAID {
                assert_eq!(back.tx.output[1], again.utxos[1]);
                reserve(&o, &again.ask.with(|a| a.credits -= 1)).refused("less credit than the refund left");
            }
            assert_ne!(again.lock.w, s.lock.w);
            withdraw(&o, true, o.mode == PREPAID).accepted("the maker takes it");
        }
    }
    // A rest is an order too, in part and then whole.
    for o in [prepaid(), drip(), free()] {
        let first = reserved(&o, 40_000);
        let next = o.resting(sha(&[b"SeqDEX/rem", &first.lock_id]), first.tx.output[first.bond_at() + 1].value.explicit().unwrap());
        assert_eq!(first.tx.output[first.bond_at() + 1].script_pubkey, next.script());
        reserved(&next, 20_000).accepted("the rest, in part");
    }
}

#[test]
fn a_script_hash_names_any_script() {
    // The forfeited bond, the returned bond and the fee, to scripts of every type.
    let scripts = [
        p2wpkh("any"),
        p2tr(&h("any")),
        Script::from([&[0x00, 0x20][..], &h("p2wsh")].concat()),
        Script::from([&[0x52, 0x02][..], &[1, 2]].concat()),
        Script::from([&[0x60, 0x28][..], &[9; 40]].concat()),
        Script::from([&[0xa9, 0x14][..], &[3; 20], &[0x87]].concat()),
        Script::from([&[0x76, 0xa9, 0x14][..], &[3; 20], &[0x88, 0xac]].concat()),
        Script::from(vec![0x51]),
        // Nearly witness programs: a byte short, and one byte of program.
        Script::from([&[0x51, 0x20][..], &[1; 31]].concat()),
        Script::from(vec![0x51, 0x01, 0x07]),
    ];
    for (i, spk) in scripts.iter().enumerate() {
        let other = &scripts[(i + 1) % scripts.len()];
        for base in [prepaid(), drip(), free()] {
            let o = base.with(|o| (o.maker_spk, o.fee_script) = (spk.clone(), spk.clone()));
            let s = reserve(&o, &ask(&o, 40_000).with(|a| a.buyer_spk = spk.clone()));
            s.accepted("any script");
            for leaf in LEAVES {
                let t = settle(&s, leaf);
                t.only(leaf);
                let bond = t.tx.output.len() - 2;
                assert!(t.with(|t| t.tx.output[bond].script_pubkey = other.clone()).run(leaf).is_err());
            }
        }
    }
}

/// The creation of the buyer's coin, at output 3.
fn creation(s: &Spend, p2wpkh_parity: Option<u8>) -> Payment {
    let x = s.ask.btc.x_only_public_key().0.serialize();
    let spk = match p2wpkh_parity {
        None => [&[0x51, 0x20][..], &x].concat(),
        Some(parity) => {
            let program = hash160::Hash::hash(&[&[parity][..], &x].concat()).to_byte_array();
            [&[0x00, 0x14][..], &program].concat()
        }
    };
    let mut outputs = vec![(5_000, vec![0x51]); 3];
    outputs.push((s.ask.price, spk));
    Payment { height: 899_990, txid: s.ask.coin.0, inputs: vec![(h("older"), 0)], outputs }
}

#[test]
fn the_verifier_needs_the_coin_its_age_and_its_owner() {
    for (_, s) in shapes() {
        let (v, at) = (verifier_of(&s), s.bond_at());
        let run = |p: &Payment, floor: Option<u32>, stack: Vec<Vec<u8>>| {
            Vm { tx: &s.tx, utxos: &s.utxos, at, payment: Some(p), floor }.run(&v.script(), stack)
        };
        let sig = stub_sig(&v.key);
        for parity in [None, Some(2), Some(3)] {
            let p = creation(&s, parity);
            let stack = |sig: &[u8]| match parity {
                None => vec![sig.to_vec()],
                Some(x) => vec![sig.to_vec(), vec![x]],
            };
            let floor = Some(900_000);
            run(&p, floor, stack(&sig)).unwrap();
            let bad = |why: &str, change: &dyn Fn(&mut Payment)| {
                let mut p = p.clone();
                change(&mut p);
                assert!(run(&p, floor, stack(&sig)).is_err(), "{why}");
            };
            for height in [837_984, 837_985, 900_000] {
                let mut p = p.clone();
                p.height = height;
                run(&p, floor, stack(&sig)).unwrap();
            }
            bad("a coin from before the chain could prove", &|p| p.height = 837_983);
            bad("a coin after the anchor", &|p| p.height = 900_001);
            bad("another transaction", &|p| p.txid[0] ^= 1);
            bad("a coin too small", &|p| p.outputs[3].0 -= 1);
            bad("no such output", &|p| p.outputs.truncate(3));
            bad("another key's coin", &|p| { let n = p.outputs[3].1.len(); p.outputs[3].1[n - 1] ^= 1; });
            bad("a coin of a later version", &|p| p.outputs[3].1[0] = 0x52);
            bad("a coin with no witness program", &|p| p.outputs[3].1.push(0));
            assert!(run(&p, Some(899_999), stack(&sig)).is_err(), "another anchor");
            assert!(run(&p, None, stack(&sig)).is_err(), "no anchor");
            assert!(run(&p, floor, stack(&stub_sig(&xonly("thief")))).is_err(), "another signer");
            assert!(run(&p, floor, stack(&[])).is_err(), "no signature");
            let larger = Payment { outputs: { let mut o = p.outputs.clone(); o[3].0 += 9; o }, ..p.clone() };
            run(&larger, floor, stack(&sig)).unwrap();
        }
        // The parity belongs to P2WPKH alone, and is the key's.
        assert!(run(&creation(&s, None), Some(900_000), vec![sig.clone(), vec![2]]).is_err());
        assert!(run(&creation(&s, Some(2)), Some(900_000), vec![sig.clone()]).is_err());
        assert!(run(&creation(&s, Some(2)), Some(900_000), vec![sig.clone(), vec![3]]).is_err());
        assert!(run(&creation(&s, Some(4)), Some(900_000), vec![sig.clone(), vec![4]]).is_err());
    }
    // An index past a script number's 4 bytes never opens.
    let s = reserve(&free(), &ask(&free(), 40_000).with(|a| a.coin.1 = 1 << 31));
    let p = creation(&s, None);
    let vm = Vm { tx: &s.tx, utxos: &s.utxos, at: 1, payment: Some(&p), floor: Some(900_000) };
    assert_eq!(vm.run(&verifier_of(&s).script(), vec![stub_sig(&xonly("buyer btc"))]), Err("OP_LE64TOSCRIPTNUM"));
}

// --- The pruned programs ---

fn thousands(v: u64) -> String {
    if v < 1_000 { v.to_string() } else { format!("{},{:03}", v / 1_000, v % 1_000) }
}

/// Each path's row in the document, and that its program is one constant.
#[test]
fn a_path_has_one_program_and_needs_no_annex() {
    let doc = std::fs::read_to_string(DOC).unwrap();
    let mut rows: Vec<(String, Vec<Ran>)> = Vec::new();
    for (name, s) in shapes() {
        let mut rans = s.pruned_all();
        // The same shape from an order whose values are all others, or all equal.
        let a = s.ask.with(|a| (a.coin, a.btc, a.outpoint, a.f_res) = ((h("x"), 0), key("other"), (h("y"), 0), 1));
        let o = s.order.with(|o| (o.num, o.den, o.bond_min, o.bond_asset, o.credit) = (1, 1, 1, h("x"), h("x")));
        let (fill, extra) = (a.fill, if name.ends_with("credit left") { 3 } else { 0 });
        let a2 = ask(&o, fill).with(|b| (b.coin, b.btc, b.outpoint, b.f_res, b.credits) = (a.coin, a.btc, a.outpoint, a.f_res, b.credits + extra));
        for (held, ran) in rans.iter().zip(reserve(&o, &a2).pruned_all()) {
            assert_eq!(hex(&held.program), hex(&ran.program), "{name} depends on more than its shape");
        }
        if rans.len() == 2 {
            rows.push(("coupled reserve".into(), vec![rans.pop().unwrap()]));
        }
        rows.push((name.into(), rans));
    }
    rows.push(("withdraw".into(), withdraw(&prepaid(), true, false).pruned_all()));
    rows.push(("vault withdraw".into(), withdraw(&prepaid(), false, true).pruned_all()));
    let mut missing = Vec::new();
    for (name, rans) in rows {
        let ran = &rans[0];
        // The node gives this much for the stack, and there is no annex to buy more.
        assert!(ran.cost_wu <= SEQUENTIA_BUDGET.earned(ran.stack()), "{name} needs an annex");
        let row = format!("| {name} | {} | {} | {} | {} |", thousands(ran.program.len() as u64),
            thousands(ran.witness.len() as u64), thousands(ran.stack()), thousands(ran.cost_wu));
        println!("{row} budget {}", SEQUENTIA_BUDGET.earned(ran.stack()));
        if !doc.contains(&row) {
            missing.push(row);
        }
    }
    assert!(missing.is_empty(), "the document has other figures than\n{}", missing.join("\n"));
}

#[test]
fn the_document_states_both_templates() {
    let doc = std::fs::read_to_string(DOC).unwrap();
    let mut missing = Vec::new();
    for (name, program) in [("seqdex_paylock_covenant", &*ORDER), ("seqdex_paylock_credit_vault", &*VAULT)] {
        let d = descriptor(name);
        let leaf = &d.template["tree"]["branch"][0]["simplicity"];
        for value in [
            hex(&cmr(program)),
            d.template_hash.clone(),
            leaf["source_sha256"].as_str().unwrap().into(),
            format!("{} bytes", thousands(program.commit().to_vec_without_witness().len() as u64)),
            format!("{} WU", thousands(leaf["max_cost_wu"].as_u64().unwrap())),
        ] {
            println!("{name}: {value}");
            if !doc.contains(&value) {
                missing.push(format!("{name}: {value}"));
            }
        }
    }
    // "An example": one reservation, whole.
    let s = reserved(&prepaid(), 40_000);
    s.accepted("the example");
    let o = &s.order;
    for (what, value) in [
        ("data leaf", hex(&o.data())),
        ("order", hex(o.script().as_bytes())),
        ("vault data leaf", hex(&o.vault_data())),
        ("vault", hex(o.vault().0.as_bytes())),
        ("lock_id", hex(&s.lock_id)),
        ("seller key", hex(&seller_key(o, &s.lock_id).unwrap())),
        ("W", hex(&s.lock.w)),
        ("verifier", hex(&verifier_of(&s).script())),
        ("verifier script", hex(s.utxos[2].script_pubkey.as_bytes())),
        ("claim", hex(&s.lock.claim())),
        ("refund", hex(&s.lock.refund())),
        ("emergency", hex(&s.lock.emergency())),
        ("lock", hex(s.tx.output[0].script_pubkey.as_bytes())),
        ("credit escrow", hex(s.tx.output[1].script_pubkey.as_bytes())),
        ("bond escrow leaf", hex(&bond_escrow(&s.lock_id, &s.lock.buyer_spk, &s.lock.maker_spk, 2))),
        ("bond escrow", hex(s.tx.output[2].script_pubkey.as_bytes())),
        ("rest", hex(s.tx.output[3].script_pubkey.as_bytes())),
        ("rest's vault", hex(s.tx.output[4].script_pubkey.as_bytes())),
    ] {
        println!("{what}: {value}");
        if !doc.contains(&value) {
            missing.push(format!("{what}: {value}"));
        }
    }
    assert!(missing.is_empty(), "the document lacks\n{}", missing.join("\n"));
}
