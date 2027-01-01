//! The BtcFeeCredit minter (`seqdex/btc-credit-minter` version 1,
//! `templates/seqdex_btc_credit_minter`) on the Bit Machine: its parameters and
//! state against the data leaf, the nullifier tree against what the daemon's
//! `nullifier_tree.go` computes, the credit and its shards, the two tapscript
//! verifiers at input 1, the quorum's three digests, and the pruned programs.
//! Every refusal is one change away from a spend that is accepted, and a
//! changed term is changed everywhere it appears, so that only the check under
//! test can refuse it.
//!
//! `UPDATE_BTC_CREDIT_MINTER_FILLS=1 cargo test --test seqdex_btc_credit_minter`
//! rewrites `fills.json`.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, LazyLock};

use secp256k1::{Keypair, Message, Scalar, Secp256k1, SecretKey, XOnlyPublicKey};
use sequentia_contracts::descriptor::{Descriptor, NUMS_KEY, SEQUENTIA_BUDGET};
use sequentia_contracts::elements::confidential::{Asset, Nonce, Value as Amount};
use sequentia_contracts::elements::hashes::{sha256, Hash};
use sequentia_contracts::elements::secp256k1_zkp::{
    Generator, PedersenCommitment, PublicKey as ZkpPublicKey, Secp256k1 as Zkp,
    SecretKey as ZkpSecretKey, Tweak,
};
use sequentia_contracts::elements::taproot::ControlBlock;
use sequentia_contracts::elements::{
    AssetId, AssetIssuance, BlockHash, ContractHash, LockTime, OutPoint, Script, Sequence,
    Transaction, TxIn, TxInWitness, TxOut, TxOutWitness, Txid,
};
use sequentia_contracts::simplicity::jet::elements::{ElementsEnv, ElementsUtxo};
use sequentia_contracts::simplicity::BitMachine;
use sequentia_contracts::simplicityhl::{CompiledProgram, WitnessValues};
use serde_json::{json, Map, Value};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../templates/seqdex_btc_credit_minter");
const DOC: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/seqdex-btc-credit-minter.md");

const DEPTH: usize = 24;
const SLOTS: u32 = 1 << DEPTH;
const ZERO: [u8; 32] = [0; 32];
const TOP: [u8; 32] = [0xff; 32];
const MAX_MONEY_SEQ: u64 = 400_000_000 * 100_000_000;
const MAX_PAID: u64 = 100_000_000_000;
/// The greatest height a script number of 4 bytes holds.
const MAX_HEIGHT: u32 = 0x7fff_ffff;
const FEE: u64 = 500;

const MINT_TAG: &str = "SeqDEX/btc-waterfall";
const ROTATE_KEY_TAG: &str = "SeqDEX/btc-minter-rotate-key";
const ROTATE_TAG: &str = "SeqDEX/btc-minter-rotate";

type H32 = [u8; 32];
type Proof = [H32; DEPTH];

static PROGRAM: LazyLock<CompiledProgram> = LazyLock::new(|| {
    sequentia_contracts::compile(&source(), Default::default()).unwrap()
});
static DESCRIPTOR: LazyLock<Descriptor> =
    LazyLock::new(|| Descriptor::load(Path::new(&format!("{DIR}/descriptor.json"))).unwrap());
static NULLIFIER: LazyLock<Value> = LazyLock::new(|| json_file("nullifier.json"));

fn source() -> String {
    std::fs::read_to_string(format!("{DIR}/seqdex_btc_credit_minter.simf")).unwrap()
}

fn json_file(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(format!("{DIR}/{name}")).unwrap()).unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn h32(v: &Value) -> H32 {
    unhex(v.as_str().unwrap()).try_into().unwrap()
}

fn n32(v: &Value) -> u32 {
    v.as_u64().unwrap().try_into().unwrap()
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

/// The 32-byte big-endian number `n`.
fn number(n: u64) -> H32 {
    let mut b = ZERO;
    b[24..].copy_from_slice(&n.to_be_bytes());
    b
}

fn cmr() -> String {
    sequentia_contracts::cmr_hex(&PROGRAM)
}

// --- Outputs, put together here and not by the program or the descriptor ---

fn leaf_hash(version: u8, script: &[u8]) -> H32 {
    assert!(script.len() < 253);
    tagged("TapLeaf/elements", &[&[version, script.len() as u8], script])
}

/// (output key, parity) of the internal key `internal` over `root`.
fn tweaked(internal: &H32, root: &H32) -> (H32, u8) {
    let tweak = tagged("TapTweak/elements", &[internal, root]);
    let (output, parity) = XOnlyPublicKey::from_slice(internal)
        .unwrap()
        .add_tweak(&Secp256k1::new(), &Scalar::from_be_bytes(tweak).unwrap())
        .unwrap();
    (output.serialize(), parity.to_u8())
}

fn p2tr(program: &H32) -> Script {
    Script::from([&[0x51, 0x20][..], program].concat())
}

fn nums() -> H32 {
    unhex(NUMS_KEY).try_into().unwrap()
}

/// `P2TR(NUMS, TapBranch(TapLeaf_0xbe(CMR), H_TapData(data)))`.
fn covenant(data: &[u8]) -> (Script, ControlBlock) {
    let (leaf, sibling) = (leaf_hash(0xbe, &unhex(&cmr())), tagged("TapData", &[data]));
    let root = tagged("TapBranch/elements", &[&leaf.min(sibling), &leaf.max(sibling)]);
    let (output, parity) = tweaked(&nums(), &root);
    let cb = [&[0xbe | parity][..], &nums(), &sibling].concat();
    (p2tr(&output), ControlBlock::from_slice(&cb).unwrap())
}

/// The output of a verifier whose one leaf is `script` at version 0xc4.
fn verifier_output(script: &[u8]) -> Script {
    p2tr(&tweaked(&nums(), &leaf_hash(0xc4, script)).0)
}

fn push(data: &[u8]) -> Vec<u8> {
    [&[data.len() as u8][..], data].concat()
}

/// `<n:4LE> OP_LE32TOLE64 OP_LE64TOSCRIPTNUM`.
fn script_number(n: u32) -> Vec<u8> {
    [&push(&n.to_le_bytes())[..], &[0xe2, 0xe1]].concat()
}

/// `OP_0 OP_INSPECTINPUTASSET OP_1 OP_EQUALVERIFY <token> OP_EQUALVERIFY`.
fn holds_token(token: &H32) -> Vec<u8> {
    [&[0x00, 0xc8, 0x51, 0x88][..], &push(token), &[0x88]].concat()
}

/// `<floor> OP_CHECKANCHORHEIGHTVERIFY OP_DROP`.
fn buried(floor: u32) -> Vec<u8> {
    [&script_number(floor)[..], &[0xe7, 0x75]].concat()
}

fn payment_script(token: &H32, height: u32, floor: u32, txid: &H32, m_pay: u32, recipient: &H32) -> Vec<u8> {
    [
        &holds_token(token)[..],
        // OP_INSPECTBTCPAYMENT OP_DROP <h> OP_EQUALVERIFY
        &[0xe5, 0x75],
        &script_number(height),
        &[0x88],
        &buried(floor),
        // OP_2 OP_INSPECTBTCTX <txid> OP_EQUALVERIFY
        &[0x52, 0xe6],
        &push(txid),
        &[0x88],
        // <m_pay> OP_0 OP_INSPECTBTCTX OP_1NEGATE OP_EQUALVERIFY
        &script_number(m_pay),
        &[0x00, 0xe6, 0x4f, 0x88],
        // <6a20 || recipient> OP_SHA256 OP_EQUALVERIFY OP_DROP OP_1
        &push(&[&[0x6a, 0x20][..], recipient].concat()),
        &[0xa8, 0x88, 0x75, 0x51],
    ]
    .concat()
}

fn burial_script(token: &H32, floor: u32) -> Vec<u8> {
    [&holds_token(token)[..], &buried(floor), &[0x51]].concat()
}

// --- The nullifier tree, as nullifier_tree.go has it ---

fn slot_leaf(slot: u32, lo: &H32, hi: &H32) -> H32 {
    sha(&[&[0], &slot.to_be_bytes(), lo, hi])
}

fn node(left: &H32, right: &H32) -> H32 {
    sha(&[&[1], left, right])
}

fn fold(slot: u32, leaf: H32, path: &Proof) -> H32 {
    path.iter().enumerate().fold(leaf, |n, (l, sibling)| match slot >> l & 1 {
        0 => node(&n, sibling),
        _ => node(sibling, &n),
    })
}

/// A tree that holds these leaves. Any other subtree is a node of its own,
/// with no leaves known, which no proof here opens.
#[derive(Clone, Default)]
struct Tree(BTreeMap<u32, H32>);

impl Tree {
    fn node(&self, level: usize, index: u32) -> H32 {
        let first = index << level;
        match self.0.range(first..first + (1 << level)).next() {
            None => h(&format!("subtree {level} {index}")),
            Some((_, leaf)) if level == 0 => *leaf,
            Some(_) => node(&self.node(level - 1, 2 * index), &self.node(level - 1, 2 * index + 1)),
        }
    }

    fn root(&self) -> H32 {
        self.node(DEPTH, 0)
    }

    fn path(&self, slot: u32) -> Proof {
        std::array::from_fn(|l| self.node(l, slot >> l ^ 1))
    }
}

// --- The credit, the minter and a batch ---

struct Credit {
    entropy: sha256::Midstate,
    asset: AssetId,
    token: AssetId,
}

fn credit_of(label: &str) -> Credit {
    let init = OutPoint::new(Txid::from_byte_array(h(label)), 0);
    let entropy = AssetId::generate_asset_entropy(init, ContractHash::from_byte_array(ZERO));
    Credit {
        entropy,
        asset: AssetId::from_entropy(entropy),
        token: AssetId::reissuance_token_from_entropy(entropy, false),
    }
}

static CREDIT: LazyLock<Credit> = LazyLock::new(|| credit_of("credit genesis"));

fn id(a: AssetId) -> H32 {
    a.into_inner().0
}

fn token() -> H32 {
    id(CREDIT.token)
}

/// The data leaf's values.
#[derive(Clone, Debug)]
struct Minter {
    token: H32,
    bps: u32,
    bury: u32,
    genesis: H32,
    key: H32,
    epoch: u32,
    min: u32,
    seen: u32,
    root: H32,
    next: u32,
}

impl Minter {
    /// The minter at genesis, for batches from Bitcoin height 900,000 on.
    fn genesis() -> Self {
        Minter {
            token: token(),
            bps: 5,
            bury: 6,
            genesis: h("chain"),
            key: xonly("k0"),
            epoch: 0,
            min: 900_000,
            seen: 900_000,
            root: h32(&NULLIFIER["null_root_init"]),
            next: 1,
        }
    }

    /// Some way into its fourth tree.
    fn midway() -> Self {
        Minter { epoch: 3, seen: 900_010, root: h("a root"), next: 6, ..Self::genesis() }
    }

    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut m = self.clone();
        change(&mut m);
        m
    }

    fn data(&self) -> Vec<u8> {
        [
            &self.token[..],
            &self.bps.to_be_bytes(),
            &self.bury.to_be_bytes(),
            &self.genesis,
            &self.key,
            &self.epoch.to_be_bytes(),
            &self.min.to_be_bytes(),
            &self.seen.to_be_bytes(),
            &self.root,
            &self.next.to_be_bytes(),
        ]
        .concat()
    }

    fn script(&self) -> Script {
        covenant(&self.data()).0
    }

    /// h + d - 1, wrapping where the program refuses.
    fn floor(&self, height: u32) -> u32 {
        height.wrapping_add(self.bury).wrapping_sub(1)
    }
}

/// A Bitcoin batch and the slot of the tree that takes it.
#[derive(Clone)]
struct Batch {
    txid: H32,
    height: u32,
    paid: u64,
    m_pay: u32,
    recipient: Script,
    slot: u32,
    lo: H32,
    hi: H32,
}

impl Batch {
    fn recipient_hash(&self) -> H32 {
        sha(&[self.recipient.as_bytes()])
    }

    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut b = self.clone();
        change(&mut b);
        b
    }
}

fn p2wpkh(label: &str) -> Script {
    Script::from([&[0x00, 0x14][..], &h(label)[..20]].concat())
}

fn batch() -> Batch {
    Batch {
        txid: [0x77; 32],
        height: 900_020,
        paid: 1_234_567,
        m_pay: 17,
        recipient: p2wpkh("maker"),
        slot: 2,
        lo: [0x60; 32],
        hi: [0x90; 32],
    }
}

fn allowance(paid: u64, bps: u32) -> u64 {
    (u128::from(paid) * 10_000 / u128::from(bps.max(1))).try_into().unwrap()
}

// --- One spend ---

#[derive(Clone, Copy, PartialEq, Debug)]
enum Action {
    Mint,
    RotateKey,
    Rotate,
}
use Action::{Mint, Rotate, RotateKey};

#[derive(Clone)]
struct Spend {
    action: Action,
    /// The state the witness states, and the batch or the rotation it names.
    m: Minter,
    b: Batch,
    slot_path: Proof,
    next_path: Proof,
    new_key: H32,
    new_min: u32,
    /// The state output 0 holds.
    after: Minter,
    tx: Transaction,
    utxos: Vec<TxOut>,
    signer: Keypair,
    digest: H32,
    sig: Option<[u8; 64]>,
    control_block: ControlBlock,
    chain: H32,
    annex: Option<Vec<u8>>,
    current: u32,
}

fn out(asset: AssetId, value: u64, script_pubkey: Script) -> TxOut {
    TxOut {
        asset: Asset::Explicit(asset),
        value: Amount::Explicit(value),
        nonce: Nonce::Null,
        script_pubkey,
        witness: TxOutWitness::default(),
    }
}

fn seq() -> AssetId {
    AssetId::from_slice(&h("SEQ")).unwrap()
}

fn input(label: &str) -> TxIn {
    TxIn {
        previous_output: OutPoint::new(Txid::from_byte_array(h(label)), 0),
        is_pegin: false,
        script_sig: Script::new(),
        sequence: Sequence::MAX,
        asset_issuance: AssetIssuance::default(),
        witness: TxInWitness::default(),
    }
}

/// An explicit reissuance of `amount` from `entropy`, as from an explicit token.
fn reissuance(entropy: sha256::Midstate, amount: u64) -> AssetIssuance {
    let mut one = ZERO;
    one[0] = 1;
    AssetIssuance {
        asset_blinding_nonce: Tweak::from_slice(&one).unwrap(),
        asset_entropy: entropy.0,
        amount: Amount::Explicit(amount),
        inflation_keys: Amount::Null,
    }
}

fn mint_digest(m: &Minter, b: &Batch) -> H32 {
    tagged(MINT_TAG, &[&m.genesis, &m.epoch.to_be_bytes(), &b.txid, &b.height.to_be_bytes(),
        &b.paid.to_be_bytes(), &b.m_pay.to_be_bytes(), &b.recipient_hash()])
}

/// What every spend starts from: the coin, a verifier beside it, and a fee.
fn spend(action: Action, m: &Minter, verifier: Option<Script>, after: Minter, digest: H32) -> Spend {
    let (spk, control_block) = covenant(&m.data());
    let token = AssetId::from_slice(&m.token).unwrap();
    let mut s = Spend {
        action,
        m: m.clone(),
        b: batch(),
        slot_path: [ZERO; DEPTH],
        next_path: [ZERO; DEPTH],
        new_key: xonly("k1"),
        new_min: 0,
        tx: Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![input("minter")],
            output: vec![out(token, 1, after.script())],
        },
        after,
        utxos: vec![out(token, 1, spk)],
        signer: key("k0"),
        digest,
        sig: None,
        control_block,
        chain: m.genesis,
        annex: None,
        current: 0,
    };
    if let Some(script) = verifier {
        s.tx.input.push(input("verifier"));
        s.utxos.push(out(seq(), 1_000, script));
    }
    s.tx.input.push(input("fee"));
    s.utxos.push(out(seq(), 9_000, p2wpkh("relayer")));
    s.tx.output.push(out(seq(), 9_500, p2wpkh("change")));
    s.tx.output.push(out(seq(), FEE, Script::new()));
    s
}

/// A MINT of `b` from a minter at `m`'s root, by these paths, over `k` shards.
fn mint_at(m: &Minter, b: &Batch, slot_path: Proof, next_path: Proof, k: u64) -> Spend {
    let after = m.with(|a| {
        a.seen = m.seen.max(b.height);
        a.root = fold(m.next, slot_leaf(m.next, &b.txid, &b.hi), &next_path);
        a.next = m.next.wrapping_add(1);
    });
    let verifier = verifier_output(&payment_script(&m.token, b.height, m.floor(b.height), &b.txid,
        b.m_pay, &b.recipient_hash()));
    let mut s = spend(Mint, m, Some(verifier), after, mint_digest(m, b));
    s.b = b.clone();
    (s.slot_path, s.next_path) = (slot_path, next_path);
    let credit = allowance(b.paid, m.bps);
    s.tx.input[0].asset_issuance = reissuance(CREDIT.entropy, credit);
    let part = credit / k;
    let shards = (0..k).map(|i| {
        out(CREDIT.asset, if i == 0 { credit - part * (k - 1) } else { part }, b.recipient.clone())
    });
    s.tx.output.splice(1..1, shards);
    s
}

/// A MINT whose tree holds the batch's interval and an empty next slot.
fn mint_over(m: &Minter, b: &Batch, k: u64) -> Spend {
    let mut tree = Tree::default();
    tree.0.insert(m.next % SLOTS, slot_leaf(m.next, &TOP, &TOP));
    tree.0.insert(b.slot, slot_leaf(b.slot, &b.lo, &b.hi));
    let (root, slot_path) = (tree.root(), tree.path(b.slot));
    tree.0.insert(b.slot, slot_leaf(b.slot, &b.lo, &b.txid));
    let next_path = tree.path(m.next % SLOTS);
    mint_at(&m.with(|m| m.root = root), b, slot_path, next_path, k)
}

fn mint(m: &Minter, b: &Batch) -> Spend {
    mint_over(m, b, 3)
}

fn rotate_key_to(m: &Minter, new_key: H32) -> Spend {
    let digest = tagged(ROTATE_KEY_TAG, &[&m.genesis, &m.epoch.to_be_bytes(), &new_key]);
    let mut s = spend(RotateKey, m, None, m.with(|a| a.key = new_key), digest);
    s.new_key = new_key;
    s
}

fn rotate_to(m: &Minter, new_key: H32, new_min: u32) -> Spend {
    let digest = tagged(ROTATE_TAG, &[&m.genesis, &m.epoch.to_be_bytes(), &new_key, &new_min.to_be_bytes()]);
    let after = Minter {
        key: new_key,
        epoch: m.epoch.wrapping_add(1),
        min: new_min,
        seen: new_min,
        root: h32(&NULLIFIER["null_root_init"]),
        next: 1,
        ..m.clone()
    };
    let verifier = verifier_output(&burial_script(&m.token, m.floor(new_min)));
    let mut s = spend(Rotate, m, Some(verifier), after, digest);
    (s.new_key, s.new_min) = (new_key, new_min);
    s
}

fn rotate_key(m: &Minter) -> Spend {
    rotate_key_to(m, xonly("k1"))
}

fn rotate(m: &Minter) -> Spend {
    rotate_to(m, xonly("k1"), 900_100)
}

/// One spend of each path, each accepted.
fn all_paths() -> Vec<Spend> {
    let m = Minter::midway();
    let all = vec![mint(&m, &batch()), rotate_key(&m), rotate(&m)];
    for s in &all {
        s.accepted();
    }
    all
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

impl Spend {
    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut s = self.clone();
        change(&mut s);
        s
    }

    /// The same spend with output 0 holding another state.
    fn leaving(&self, change: impl FnOnce(&mut Minter)) -> Self {
        let script = self.after.with(change).script();
        assert_ne!(script, self.tx.output[0].script_pubkey);
        self.with(|s| s.tx.output[0].script_pubkey = script)
    }

    fn signature(&self) -> [u8; 64] {
        self.sig.unwrap_or_else(|| {
            Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest(self.digest), &self.signer).serialize()
        })
    }

    fn run(&self) -> Result<Ran, String> {
        let env = ElementsEnv::new(
            Arc::new(self.tx.clone()),
            self.utxos.iter().cloned().map(ElementsUtxo::from).collect(),
            self.current,
            PROGRAM.commit().cmr(),
            self.control_block.clone(),
            self.annex.clone(),
            BlockHash::from_byte_array(self.chain),
        );
        let (m, b) = (&self.m, &self.b);
        let word = |b: &[u8]| format!("0x{}", hex(b));
        let path = |p: &Proof| format!("[{}]", p.iter().map(|x| word(x)).collect::<Vec<_>>().join(", "));
        let action = match self.action {
            Mint => "Left(())",
            RotateKey => "Right(Left(()))",
            Rotate => "Right(Right(()))",
        };
        let mut w = Map::new();
        for (name, value, ty) in [
            ("BTC_CREDIT_TOKEN", word(&m.token), "u256"),
            ("B_MIN", m.bps.to_string(), "u32"),
            ("D_CREDIT_BURY", m.bury.to_string(), "u32"),
            ("GENESIS", word(&m.genesis), "u256"),
            ("COMMITTEE_EPOCH_KEY", word(&m.key), "Pubkey"),
            ("TREE_EPOCH", m.epoch.to_string(), "u32"),
            ("MIN_BTC_HEIGHT", m.min.to_string(), "u32"),
            ("MAX_SEEN_BTC_HEIGHT", m.seen.to_string(), "u32"),
            ("NULL_ROOT", word(&m.root), "u256"),
            ("NEXT_SLOT", m.next.to_string(), "u32"),
            ("PATH", action.to_string(), "Either<(), Either<(), ()>>"),
            ("SIG", word(&self.signature()), "Signature"),
            ("TXID", word(&b.txid), "u256"),
            ("BTC_HEIGHT", b.height.to_string(), "u32"),
            ("PAID_SAT", b.paid.to_string(), "u64"),
            ("M_PAY", b.m_pay.to_string(), "u32"),
            ("RECIPIENT_SPK_HASH", word(&b.recipient_hash()), "u256"),
            ("SLOT", b.slot.to_string(), "u32"),
            ("LO", word(&b.lo), "u256"),
            ("HI", word(&b.hi), "u256"),
            ("SLOT_PATH", path(&self.slot_path), "[u256; 24]"),
            ("NEXT_PATH", path(&self.next_path), "[u256; 24]"),
            ("NEW_KEY", word(&self.new_key), "Pubkey"),
            ("NEW_MIN_BTC_HEIGHT", self.new_min.to_string(), "u32"),
        ] {
            w.insert(name.into(), json!({"value": value, "type": ty}));
        }
        let values: WitnessValues = serde_json::from_str(&Value::Object(w).to_string()).unwrap();
        let node = PROGRAM.satisfy_with_env(values, Some(&env)).map_err(|e| e.to_string())?.redeem().clone();
        let mut mac = BitMachine::for_program(&node).map_err(|e| e.to_string())?;
        mac.exec(&node, &env).map_err(|e| e.to_string())?;
        let milli: u64 = node.bounds().cost.to_string().parse().unwrap();
        let (program, witness) = node.to_vec_with_witness();
        Ok(Ran { program, witness, cost_wu: milli.div_ceil(1000) })
    }

    /// The witness a caller with no compiler writes: every value of the path,
    /// big-endian, in the order the program reads them.
    fn witness_bytes(&self) -> Vec<u8> {
        let b = &self.b;
        let mut bits: Vec<bool> = Vec::new();
        let mut put = |bytes: &[u8]| {
            for byte in bytes {
                bits.extend((0..8).rev().map(|i| byte >> i & 1 == 1));
            }
        };
        put(&self.m.data());
        put(&self.signature());
        let choice: &[bool] = match self.action {
            Mint => &[false],
            RotateKey => &[true, false],
            Rotate => &[true, true],
        };
        bits.extend(choice);
        let rest = match self.action {
            Mint => [&b.txid[..], &b.height.to_be_bytes(), &b.paid.to_be_bytes(), &b.m_pay.to_be_bytes(),
                &b.recipient_hash(), &b.slot.to_be_bytes(), &b.lo, &b.hi, &self.slot_path.concat(),
                &self.next_path.concat()]
            .concat(),
            RotateKey => self.new_key.to_vec(),
            Rotate => [&self.new_key[..], &self.new_min.to_be_bytes()].concat(),
        };
        for byte in rest {
            bits.extend((0..8).rev().map(|i| byte >> i & 1 == 1));
        }
        bits.chunks(8)
            .map(|c| c.iter().enumerate().fold(0, |b, (i, x)| b | u8::from(*x) << (7 - i)))
            .collect()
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

fn nonce() -> Nonce {
    let sk = ZkpSecretKey::from_slice(&h("nonce")).unwrap();
    Nonce::Confidential(ZkpPublicKey::from_secret_key(&Default::default(), &sk))
}

/// `coin` with its asset, its amount, or both behind commitments.
fn blinded(coin: &TxOut, asset: bool, amount: bool) -> TxOut {
    let secp = Zkp::new();
    let blind = Tweak::from_slice(&h("blind")).unwrap();
    let tag = coin.asset.explicit().unwrap().into_tag();
    let generator = Generator::new_blinded(&secp, tag, blind);
    let mut c = coin.clone();
    if amount {
        c.value = Amount::Confidential(PedersenCommitment::new(&secp, coin.value.explicit().unwrap(), blind, generator));
    }
    if asset {
        c.asset = Asset::Confidential(generator);
    }
    c
}

// --- The template ---

/// The minters of `vectors.json`: both parities and both orders of the leaves,
/// the genesis minter of a chain whose Bitcoin height is the first that fits,
/// then the same with every state field moved.
fn example_minters() -> Vec<(String, Minter)> {
    let program = leaf_hash(0xbe, &unhex(&cmr()));
    let mut all = Vec::new();
    for (moved, parity, state_first) in [(false, 0, true), (false, 1, false), (true, 0, false), (true, 1, true)] {
        let m = (900_000..)
            .map(|height| {
                let m = Minter::genesis().with(|m| (m.min, m.seen) = (height, height));
                if !moved {
                    return m;
                }
                m.with(|m| {
                    (m.bps, m.epoch, m.key, m.seen) = (30, 2, xonly("k2"), height + 9);
                    (m.root, m.next) = (h32(&NULLIFIER["steps"][4]["new_root"]), 6);
                })
            })
            .find(|m| {
                let cb = covenant(&m.data()).1.serialize();
                cb[0] & 1 == parity && (cb[33..] < program[..]) == state_first
            })
            .unwrap();
        let order = if state_first { "state" } else { "minter" };
        let what = if moved { "six slots in use in tree 2" } else { "genesis" };
        all.push((format!("{what} from height {}, parity {parity}, {order} first", m.min), m));
    }
    all
}

fn fields(m: &Minter) -> (Value, Value) {
    let n = |x: u32| format!("{x:08x}");
    (
        json!({"BTC_CREDIT_TOKEN": hex(&m.token), "B_MIN": n(m.bps), "D_CREDIT_BURY": n(m.bury),
            "GENESIS": hex(&m.genesis)}),
        json!({"COMMITTEE_EPOCH_KEY": hex(&m.key), "TREE_EPOCH": n(m.epoch), "MIN_BTC_HEIGHT": n(m.min),
            "MAX_SEEN_BTC_HEIGHT": n(m.seen), "NULL_ROOT": hex(&m.root), "NEXT_SLOT": n(m.next)}),
    )
}

#[test]
fn the_covenants_here_are_the_templates() {
    DESCRIPTOR.validate(Path::new(DIR)).unwrap();
    assert_eq!(DESCRIPTOR.template["name"], "seqdex/btc-credit-minter");
    assert_eq!(DESCRIPTOR.template["version"], 1);
    assert_eq!(DESCRIPTOR.template["internal_key"], NUMS_KEY);
    let held = json_file("vectors.json");
    let held = held["addresses"].as_array().unwrap();
    let examples = example_minters();
    let wanted: Vec<Value> = examples
        .iter()
        .map(|(name, m)| {
            let (params, slots) = fields(m);
            json!({"name": name, "params": params, "slots": slots})
        })
        .collect();
    let got: Vec<Value> = held
        .iter()
        .map(|v| json!({"name": v["name"], "params": v["params"], "slots": v["slots"]}))
        .collect();
    assert_eq!(got, wanted, "vectors.json should name\n{}", serde_json::to_string_pretty(&wanted).unwrap());
    for (v, (_, m)) in held.iter().zip(examples) {
        let (spk, cb) = covenant(&m.data());
        assert_eq!(m.data().len(), 152);
        assert_eq!(v["script_pubkey"], hex(spk.as_bytes()));
        assert_eq!(v["leaves"]["minter"]["control_block"], hex(&cb.serialize()));
        assert_eq!(v["leaves"]["state"]["data"], hex(&m.data()));
    }
}

#[test]
fn the_source_holds_the_constants_it_names() {
    let source = source();
    for (what, value) in [
        ("the payment digest's tag", h(MINT_TAG)),
        ("the key rotation digest's tag", h(ROTATE_KEY_TAG)),
        ("the rotation digest's tag", h(ROTATE_TAG)),
        ("the tapleaf tag", h("TapLeaf/elements")),
        ("the internal key", nums()),
        ("the empty tree's root", h32(&NULLIFIER["null_root_init"])),
    ] {
        assert_eq!(source.matches(&format!("0x{}", hex(&value))).count(), 1, "{what}");
    }
    for banned in ["lbtc_asset", "check_lock", "tx_lock_d", "broken_do_not_use"] {
        assert!(!source.contains(banned), "{banned}");
    }
}

// --- The nullifier tree ---

/// The root of the subtree of `level` levels over slots `index << level` on.
fn empty_subtree(level: usize, index: u32) -> H32 {
    match level {
        0 => slot_leaf(index, if index == 0 { &ZERO } else { &TOP }, &TOP),
        _ => node(&empty_subtree(level - 1, 2 * index), &empty_subtree(level - 1, 2 * index + 1)),
    }
}

#[test]
fn the_empty_root_is_the_root_of_every_slot() {
    // All 2^24 leaves, 256 subtrees of 2^16 over this machine's threads.
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get());
    let mut row = vec![ZERO; 256];
    std::thread::scope(|scope| {
        for (w, part) in row.chunks_mut(256usize.div_ceil(workers)).enumerate() {
            let first = w * 256usize.div_ceil(workers);
            scope.spawn(move || {
                for (i, x) in part.iter_mut().enumerate() {
                    *x = empty_subtree(16, (first + i) as u32);
                }
            });
        }
    });
    while row.len() > 1 {
        row = row.chunks(2).map(|p| node(&p[0], &p[1])).collect();
    }
    assert_eq!(hex(&row[0]), "34b5e0a9d364040ec371e48e58e615ee5fa403818dcc9646bdcf99a6faec6a7f");
    assert_eq!(hex(&row[0]), NULLIFIER["null_root_init"]);
}

fn proof(v: &Value) -> Proof {
    v.as_array().unwrap().iter().map(h32).collect::<Vec<_>>().try_into().unwrap()
}

/// The batch of a step of `nullifier.json`, at `height`.
fn step_batch(v: &Value, height: u32) -> Batch {
    Batch { txid: h32(&v["txid"]), slot: n32(&v["slot"]), lo: h32(&v["lo"]), hi: h32(&v["hi"]), height, ..batch() }
}

/// What the daemon says of a step, checked with this file's hashes.
fn check_step(v: &Value) {
    let (b, next) = (step_batch(v, 0), n32(&v["next_slot"]));
    let (slot_path, next_path) = (proof(&v["slot_path"]), proof(&v["next_path"]));
    assert_eq!(hex(&fold(b.slot, slot_leaf(b.slot, &b.lo, &b.hi), &slot_path)), v["root"]);
    let mid = fold(b.slot, slot_leaf(b.slot, &b.lo, &b.txid), &slot_path);
    assert_eq!(hex(&mid), v["mid_root"]);
    assert_eq!(fold(next, slot_leaf(next, &TOP, &TOP), &next_path), mid);
    assert_eq!(hex(&fold(next, slot_leaf(next, &b.txid, &b.hi), &next_path)), v["new_root"]);
}

#[test]
fn the_hashes_are_the_daemons() {
    let v = &*NULLIFIER;
    assert_eq!(hex(&slot_leaf(n32(&v["leaf"]["slot"]), &h32(&v["leaf"]["lo"]), &h32(&v["leaf"]["hi"]))),
        v["leaf"]["hash"]);
    assert_eq!(hex(&node(&h32(&v["node"]["left"]), &h32(&v["node"]["right"]))), v["node"]["hash"]);
    // The digest the quorum signs, from the daemon's MintDigest.
    let d = &v["mint_digest"];
    assert_eq!(
        hex(&tagged(MINT_TAG, &[&h32(&d["genesis"]), &n32(&d["tree_epoch"]).to_be_bytes(), &h32(&d["txid"]),
            &n32(&d["height"]).to_be_bytes(), &d["paid_sat"].as_u64().unwrap().to_be_bytes(),
            &n32(&d["m_pay"]).to_be_bytes(), &h32(&d["recipient_spk_hash"])])),
        d["digest"]
    );
    for step in v["steps"].as_array().unwrap() {
        check_step(step);
    }
    check_step(&v["last_step"]);
}

#[test]
fn mints_from_genesis_follow_the_daemons_tree() {
    // The daemon's five insertions from its empty tree, each a MINT of the coin
    // the one before it left.
    let mut m = Minter::genesis();
    let steps = NULLIFIER["steps"].as_array().unwrap();
    for (i, step) in steps.iter().enumerate() {
        assert_eq!((hex(&m.root), m.next), (step["root"].as_str().unwrap().to_string(), n32(&step["next_slot"])));
        // Heights out of order: the greatest is kept.
        let b = step_batch(step, [900_004, 900_001, 900_009, 900_000, 900_009][i]);
        let s = mint_at(&m, &b, proof(&step["slot_path"]), proof(&step["next_path"]), i as u64 + 1);
        assert_eq!(hex(&s.after.root), step["new_root"]);
        s.accepted();
        // The same txid again: no slot of the tree it leaves takes it.
        let again = mint_at(&s.after, &b, s.slot_path, s.next_path, 1);
        again.refused("a batch minted again");
        m = s.after;
        assert_eq!(s.tx.output[0].script_pubkey, m.script());
    }
    assert_eq!((m.next, m.seen, m.min, m.epoch), (6, 900_009, 900_000, 0));
    let r = rotate(&m);
    r.accepted();
    // The new tree is the daemon's empty one again, under the new key.
    let first = step_batch(&steps[0], 900_100);
    let s = mint_at(&r.after, &first, proof(&steps[0]["slot_path"]), proof(&steps[0]["next_path"]), 1);
    s.with(|s| s.signer = key("k1")).accepted();
    s.refused("the old key after a rotation");
}

#[test]
fn a_txid_enters_a_tree_once() {
    // Every interval of a tree that holds three txids, against each of them.
    let m = Minter::genesis();
    let ids = [[0x80; 32], [0x20; 32], [0xc0; 32]];
    let mut slots: Vec<(H32, H32)> = vec![(ZERO, TOP)];
    for txid in ids {
        let s = slots.iter().position(|(lo, hi)| *lo < txid && txid < *hi).unwrap();
        let hi = std::mem::replace(&mut slots[s].1, txid);
        slots.push((txid, hi));
    }
    for txid in ids {
        for (slot, (lo, hi)) in slots.iter().enumerate() {
            let at = |txid| {
                let b = batch().with(|b| (b.txid, b.slot, b.lo, b.hi) = (txid, slot as u32, *lo, *hi));
                mint(&m.with(|m| m.next = slots.len() as u32), &b)
            };
            at(txid).refused("a txid already in the tree");
            // The slot takes another txid.
            let mut other = *lo;
            other[31] += 1;
            at(other).accepted();
        }
    }
}

#[test]
fn the_interval_is_strict_and_compared_as_one_number() {
    let m = Minter::midway();
    let at = |lo: H32, txid: H32, hi: H32| mint(&m, &batch().with(|b| (b.lo, b.txid, b.hi) = (lo, txid, hi)));
    at(number(6), number(7), number(8)).accepted();
    at(number(7), number(7), number(8)).refused("txid = lo");
    at(number(6), number(8), number(8)).refused("txid = hi");
    at(number(8), number(7), number(9)).refused("txid < lo");
    at(number(5), number(7), number(6)).refused("txid > hi");
    at(ZERO, ZERO, TOP).refused("the zero txid");
    at(ZERO, TOP, TOP).refused("the top txid");
    at(TOP, number(7), TOP).refused("an unused slot's interval");
    at(ZERO, number(1), TOP).accepted();
    // In each limb in turn: a greater limb decides whatever the lower ones say,
    // and equal limbs leave it to the next. Bit 63 of a limb is not a sign.
    for limb in 0..4 {
        for (small, big) in [(1u64, 2u64), (0x7fff_ffff_ffff_ffff, 0x8000_0000_0000_0000), (0, u64::MAX)] {
            let with = |value: u64, lower: u8| {
                let mut x = [0x55u8; 32];
                x[8 * limb..8 * limb + 8].copy_from_slice(&value.to_be_bytes());
                x[8 * limb + 8..].fill(lower);
                x
            };
            at(with(small, 0xff), with(big, 0), TOP).accepted();
            at(with(big, 0), with(small, 0xff), TOP).refused("lo above txid in a high limb");
            at(ZERO, with(small, 0xff), with(big, 0)).accepted();
            at(ZERO, with(big, 0), with(small, 0xff)).refused("hi below txid in a high limb");
        }
    }
}

#[test]
fn slots_run_from_1_to_the_last() {
    let m = Minter::midway();
    let at = |slot: u32, next: u32| mint(&m.with(|m| m.next = next), &batch().with(|b| b.slot = slot));
    for (slot, next) in [(0, 1), (0, 2), (1, 2), (0, SLOTS - 1), (SLOTS - 2, SLOTS - 1), (0x55_5555, 0xaa_aaaa)] {
        at(slot, next).accepted();
    }
    at(2, 2).refused("the next slot itself");
    at(7, 6).refused("a slot past the next");
    at(SLOTS - 1, SLOTS - 1).refused("the last slot, unused");
    at(0, 0).refused("no slot in use");
    at(0, SLOTS).refused("a full tree");
    at(1, SLOTS).refused("a full tree");
    at(0, SLOTS + 1).refused("more slots than there are");
    // A slot number that is another's with bits above the tree's depth.
    let m = Minter::midway();
    let b = batch().with(|b| b.slot = 2);
    let ok = mint(&m, &b);
    ok.with(|s| s.b.slot = 2 + SLOTS).refused("a slot past the depth");
    // The daemon's last insertion, whose coin is then full.
    let last = &NULLIFIER["last_step"];
    let m = m.with(|m| (m.root, m.next) = (h32(&last["root"]), n32(&last["next_slot"])));
    assert_eq!(m.next, SLOTS - 1);
    let s = mint_at(&m, &step_batch(last, 900_020), proof(&last["slot_path"]), proof(&last["next_path"]), 2);
    s.accepted();
    assert_eq!((s.after.next, hex(&s.after.root)), (SLOTS, last["new_root"].as_str().unwrap().into()));
    rotate_key(&s.after).accepted();
    rotate_to(&s.after, xonly("k1"), 900_021).accepted();
    for next in [0, SLOTS + 1, u32::MAX] {
        rotate_key(&s.after.with(|m| m.next = next)).refused("a slot count no tree has");
        rotate(&s.after.with(|m| m.next = next)).refused("a slot count no tree has");
    }
}

#[test]
fn both_folds_are_proved() {
    let m = Minter::midway();
    let ok = mint(&m, &batch());
    ok.accepted();
    for l in 0..DEPTH {
        ok.with(|s| s.slot_path[l][31] ^= 1).refused("another sibling of the split slot");
        ok.with(|s| s.next_path[l][0] ^= 1).refused("another sibling of the next slot");
    }
    ok.with(|s| s.b.lo[31] ^= 1).refused("another lo");
    ok.with(|s| s.b.hi[31] ^= 1).refused("another hi");
    ok.with(|s| s.b.slot = 3).refused("another slot");
    ok.with(|s| std::mem::swap(&mut s.slot_path, &mut s.next_path)).refused("the paths swapped");
    // The next slot proved against the root before the split.
    let stale = |next_path: &dyn Fn(&Tree) -> Proof| {
        let b = batch();
        let mut tree = Tree::default();
        tree.0.insert(m.next, slot_leaf(m.next, &TOP, &TOP));
        tree.0.insert(b.slot, slot_leaf(b.slot, &b.lo, &b.hi));
        let (root, slot_path) = (tree.root(), tree.path(b.slot));
        mint_at(&m.with(|m| m.root = root), &b, slot_path, next_path(&tree), 1)
    };
    stale(&|tree| tree.path(m.next)).refused("the next slot against the old root");
    // A next slot that is not empty, in a tree that holds it consistently.
    for (lo, hi) in [(ZERO, TOP), (TOP, ZERO), ([0xaa; 32], [0xbb; 32])] {
        let b = batch();
        let mut tree = Tree::default();
        tree.0.insert(m.next, slot_leaf(m.next, &lo, &hi));
        tree.0.insert(b.slot, slot_leaf(b.slot, &b.lo, &b.hi));
        let (root, slot_path) = (tree.root(), tree.path(b.slot));
        tree.0.insert(b.slot, slot_leaf(b.slot, &b.lo, &b.txid));
        let next_path = tree.path(m.next);
        mint_at(&m.with(|m| m.root = root), &b, slot_path, next_path, 1).refused("a next slot in use");
    }
    // What the coin holds next.
    ok.leaving(|a| a.root = fold(batch().slot, slot_leaf(batch().slot, &batch().lo, &batch().txid), &ok.slot_path))
        .refused("the root between the two updates");
    let swapped = fold(m.next, slot_leaf(m.next, &batch().lo, &batch().txid), &ok.next_path);
    ok.leaving(|a| a.root = swapped).refused("the lower part in the next slot");
    let whole = fold(m.next, slot_leaf(m.next, &batch().lo, &batch().hi), &ok.next_path);
    ok.leaving(|a| a.root = whole).refused("the whole interval in the next slot");
}

// --- The credit ---

#[test]
fn the_credit_is_the_floor_of_what_was_paid() {
    let m = Minter::midway();
    let at = |bps: u32, paid: u64| mint(&m.with(|m| m.bps = bps), &batch().with(|b| b.paid = paid));
    for (bps, paid) in [(1, 5_000), (1, MAX_PAID), (5, 5_000), (5, MAX_PAID), (5, 5_001), (7, 5_003), (30, 99_999),
        (3_333, MAX_PAID - 1), (9_999, 5_000), (9_999, MAX_PAID)]
    {
        let ok = at(bps, paid);
        ok.accepted();
        let credit = allowance(paid, bps);
        assert!(credit <= MAX_MONEY_SEQ - 1_000_000_000_000);
        for amount in [credit - 1, credit + 1, credit / 2, 0] {
            // The reissuance and its shards agree, and the program's own floor refuses.
            ok.with(|s| {
                s.tx.input[0].asset_issuance.amount = Amount::Explicit(amount);
                s.tx.output.splice(1..4, [out(CREDIT.asset, amount, s.b.recipient.clone())]);
            }).refused("another credit");
        }
    }
    for paid in [0, 4_999, MAX_PAID + 1, 2 * MAX_PAID] {
        at(5, paid).refused("a payment out of range");
        at(9_999, paid).refused("a payment out of range");
    }
    for bps in [0, 10_000, 10_001, 65_536 + 5, u32::MAX] {
        at(bps, 50_000).refused("a commission out of range");
        rotate_key(&m.with(|m| m.bps = bps)).refused("a commission out of range");
        rotate(&m.with(|m| m.bps = bps)).refused("a commission out of range");
    }
    // The ceiling of the whitepaper, min(10^11, floor((MAX_MONEY_SEQ - 10^12) *
    // b_min / 10,000)), is 10^11 for every commission.
    for bps in 1..10_000u128 {
        assert!(u128::from(MAX_MONEY_SEQ - 1_000_000_000_000) * bps / 10_000 > u128::from(MAX_PAID));
    }
}

#[test]
fn the_reissuance_is_explicit_and_of_this_tokens_asset() {
    let ok = mint(&Minter::midway(), &batch());
    let bad = |why: &str, change: &dyn Fn(&mut AssetIssuance)| {
        ok.with(|s| change(&mut s.tx.input[0].asset_issuance)).refused(why);
    };
    bad("no reissuance", &|i| *i = AssetIssuance::default());
    bad("a new issuance", &|i| i.asset_blinding_nonce = Tweak::from_slice(&ZERO).unwrap());
    bad("another asset's entropy", &|i| i.asset_entropy = credit_of("another").entropy.0);
    bad("another nonce", &|i| i.asset_blinding_nonce = Tweak::from_slice(&number(1)).unwrap());
    bad("no amount", &|i| i.amount = Amount::Null);
    let amount = ok.tx.input[0].asset_issuance.amount.explicit().unwrap();
    let hidden = blinded(&out(CREDIT.asset, amount, Script::new()), true, true).value;
    bad("a blinded amount", &|i| i.amount = hidden);
    // Another asset reissued whole, its shards with it, from this token's coin.
    let other = credit_of("another");
    ok.with(|s| {
        s.tx.input[0].asset_issuance.asset_entropy = other.entropy.0;
        for o in &mut s.tx.output[1..4] {
            o.asset = Asset::Explicit(other.asset);
        }
    }).refused("another asset and its shards");
    // No issuance on a rotation.
    for s in [rotate_key(&Minter::midway()), rotate(&Minter::midway())] {
        s.accepted();
        s.with(|s| s.tx.input[0].asset_issuance = reissuance(CREDIT.entropy, 1)).refused("a reissuance");
        s.with(|s| {
            s.tx.input[0].asset_issuance = reissuance(CREDIT.entropy, 1);
            s.tx.input[0].asset_issuance.asset_blinding_nonce = Tweak::from_slice(&ZERO).unwrap();
        }).refused("an issuance");
    }
}

#[test]
fn the_shards_hold_the_whole_credit() {
    let m = Minter::midway();
    for k in [1, 2, 3, 15, 16, 17, 28, 29] {
        let s = mint_over(&m, &batch(), k);
        assert_eq!(s.tx.output.len() as u64, k + 3);
        s.accepted();
        s.with(|s| s.tx.output.truncate(k as usize + 1)).accepted();
    }
    let full = mint_over(&m, &batch(), 31).with(|s| s.tx.output.truncate(32));
    full.accepted();
    full.with(|s| s.tx.output.push(out(seq(), 1, Script::new()))).refused("33 outputs");
    let over = mint_over(&m, &batch(), 32).with(|s| s.tx.output.truncate(33));
    over.refused("32 shards");

    let ok = mint(&m, &batch());
    let maker = batch().recipient;
    ok.accepted();
    let value = |i: usize| ok.tx.output[i].value.explicit().unwrap();
    for i in 1..4 {
        for v in [value(i) - 1, value(i) + 1, 0, u64::MAX] {
            ok.with(|s| s.tx.output[i].value = Amount::Explicit(v)).refused("another total");
        }
        ok.with(|s| s.tx.output[i].script_pubkey = p2wpkh("relayer")).refused("a shard to another script");
        ok.with(|s| s.tx.output[i].script_pubkey = Script::new()).refused("a shard as a fee");
        ok.with(|s| s.tx.output[i].nonce = nonce()).refused("a shard with a nonce");
        ok.with(|s| s.tx.output[i].asset = Asset::Explicit(seq())).refused("a shard in another asset");
        for (a, v) in [(true, false), (false, true), (true, true)] {
            ok.with(|s| s.tx.output[i] = blinded(&s.tx.output[i], a, v)).refused("a blinded shard");
        }
        ok.with(|s| { s.tx.output.remove(i); }).refused("a shard missing");
    }
    // One atom moved between shards leaves the total.
    ok.with(|s| {
        s.tx.output[1].value = Amount::Explicit(value(1) - 1);
        s.tx.output[2].value = Amount::Explicit(value(2) + 1);
    }).accepted();
    // Shards past the total are refused, and do not come round again at 2^64.
    ok.with(|s| {
        for _ in 0..2 {
            s.tx.output.insert(1, out(CREDIT.asset, 1 << 63, maker.clone()));
        }
    }).refused("shards of 2^64 atoms too many");
    // The shards are outputs 1 to K, with nothing between them or before them.
    ok.with(|s| s.tx.output.insert(1, out(seq(), 1, p2wpkh("change")))).refused("an output before the shards");
    for i in 2..4 {
        ok.with(|s| s.tx.output.insert(i, out(seq(), 1, p2wpkh("change")))).refused("an output among the shards");
    }
    ok.with(|s| s.tx.output.swap(3, 5)).refused("the fee among the shards");
    ok.with(|s| s.tx.output.insert(4, out(seq(), 1, p2wpkh("change")))).accepted();
    // No credit after them, whoever it pays and however little.
    for (v, spk) in [(1, maker.clone()), (0, maker.clone()), (1, p2wpkh("relayer")), (1, Script::new())] {
        for i in [5, 6] {
            ok.with(|s| s.tx.output.insert(i, out(CREDIT.asset, v, spk.clone()))).refused("credit after the shards");
        }
    }
    // The rest is explicit, with no nonce.
    for i in 4..6 {
        for (a, v) in [(true, false), (false, true), (true, true)] {
            ok.with(|s| s.tx.output[i] = blinded(&s.tx.output[i], a, v)).refused("a blinded output");
        }
        ok.with(|s| s.tx.output[i].nonce = nonce()).refused("a nonce");
    }
    // A recipient of any script type: the program holds its hash alone.
    for spk in [p2tr(&h("maker")), Script::from(vec![0x51])] {
        mint(&m, &batch().with(|b| b.recipient = spk.clone())).accepted();
    }
}

// --- The verifier at input 1 ---

#[test]
fn a_mint_pins_every_term_of_the_payment_verifier() {
    let (m, b) = (Minter::midway(), batch());
    let ok = mint(&m, &b);
    ok.accepted();
    let (r, floor) = (b.recipient_hash(), b.height + 5);
    let right = payment_script(&m.token, b.height, floor, &b.txid, b.m_pay, &r);
    assert_eq!(right.len(), 143);
    assert_eq!(ok.utxos[1].script_pubkey, verifier_output(&right));
    let spk = |why: &str, spk: Script| ok.with(|s| s.utxos[1].script_pubkey = spk).refused(why);
    let with = |why: &str, script: Vec<u8>| spk(why, verifier_output(&script));
    let other = h("other");
    with("another token", payment_script(&other, b.height, floor, &b.txid, b.m_pay, &r));
    with("another height", payment_script(&m.token, b.height - 1, floor, &b.txid, b.m_pay, &r));
    with("a shallower burial", payment_script(&m.token, b.height, floor - 1, &b.txid, b.m_pay, &r));
    with("a deeper burial", payment_script(&m.token, b.height, floor + 1, &b.txid, b.m_pay, &r));
    with("another txid", payment_script(&m.token, b.height, floor, &other, b.m_pay, &r));
    let mut reversed = b.txid;
    reversed[0] = 1;
    with("a txid off by a byte", payment_script(&m.token, b.height, floor, &reversed, b.m_pay, &r));
    with("another output", payment_script(&m.token, b.height, floor, &b.txid, b.m_pay + 1, &r));
    with("another recipient", payment_script(&m.token, b.height, floor, &b.txid, b.m_pay, &other));
    with("a burial verifier", burial_script(&m.token, floor));
    with("big-endian numbers", payment_script(&m.token, b.height.swap_bytes(), floor.swap_bytes(), &b.txid,
        b.m_pay.swap_bytes(), &r));
    with("an always-true leaf", vec![0x51]);
    with("a byte more", [&right[..], &[0x61]].concat());
    with("a byte less", right[..142].to_vec());
    let leaf = leaf_hash(0xc4, &right);
    spk("another leaf version", p2tr(&tweaked(&nums(), &leaf_hash(0xc0, &right)).0));
    spk("another internal key", p2tr(&tweaked(&xonly("thief"), &leaf).0));
    let branch = tagged("TapBranch/elements", &[&leaf.min(other), &leaf.max(other)]);
    spk("a second leaf beside it", p2tr(&tweaked(&nums(), &branch).0));
    spk("the leaf's hash as a key", p2tr(&leaf));
    spk("a wallet", p2wpkh("relayer"));
}

#[test]
fn a_rotation_pins_every_term_of_the_burial_verifier() {
    let m = Minter::midway();
    let ok = rotate(&m);
    ok.accepted();
    let floor = 900_105;
    let right = burial_script(&m.token, floor);
    assert_eq!(right.len(), 48);
    assert_eq!(ok.utxos[1].script_pubkey, verifier_output(&right));
    let spk = |why: &str, spk: Script| ok.with(|s| s.utxos[1].script_pubkey = spk).refused(why);
    let with = |why: &str, script: Vec<u8>| spk(why, verifier_output(&script));
    with("another token", burial_script(&h("other"), floor));
    with("no burial", burial_script(&m.token, 900_100));
    with("a shallower burial", burial_script(&m.token, floor - 1));
    with("a deeper burial", burial_script(&m.token, floor + 1));
    spk("another leaf version", p2tr(&tweaked(&nums(), &leaf_hash(0xc0, &right)).0));
    spk("another internal key", p2tr(&tweaked(&xonly("thief"), &leaf_hash(0xc4, &right)).0));
    spk("a wallet", p2wpkh("relayer"));
}

#[test]
fn the_verifier_is_input_1_and_plain() {
    let m = Minter::midway();
    for ok in [mint(&m, &batch()), rotate(&m)] {
        ok.accepted();
        for (a, v) in [(true, false), (false, true), (true, true)] {
            ok.with(|s| s.utxos[1] = blinded(&s.utxos[1], a, v)).refused("a blinded verifier");
        }
        ok.with(|s| { s.tx.input.swap(1, 2); s.utxos.swap(1, 2); }).refused("the verifier at input 2");
        ok.with(|s| { s.tx.input.remove(1); s.utxos.remove(1); }).refused("no verifier");
        ok.with(|s| { s.tx.input.truncate(1); s.utxos.truncate(1); }).refused("the coin alone");
        ok.with(|s| { s.tx.input.truncate(2); s.utxos.truncate(2); }).accepted();
        // Any explicit asset and amount will do.
        ok.with(|s| s.utxos[1] = out(CREDIT.asset, 7, s.utxos[1].script_pubkey.clone())).accepted();
    }
}

// --- Heights ---

#[test]
fn a_batch_is_at_or_above_the_floor_and_buried() {
    let m = Minter::midway();
    let at = |m: &Minter, height: u32| mint(m, &batch().with(|b| b.height = height));
    at(&m, 900_000).accepted();
    at(&m, 899_999).refused("a batch below the floor");
    at(&m, 0).refused("a batch below the floor");
    // The greatest height whose burial is a script number.
    for bury in [1, 6, 100] {
        let m = m.with(|m| m.bury = bury);
        let top = MAX_HEIGHT - (bury - 1);
        at(&m, top).accepted();
        at(&m, top + 1).refused("a burial past 2^31 - 1");
        at(&m, u32::MAX).refused("a height past 2^31 - 1");
        rotate_to(&m, xonly("k1"), top).accepted();
        rotate_to(&m, xonly("k1"), top + 1).refused("a burial past 2^31 - 1");
        rotate_to(&m, xonly("k1"), u32::MAX).refused("a height past 2^31 - 1");
    }
    for bury in [0, u32::MAX, 0x8000_0000] {
        let m = m.with(|m| m.bury = bury);
        at(&m, 900_020).refused("a burial depth out of range");
        rotate(&m).refused("a burial depth out of range");
    }
    rotate_key(&m.with(|m| m.bury = 0)).refused("no burial");
    // Height 0, for a chain whose Bitcoin starts there.
    at(&m.with(|m| (m.min, m.seen) = (0, 0)), 0).accepted();
}

#[test]
fn the_greatest_height_is_kept() {
    let m = Minter::midway();
    for (height, seen) in [(900_009, 900_010), (900_010, 900_010), (900_011, 900_011), (950_000, 950_000)] {
        let s = mint(&m, &batch().with(|b| b.height = height));
        assert_eq!(s.after.seen, seen);
        s.accepted();
        s.leaving(|a| a.seen = seen + 1).refused("a greater height");
        s.leaving(|a| a.seen = seen - 1).refused("a lesser height");
    }
    mint(&m, &batch().with(|b| b.height = 900_009)).leaving(|a| a.seen = 900_009).refused("the height lowered");
    mint(&m, &batch()).leaving(|a| a.seen = 900_010).refused("the height not raised");
}

#[test]
fn a_rotation_goes_above_every_batch_minted() {
    let m = Minter::midway();
    let to = |new_min| rotate_to(&m, xonly("k1"), new_min);
    to(900_011).accepted();
    to(900_010).refused("the greatest height minted");
    to(900_009).refused("below a batch minted");
    to(900_000).refused("the floor again");
    to(0).refused("no floor");
}

// --- The quorum's signatures ---

#[test]
fn a_mint_is_signed_field_by_field() {
    let (m, b) = (Minter::midway(), batch());
    let ok = mint(&m, &b);
    ok.accepted();
    let (e, ht, p, mp, r) = (m.epoch.to_be_bytes(), b.height.to_be_bytes(), b.paid.to_be_bytes(),
        b.m_pay.to_be_bytes(), b.recipient_hash());
    let signed = |why: &str, digest: H32| ok.with(|s| s.digest = digest).refused(why);
    let parts: [&[u8]; 7] = [&m.genesis, &e, &b.txid, &ht, &p, &mp, &r];
    assert_eq!(ok.digest, tagged(MINT_TAG, &parts));
    for i in 0..parts.len() {
        let mut changed = parts.map(<[u8]>::to_vec);
        *changed[i].last_mut().unwrap() ^= 1;
        let refs: Vec<&[u8]> = changed.iter().map(|x| &x[..]).collect();
        signed("another value of a field", tagged(MINT_TAG, &refs));
        let mut without = parts.to_vec();
        without.remove(i);
        signed("a field missing", tagged(MINT_TAG, &without));
        let mut low_first = parts.map(<[u8]>::to_vec);
        low_first[i].reverse();
        let refs: Vec<&[u8]> = low_first.iter().map(|x| &x[..]).collect();
        if refs != parts {
            signed("a field low byte first", tagged(MINT_TAG, &refs));
        }
    }
    signed("no tag", sha(&parts));
    signed("another tag", tagged(ROTATE_TAG, &parts));
    signed("the tag once", sha(&[&h(MINT_TAG), &parts.concat()]));
    // The same batch in another epoch's tree has its own signature.
    mint(&m.with(|m| m.epoch = 4), &b).with(|s| s.digest = ok.digest).refused("a signature of another tree");
}

#[test]
fn a_rotation_is_signed_field_by_field() {
    let m = Minter::midway();
    let (e, k1, n) = (m.epoch.to_be_bytes(), xonly("k1"), 900_100u32.to_be_bytes());
    for (ok, tag, parts) in [
        (rotate_key(&m), ROTATE_KEY_TAG, vec![&m.genesis[..], &e, &k1]),
        (rotate(&m), ROTATE_TAG, vec![&m.genesis[..], &e, &k1, &n]),
    ] {
        ok.accepted();
        assert_eq!(ok.digest, tagged(tag, &parts));
        let signed = |why: &str, digest: H32| ok.with(|s| s.digest = digest).refused(why);
        for i in 0..parts.len() {
            let mut changed: Vec<Vec<u8>> = parts.iter().map(|x| x.to_vec()).collect();
            changed[i][0] ^= 1;
            let refs: Vec<&[u8]> = changed.iter().map(|x| &x[..]).collect();
            signed("another value of a field", tagged(tag, &refs));
            let mut without = parts.clone();
            without.remove(i);
            signed("a field missing", tagged(tag, &without));
        }
        for other in [MINT_TAG, ROTATE_KEY_TAG, ROTATE_TAG].into_iter().filter(|t| *t != tag) {
            signed("another path's tag", tagged(other, &parts));
        }
        signed("no tag", sha(&parts));
    }
    // One rotation's signature is not the other's.
    let (a, b) = (rotate_key(&m), rotate(&m));
    a.with(|s| s.digest = b.digest).refused("a rotation as a key rotation");
    b.with(|s| s.digest = a.digest).refused("a key rotation as a rotation");
    // A rotation of one epoch is spent with it.
    let next = b.after.with(|m| m.key = xonly("k0"));
    rotate_to(&next, k1, 900_200).accepted();
    rotate_to(&next, k1, 900_200).with(|s| s.digest = b.digest).refused("a rotation replayed");
}

#[test]
fn only_the_current_key_signs() {
    for ok in all_paths() {
        ok.with(|s| s.signer = key("thief")).refused("another signer");
        ok.with(|s| s.signer = key("k1")).refused("the next key");
        let sig = ok.signature();
        for i in [0, 31, 32, 63] {
            let mut bad = sig;
            bad[i] ^= 1;
            ok.with(|s| s.sig = Some(bad)).refused("a changed signature");
        }
        ok.with(|s| s.sig = Some([0; 64])).refused("an empty signature");
    }
    // The key that a rotation names signs next, and the old one no longer does.
    for s in [rotate_key(&Minter::midway()), rotate(&Minter::midway())] {
        let after = &s.after;
        // Slot 0 is in use in a new tree too.
        let b = batch().with(|b| (b.slot, b.height) = (0, 900_200));
        mint(after, &b).refused("the old key");
        mint(after, &b).with(|s| s.signer = key("k1")).accepted();
        rotate_key_to(after, xonly("k2")).refused("the old key");
        rotate_key_to(after, xonly("k2")).with(|s| s.signer = key("k1")).accepted();
    }
}

#[test]
fn a_signature_holds_for_any_relayer() {
    // The digests name no outpoint and no output, so anyone may carry them.
    for ok in all_paths() {
        let sig = ok.signature();
        ok.with(|s| {
            s.sig = Some(sig);
            s.tx.input[0].previous_output.vout = 9;
            s.tx.lock_time = LockTime::from_consensus(77);
            s.tx.input.last_mut().unwrap().previous_output = OutPoint::new(Txid::from_byte_array(h("relayer 2")), 3);
            s.tx.output.push(out(seq(), 5, p2wpkh("relayer 2")));
        }).accepted();
    }
}

#[test]
fn the_new_key_is_a_point_below_the_prime() {
    let m = Minter::midway();
    let none = (1..).map(number).find(|b| XOnlyPublicKey::from_slice(b).is_err()).unwrap();
    let some = (1..).map(number).find(|b| XOnlyPublicKey::from_slice(b).is_ok()).unwrap();
    // some + p, whose x mod p is a point's.
    let mut above: H32 =
        unhex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f").try_into().unwrap();
    let low = u32::from_be_bytes(above[28..].try_into().unwrap()) + u32::from(some[31]);
    above[28..].copy_from_slice(&low.to_be_bytes());
    for to in [|m: &Minter, k| rotate_key_to(m, k), |m: &Minter, k| rotate_to(m, k, 900_100)] {
        to(&m, some).accepted();
        to(&m, xonly("k0")).accepted();
        to(&m, none).refused("an x with no point");
        to(&m, above).refused("x + p for a point's x");
        to(&m, ZERO).refused("a zero key");
        to(&m, TOP).refused("an x above the prime");
    }
}

// --- The coin and its successor ---

#[test]
fn the_successor_holds_the_next_state_and_the_token() {
    for ok in all_paths() {
        type Change = fn(&mut Minter);
        let changes: [(&str, Change); 12] = [
            ("another token", |a| a.token[0] ^= 1),
            ("another commission", |a| a.bps += 1),
            ("another burial", |a| a.bury -= 1),
            ("another chain", |a| a.genesis[31] ^= 1),
            ("another key", |a| a.key = xonly("k9")),
            ("an epoch more", |a| a.epoch += 1),
            ("an epoch less", |a| a.epoch -= 1),
            ("another floor", |a| a.min += 1),
            ("another greatest height", |a| a.seen += 1),
            ("another root", |a| a.root[0] ^= 1),
            ("a slot more", |a| a.next += 1),
            ("a slot less", |a| a.next -= 1),
        ];
        for (why, change) in changes {
            ok.leaving(change).refused(why);
        }
        ok.with(|s| s.tx.output[0].script_pubkey = s.m.script()).refused("the state it had");
        ok.with(|s| s.tx.output[0].script_pubkey = p2wpkh("thief")).refused("the token to a wallet");
        ok.with(|s| s.tx.output[0].script_pubkey = Script::new()).refused("the token as a fee");
        for v in [0, 2] {
            ok.with(|s| s.tx.output[0].value = Amount::Explicit(v)).refused("another amount of the token");
        }
        ok.with(|s| s.tx.output[0].asset = Asset::Explicit(seq())).refused("another asset");
        ok.with(|s| s.tx.output[0].nonce = nonce()).refused("a nonce");
        for (a, v) in [(true, false), (false, true), (true, true)] {
            ok.with(|s| s.tx.output[0] = blinded(&s.tx.output[0], a, v)).refused("a blinded token");
        }
        ok.with(|s| s.tx.output.swap(0, 1)).refused("the successor at output 1");
        ok.with(|s| s.tx.output.clear()).refused("no outputs");
    }
    // A key rotation that also resets the tree, and a rotation that keeps it.
    let m = Minter::midway();
    rotate_key(&m).leaving(|a| (a.root, a.next) = (h32(&NULLIFIER["null_root_init"]), 1)).refused("the tree reset");
    rotate(&m).leaving(|a| (a.root, a.next) = (m.root, m.next)).refused("the tree kept");
    rotate(&m).leaving(|a| a.min = m.min).refused("the floor kept");
    rotate(&m).leaving(|a| a.key = m.key).refused("the key kept");
    rotate_to(&m.with(|m| m.epoch = u32::MAX), xonly("k1"), 900_100).refused("an epoch that wraps");
    rotate_to(&m.with(|m| m.epoch = u32::MAX - 1), xonly("k1"), 900_100).accepted();
}

#[test]
fn the_witness_states_the_coins_own_terms() {
    type Change = fn(&mut Minter);
    let changes: [(&str, Change); 10] = [
        ("another commission", |m| m.bps += 1),
        ("another burial", |m| m.bury += 1),
        ("another chain", |m| m.genesis[0] ^= 1),
        ("another key", |m| m.key = xonly("k1")),
        ("another epoch", |m| m.epoch += 1),
        ("another floor", |m| m.min -= 1),
        ("another greatest height", |m| m.seen -= 1),
        ("another slot count", |m| m.next += 1),
        ("the heights swapped", |m| std::mem::swap(&mut m.min, &mut m.seen)),
        ("the parameters swapped", |m| std::mem::swap(&mut m.bps, &mut m.bury)),
    ];
    // Each spend is built whole from the changed terms, and only the coin it
    // spends holds the others.
    let (m, b) = (Minter::midway(), batch());
    let builds: [fn(&Minter, &Batch) -> Spend; 3] = [mint, |m, _| rotate_key(m), |m, _| rotate(m)];
    for build in builds {
        let ok = build(&m, &b);
        ok.accepted();
        for (why, change) in changes {
            let lie = build(&m.with(change), &b);
            let signer = if lie.m.key == m.key { "k0" } else { "k1" };
            let lie = lie.with(|s| s.signer = key(signer));
            lie.with(|s| {
                s.utxos[0].script_pubkey = ok.utxos[0].script_pubkey.clone();
                s.control_block = ok.control_block.clone();
            }).refused(why);
        }
    }
    // Another root, with paths that prove every step against it.
    let (ok, lie) = (mint(&m, &b), mint(&m, &b.with(|b| b.lo[0] ^= 1)));
    assert_ne!(ok.m.root, lie.m.root);
    lie.accepted();
    let held = |lie: Spend, ok: &Spend| lie.with(|s| {
        s.utxos[0].script_pubkey = ok.utxos[0].script_pubkey.clone();
        s.control_block = ok.control_block.clone();
    });
    held(lie, &ok).refused("another root");
    for to in [rotate_key, rotate] {
        held(to(&m.with(|m| m.root[31] ^= 1)), &to(&m)).refused("another root");
    }
    // The chain is the one that runs the program.
    for ok in all_paths() {
        ok.with(|s| s.chain = h("another chain")).refused("another chain");
    }
}

#[test]
fn the_coin_is_input_0_and_one_atom_of_the_token() {
    for ok in all_paths() {
        for v in [0, 2] {
            ok.with(|s| s.utxos[0].value = Amount::Explicit(v)).refused("another amount");
        }
        ok.with(|s| s.utxos[0].asset = Asset::Explicit(seq())).refused("another asset");
        for (a, v) in [(true, false), (false, true), (true, true)] {
            ok.with(|s| s.utxos[0] = blinded(&s.utxos[0], a, v)).refused("a blinded coin");
        }
        ok.with(|s| {
            s.annex = Some(vec![1, 2, 3]);
            s.tx.input[0].witness.script_witness = vec![vec![], vec![0x50, 1, 2, 3]];
        }).refused("an annex");
        ok.with(|s| {
            s.tx.input.insert(0, input("first"));
            s.utxos.insert(0, out(seq(), 5, p2wpkh("relayer")));
            s.current = 1;
        }).refused("the coin at input 1");
        let cb = ok.control_block.serialize();
        ok.with(|s| s.control_block = ControlBlock::from_slice(&[&cb[..], &h("leaf")].concat()).unwrap())
            .refused("another leaf in its tree");
        let owned = [&cb[..1], &xonly("owner"), &cb[33..]].concat();
        ok.with(|s| s.control_block = ControlBlock::from_slice(&owned).unwrap()).refused("another internal key");
        ok.with(|s| s.control_block = ControlBlock::from_slice(&cb[..33]).unwrap()).refused("no data leaf");
    }
}

#[test]
fn every_input_is_clean() {
    for ok in all_paths() {
        let n = ok.tx.input.len();
        for i in 1..n {
            ok.with(|s| s.tx.input[i].asset_issuance.amount = Amount::Explicit(1)).refused("an issuance");
            ok.with(|s| s.tx.input[i].asset_issuance = reissuance(credit_of("another").entropy, 1))
                .refused("a reissuance");
            ok.with(|s| s.tx.input[i].witness.script_witness = vec![vec![1], vec![0x50, 7]]).refused("an annex");
            ok.with(|s| s.tx.input[i].witness.script_witness = vec![vec![1], vec![0x51, 7]]).accepted();
        }
        let filled = |n: usize| ok.with(|s| {
            while s.tx.input.len() < n {
                s.tx.input.push(input(&format!("extra {}", s.tx.input.len())));
                s.utxos.push(out(seq(), 1, p2wpkh("relayer")));
            }
        });
        filled(16).accepted();
        filled(16).with(|s| s.tx.input[15].asset_issuance.amount = Amount::Explicit(1)).refused("an issuance, last");
        filled(16).with(|s| s.tx.input[15].witness.script_witness = vec![vec![1], vec![0x50]]).refused("an annex, last");
        filled(17).refused("17 inputs");
        // A funding coin may be confidential: consensus balances it.
        ok.with(|s| s.utxos[n - 1] = blinded(&s.utxos[n - 1], true, true)).accepted();
    }
}

// --- The verifiers' scripts, run by the rules of the node's opcodes ---

/// What the records of input 1 and the transaction give a verifier.
#[derive(Clone)]
struct Chain {
    /// Height, creation anchor, txid and output scripts of the proven payment.
    payment: Option<(u32, u32, H32, Vec<Vec<u8>>)>,
    floor: Option<u32>,
    asset: (u8, H32),
}

/// A script number's shortest bytes.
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

/// Runs a verifier's leaf on an empty stack; the spend stands when it leaves
/// exactly one true item. Only the opcodes the leaves hold, as
/// `doc/tapscript_opcodes.md` and `doc/sequentia/bitcoin-payment-proof.md` of
/// the node give them.
fn execute(script: &[u8], chain: &Chain) -> Result<(), &'static str> {
    let mut stack: Vec<Vec<u8>> = Vec::new();
    let mut at = 0;
    while at < script.len() {
        let op = script[at];
        at += 1;
        let mut pop = || stack.pop().ok_or("an empty stack");
        match op {
            0x00 => stack.push(vec![]),
            0x01..=0x4b => {
                stack.push(script.get(at..at + usize::from(op)).ok_or("a short push")?.to_vec());
                at += usize::from(op);
            }
            0x4f => stack.push(vec![0x81]),
            0x51..=0x60 => stack.push(vec![op - 0x50]),
            0x75 => {
                pop()?;
            }
            0x88 => {
                if pop()? != pop()? {
                    return Err("OP_EQUALVERIFY");
                }
            }
            0xa8 => {
                let x = pop()?;
                stack.push(sha(&[&x]).to_vec());
            }
            0xc8 => {
                if read_num(&pop()?)? != 0 {
                    return Err("an input this model has not");
                }
                stack.push(chain.asset.1.to_vec());
                stack.push(vec![chain.asset.0]);
            }
            0xe1 => {
                let x: [u8; 8] = pop()?.try_into().map_err(|_| "not 8 bytes")?;
                let n = script_num(i64::from_le_bytes(x));
                if n.len() > 4 {
                    return Err("OP_LE64TOSCRIPTNUM");
                }
                stack.push(n);
            }
            0xe2 => {
                let x: [u8; 4] = pop()?.try_into().map_err(|_| "not 4 bytes")?;
                stack.push(u64::from(u32::from_le_bytes(x)).to_le_bytes().to_vec());
            }
            0xe5 => {
                let (height, anchor, ..) = chain.payment.as_ref().ok_or("no payment proof")?;
                stack.push(script_num(i64::from(*height)));
                stack.push(script_num(i64::from(*anchor)));
            }
            0xe6 => {
                let (_, _, txid, outputs) = chain.payment.as_ref().ok_or("no payment proof")?;
                match read_num(&pop()?)? {
                    2 => stack.push(txid.to_vec()),
                    0 => {
                        let i = usize::try_from(read_num(&pop()?)?).map_err(|_| "a negative index")?;
                        let spk = outputs.get(i).ok_or("no such output")?;
                        stack.push(546u64.to_le_bytes().to_vec());
                        match spk[..] {
                            [v @ (0 | 0x51..=0x60), n @ 2..=40, ..] if spk.len() == 2 + usize::from(n) => {
                                stack.push(spk[2..].to_vec());
                                stack.push(script_num(i64::from(if v == 0 { 0 } else { v - 0x50 })));
                            }
                            _ => {
                                stack.push(sha(&[spk]).to_vec());
                                stack.push(script_num(-1));
                            }
                        }
                    }
                    _ => return Err("a selector this model has not"),
                }
            }
            0xe7 => {
                let n = read_num(stack.last().ok_or("an empty stack")?)?;
                if chain.floor.map(i64::from) != Some(n) {
                    return Err("OP_CHECKANCHORHEIGHTVERIFY");
                }
            }
            _ => return Err("an opcode this model has not"),
        }
    }
    if stack == [vec![1]] { Ok(()) } else { Err("the stack is not one true item") }
}

fn payment_outputs(recipient: &H32, m_pay: u32) -> Vec<Vec<u8>> {
    let mut all: Vec<Vec<u8>> = (0..m_pay).map(|i| p2wpkh(&format!("staker {i}")).into_bytes()).collect();
    all.push([&[0x6a, 0x20][..], recipient].concat());
    all.push(p2wpkh("maker").into_bytes());
    all
}

#[test]
fn the_payment_verifier_needs_the_batch_the_burial_and_the_coin() {
    let r = batch().recipient_hash();
    let t = token();
    for (height, bury, m_pay) in [(900_020, 6, 17), (0, 1, 0), (127, 2, 127), (128, 129, 128), (255, 6, 1),
        (0x7fff, 2, 2), (0x80_0000, 1, 3), (MAX_HEIGHT - 5, 6, 256)]
    {
        let floor = height + bury - 1;
        let script = payment_script(&t, height, floor, &batch().txid, m_pay, &r);
        let chain = Chain {
            payment: Some((height, 899_000, batch().txid, payment_outputs(&r, m_pay))),
            floor: Some(floor),
            asset: (1, t),
        };
        execute(&script, &chain).unwrap();
        let refused = |why: &str, change: &dyn Fn(&mut Chain)| {
            let mut c = chain.clone();
            change(&mut c);
            assert!(execute(&script, &c).is_err(), "{why}");
        };
        refused("no coin of the token at input 0", &|c| c.asset.1[0] ^= 1);
        refused("a blinded token at input 0", &|c| c.asset.0 = 0x0a);
        refused("no payment", &|c| c.payment = None);
        refused("no burial", &|c| c.floor = None);
        refused("another burial", &|c| c.floor = Some(floor ^ 1));
        refused("another block", &|c| c.payment.as_mut().unwrap().0 ^= 1);
        refused("another transaction", &|c| c.payment.as_mut().unwrap().2[31] ^= 1);
        let at = m_pay as usize;
        let spk = |why: &str, spk: Vec<u8>| refused(why, &|c| c.payment.as_mut().unwrap().3[at] = spk.clone());
        spk("another recipient", [&[0x6a, 0x20][..], &h("other")].concat());
        spk("the recipient in a push of another form", [&[0x6a, 0x4c, 0x20][..], &r].concat());
        spk("a byte after the recipient", [&[0x6a, 0x20][..], &r, &[0]].concat());
        spk("the recipient as a witness program", [&[0x51, 0x20][..], &r].concat());
        refused("the output one place on", &|c| c.payment.as_mut().unwrap().3.insert(0, vec![0x51]));
        refused("no such output", &|c| c.payment.as_mut().unwrap().3.truncate(at));
    }
    // An index or a height past a script number's 4 bytes never opens.
    for n in [0x8000_0000u32, u32::MAX] {
        let chain = Chain { payment: Some((900_020, 1, batch().txid, payment_outputs(&r, 3))), floor: Some(900_025), asset: (1, t) };
        assert!(execute(&payment_script(&t, 900_020, 900_025, &batch().txid, n, &r), &chain).is_err());
        assert!(execute(&payment_script(&t, n, 900_025, &batch().txid, 3, &r), &chain).is_err());
    }
}

#[test]
fn the_burial_verifier_needs_the_burial_and_the_coin() {
    let t = token();
    for floor in [0, 1, 127, 128, 900_105, MAX_HEIGHT] {
        let script = burial_script(&t, floor);
        let chain = Chain { payment: None, floor: Some(floor), asset: (1, t) };
        execute(&script, &chain).unwrap();
        for bad in [
            Chain { floor: None, ..chain.clone() },
            Chain { floor: Some(floor ^ 1), ..chain.clone() },
            Chain { asset: (1, h("other")), ..chain.clone() },
            Chain { asset: (0x0b, t), ..chain.clone() },
        ] {
            assert!(execute(&script, &bad).is_err());
        }
    }
}

// --- The pruned programs ---

/// The name of a spend's pruned program in `fills.json`.
fn fill_name(s: &Spend) -> &'static str {
    match s.action {
        Mint if s.tx.output.len() as u64 == 1 + s.tx.output.iter().filter(|o| o.asset == Asset::Explicit(CREDIT.asset)).count() as u64 => "mint_shards_only",
        Mint => "mint",
        RotateKey => "rotate_key",
        Rotate => "rotate",
    }
}

#[test]
fn fills_hold_the_program_of_every_spend() {
    let m = Minter::midway();
    let other = Minter { bps: 9_999, bury: 1, genesis: h("chain 2"), epoch: 0, min: 0, seen: 0, next: 1, ..m.clone() };
    let first = batch().with(|b| (b.slot, b.height, b.paid, b.m_pay) = (0, 0, MAX_PAID, 1));
    let last = batch().with(|b| b.slot = SLOTS - 2);
    let crowd = |s: Spend| s.with(|s| {
        while s.tx.input.len() < 16 {
            s.tx.input.push(input(&format!("extra {}", s.tx.input.len())));
            s.utxos.push(out(seq(), 1, p2wpkh("relayer")));
        }
    });
    let mut spends = vec![
        mint(&other, &first),
        mint_over(&other, &first, 1).with(|s| s.tx.output.truncate(2)),
        mint(&m.with(|m| m.next = SLOTS - 1), &last),
        mint(&m, &batch().with(|b| b.height = 900_001)),
        rotate_key(&other),
        rotate_to(&other, xonly("k0"), 1),
    ];
    for k in [1, 3, 16, 29] {
        spends.push(mint_over(&m, &batch(), k));
        spends.push(mint_over(&m, &batch(), k).with(|s| s.tx.output.truncate(k as usize + 1)));
        spends.push(crowd(mint_over(&m, &batch(), k)));
    }
    spends.push(mint_over(&m, &batch(), 31).with(|s| s.tx.output.truncate(32)));
    for s in [rotate_key(&m), rotate(&m)] {
        spends.push(crowd(s.clone()));
        spends.push(s);
    }
    let mut paths = Map::new();
    for s in &spends {
        let (name, ran) = (fill_name(s), s.accepted());
        assert_eq!(hex(&ran.witness), hex(&s.witness_bytes()), "{name}: another witness");
        // The node gives this much for the stack, and there is no annex to buy more.
        assert!(ran.cost_wu <= SEQUENTIA_BUDGET.earned(ran.stack()), "{name} needs an annex");
        let fill = json!({"program": hex(&ran.program), "program_bytes": ran.program.len(), "signature": false});
        match paths.insert(name.into(), fill.clone()) {
            Some(held) => assert_eq!(held, fill, "{name} depends on more than its name"),
            None => println!("{name}: program {} B, witness {} B, stack {} B, cost {} WU, budget {} WU",
                ran.program.len(), ran.witness.len(), ran.stack(), ran.cost_wu, SEQUENTIA_BUDGET.earned(ran.stack())),
        }
    }
    assert_eq!(paths.len(), 4);
    let fills = json!({"fills": 1, "cmr": cmr(), "template_hash": DESCRIPTOR.template_hash, "paths": paths});
    let file = format!("{DIR}/fills.json");
    if std::env::var("UPDATE_BTC_CREDIT_MINTER_FILLS").as_deref() == Ok("1") {
        std::fs::write(&file, serde_json::to_string_pretty(&fills).unwrap() + "\n").unwrap();
    }
    assert_eq!(json_file("fills.json"), fills);
}

/// The key whose x-only public key is the generator's x.
fn key_of_generator() -> Keypair {
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&number(1)).unwrap())
}

#[test]
fn the_documented_example_holds() {
    // docs/seqdex-btc-credit-minter.md, "An example".
    let doc = std::fs::read_to_string(DOC).unwrap();
    let shown = |what: &str, value: String| {
        println!("{what}: {value}");
        assert!(doc.contains(&value), "the document has another {what}");
    };
    let generator = key_of_generator().x_only_public_key().0.serialize();
    let m = Minter::genesis().with(|m| m.key = generator);
    let step = &NULLIFIER["steps"][0];
    let b = Batch { paid: 50_000, m_pay: 3, ..step_batch(step, 900_020) };
    let s = mint_at(&m, &b, proof(&step["slot_path"]), proof(&step["next_path"]), 1)
        .with(|s| s.signer = key_of_generator());
    s.accepted();
    assert_eq!(allowance(b.paid, m.bps), 100_000_000);
    shown("token", hex(&m.token));
    shown("credit", hex(&id(CREDIT.asset)));
    shown("chain", hex(&m.genesis));
    shown("key", hex(&m.key));
    shown("genesis data leaf", hex(&m.data()));
    shown("genesis script", hex(m.script().as_bytes()));
    shown("txid", hex(&b.txid));
    shown("recipient", hex(&b.recipient_hash()));
    shown("recipient script", hex(b.recipient.as_bytes()));
    shown("payment leaf", hex(&payment_script(&m.token, b.height, 900_025, &b.txid, b.m_pay, &b.recipient_hash())));
    shown("payment script", hex(s.utxos[1].script_pubkey.as_bytes()));
    shown("digest", hex(&s.digest));
    shown("middle root", step["mid_root"].as_str().unwrap().into());
    shown("next root", hex(&s.after.root));
    shown("next script", hex(s.after.script().as_bytes()));
    let r = rotate_to(&s.after, generator, 900_100);
    r.with(|s| s.signer = key_of_generator()).accepted();
    shown("burial leaf", hex(&burial_script(&m.token, 900_105)));
    shown("burial script", hex(r.utxos[1].script_pubkey.as_bytes()));
    shown("rotation digest", hex(&r.digest));
    shown("rotated script", hex(r.after.script().as_bytes()));

    let n = |v: usize| if v < 1_000 { v.to_string() } else { format!("{},{:03}", v / 1_000, v % 1_000) };
    let leaf = &DESCRIPTOR.template["tree"]["branch"][0]["simplicity"];
    shown("size", format!("| {} bytes |", n(PROGRAM.commit().to_vec_without_witness().len())));
    shown("cost", format!("| {} WU |", n(leaf["max_cost_wu"].as_u64().unwrap() as usize)));
    shown("CMR", cmr());
    shown("template hash", DESCRIPTOR.template_hash.clone());
    shown("source hash", leaf["source_sha256"].as_str().unwrap().into());
    shown("empty root", NULLIFIER["null_root_init"].as_str().unwrap().into());
    for tag in [MINT_TAG, ROTATE_KEY_TAG, ROTATE_TAG] {
        shown(tag, hex(&h(tag)));
    }
    for (name, ran) in [("mint", s.accepted()), ("rotate_key", rotate_key(&m.with(|m| m.key = xonly("k0"))).accepted()),
        ("rotate", rotate(&m.with(|m| m.key = xonly("k0"))).accepted())]
    {
        shown(name, format!("| `{name}` | {} | {} | {} | {} |", n(ran.program.len()), n(ran.witness.len()),
            n(ran.stack() as usize), n(ran.cost_wu as usize)));
    }
}
