//! `seqdex/lmr-vault` version 2 (`templates/seqdex_lmr_vault_2`): claims from
//! trees of 16 to 48 levels into `seqdex/lmr-vest` version 2, run on the Bit
//! Machine. Every refusal is one change away from a spend that is accepted.
//!
//! `UPDATE_LMR_VAULT_2_FILLS=1 cargo test --test seqdex_lmr_vault_2` rewrites
//! `fills.json`.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, LazyLock};

use secp256k1::{Keypair, Message, Scalar, Secp256k1, SecretKey, XOnlyPublicKey};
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

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../templates/seqdex_lmr_vault_2");
const VEST_V1_CMR: &str = "77597fe6217434aa8daf20ec2bbfdfabce8e8d028a2ac60354e27e21438cc091";
const VEST_V2_CMR: &str = "4449e239c915fbd0afa2bbe33204404986bc37ec251a015fbd299e9b2fc47953";

const EPOCH_BLOCKS: u32 = 1_440;
const LOCK: u32 = 259_200;
const DURATION: u32 = 518_400;
/// The latest claim start whose vest still ends below 500,000,000.
const LAST_START: u32 = 499_999_999 - DURATION;
const SPONSOR: u64 = 50_000;
const EMPTY: [u8; 32] = [0; 32];

static PROGRAM: LazyLock<CompiledProgram> = LazyLock::new(|| {
    let raw = std::fs::read_to_string(format!("{DIR}/seqdex_lmr_vault_2.simf")).unwrap();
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

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    sha256::Hash::hash(&parts.concat()).to_byte_array()
}

fn h(label: &str) -> [u8; 32] {
    sha(&[label.as_bytes()])
}

fn key(label: &str) -> Keypair {
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&h(label)).unwrap())
}

fn xonly(label: &str) -> [u8; 32] {
    key(label).x_only_public_key().0.serialize()
}

fn asset(label: &str) -> Asset {
    Asset::Explicit(AssetId::from_slice(&h(label)).unwrap())
}

/// `P2TR(NUMS, TapBranch(TapLeaf_0xbe(cmr), H_TapData(data)))`, put together
/// here and not by the program or the descriptor.
fn covenant(cmr: &str, data: &[u8]) -> (Script, ControlBlock) {
    let tagged = |tag: &str, parts: &[&[u8]]| sha(&[&h(tag), &h(tag), &parts.concat()]);
    let leaf = tagged("TapLeaf/elements", &[&[0xbe, 32], &unhex(cmr)]);
    let sibling = tagged("TapData", &[data]);
    let root = tagged("TapBranch/elements", &[&leaf.min(sibling), &leaf.max(sibling)]);
    let nums = unhex(NUMS_KEY);
    let tweak = tagged("TapTweak/elements", &[&nums, &root]);
    let (output, parity) = XOnlyPublicKey::from_slice(&nums)
        .unwrap()
        .add_tweak(&Secp256k1::new(), &Scalar::from_be_bytes(tweak).unwrap())
        .unwrap();
    let cb = [&[0xbe | parity.to_u8()][..], &nums, &sibling].concat();
    let spk = Script::from([&[0x51, 0x20][..], &output.serialize()].concat());
    (spk, ControlBlock::from_slice(&cb).unwrap())
}

// --- The tree ---

fn award_leaf(epoch: u32, maker: &[u8; 32], amount: u64) -> [u8; 32] {
    sha(&[b"LMR", &epoch.to_be_bytes(), maker, &amount.to_be_bytes()])
}

fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    sha(&[&[1], left, right])
}

/// The root of a tree of `depth` levels that is empty but for `leaves`, and the
/// 48 siblings of position `at`, the ones past the depth zero.
fn fold(leaves: &BTreeMap<u64, [u8; 32]>, depth: u8, mut at: u64) -> ([u8; 32], [[u8; 32]; 48]) {
    let (mut row, mut empty, mut siblings) = (leaves.clone(), EMPTY, [EMPTY; 48]);
    for l in 0..depth {
        let get = |i: u64| *row.get(&i).unwrap_or(&empty);
        if let Some(s) = siblings.get_mut(usize::from(l)) {
            *s = get(at ^ 1);
        }
        row = row.keys().map(|i| (i >> 1, node(&get(i & !1), &get(i | 1)))).collect();
        empty = node(&empty, &empty);
        at >>= 1;
    }
    (*row.get(&0).unwrap_or(&empty), siblings)
}

// --- The vault ---

#[derive(Clone)]
struct Vault {
    genesis: u32,
    cliff: u32,
    epoch: u32,
    depth: u8,
    root: [u8; 32],
}

impl Vault {
    fn state(&self) -> [u8; 32] {
        sha(&[&h("SEQ"), &self.genesis.to_be_bytes(), &self.cliff.to_be_bytes(),
            &self.epoch.to_be_bytes(), &[self.depth], &self.root])
    }

    fn script(&self) -> (Script, ControlBlock) {
        covenant(&sequentia_contracts::cmr_hex(&PROGRAM), &self.state())
    }

    /// Wraps where the program refuses, so that only its own check can refuse.
    fn start(&self) -> u32 {
        self.genesis.wrapping_add(self.cliff).wrapping_add(self.epoch.wrapping_mul(EPOCH_BLOCKS))
    }

    fn vest_terms(&self, maker: &[u8; 32], amount: u64) -> Vec<u8> {
        let start = self.start();
        [&h("SEQ")[..], maker, &amount.to_be_bytes(), &start.to_be_bytes(),
            &start.wrapping_add(DURATION).to_be_bytes(), &start.wrapping_add(LOCK).to_be_bytes()].concat()
    }

    fn vest(&self, cmr: &str, maker: &[u8; 32], amount: u64) -> Script {
        covenant(cmr, &self.vest_terms(maker, amount)).0
    }
}

/// An epoch: the vault's terms and the awards, by leaf index.
#[derive(Clone)]
struct Epoch {
    vault: Vault,
    leaves: BTreeMap<u64, [u8; 32]>,
}

impl Epoch {
    /// The award of `amount` to "maker" at `index`, beside an award to another
    /// maker on each side of it and one at the far end of the tree.
    fn new(depth: u8, index: u64, amount: u64) -> Self {
        Self::at(100, 43_200, 3, depth, index, amount)
    }

    fn at(genesis: u32, cliff: u32, epoch: u32, depth: u8, index: u64, amount: u64) -> Self {
        let last = (1u64 << depth) - 1;
        let mut leaves = BTreeMap::new();
        for i in [0, index ^ 1, index ^ 2, last] {
            leaves.insert(i, award_leaf(epoch, &xonly("other"), 7));
        }
        leaves.insert(index, award_leaf(epoch, &xonly("maker"), amount));
        let root = fold(&leaves, depth, 0).0;
        Epoch { vault: Vault { genesis, cliff, epoch, depth, root }, leaves }
    }

    fn of(depth: u8, leaves: BTreeMap<u64, [u8; 32]>) -> Self {
        let root = fold(&leaves, depth, 0).0;
        Epoch { vault: Vault { genesis: 100, cliff: 43_200, epoch: 3, depth, root }, leaves }
    }

    fn with(&self, change: impl FnOnce(&mut Vault)) -> Self {
        let mut e = self.clone();
        change(&mut e.vault);
        e
    }

    /// The epoch with the leaf at `index` spent.
    fn spent(&self, index: u64) -> Self {
        let mut e = self.clone();
        e.leaves.insert(index, EMPTY);
        e.vault.root = fold(&e.leaves, e.vault.depth, 0).0;
        e
    }
}

// --- One spend ---

#[derive(Clone)]
struct Spend {
    vault: Vault,
    index: u64,
    maker: [u8; 32],
    amount: u64,
    siblings: [[u8; 32]; 48],
    tx: Transaction,
    utxos: Vec<TxOut>,
    signer: Keypair,
    control_block: ControlBlock,
    annex: Option<Vec<u8>>,
    current: u32,
}

fn out(amount: u64, script_pubkey: Script) -> TxOut {
    TxOut {
        asset: asset("SEQ"),
        value: Amount::Explicit(amount),
        nonce: Nonce::Null,
        script_pubkey,
        witness: TxOutWitness::default(),
    }
}

fn fee(amount: u64) -> TxOut {
    out(amount, Script::new())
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

fn nonce() -> Nonce {
    let sk = ZkpSecretKey::from_slice(&h("nonce")).unwrap();
    Nonce::Confidential(ZkpPublicKey::from_secret_key(&Default::default(), &sk))
}

/// The claim by "maker" of `amount` at `index` from a vault holding `balance`.
fn claim(e: &Epoch, index: u64, amount: u64, balance: u64) -> Spend {
    claim_by(e, "maker", index, amount, balance)
}

fn claim_by(e: &Epoch, who: &str, index: u64, amount: u64, balance: u64) -> Spend {
    let (vault, maker) = (e.vault.clone(), xonly(who));
    let (spk, control_block) = vault.script();
    let vest = out(amount, vault.vest(VEST_V2_CMR, &maker, amount));
    let output = match balance.saturating_sub(amount) {
        0 => vec![vest],
        rest => vec![out(rest, e.spent(index).vault.script().0), vest],
    };
    Spend {
        index,
        maker,
        amount,
        siblings: fold(&e.leaves, vault.depth, index).1,
        tx: Transaction {
            version: 2,
            lock_time: LockTime::from_consensus(vault.start()),
            input: vec![input("vault")],
            output,
        },
        utxos: vec![out(balance, spk)],
        signer: key(who),
        control_block,
        annex: None,
        current: 0,
        vault,
    }
}

impl Spend {
    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut s = self.clone();
        change(&mut s);
        s
    }

    /// A second input, with its whole amount as the fee.
    fn sponsored(&self) -> Self {
        self.with(|s| {
            s.tx.input.push(input("sponsor"));
            s.utxos.push(out(SPONSOR, wallet()));
            s.tx.output.push(fee(SPONSOR));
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
            BlockHash::all_zeros(),
        );
        let digest = env.c_tx_env().sighash_all().to_byte_array();
        let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest(digest), &self.signer);
        let v = &self.vault;
        let hash = |b: &[u8]| format!("0x{}", hex(b));
        let siblings: Vec<String> = self.siblings.iter().map(|s| hash(s)).collect();
        let mut w = Map::new();
        for (name, value, ty) in [
            ("ASSET", hash(&h("SEQ")), "u256"),
            ("H_GENESIS", v.genesis.to_string(), "u32"),
            ("CLIFF_BLOCKS", v.cliff.to_string(), "u32"),
            ("EPOCH_ID", v.epoch.to_string(), "u32"),
            ("DEPTH", v.depth.to_string(), "u8"),
            ("MERKLE_ROOT", hash(&v.root), "u256"),
            ("LEAF_INDEX", self.index.to_string(), "u64"),
            ("MAKER_PUBKEY", hash(&self.maker), "Pubkey"),
            ("CLAIM_AMOUNT", self.amount.to_string(), "u64"),
            ("SIBLINGS", format!("[{}]", siblings.join(", ")), "[u256; 48]"),
            ("SIG", hash(&sig.serialize()), "Signature"),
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
    fn refused(&self, why: &str) {
        assert!(self.run().is_err(), "accepted: {why}");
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

// --- Tests ---

/// An award at index 5 of a 24-level tree: 5,000 atoms from a vault of 9,000.
fn plain() -> (Epoch, Spend) {
    let e = Epoch::new(24, 5, 5_000);
    let s = claim(&e, 5, 5_000, 9_000);
    (e, s)
}

/// The claim that keeps a vault and the one that empties it, each accepted.
fn both() -> [Spend; 2] {
    let (e, s) = plain();
    let all = [s, claim(&e, 5, 5_000, 5_000)];
    for s in &all {
        s.accepted();
        s.sponsored().accepted();
    }
    all
}

#[test]
fn the_covenants_here_are_the_templates() {
    DESCRIPTOR.validate(Path::new(DIR)).unwrap();
    assert_eq!(DESCRIPTOR.template["internal_key"], NUMS_KEY);
    // Every address vector is the state its name gives.
    let held: Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{DIR}/vectors.json")).unwrap()).unwrap();
    let held = held["addresses"].as_array().unwrap();
    let states = |v: &Value| (v["name"].clone(), v["slots"]["STATE"].clone());
    let examples = example_vaults();
    assert_eq!(held.iter().map(states).collect::<Vec<_>>(),
        examples.iter().map(|(n, v)| (json!(n), json!(hex(&v.state())))).collect::<Vec<_>>());
    for (v, (_, vault)) in held.iter().zip(examples) {
        let (spk, cb) = vault.script();
        assert_eq!(v["script_pubkey"], hex(spk.as_bytes()));
        assert_eq!(v["leaves"]["vault"]["control_block"], hex(&cb.serialize()));
    }
    // Two address vectors of seqdex/lmr-vest version 2, from its vectors.json.
    for (data, spk) in [
        ("6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817980000000000002ee0000f424000172b40001336c0",
         "5120b24fdb5c915494cbaac1e6f351ffc099c078a0ae0928437a68e5f333df322803"),
        ("7902699be42c8a8e46fbbb4501726517e86b22c56a189f7625a6da49081b245179be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817980000000000002ee5008000000087e9000083f480",
         "5120c01083ddbe3bbc4c71ffbe368e577eb2761af2bcf8d31f41a9282ecc3da4eeee"),
    ] {
        assert_eq!(hex(covenant(VEST_V2_CMR, &unhex(data)).0.as_bytes()), spk);
    }
}

/// The vaults of `vectors.json`: both parities and both orders of the leaves.
fn example_vaults() -> Vec<(String, Vault)> {
    let program = covenant_leaf();
    let mut all = Vec::new();
    for (depth, parity, state_first) in
        [(16, 0, true), (24, 1, true), (47, 0, false), (48, 1, false)]
    {
        let (vault, epoch) = (1..)
            .map(|epoch| (Epoch::new(depth, 5, 5_000).with(|v| v.epoch = epoch).vault, epoch))
            .find(|(v, _)| {
                let cb = v.script().1.serialize();
                u8::from(cb[0] & 1 == 1) == parity && (cb[33..] < program[..]) == state_first
            })
            .unwrap();
        let order = if state_first { "state" } else { "vault" };
        all.push((format!("depth {depth}, epoch {epoch}, parity {parity}, {order} first"), vault));
    }
    all
}

/// The hash of this program's leaf.
fn covenant_leaf() -> [u8; 32] {
    let tag = h("TapLeaf/elements");
    sha(&[&tag, &tag, &[0xbe, 32], &unhex(&sequentia_contracts::cmr_hex(&PROGRAM))])
}

#[test]
fn the_documented_example_holds() {
    // docs/seqdex-lmr-vault-2.md, "An example".
    let maker: [u8; 32] =
        unhex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").try_into().unwrap();
    let leaf = award_leaf(3, &maker, 5_000);
    let mut vault = Epoch::of(16, BTreeMap::from([(5, leaf)])).vault;
    let doc = std::fs::read_to_string(
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/seqdex-lmr-vault-2.md")).unwrap();
    let shown = |what: &str, value: String| {
        println!("{what}: {value}");
        assert!(doc.contains(&value), "the document has another {what}");
    };
    shown("leaf", hex(&leaf));
    shown("root", hex(&vault.root));
    shown("state", hex(&vault.state()));
    shown("vault script", hex(vault.script().0.as_bytes()));
    shown("vest script", hex(vault.vest(VEST_V2_CMR, &maker, 5_000).as_bytes()));
    vault.root = fold(&BTreeMap::from([(5, EMPTY)]), 16, 0).0;
    shown("next root", hex(&vault.root));
    let bytes = PROGRAM.commit().to_vec_without_witness().len();
    shown("size", format!("| {},{:03} bytes |", bytes / 1_000, bytes % 1_000));
    shown("CMR", sequentia_contracts::cmr_hex(&PROGRAM));
    shown("template hash", DESCRIPTOR.template_hash.clone());
    shown("source hash", DESCRIPTOR.template["tree"]["branch"][0]["simplicity"]["source_sha256"]
        .as_str().unwrap().into());
}

#[test]
fn claims_at_every_depth_keep_or_empty_the_vault() {
    for depth in [16, 24, 48] {
        let last = (1u64 << depth) - 1;
        for index in [0, 5, last] {
            let e = Epoch::new(depth, index, 5_000);
            claim(&e, index, 5_000, 5_001).accepted();
            claim(&e, index, 5_000, 5_000).accepted();
        }
    }
}

#[test]
fn claims_follow_one_another_along_the_vault() {
    // Three makers empty a vault; each spends the root the last one left.
    for depth in [16, 48] {
        let far = (1u64 << depth) - 2;
        let awards = [("ann", 2, 1), ("bob", 3, 400), ("cyd", far, 30_000)];
        let leaves = awards.iter().map(|&(w, i, r)| (i, award_leaf(3, &xonly(w), r))).collect();
        let mut e = Epoch::of(depth, leaves);
        let mut balance = 30_401;
        for (who, index, r) in awards {
            let s = claim_by(&e, who, index, r, balance);
            s.accepted();
            balance -= r;
            let next = e.spent(index);
            if balance > 0 {
                assert_eq!(s.tx.output[0].script_pubkey, next.vault.script().0);
                // The same award again, with the proof the new tree gives it.
                claim_by(&next, who, index, r, balance.max(r + 1)).refused("a leaf already spent");
            }
            // The next maker's proof from before this claim is out of date.
            e = next;
        }
        assert_eq!(balance, 0);
    }
}

#[test]
fn large_balances_are_claimed_in_full() {
    for (amount, balance) in [(u64::MAX, u64::MAX), (1, u64::MAX), (u64::MAX - 1, u64::MAX), (1, 1)] {
        claim(&Epoch::new(16, 5, amount), 5, amount, balance).accepted();
    }
}

#[test]
fn the_depth_is_from_16_to_48() {
    for depth in [16, 48] {
        claim(&Epoch::new(depth, 5, 5_000), 5, 5_000, 9_000).accepted();
    }
    for depth in [3, 15, 49] {
        claim(&Epoch::new(depth, 5, 5_000), 5, 5_000, 9_000).refused("a depth out of range");
    }
    // A root of 48 levels under a greater depth, and a bare leaf as the root.
    let e = Epoch::new(48, 5, 5_000);
    for depth in [49, 64, 255] {
        let mut s = claim(&e, 5, 5_000, 5_000);
        s.vault.depth = depth;
        (s.utxos[0].script_pubkey, s.control_block) = s.vault.script();
        s.refused("a depth above 48");
    }
    let bare = e.with(|v| (v.depth, v.root) = (0, award_leaf(3, &xonly("maker"), 5_000)));
    let mut s = claim(&bare, 0, 5_000, 5_000);
    s.siblings = [EMPTY; 48];
    s.refused("a depth of zero");
}

#[test]
fn the_index_is_inside_the_tree() {
    for (depth, bits) in [(16, &[16, 17, 47, 48, 63][..]), (24, &[24, 40]), (48, &[48, 55, 63])] {
        for bit in bits {
            // The leaf commits an index past the tree, at the position its low
            // bits name, so the root is right and only the index is not.
            let index = 5 | 1u64 << bit;
            let place = |i: u64| {
                let leaf = award_leaf(3, &xonly("maker"), 5_000);
                let mut s = claim(&Epoch::of(depth, BTreeMap::from([(5, leaf)])), 5, 5_000, 5_000);
                s.index = i;
                s
            };
            place(5).accepted();
            place(index).refused("an index of 2^DEPTH or more");
        }
    }
}

#[test]
fn a_leaf_is_claimed_once_by_its_own_terms() {
    let (e, ok) = plain();
    ok.accepted();
    claim(&e.spent(5), 5, 5_000, 9_000).refused("a spent leaf");
    claim(&e.spent(5), 5, 5_000, 5_000).refused("a spent leaf, emptying the vault");
    ok.with(|s| s.vault.root = e.spent(5).vault.root).refused("a root the coin does not hold");
    // Claims consistent in every way with an award the tree does not hold.
    claim(&e, 5, 4_999, 9_000).refused("another amount");
    claim(&e, 5, 5_001, 9_000).refused("another amount");
    claim(&e, 9, 5_000, 9_000).refused("an empty position");
    claim(&e, 4, 5_000, 9_000).refused("another maker's position");
    claim_by(&e, "thief", 5, 5_000, 9_000).refused("another maker");
    ok.with(|s| s.signer = key("thief")).refused("another signer");
    // Awards of zero, and of more than the vault holds.
    let none = Epoch::new(24, 5, 0);
    claim(&none, 5, 0, 9_000).refused("an award of zero");
    claim(&none, 5, 0, 9_000).with(|s| {
        s.tx.output[1].value = Amount::Explicit(1);
    }).refused("an award of zero, paid one");
    claim(&e, 5, 5_000, 4_999).refused("an award above the balance");
    claim(&e, 5, 5_000, 4_999).with(|s| {
        s.tx.output.insert(0, out(u64::MAX, e.spent(5).vault.script().0));
    }).refused("a remainder that wraps");
    claim(&e, 5, 5_000, 0).refused("an empty coin");
}

#[test]
fn the_proof_is_read_from_the_low_bit_up() {
    for depth in [16, 48] {
        let index = 0b1010_0110_0101;
        let e = Epoch::new(depth, index, 5_000);
        let ok = claim(&e, index, 5_000, 9_000);
        ok.accepted();
        for l in 0..usize::from(depth) {
            ok.with(|s| s.siblings[l][31] ^= 1).refused("a wrong sibling");
        }
        for l in [0, 1, 11, 15, depth - 1] {
            ok.with(|s| s.index ^= 1 << l).refused("a sibling on the other side");
        }
        ok.with(|s| s.siblings.swap(0, 1)).refused("siblings out of order");
        ok.with(|s| s.siblings[..usize::from(depth)].reverse()).refused("siblings from the root down");
        // The siblings past the depth are not read.
        for l in usize::from(depth)..48 {
            if l == usize::from(depth) || l == 47 {
                ok.with(|s| s.siblings[l] = h("any")).accepted();
            }
        }
    }
    // A leaf at a mirrored position fails when folded with the wrong index.
    let index = 5u64;
    let mirrored = index.reverse_bits() >> (64 - 16);
    let leaf = award_leaf(3, &xonly("maker"), 5_000);
    let e = Epoch::of(16, BTreeMap::from([(mirrored, leaf)]));
    let s = claim(&e, mirrored, 5_000, 5_000);
    s.with(|s| s.index = index).refused("a tree folded from the high bit");
    s.accepted();
}

#[test]
fn leaves_have_one_layout() {
    let (maker, r) = (xonly("maker"), 5_000u64.to_be_bytes());
    let e = 3u32.to_be_bytes();
    let i = 5u64.to_be_bytes();
    let run = |leaf| claim(&Epoch::of(16, BTreeMap::from([(5, leaf)])), 5, 5_000, 5_000);
    run(sha(&[b"LMR", &e, &maker, &r])).accepted();
    for (why, leaf) in [
        ("outer leaf prefix", sha(&[&[0], &sha(&[b"LMR", &e, &maker, &r])])),
        ("the node prefix", sha(&[&[1], &sha(&[b"LMR", &e, &maker, &r])])),
        ("the index for the epoch", sha(&[&[0], &sha(&[b"LMR", &i, &maker, &r])])),
        ("version 1's tag", sha(&[b"LMR1", &e, &maker, &r])),
        ("no tag", sha(&[&e, &maker, &r])),
        ("a low-byte-first epoch", sha(&[b"LMR", &3u32.to_le_bytes(), &maker, &r])),
        ("the spent marker", EMPTY),
    ] {
        run(leaf).refused(why);
    }
}

#[test]
fn outputs_keep_the_vault_first_and_the_vest_second() {
    let (e, ok) = plain();
    ok.accepted();
    ok.with(|s| s.tx.output.push(out(1, wallet()))).accepted();
    ok.with(|s| s.tx.output.swap(0, 1)).refused("the vest at output 0, version 1's order");
    ok.with(|s| s.tx.output.truncate(1)).refused("no vest");
    ok.with(|s| { s.tx.output.remove(0); }).refused("no vault");
    ok.with(|s| s.tx.output.insert(0, out(1, wallet()))).refused("both one output late");
    // Outputs of a claim that empties the vault, when it does not.
    ok.with(|s| s.tx.output = claim(&e, 5, 5_000, 5_000).tx.output).refused("the remainder kept");
    for i in 0..2 {
        let v = ok.tx.output[i].value.explicit().unwrap();
        for v in [v - 1, v + 1] {
            ok.with(|s| s.tx.output[i].value = Amount::Explicit(v)).refused("another amount");
        }
        ok.with(|s| s.tx.output[i].asset = asset("USDT")).refused("another asset");
        ok.with(|s| s.tx.output[i].nonce = nonce()).refused("a nonce");
        ok.with(|s| s.tx.output[i].script_pubkey = wallet()).refused("the maker's wallet");
    }
    let vault = |why: &str, v: Vault| {
        ok.with(|s| s.tx.output[0].script_pubkey = v.script().0).refused(why);
    };
    vault("the root unchanged", e.vault.clone());
    vault("another leaf spent", e.spent(4).vault);
    vault("two leaves spent", e.spent(5).spent(4).vault);
    vault("an empty tree", Epoch::of(24, BTreeMap::new()).vault);
    vault("another depth", e.spent(5).with(|v| v.depth = 25).vault);
    vault("another epoch", e.spent(5).with(|v| v.epoch = 4).vault);
}

/// Every vest script a claim must not pay, as changes to the one it must.
fn wrong_vests(v: &Vault, maker: &[u8; 32]) -> Vec<(&'static str, Script)> {
    let moved = |c: u32| Vault { cliff: c, ..v.clone() }.vest(VEST_V2_CMR, maker, 5_000);
    let mut swapped = v.vest_terms(maker, 5_000);
    swapped[76..].rotate_left(4);
    vec![
        ("version 1's vest", v.vest(VEST_V1_CMR, maker, 5_000)),
        ("another grant", v.vest(VEST_V2_CMR, maker, 4_999)),
        ("another maker", v.vest(VEST_V2_CMR, &xonly("thief"), 5_000)),
        ("a start one block early", moved(v.cliff - 1)),
        ("a start one block late", moved(v.cliff + 1)),
        ("the two ends swapped", covenant(VEST_V2_CMR, &swapped).0),
        ("this program for the vest", covenant(&sequentia_contracts::cmr_hex(&PROGRAM),
            &v.vest_terms(maker, 5_000)).0),
    ]
}

#[test]
fn the_vest_is_version_2_on_the_epochs_schedule() {
    for (ok, vest) in both().into_iter().zip([1, 0]) {
        for (why, spk) in wrong_vests(&ok.vault, &ok.maker) {
            ok.with(|s| s.tx.output[vest].script_pubkey = spk).refused(why);
        }
    }
}

#[test]
fn the_last_claim_has_a_vest_and_at_most_a_fee() {
    let (e, _) = plain();
    let ok = claim(&e, 5, 5_000, 5_000);
    assert_eq!(ok.tx.output.len(), 1);
    ok.accepted();
    ok.sponsored().accepted();
    ok.with(|s| s.tx.output.push(fee(1))).accepted();
    ok.with(|s| s.tx.output.push(out(1, wallet()))).refused("a second output that is no fee");
    ok.with(|s| s.tx.output.push(out(1, e.spent(5).vault.script().0))).refused("a vault beside the vest");
    ok.with(|s| s.tx.output.insert(0, fee(1))).refused("the vest at output 1");
    ok.sponsored().with(|s| s.tx.output.push(fee(1))).refused("two fee outputs");
    ok.sponsored().with(|s| s.tx.output.push(out(1, wallet()))).refused("change beside the fee");
    ok.with(|s| s.tx.output.clear()).refused("no output");
    for v in [4_999, 5_001] {
        ok.with(|s| s.tx.output[0].value = Amount::Explicit(v)).refused("another amount");
    }
    ok.with(|s| s.tx.output[0].asset = asset("USDT")).refused("another asset");
    ok.with(|s| s.tx.output[0].nonce = nonce()).refused("a nonce");
    // The layout of a claim with a remainder, the remainder being nothing.
    ok.with(|s| s.tx.output.insert(0, out(0, e.spent(5).vault.script().0))).refused("an empty vault kept");
}

#[test]
fn a_claim_waits_for_claim_start() {
    for ok in both() {
        let start = ok.vault.start();
        assert_eq!(start, 100 + 43_200 + 3 * EPOCH_BLOCKS);
        let at = |n| ok.with(|s| s.tx.lock_time = LockTime::from_consensus(n));
        at(start - 1).refused("one block early");
        at(0).refused("no lock time");
        at(start + 1).accepted();
        at(499_999_999).accepted();
        at(500_000_000).refused("a time");
        at(u32::MAX).refused("a time");
        ok.with(|s| s.tx.input[0].sequence = Sequence::MAX).refused("a final input");
        ok.sponsored().with(|s| s.tx.input[0].sequence = Sequence::MAX)
            .refused("a final input 0 beside a sponsor");
        ok.sponsored().with(|s| s.tx.input[1].sequence = Sequence::MAX).accepted();
    }
}

#[test]
fn heights_stay_below_500_000_000() {
    let run = |genesis, cliff, epoch| {
        let e = Epoch::at(genesis, cliff, epoch, 16, 5, 5_000);
        claim(&e, 5, 5_000, 9_000)
    };
    // The latest start, reached by each of its three terms.
    run(LAST_START - 1_440, 0, 1).accepted();
    run(0, LAST_START - 1_440, 1).accepted();
    let epochs = LAST_START / EPOCH_BLOCKS;
    run(0, LAST_START - epochs * EPOCH_BLOCKS, epochs).accepted();
    run(LAST_START - 1_439, 0, 1).refused("a vest that ends at 500,000,000");
    run(0, LAST_START - 1_439, 1).refused("a vest that ends at 500,000,000");
    run(0, LAST_START + 1 - epochs * EPOCH_BLOCKS, epochs).refused("a vest that ends at 500,000,000");
    run(0, 0, 1).accepted();
    run(0, 0, 0).refused("epoch zero");
    run(100, 43_200, 0).refused("epoch zero");
    // Sums that wrap around 32 bits to a start that would be in range.
    let wraps = (u32::MAX / EPOCH_BLOCKS) + 1;
    assert!(run(0, 0, wraps).vault.start() < EPOCH_BLOCKS);
    run(0, 0, wraps).refused("an epoch whose blocks wrap");
    run(u32::MAX, 2, 1).refused("a genesis and a cliff that wrap");
    run(u32::MAX - 1_000, 0, 1).refused("a start that wraps");
    // Ends that wrap around 32 bits, at a lock time the start itself refuses.
    for start in [u32::MAX - LOCK + 1, u32::MAX - DURATION + 1] {
        let s = run(start - 1_440, 0, 1);
        s.refused("an end that wraps");
        s.with(|s| s.tx.lock_time = LockTime::from_consensus(499_999_999)).refused("an end that wraps");
    }
}

#[test]
fn the_witness_states_the_coins_own_terms() {
    let (_, ok) = plain();
    ok.accepted();
    let bad = |why: &str, change: fn(&mut Vault)| ok.with(|s| change(&mut s.vault)).refused(why);
    bad("another genesis", |v| v.genesis -= 1);
    bad("another cliff", |v| v.cliff -= 1);
    bad("the same start by other terms", |v| (v.genesis, v.cliff) = (v.cliff, v.genesis));
    bad("another epoch", |v| v.epoch -= 1);
    bad("another depth", |v| v.depth += 1);
    bad("another root", |v| v.root[0] ^= 1);
    // Claims right in every way but that this coin holds another state.
    let real = plain().0;
    let forged = |why: &str, e: &Epoch, amount| {
        for balance in [amount, 9_000] {
            let own = claim(e, 5, amount, balance);
            own.accepted();
            own.with(|s| {
                (s.utxos[0].script_pubkey, s.control_block) = real.vault.script();
            }).refused(why);
        }
    };
    forged("a tree the maker made", &Epoch::new(24, 5, 8_999), 8_999);
    forged("a tree of another depth", &Epoch::new(16, 5, 5_000), 5_000);
    forged("an earlier epoch", &Epoch::at(100, 43_200, 2, 16, 5, 5_000), 5_000);
    forged("an earlier genesis", &real.with(|v| v.genesis = 0), 5_000);
    forged("an earlier cliff", &real.with(|v| v.cliff = 0), 5_000);
}

fn pegin() -> Vec<Vec<u8>> {
    let id = sequentia_contracts::elements::encode::serialize(&AssetId::from_slice(&h("SEQ")).unwrap());
    vec![9_000u64.to_le_bytes().to_vec(), id, vec![0x44; 32], vec![], vec![], vec![0; 80]]
}

#[test]
fn inputs_are_clean_and_the_vault_is_the_first() {
    for ok in both() {
        ok.with(|s| {
            s.annex = Some(vec![1, 2, 3]);
            s.tx.input[0].witness.script_witness = vec![vec![], vec![0x50, 1, 2, 3]];
        }).refused("an annex");
        ok.with(|s| s.utxos[0].asset = asset("USDT")).refused("another asset");
        let secp = sequentia_contracts::elements::secp256k1_zkp::Secp256k1::new();
        let blind = Tweak::from_inner(h("blind")).unwrap();
        let generator = Generator::new_blinded(&secp, AssetTag::from(h("SEQ")), blind);
        ok.with(|s| s.utxos[0].asset = Asset::Confidential(generator)).refused("a blinded asset");
        ok.with(|s| s.utxos[0].value = Amount::Confidential(PedersenCommitment::new(&secp, 9_000, blind, generator)))
            .refused("a blinded amount");
        let pair = ok.sponsored();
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
            s.current = 1;
        }).refused("the vault at input 1");
        pair.with(|s| {
            s.tx.input.push(input("third"));
            s.utxos.push(out(1, wallet()));
        }).refused("three inputs");
        // A tree with a second sibling, or under a key someone may hold.
        let cb = ok.control_block.serialize();
        ok.with(|s| s.control_block = ControlBlock::from_slice(&[&cb[..], &h("leaf")].concat()).unwrap())
            .refused("another leaf");
        let owned = [&cb[..1], &xonly("owner"), &cb[33..]].concat();
        ok.with(|s| s.control_block = ControlBlock::from_slice(&owned).unwrap()).refused("another internal key");
    }
}

/// The name of a spend's pruned program in `fills.json`.
fn fill_name(s: &Spend, depth: u8) -> String {
    let path = if s.tx.output[0].script_pubkey == s.vault.vest(VEST_V2_CMR, &s.maker, s.amount) {
        "drain"
    } else {
        "claim"
    };
    let side = match s.index {
        0 => "_first",
        i if i == (1 << depth) - 1 => "_last",
        _ => "",
    };
    let full = if depth == 48 { "_48" } else { "" };
    let sponsor = if s.tx.input.len() == 2 { "_sponsored" } else { "" };
    format!("{path}{side}{full}{sponsor}")
}

/// Both paths at `index`, alone and sponsored.
fn four(e: &Epoch, index: u64, amount: u64) -> [Spend; 4] {
    let (keep, drain) = (claim(e, index, amount, amount + 1), claim(e, index, amount, amount));
    [keep.clone(), keep.sponsored(), drain.clone(), drain.sponsored()]
}

#[test]
fn fills_hold_the_program_of_every_spend() {
    let mut paths = Map::new();
    for depth in [16u8, 24, 48] {
        for index in [5, 0, (1 << depth) - 1] {
            for s in four(&Epoch::new(depth, index, 5_000), index, 5_000) {
                let (name, ran) = (fill_name(&s, depth), s.accepted());
                // A node gives 4 weight units a byte of the stack, and 50 more.
                assert!(ran.cost_wu <= 4 * ran.stack() + 50, "{name} needs an annex");
                println!("depth {depth} {name}: program {} B, witness {} B, stack {} B, cost {} WU",
                    ran.program.len(), ran.witness, ran.stack(), ran.cost_wu);
                let fill = json!({"program": hex(&ran.program),
                    "program_bytes": ran.program.len(), "signature": true});
                if let Some(other) = paths.insert(name.clone(), fill.clone()) {
                    assert_eq!(other, fill, "{name} depends on the depth");
                }
            }
        }
    }
    assert_eq!(paths.len(), 24);
    let fills = json!({"fills": 1, "cmr": sequentia_contracts::cmr_hex(&PROGRAM),
        "template_hash": DESCRIPTOR.template_hash, "paths": paths});
    let file = format!("{DIR}/fills.json");
    if std::env::var("UPDATE_LMR_VAULT_2_FILLS").as_deref() == Ok("1") {
        std::fs::write(&file, serde_json::to_string_pretty(&fills).unwrap() + "\n").unwrap();
    }
    let held: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(held, fills);
}

#[test]
fn a_program_depends_on_nothing_else() {
    let held: Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{DIR}/fills.json")).unwrap()).unwrap();
    let is = |s: &Spend, depth: u8| {
        let name = fill_name(s, depth);
        assert_eq!(held["paths"][&name]["program"], hex(&s.accepted().program), "{name}");
    };
    // Other depths, indexes and amounts, an index equal to the amount included.
    for (depth, index, amount) in [(17, 1, 1), (31, 77, 77), (47, 1 << 46, u64::MAX - 1), (48, 1 << 47, 3)] {
        for s in four(&Epoch::new(depth, index, amount), index, amount) {
            is(&s, depth);
        }
    }
    // Equal terms, the latest schedule, and a tree of one award.
    for (genesis, cliff, epoch) in [(7, 7, 7), (0, 0, 1), (LAST_START - 1_440, 0, 1)] {
        let e = Epoch::at(genesis, cliff, epoch, 16, 5, 5_000);
        is(&claim(&e, 5, 5_000, 9_000), 16);
    }
    let one = Epoch::of(16, BTreeMap::from([(5, award_leaf(3, &xonly("maker"), 5_000))]));
    is(&claim(&one, 5, 5_000, 9_000), 16);
}
