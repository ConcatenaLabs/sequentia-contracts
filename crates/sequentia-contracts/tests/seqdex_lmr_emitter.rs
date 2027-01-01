//! `seqdex/lmr-emitter` (`templates/seqdex_lmr_emitter`): the LMR reserve
//! released epoch by epoch into `seqdex/lmr-vault` version 2 under the
//! committee's key, run on the Bit Machine. Every refusal is one change away
//! from a spend that is accepted.
//!
//! `UPDATE_LMR_EMITTER_FILLS=1 cargo test --test seqdex_lmr_emitter` rewrites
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

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../templates/seqdex_lmr_emitter");
const VAULT_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../templates/seqdex_lmr_vault_2");
const VAULT_V1_CMR: &str = "872f53f21f1fb7f8411be891283918aaa5ef3def52af489870519126ad95de2d";
const VAULT_V2_CMR: &str = "08e5f39bb26269ee8d205b285442029868cbe31df073bb5cbfe53104018729b9";
const VEST_V2_CMR: &str = "4449e239c915fbd0afa2bbe33204404986bc37ec251a015fbd299e9b2fc47953";

/// 30 * T_1 Stage-1 epochs.
const STAGE1: u32 = 1_800;
const EPOCH_BLOCKS: u32 = 1_440;
const DURATION: u32 = 518_400;
/// 100,000,000 SEQ of 10^8 atoms, so E_e is 5,555,555,555,555 or one more.
const R: u64 = 10_000_000_000_000_000;
const SPONSOR: u64 = 50_000;
const TAG: &str = "SeqDEX/lmr-emitter";

static PROGRAM: LazyLock<CompiledProgram> = LazyLock::new(|| {
    let raw = std::fs::read_to_string(format!("{DIR}/seqdex_lmr_emitter.simf")).unwrap();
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

fn cmr() -> String {
    sequentia_contracts::cmr_hex(&PROGRAM)
}

// --- The schedule, by the whitepaper's formulas ---

/// floor(x * R_TOTAL / 1,800), in 128 bits.
fn s(x: u64, total: u64) -> u128 {
    u128::from(x) * u128::from(total) / u128::from(STAGE1)
}

/// E_e = S(e) - S(e - 1), for any e >= 1, with the products in 128 bits.
fn baseline(e: u32, total: u64) -> u64 {
    (s(u64::from(e), total) - s(u64::from(e) - 1, total)) as u64
}

/// Cap(e) - C_{e-1}, as the whitepaper states Cap(e).
fn headroom(em: &Emitter) -> u64 {
    let cap = if em.epoch <= STAGE1 {
        s(u64::from(em.epoch), em.total)
    } else {
        u128::from(em.total).min(u128::from(em.cum) + u128::from(baseline(STAGE1, em.total)))
    };
    (cap - u128::from(em.cum)) as u64
}

/// min(REMAINING_RESERVE, Cap(e) - C_{e-1}, 2 * E_e).
fn limit(em: &Emitter) -> u64 {
    em.rest.min(headroom(em)).min(2 * baseline(em.epoch, em.total))
}

/// E_max = floor((499,999,999 - H_GENESIS - CLIFF_BLOCKS - 518,400) / 1,440).
fn e_max(genesis: u32, cliff: u32) -> u32 {
    (499_999_999 - genesis - cliff - DURATION) / EPOCH_BLOCKS
}

// --- The emitter and the vault it funds ---

#[derive(Clone, Debug)]
struct Emitter {
    genesis: u32,
    cliff: u32,
    total: u64,
    epoch: u32,
    cum: u64,
    rest: u64,
    key: [u8; 32],
}

impl Emitter {
    /// The emitter at genesis: (1, 0, R_TOTAL, K_0).
    fn genesis() -> Self {
        Emitter { genesis: 100, cliff: 43_200, total: R, epoch: 1, cum: 0, rest: R, key: xonly("k0") }
    }

    /// At `epoch`, `cum` released so far.
    fn at(epoch: u32, cum: u64) -> Self {
        Emitter { epoch, cum, rest: R - cum, ..Self::genesis() }
    }

    fn state(&self) -> [u8; 32] {
        sha(&[&h("SEQ"), &self.genesis.to_be_bytes(), &self.cliff.to_be_bytes(),
            &self.total.to_be_bytes(), &self.epoch.to_be_bytes(), &self.cum.to_be_bytes(),
            &self.rest.to_be_bytes(), &self.key])
    }

    fn script(&self) -> (Script, ControlBlock) {
        covenant(&cmr(), &self.state())
    }

    /// Wraps where the program refuses, so that only its own check can refuse.
    fn start(&self) -> u32 {
        self.genesis.wrapping_add(self.cliff).wrapping_add(self.epoch.wrapping_mul(EPOCH_BLOCKS))
    }

    /// The emitter after an award of `award` at this epoch.
    fn next(&self, award: u64) -> Self {
        Emitter {
            epoch: self.epoch.wrapping_add(1),
            cum: self.cum.wrapping_add(award),
            rest: self.rest.wrapping_sub(award),
            ..self.clone()
        }
    }

    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut e = self.clone();
        change(&mut e);
        e
    }

    fn vault(&self, depth: u8, root: [u8; 32]) -> Vault {
        Vault { genesis: self.genesis, cliff: self.cliff, epoch: self.epoch, depth, root }
    }
}

#[derive(Clone)]
struct Vault {
    genesis: u32,
    cliff: u32,
    epoch: u32,
    depth: u8,
    root: [u8; 32],
}

impl Vault {
    /// `seqdex/lmr-vault` version 2's state, as its own tests build it.
    fn state(&self) -> [u8; 32] {
        sha(&[&h("SEQ"), &self.genesis.to_be_bytes(), &self.cliff.to_be_bytes(),
            &self.epoch.to_be_bytes(), &[self.depth], &self.root])
    }

    fn script(&self) -> Script {
        covenant(VAULT_V2_CMR, &self.state()).0
    }
}

fn award_leaf(epoch: u32, maker: &[u8; 32], amount: u64) -> [u8; 32] {
    sha(&[b"LMR", &epoch.to_be_bytes(), maker, &amount.to_be_bytes()])
}

/// The root of a tree of `depth` levels that is empty but for `leaves`.
fn tree(leaves: &BTreeMap<u64, [u8; 32]>, depth: u8) -> [u8; 32] {
    let (mut row, mut empty) = (leaves.clone(), [0u8; 32]);
    for _ in 0..depth {
        let get = |i: u64| *row.get(&i).unwrap_or(&empty);
        row = row.keys().map(|i| (i >> 1, sha(&[&[1], &get(i & !1), &get(i | 1)]))).collect();
        empty = sha(&[&[1], &empty, &empty]);
    }
    *row.get(&0).unwrap_or(&empty)
}

// --- One spend ---

/// What the key signs, from the spend and its transaction's `sig_all_hash`.
type Layout = fn(&Spend, &[u8; 32]) -> Vec<u8>;

fn tagged(parts: &[&[u8]]) -> [u8; 32] {
    sha(&[&h(TAG), &h(TAG), &parts.concat()])
}

/// The digests of the program's comment: kind, sig_all_hash, epoch, then the
/// award's terms or the new key.
fn proper(s: &Spend, all: &[u8; 32]) -> Vec<u8> {
    let e = s.em.epoch.to_be_bytes();
    if s.rotate {
        tagged(&[&[2], all, &e, &s.new_key]).to_vec()
    } else {
        tagged(&[&[1], all, &e, &[s.depth], &s.award.to_be_bytes(), &s.root]).to_vec()
    }
}

#[derive(Clone)]
struct Spend {
    em: Emitter,
    rotate: bool,
    new_key: [u8; 32],
    depth: u8,
    root: [u8; 32],
    award: u64,
    tx: Transaction,
    utxos: Vec<TxOut>,
    signer: Keypair,
    layout: Layout,
    sig: Option<[u8; 64]>,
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

fn root() -> [u8; 32] {
    h("root")
}

/// The outputs an EMIT of `award` must have.
fn emit_outputs(em: &Emitter, award: u64, depth: u8, root: [u8; 32]) -> Vec<TxOut> {
    let vault = out(award, em.vault(depth, root).script());
    match (award, em.rest.saturating_sub(award)) {
        (0, _) => vec![out(em.rest, em.next(0).script().0)],
        (_, 0) => vec![vault],
        (_, left) => vec![vault, out(left, em.next(award).script().0)],
    }
}

/// EMIT of `award` at the emitter's epoch, into a vault of depth 24.
fn emit(em: &Emitter, award: u64) -> Spend {
    emit_into(em, award, 24, root())
}

fn emit_into(em: &Emitter, award: u64, depth: u8, root: [u8; 32]) -> Spend {
    let (spk, control_block) = em.script();
    Spend {
        em: em.clone(),
        rotate: false,
        new_key: xonly("k1"),
        depth,
        root,
        award,
        tx: Transaction {
            version: 2,
            lock_time: LockTime::from_consensus(em.start()),
            input: vec![input("emitter")],
            output: emit_outputs(em, award, depth, root),
        },
        utxos: vec![out(em.rest, spk)],
        signer: key("k0"),
        layout: proper,
        sig: None,
        control_block,
        annex: None,
        current: 0,
    }
}

/// ROTATE_KEY to the key of `label`.
fn rotate(em: &Emitter, label: &str) -> Spend {
    let new_key = xonly(label);
    let mut s = emit(em, 0);
    s.rotate = true;
    s.new_key = new_key;
    s.tx.output = vec![out(em.rest, em.with(|e| e.key = new_key).script().0)];
    s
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

    fn env(&self) -> ElementsEnv<Arc<Transaction>> {
        ElementsEnv::new(
            Arc::new(self.tx.clone()),
            self.utxos.iter().cloned().map(ElementsUtxo::from).collect(),
            self.current,
            PROGRAM.commit().cmr(),
            self.control_block.clone(),
            self.annex.clone(),
            BlockHash::all_zeros(),
        )
    }

    /// The signature the key gives this spend.
    fn signature(&self) -> [u8; 64] {
        if let Some(sig) = self.sig {
            return sig;
        }
        let all = self.env().c_tx_env().sighash_all().to_byte_array();
        let msg = (self.layout)(self, &all);
        let digest: [u8; 32] = if msg.len() == 32 { msg.try_into().unwrap() } else { sha(&[&msg]) };
        Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest(digest), &self.signer).serialize()
    }

    fn run(&self) -> Result<Ran, String> {
        let env = self.env();
        let sig = self.signature();
        let e = &self.em;
        let hash = |b: &[u8]| format!("0x{}", hex(b));
        let mut w = Map::new();
        for (name, value, ty) in [
            ("ASSET", hash(&h("SEQ")), "u256"),
            ("H_GENESIS", e.genesis.to_string(), "u32"),
            ("CLIFF_BLOCKS", e.cliff.to_string(), "u32"),
            ("R_TOTAL", e.total.to_string(), "u64"),
            ("EPOCH_NEXT", e.epoch.to_string(), "u32"),
            ("CUM_RELEASED", e.cum.to_string(), "u64"),
            ("REMAINING_RESERVE", e.rest.to_string(), "u64"),
            ("COMMITTEE_EPOCH_KEY", hash(&e.key), "Pubkey"),
            ("IS_ROTATE_KEY", self.rotate.to_string(), "bool"),
            ("NEW_KEY", hash(&self.new_key), "Pubkey"),
            ("DEPTH", self.depth.to_string(), "u8"),
            ("MERKLE_ROOT", hash(&self.root), "u256"),
            ("EPOCH_AWARD", self.award.to_string(), "u64"),
            ("SIG", hash(&sig), "Signature"),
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

/// Epoch 7 with 6,000,000 atoms released: a reserve left over from the
/// epochs before it, so its limit is 2 * E_7.
fn midway() -> Emitter {
    Emitter::at(7, 6_000_000)
}

/// The three kinds of EMIT and ROTATE_KEY, each accepted alone and sponsored.
fn all_paths() -> Vec<Spend> {
    let em = midway();
    let small = Emitter::at(STAGE1 + 1, R - 1_000);
    let all = vec![emit(&em, 0), emit(&em, 123_456), emit(&small, 1_000), rotate(&em, "k1")];
    for s in &all {
        s.accepted();
        s.sponsored().accepted();
    }
    all
}

// --- Tests ---

#[test]
fn the_covenants_here_are_the_templates() {
    DESCRIPTOR.validate(Path::new(DIR)).unwrap();
    assert_eq!(DESCRIPTOR.template["internal_key"], NUMS_KEY);
    let held: Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{DIR}/vectors.json")).unwrap()).unwrap();
    let held = held["addresses"].as_array().unwrap();
    let states = |v: &Value| (v["name"].clone(), v["slots"]["STATE"].clone());
    let examples = example_emitters();
    assert_eq!(held.iter().map(states).collect::<Vec<_>>(),
        examples.iter().map(|(n, e)| (json!(n), json!(hex(&e.state())))).collect::<Vec<_>>());
    for (v, (_, em)) in held.iter().zip(examples) {
        let (spk, cb) = em.script();
        assert_eq!(v["script_pubkey"], hex(spk.as_bytes()));
        assert_eq!(v["leaves"]["emitter"]["control_block"], hex(&cb.serialize()));
    }
    // The vault this program funds is seqdex/lmr-vault version 2 as pinned.
    let vault: Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{VAULT_DIR}/descriptor.json")).unwrap()).unwrap();
    assert_eq!(vault["template"]["tree"]["branch"][0]["simplicity"]["cmr"], VAULT_V2_CMR);
    let source = std::fs::read_to_string(format!("{VAULT_DIR}/seqdex_lmr_vault_2.simf")).unwrap();
    assert!(source.contains(&format!("0x{VEST_V2_CMR}")), "the vault pays another vest");
    let vectors: Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{VAULT_DIR}/vectors.json")).unwrap()).unwrap();
    for v in vectors["addresses"].as_array().unwrap() {
        let state = unhex(v["slots"]["STATE"].as_str().unwrap());
        assert_eq!(hex(covenant(VAULT_V2_CMR, &state).0.as_bytes()), v["script_pubkey"]);
    }
    // docs/seqdex-lmr-vault-2.md, "An example": its vault, built here.
    let vault = Vault {
        genesis: 100,
        cliff: 43_200,
        epoch: 3,
        depth: 16,
        root: unhex("0cac11398873eab0b99b61741d090041438ac7ecee90b8f06a7f4c6d6d3962cb").try_into().unwrap(),
    };
    assert_eq!(hex(&vault.state()), "62aee043b286ce906cd92ac88c40b9f366874d24ecca99803e9b4f169051856b");
    assert_eq!(hex(vault.script().as_bytes()), "512089b0e529b8895c74c9b2e2557b5afaff35dbcf945d59c918c6d12e4d486b5896");
}

/// The emitters of `vectors.json`: both parities and both orders of the leaves,
/// each the genesis emitter after epochs of no award.
fn example_emitters() -> Vec<(String, Emitter)> {
    let program = covenant_leaf();
    let mut all = Vec::new();
    for (parity, state_first) in [(0, true), (1, true), (0, false), (1, false)] {
        let em = (1..)
            .map(|epoch| Emitter::genesis().with(|e| e.epoch = epoch))
            .find(|e| {
                let cb = e.script().1.serialize();
                u8::from(cb[0] & 1 == 1) == parity && (cb[33..] < program[..]) == state_first
            })
            .unwrap();
        let order = if state_first { "state" } else { "emitter" };
        all.push((format!("epoch {}, parity {parity}, {order} first", em.epoch), em));
    }
    all
}

/// The hash of this program's leaf.
fn covenant_leaf() -> [u8; 32] {
    let tag = h("TapLeaf/elements");
    sha(&[&tag, &tag, &[0xbe, 32], &unhex(&cmr())])
}

#[test]
fn the_documented_example_holds() {
    // docs/seqdex-lmr-emitter.md, "An example".
    let generator: [u8; 32] =
        unhex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").try_into().unwrap();
    let em = Emitter::genesis().with(|e| e.key = generator);
    let award = baseline(1, R);
    let leaf = award_leaf(1, &generator, award);
    let root = tree(&BTreeMap::from([(5, leaf)]), 16);
    let doc = std::fs::read_to_string(
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/seqdex-lmr-emitter.md")).unwrap();
    let shown = |what: &str, value: String| {
        println!("{what}: {value}");
        assert!(doc.contains(&value), "the document has another {what}");
    };
    let n = |v: u64| {
        let s = v.to_string();
        let mut out = String::new();
        for (i, c) in s.chars().enumerate() {
            if i > 0 && (s.len() - i) % 3 == 0 {
                out.push(',');
            }
            out.push(c);
        }
        out
    };
    shown("E_1", n(award));
    shown("E_1800", n(baseline(STAGE1, R)));
    shown("E_max", n(u64::from(e_max(100, 43_200))));
    shown("genesis state", hex(&em.state()));
    shown("genesis script", hex(em.script().0.as_bytes()));
    shown("leaf", hex(&leaf));
    shown("root", hex(&root));
    shown("vault state", hex(&em.vault(16, root).state()));
    shown("vault script", hex(em.vault(16, root).script().as_bytes()));
    shown("next state", hex(&em.next(award).state()));
    shown("next script", hex(em.next(award).script().0.as_bytes()));
    emit_into(&em, award, 16, root).with(|s| s.signer = key_of_generator()).accepted();
    let bytes = PROGRAM.commit().to_vec_without_witness().len();
    shown("size", format!("| {},{:03} bytes |", bytes / 1_000, bytes % 1_000));
    shown("CMR", cmr());
    shown("template hash", DESCRIPTOR.template_hash.clone());
    shown("source hash", DESCRIPTOR.template["tree"]["branch"][0]["simplicity"]["source_sha256"]
        .as_str().unwrap().into());
    shown("tag", hex(&h(TAG)));
}

/// The key whose x-only public key is the generator's x.
fn key_of_generator() -> Keypair {
    let mut one = [0u8; 32];
    one[31] = 1;
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&one).unwrap())
}

#[test]
fn the_schedule_is_the_whitepapers() {
    assert_eq!(baseline(1, R), 5_555_555_555_555);
    assert_eq!(baseline(2, R), 5_555_555_555_556);
    assert_eq!(baseline(STAGE1, R), 5_555_555_555_556);
    assert_eq!((1..=STAGE1).map(|e| baseline(e, R)).sum::<u64>(), R);
    for e in [1, 2, 9, 1_799, 1_800] {
        assert_eq!(baseline(e + STAGE1, R), baseline(e, R));
        assert_eq!(baseline(e + 100 * STAGE1, R), baseline(e, R));
    }
    // 346,832 epochs at H_GENESIS 0 with the 43,200-block cliff.
    assert_eq!(e_max(0, 43_200), 346_832);
    assert_eq!(e_max(100, 43_200), 346_832);
}

#[test]
fn an_epoch_with_no_award_rolls_the_whole_reserve() {
    let em = Emitter::genesis();
    let ok = emit(&em, 0);
    assert_eq!(ok.tx.output.len(), 1);
    ok.accepted();
    ok.sponsored().accepted();
    ok.with(|s| s.tx.output.push(out(1, wallet()))).accepted();
    // The rolled emitter is the one at the next epoch, everything else kept.
    let wrong = |why: &str, e: Emitter| {
        ok.with(|s| s.tx.output[0].script_pubkey = e.script().0).refused(why);
    };
    wrong("the same epoch", em.clone());
    wrong("two epochs on", em.next(0).next(0));
    wrong("another key", em.next(0).with(|e| e.key = xonly("k1")));
    wrong("a release counted", em.next(0).with(|e| e.cum = 1));
    wrong("a reserve short", em.next(0).with(|e| e.rest = R - 1));
    wrong("another total", em.next(0).with(|e| e.total = R - 1));
    for v in [R - 1, R + 1] {
        ok.with(|s| s.tx.output[0].value = Amount::Explicit(v)).refused("another amount");
    }
    ok.with(|s| s.tx.output[0].asset = asset("USDT")).refused("another asset");
    ok.with(|s| s.tx.output[0].nonce = nonce()).refused("a nonce");
    ok.with(|s| s.tx.output.insert(0, fee(1))).refused("the emitter at output 1");
    ok.with(|s| s.tx.output[0] = out(0, em.vault(24, root()).script())).refused("an empty vault");
    // Skipping needs the key too.
    ok.with(|s| s.signer = key("k1")).refused("another signer");
    // A skip on epochs with surplus, and one where the cap leaves nothing.
    emit(&midway(), 0).accepted();
    emit(&Emitter::at(3, s(3, R) as u64), 0).accepted();
}

#[test]
fn an_award_funds_the_pinned_vault_and_rolls_the_rest() {
    let em = Emitter::genesis();
    let award = baseline(1, R);
    let ok = emit(&em, award);
    assert_eq!(ok.tx.output.len(), 2);
    assert_eq!(ok.tx.output[0].script_pubkey, covenant(VAULT_V2_CMR, &em.vault(24, root()).state()).0);
    assert_eq!(ok.tx.output[1].script_pubkey, em.next(award).script().0);
    ok.accepted();
    ok.sponsored().accepted();
    for depth in [16, 47, 48] {
        emit_into(&em, award, depth, root()).accepted();
    }
    emit(&em, 1).accepted();
    let vault = |why: &str, spk: Script| ok.with(|s| s.tx.output[0].script_pubkey = spk).refused(why);
    let v = em.vault(24, root());
    vault("version 1's vault", covenant(VAULT_V1_CMR, &v.state()).0);
    vault("the vest for the vault", covenant(VEST_V2_CMR, &v.state()).0);
    vault("this program for the vault", covenant(&cmr(), &v.state()).0);
    vault("another epoch", Vault { epoch: 2, ..v.clone() }.script());
    vault("epoch zero", Vault { epoch: 0, ..v.clone() }.script());
    vault("another depth", Vault { depth: 25, ..v.clone() }.script());
    vault("another root", Vault { root: h("other"), ..v.clone() }.script());
    vault("another genesis", Vault { genesis: 101, ..v.clone() }.script());
    vault("another cliff", Vault { cliff: 43_199, ..v.clone() }.script());
    vault("the wallet", wallet());
    let emitter = |why: &str, e: Emitter| {
        ok.with(|s| s.tx.output[1].script_pubkey = e.script().0).refused(why);
    };
    emitter("the same epoch", em.with(|e| (e.cum, e.rest) = (award, R - award)));
    emitter("nothing released", em.next(0).with(|e| e.rest = R - award));
    emitter("the release uncounted", em.next(award).with(|e| e.cum = 0));
    emitter("another key", em.next(award).with(|e| e.key = xonly("k1")));
    for i in 0..2 {
        let v = ok.tx.output[i].value.explicit().unwrap();
        for v in [v - 1, v + 1] {
            ok.with(|s| s.tx.output[i].value = Amount::Explicit(v)).refused("another amount");
        }
        ok.with(|s| s.tx.output[i].asset = asset("USDT")).refused("another asset");
        ok.with(|s| s.tx.output[i].nonce = nonce()).refused("a nonce");
    }
    ok.with(|s| s.tx.output.swap(0, 1)).refused("the emitter first");
    ok.with(|s| s.tx.output.truncate(1)).refused("no emitter");
    ok.with(|s| { s.tx.output.remove(0); }).refused("no vault");
    ok.with(|s| s.tx.output.insert(0, fee(1))).refused("both one output late");
    ok.with(|s| s.tx.output = emit_outputs(&em, 0, 24, root())).refused("the outputs of a skip");
}

#[test]
fn surplus_carries_forward_up_to_twice_the_baseline() {
    // Epochs 1 to 3 skipped: epoch 4 may release 2 * E_4, not the 4 epochs'
    // worth its cap would allow.
    let mut em = Emitter::genesis();
    for _ in 1..4 {
        emit(&em, 0).accepted();
        em = em.next(0);
    }
    assert_eq!((em.epoch, em.cum), (4, 0));
    let twice = 2 * baseline(4, R);
    assert!(twice < headroom(&em));
    assert_eq!(limit(&em), twice);
    emit(&em, twice).accepted();
    emit(&em, twice + 1).refused("more than 2 * E_e");
    emit(&em, headroom(&em)).refused("the whole cap at once");
    // The next epoch has its own two, and the surplus left over.
    let next = em.next(twice);
    assert_eq!(limit(&next), 2 * baseline(5, R));
    emit(&next, limit(&next)).accepted();
    emit(&next, limit(&next) + 1).refused("more than 2 * E_e");
    // Released in full, epoch after epoch, the surplus drains to nothing and
    // the cap then binds at E_e.
    let mut em = Emitter::at(10, 0);
    let mut last = 0;
    while limit(&em) > baseline(em.epoch, R) {
        last = limit(&em);
        em = em.next(last);
    }
    assert!(last > baseline(em.epoch - 1, R));
    assert!(limit(&em) <= baseline(em.epoch, R));
    emit(&em, limit(&em)).accepted();
    emit(&em, limit(&em) + 1).refused("more than the cap");
}

#[test]
fn the_award_is_at_most_the_cap_left() {
    // Epoch 1: Cap(1) = E_1 < 2 * E_1.
    let em = Emitter::genesis();
    assert_eq!(limit(&em), baseline(1, R));
    emit(&em, baseline(1, R)).accepted();
    emit(&em, baseline(1, R) + 1).refused("more than Cap(1)");
    // Each epoch with its cap spent before it: only E_e, or less, is left.
    for e in [2, 17, 900, 1_799, 1_800] {
        let full = Emitter::at(e, s(u64::from(e) - 1, R) as u64);
        assert_eq!(limit(&full), baseline(e, R));
        emit(&full, limit(&full)).accepted();
        emit(&full, limit(&full) + 1).refused("more than Cap(e) - C");
        // A little more released than the cap allowed up to the last epoch.
        let over = Emitter::at(e, s(u64::from(e) - 1, R) as u64 + 7);
        emit(&over, baseline(e, R) - 7).accepted();
        emit(&over, baseline(e, R) - 6).refused("more than Cap(e) - C");
    }
    // A released total above the cap refuses every EMIT, and a skip with it.
    let above = Emitter::at(5, s(5, R) as u64 + 1);
    emit(&above, 0).refused("a state past its cap");
    rotate(&above, "k1").accepted();
}

#[test]
fn after_stage_1_the_cap_is_e_1800_per_epoch() {
    let e1800 = baseline(STAGE1, R);
    // Epoch 1,801 with three epochs' worth left: E_1800, not 2 * E_1801.
    let em = Emitter::at(1_801, R - 3 * e1800);
    assert_eq!(limit(&em), e1800);
    emit(&em, e1800).accepted();
    emit(&em, e1800 + 1).refused("more than E_1800");
    // Epochs far past stage 1, the rate still from the whitepaper's E_e.
    for e in [1_802, 3_600, 3_601, 10_000, 346_832] {
        let em = Emitter::at(e, R - 5 * e1800);
        let l = limit(&em);
        assert_eq!(l, e1800.min(2 * baseline(e, R)));
        emit(&em, l).accepted();
        emit(&em, l + 1).refused("more than the cap");
        emit(&em, 0).accepted();
    }
    // With less than E_1800 left, Cap(e) = R_TOTAL binds: the rest, and no more.
    let low = Emitter::at(2_000, R - 1_234);
    assert_eq!(limit(&low), 1_234);
    emit(&low, 1_234).accepted();
    emit(&low, 1_233).accepted();
    // Epoch 1,800 from every cap spent but its own: E_1800 ends stage 1.
    let last = Emitter::at(STAGE1, R - e1800);
    emit(&last, e1800).accepted();
    emit(&last, e1800 + 1).refused("more than there is");
    // A small reserve whose E_e is sometimes zero.
    let tiny = Emitter { total: 1_000, rest: 1_000, ..Emitter::genesis() };
    assert_eq!(baseline(1, 1_000), 0);
    emit(&tiny, 0).accepted();
    emit(&tiny, 1).refused("an epoch whose E_e is zero");
    let tiny2 = tiny.with(|e| e.epoch = 2);
    assert_eq!(limit(&tiny2), 1);
    emit(&tiny2, 1).accepted();
    emit(&tiny2, 2).refused("more than the cap");
    let late = Emitter { total: 1_000, epoch: 1_802, cum: 999, rest: 1, ..Emitter::genesis() };
    assert_eq!(limit(&late), 1);
    emit(&late, 1).accepted();
    // A reserve of u64::MAX, whose products need the full 128 bits.
    for (e, cum) in [(1, 0), (1_800, s(1_799, u64::MAX) as u64), (1_801, u64::MAX - 10 * baseline(STAGE1, u64::MAX))] {
        let big = Emitter { total: u64::MAX, epoch: e, cum, rest: u64::MAX - cum, ..Emitter::genesis() };
        emit(&big, limit(&big)).accepted();
        emit(&big, limit(&big) + 1).refused("more than the cap");
    }
}

#[test]
fn the_last_award_empties_the_emitter() {
    let em = Emitter::at(3_000, R - 4_000);
    let ok = emit(&em, 4_000);
    assert_eq!(ok.tx.output.len(), 1);
    ok.accepted();
    ok.sponsored().accepted();
    ok.with(|s| s.tx.output.push(fee(1))).accepted();
    ok.with(|s| s.tx.output.push(out(1, wallet()))).refused("a second output that is no fee");
    ok.with(|s| s.tx.output.push(out(0, em.next(4_000).script().0))).refused("an empty emitter kept");
    ok.with(|s| s.tx.output.insert(0, fee(1))).refused("the vault at output 1");
    ok.sponsored().with(|s| s.tx.output.push(fee(1))).refused("two fee outputs");
    ok.sponsored().with(|s| s.tx.output.push(out(1, wallet()))).refused("change beside the fee");
    ok.with(|s| s.tx.output.clear()).refused("no output");
    for v in [3_999, 4_001] {
        ok.with(|s| s.tx.output[0].value = Amount::Explicit(v)).refused("another amount");
    }
    ok.with(|s| s.tx.output[0].nonce = nonce()).refused("a nonce");
    emit(&em, 4_001).refused("more than the reserve");
    // In stage 1 only epoch 1,800 can release the last atom: before it, the
    // rest is more than the cap.
    emit(&Emitter::at(STAGE1, R - 9_999), 9_999).accepted();
    emit(&Emitter::at(STAGE1 - 1, R - 9_999), 9_999).refused("a state past its cap");
    // A reserve the cap does not let go at once is released over epochs.
    let mut em = Emitter::at(STAGE1 + 1, R - 2 * baseline(STAGE1, R) - 5);
    emit(&em, em.rest).refused("more than E_1800");
    while em.rest > 0 {
        let a = limit(&em);
        let s = emit(&em, a);
        s.accepted();
        if a == em.rest {
            assert_eq!(s.tx.output.len(), 1);
        }
        em = em.next(a);
    }
    assert_eq!(em.cum, R);
}

#[test]
fn epochs_end_at_e_max() {
    for (genesis, cliff) in [(100, 43_200), (0, 0), (1_000_000, 43_200)] {
        let last = e_max(genesis, cliff);
        let at = |epoch| Emitter { genesis, cliff, ..Emitter::at(epoch, R - 3 * baseline(STAGE1, R)) };
        let em = at(last);
        assert!(em.start() + DURATION < 500_000_000);
        assert!(at(last + 1).start() + DURATION >= 500_000_000);
        let award = baseline(STAGE1, R);
        let ok = emit(&em, award);
        ok.accepted();
        emit(&em, 0).accepted();
        // Its output is the emitter at E_max + 1, which no EMIT can spend.
        let after = em.next(award);
        assert_eq!(ok.tx.output[1].script_pubkey, after.script().0);
        emit(&after, 0).refused("a skip past E_max");
        emit(&after, award).refused("an award past E_max");
        emit(&after, award).with(|s| s.tx.lock_time = LockTime::from_consensus(499_999_999))
            .refused("an award past E_max at the last height");
        // The key may still rotate; nothing else moves the coin.
        rotate(&after, "k1").accepted();
    }
    // Epochs whose heights wrap around 32 bits.
    let wraps = (u32::MAX / EPOCH_BLOCKS) + 1;
    emit(&Emitter::at(wraps, 0), 0).refused("an epoch whose blocks wrap");
    emit(&Emitter::genesis().with(|e| (e.genesis, e.cliff) = (u32::MAX, 2)), 0)
        .refused("a genesis and a cliff that wrap");
    emit(&Emitter::genesis().with(|e| e.genesis = u32::MAX - 1_000), 0).refused("a start that wraps");
    emit(&Emitter::genesis().with(|e| e.genesis = u32::MAX - 1_000_000), 0).refused("an end past E_max");
    emit(&Emitter::genesis().with(|e| e.genesis = u32::MAX - 1_440 - 100_000), 0)
        .refused("an end that wraps");
    emit(&Emitter::at(0, 0), 0).refused("epoch zero");
}

#[test]
fn an_emit_waits_for_claim_start() {
    for ok in all_paths().into_iter().take(3) {
        let start = ok.em.start();
        assert_eq!(start, 100 + 43_200 + ok.em.epoch * EPOCH_BLOCKS);
        let at = |n| ok.with(|s| s.tx.lock_time = LockTime::from_consensus(n));
        at(start - 1).refused("one block early");
        at(0).refused("no lock time");
        at(start).accepted();
        at(start + 1).accepted();
        at(499_999_999).accepted();
        at(500_000_000).refused("a time");
        at(u32::MAX).refused("a time");
        ok.with(|s| s.tx.input[0].sequence = Sequence::MAX).refused("a final input");
        ok.sponsored().with(|s| s.tx.input[0].sequence = Sequence::MAX)
            .refused("a final input 0 beside a sponsor");
        ok.sponsored().with(|s| s.tx.input[1].sequence = Sequence::MAX).accepted();
    }
    // ROTATE_KEY at any height, but never at a time or from a final input.
    let r = rotate(&midway(), "k1");
    for n in [0, 1, 499_999_999] {
        r.with(|s| s.tx.lock_time = LockTime::from_consensus(n)).accepted();
    }
    r.with(|s| s.tx.lock_time = LockTime::from_consensus(500_000_000)).refused("a time");
    r.with(|s| s.tx.input[0].sequence = Sequence::MAX).refused("a final input");
}

#[test]
fn the_depth_is_from_16_to_48() {
    let em = Emitter::genesis();
    for depth in [16, 17, 32, 47, 48] {
        emit_into(&em, 1_000, depth, root()).accepted();
        emit_into(&em, 0, depth, root()).accepted();
    }
    for depth in [0, 1, 15, 49, 64, 255] {
        emit_into(&em, 1_000, depth, root()).refused("a depth out of range");
        emit_into(&em, 0, depth, root()).refused("a depth out of range, skipping");
        let last = Emitter::at(STAGE1 + 1, R - 1_000);
        emit_into(&last, 1_000, depth, root()).refused("a depth out of range, emptying");
    }
    emit_into(&Emitter::at(STAGE1 + 1, R - 1_000), 1_000, 16, root()).accepted();
}

#[test]
fn the_key_rotates_itself() {
    let em = midway();
    let ok = rotate(&em, "k1");
    assert_eq!(ok.tx.output[0].script_pubkey, em.with(|e| e.key = xonly("k1")).script().0);
    ok.accepted();
    ok.sponsored().accepted();
    ok.with(|s| s.tx.output.push(out(1, wallet()))).accepted();
    rotate(&em, "k0").accepted();
    // The new key then signs, and the old one no longer does.
    let rotated = em.with(|e| e.key = xonly("k1"));
    emit(&rotated, 0).with(|s| s.signer = key("k1")).accepted();
    emit(&rotated, 0).refused("the old key");
    rotate(&rotated, "k2").refused("the old key");
    rotate(&rotated, "k2").with(|s| s.signer = key("k1")).accepted();
    // Only the key changes.
    let wrong = |why: &str, e: Emitter| {
        ok.with(|s| s.tx.output[0].script_pubkey = e.script().0).refused(why);
    };
    let k1 = xonly("k1");
    wrong("the old key kept", em.clone());
    wrong("another new key", em.with(|e| e.key = xonly("k2")));
    wrong("the epoch moved", em.next(0).with(|e| e.key = k1));
    wrong("a release", em.next(1).with(|e| (e.key, e.epoch) = (k1, 7)));
    for v in [em.rest - 1, em.rest + 1] {
        ok.with(|s| s.tx.output[0].value = Amount::Explicit(v)).refused("another amount");
    }
    ok.with(|s| s.tx.output[0].asset = asset("USDT")).refused("another asset");
    ok.with(|s| s.tx.output[0].nonce = nonce()).refused("a nonce");
    ok.with(|s| s.tx.output.insert(0, fee(1))).refused("the emitter at output 1");
    ok.with(|s| s.tx.output[0] = out(em.rest, wallet())).refused("the reserve to a wallet");
    ok.with(|s| s.signer = key("k1")).refused("signed by the new key");
    ok.with(|s| s.signer = key("thief")).refused("another signer");
    ok.with(|s| s.new_key = xonly("k2")).refused("a new key the outputs do not hold");
}

#[test]
fn the_new_key_is_a_point_below_the_prime() {
    let em = midway();
    let to = |new: [u8; 32]| {
        rotate(&em, "k1").with(|s| {
            s.new_key = new;
            s.tx.output[0].script_pubkey = em.with(|e| e.key = new).script().0;
        })
    };
    to(xonly("k2")).accepted();
    // An x with no point, and x + p whose x mod p has one.
    let x = |v: u64| {
        let mut b = [0u8; 32];
        b[24..].copy_from_slice(&v.to_be_bytes());
        b
    };
    let none = (1..).map(x).find(|b| XOnlyPublicKey::from_slice(b).is_err()).unwrap();
    to(none).refused("an x with no point");
    let some = (1..).map(x).find(|b| XOnlyPublicKey::from_slice(b).is_ok()).unwrap();
    to(some).accepted();
    let p = unhex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
    let mut above = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let v = u16::from(p[i]) + u16::from(some[i]) + carry;
        above[i] = v as u8;
        carry = v >> 8;
    }
    assert_eq!(carry, 0);
    to(above).refused("x + p for a point's x");
    to([0xff; 32]).refused("an x above the prime");
    to([0; 32]).refused("a zero key");
}

#[test]
fn a_signature_is_for_one_spend() {
    let em = midway();
    for ok in all_paths() {
        ok.with(|s| s.signer = key("thief")).refused("another signer");
        let sig = ok.signature();
        for i in [0, 31, 32, 63] {
            let mut bad = sig;
            bad[i] ^= 1;
            ok.with(|s| s.sig = Some(bad)).refused("a changed signature");
        }
        // The same signature on another coin, another chain of outputs or
        // another input order.
        ok.with(|s| s.tx.input[0].previous_output.vout = 1).with(|s| s.sig = Some(sig))
            .refused("another coin");
        ok.with(|s| s.sig = Some(sig)).sponsored().refused("a sponsor added after signing");
        ok.with(|s| s.sig = Some(sig)).with(|s| s.tx.lock_time = LockTime::from_consensus(499_999_999))
            .refused("another lock time");
    }
    // A signature for one epoch's skip is no other epoch's.
    let one = emit(&em, 0);
    emit(&em.next(0), 0).with(|s| s.sig = Some(one.signature())).refused("a skip replayed");
    let r = rotate(&em, "k1");
    rotate(&em.next(0), "k1").with(|s| s.sig = Some(r.signature())).refused("a rotation replayed");
    // A rotation signed as an EMIT, and an EMIT signed as a rotation.
    let as_kind = |s: &Spend, all: &[u8; 32]| -> Vec<u8> {
        let e = s.em.epoch.to_be_bytes();
        let kind = if s.rotate { 1 } else { 2 };
        if s.rotate {
            tagged(&[&[kind], all, &e, &s.new_key]).to_vec()
        } else {
            tagged(&[&[kind], all, &e, &[s.depth], &s.award.to_be_bytes(), &s.root]).to_vec()
        }
    };
    for ok in all_paths() {
        ok.with(|s| s.layout = as_kind).refused("the other kind");
    }
}

#[test]
fn the_digest_has_one_layout() {
    let ok = emit(&midway(), 123_456);
    ok.accepted();
    let layouts: [(&str, Layout); 9] = [
        ("sig_all_hash alone", |_, all| all.to_vec()),
        ("untagged", |s, all| sha(&[&[1], all, &s.em.epoch.to_be_bytes(), &[s.depth],
            &s.award.to_be_bytes(), &s.root]).to_vec()),
        ("another tag", |s, all| {
            let t = h("SeqDEX/lmr-vault");
            sha(&[&t, &t, &[1], all, &s.em.epoch.to_be_bytes(), &[s.depth], &s.award.to_be_bytes(), &s.root])
                .to_vec()
        }),
        ("no epoch", |s, all| tagged(&[&[1], all, &[s.depth], &s.award.to_be_bytes(), &s.root]).to_vec()),
        ("another epoch", |s, all| tagged(&[&[1], all, &(s.em.epoch + 1).to_be_bytes(), &[s.depth],
            &s.award.to_be_bytes(), &s.root]).to_vec()),
        ("a low-byte-first award", |s, all| tagged(&[&[1], all, &s.em.epoch.to_be_bytes(), &[s.depth],
            &s.award.to_le_bytes(), &s.root]).to_vec()),
        ("another depth", |s, all| tagged(&[&[1], all, &s.em.epoch.to_be_bytes(), &[s.depth + 1],
            &s.award.to_be_bytes(), &s.root]).to_vec()),
        ("another root", |s, all| tagged(&[&[1], all, &s.em.epoch.to_be_bytes(), &[s.depth],
            &s.award.to_be_bytes(), &h("other")]).to_vec()),
        ("the fields before the hash", |s, all| tagged(&[&[1], &s.em.epoch.to_be_bytes(), &[s.depth],
            &s.award.to_be_bytes(), &s.root, all]).to_vec()),
    ];
    for (why, layout) in layouts {
        ok.with(|s| s.layout = layout).refused(why);
    }
    let r = rotate(&midway(), "k1");
    r.accepted();
    r.with(|s| s.layout = |_, all| all.to_vec()).refused("sig_all_hash alone");
    r.with(|s| s.layout = |s, all| tagged(&[&[2], all, &s.new_key]).to_vec()).refused("no epoch");
    r.with(|s| s.layout = |s, all| tagged(&[&[2], all, &s.em.epoch.to_be_bytes(), &xonly("k2")]).to_vec())
        .refused("another new key");
}

#[test]
fn the_witness_states_the_coins_own_terms() {
    for ok in all_paths() {
        let bad = |why: &str, change: fn(&mut Emitter)| ok.with(|s| change(&mut s.em)).refused(why);
        bad("another genesis", |e| e.genesis -= 1);
        bad("another cliff", |e| e.cliff -= 1);
        bad("the same start by other terms", |e| (e.genesis, e.cliff) = (e.cliff, e.genesis));
        bad("another total", |e| e.total -= 1);
        bad("another epoch", |e| e.epoch -= 1);
        bad("another release", |e| e.cum -= 1);
        bad("another reserve", |e| e.rest -= 1);
        bad("the release and the reserve swapped", |e| (e.cum, e.rest) = (e.rest, e.cum));
        bad("another key", |e| e.key = xonly("k1"));
    }
    // States that break C + REMAINING_RESERVE = R_TOTAL, held by coins of
    // exactly their reserve, refuse every path.
    for (cum, rest) in [(6_000_000, R - 5_999_999), (6_000_000, R - 6_000_001), (1, R), (0, 1)] {
        let em = midway().with(|e| (e.cum, e.rest) = (cum, rest));
        emit(&em, 0).refused("a broken sum, skipping");
        emit(&em, 1).refused("a broken sum");
        rotate(&em, "k1").refused("a broken sum, rotating");
    }
    let wraps = midway().with(|e| (e.cum, e.rest, e.total) = (u64::MAX, 1, 0));
    emit(&wraps, 0).refused("a sum that wraps");
}

#[test]
fn the_coin_holds_exactly_the_reserve() {
    for ok in all_paths() {
        let rest = ok.em.rest;
        for v in [rest - 1, rest + 1] {
            ok.with(|s| s.utxos[0].value = Amount::Explicit(v)).refused("another balance");
        }
        ok.with(|s| s.utxos[0].value = Amount::Explicit(0)).refused("an empty coin");
    }
    // An emitter with nothing left has no spend.
    let empty = Emitter { epoch: 9, cum: R, rest: 0, ..Emitter::genesis() };
    emit(&empty, 0).refused("nothing left");
    rotate(&empty, "k1").refused("nothing left, rotating");
}

fn pegin() -> Vec<Vec<u8>> {
    let id = sequentia_contracts::elements::encode::serialize(&AssetId::from_slice(&h("SEQ")).unwrap());
    vec![9_000u64.to_le_bytes().to_vec(), id, vec![0x44; 32], vec![], vec![], vec![0; 80]]
}

#[test]
fn inputs_are_clean_and_the_emitter_is_the_first() {
    for ok in all_paths() {
        ok.with(|s| {
            s.annex = Some(vec![1, 2, 3]);
            s.tx.input[0].witness.script_witness = vec![vec![], vec![0x50, 1, 2, 3]];
        }).refused("an annex");
        ok.with(|s| s.utxos[0].asset = asset("USDT")).refused("another asset");
        let secp = sequentia_contracts::elements::secp256k1_zkp::Secp256k1::new();
        let blind = Tweak::from_inner(h("blind")).unwrap();
        let generator = Generator::new_blinded(&secp, AssetTag::from(h("SEQ")), blind);
        ok.with(|s| s.utxos[0].asset = Asset::Confidential(generator)).refused("a blinded asset");
        let rest = ok.em.rest;
        ok.with(|s| s.utxos[0].value = Amount::Confidential(PedersenCommitment::new(&secp, rest, blind, generator)))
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
        }).refused("the emitter at input 1");
        pair.with(|s| {
            s.tx.input.push(input("third"));
            s.utxos.push(out(1, wallet()));
        }).refused("three inputs");
        let cb = ok.control_block.serialize();
        ok.with(|s| s.control_block = ControlBlock::from_slice(&[&cb[..], &h("leaf")].concat()).unwrap())
            .refused("another leaf");
        let owned = [&cb[..1], &xonly("owner"), &cb[33..]].concat();
        ok.with(|s| s.control_block = ControlBlock::from_slice(&owned).unwrap()).refused("another internal key");
    }
}

#[test]
fn a_chain_of_epochs_conserves_the_reserve() {
    // Each spend's emitter output is the next spend's coin.
    let mut em = Emitter::genesis();
    let awards = [0, baseline(1, R), 0, 1, 3 * baseline(4, R) / 2, 0, 0, 2 * baseline(8, R)];
    for award in awards {
        let s = emit(&em, award);
        s.accepted();
        let next = em.next(award);
        let i = usize::from(award > 0);
        assert_eq!(s.tx.output[i].script_pubkey, next.script().0);
        assert_eq!(s.tx.output[i].value.explicit(), Some(next.rest));
        assert_eq!(next.cum + next.rest, R);
        em = next;
    }
    assert_eq!(em.epoch, 9);
    let r = rotate(&em, "k1");
    r.accepted();
    let em = em.with(|e| e.key = xonly("k1"));
    assert_eq!(r.tx.output[0].script_pubkey, em.script().0);
    emit(&em, limit(&em)).with(|s| s.signer = key("k1")).accepted();
}

/// The name of a spend's pruned program in `fills.json`.
fn fill_name(s: &Spend) -> String {
    let path = match (s.rotate, s.award, s.em.rest.saturating_sub(s.award)) {
        (true, _, _) => "rotate_key",
        (_, 0, _) => "skip",
        (_, _, 0) => "exhaust",
        _ => "emit",
    };
    let late = if !s.rotate && s.em.epoch > STAGE1 { "_late" } else { "" };
    let sponsor = if s.tx.input.len() == 2 { "_sponsored" } else { "" };
    format!("{path}{late}{sponsor}")
}

/// Every path at `em`, alone and sponsored.
fn paths_at(em: &Emitter) -> Vec<Spend> {
    // In stage 1 only epoch 1,800 can release the last atom.
    let small = em.with(|e| {
        e.epoch = e.epoch.max(STAGE1);
        (e.cum, e.rest) = (e.total - 1_000, 1_000);
    });
    let mut all = Vec::new();
    for s in [emit(em, 0), emit(em, limit(em).min(em.rest - 1)), emit(&small, 1_000), rotate(em, "k1")] {
        all.push(s.sponsored());
        all.push(s);
    }
    all
}

#[test]
fn fills_hold_the_program_of_every_spend() {
    let mut paths = Map::new();
    for em in [midway(), Emitter::genesis(), Emitter::at(1_800, R / 2), Emitter::at(1_801, R / 2),
        Emitter::at(e_max(100, 43_200), R / 2)]
    {
        for s in paths_at(&em) {
            let (name, ran) = (fill_name(&s), s.accepted());
            // A node gives 4 weight units a byte of the stack, and 50 more.
            assert!(ran.cost_wu <= 4 * ran.stack() + 50, "{name} needs an annex");
            println!("epoch {} {name}: program {} B, witness {} B, stack {} B, cost {} WU",
                em.epoch, ran.program.len(), ran.witness, ran.stack(), ran.cost_wu);
            let fill = json!({"program": hex(&ran.program),
                "program_bytes": ran.program.len(), "signature": true});
            if let Some(other) = paths.insert(name.clone(), fill.clone()) {
                assert_eq!(other, fill, "{name} depends on the state");
            }
        }
    }
    assert_eq!(paths.len(), 14);
    let fills = json!({"fills": 1, "cmr": cmr(),
        "template_hash": DESCRIPTOR.template_hash, "paths": paths});
    let file = format!("{DIR}/fills.json");
    if std::env::var("UPDATE_LMR_EMITTER_FILLS").as_deref() == Ok("1") {
        std::fs::write(&file, serde_json::to_string_pretty(&fills).unwrap() + "\n").unwrap();
    }
    let held: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(held, fills);
}

#[test]
fn a_program_depends_on_nothing_else() {
    let held: Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{DIR}/fills.json")).unwrap()).unwrap();
    let is = |s: &Spend| {
        let name = fill_name(s);
        assert_eq!(held["paths"][&name]["program"], hex(&s.accepted().program), "{name}");
    };
    for em in [
        Emitter::at(2, 1),
        Emitter::at(1_799, s(1_798, R) as u64),
        Emitter::at(3_601, R - 7 * baseline(STAGE1, R)),
        Emitter { genesis: 0, cliff: 0, total: u64::MAX, epoch: 5, cum: 0, rest: u64::MAX, key: xonly("k9") },
        Emitter { genesis: 7, cliff: 7, total: 7_200_000, epoch: 7, cum: 7, rest: 7_199_993, key: xonly("k7") },
    ] {
        let signer = ["k0", "k7", "k9"].into_iter().find(|k| xonly(k) == em.key).unwrap();
        for s in paths_at(&em) {
            is(&s.with(|s| s.signer = key(signer)));
        }
    }
    for depth in [16, 48] {
        is(&emit_into(&midway(), 5, depth, [0; 32]));
    }
}
