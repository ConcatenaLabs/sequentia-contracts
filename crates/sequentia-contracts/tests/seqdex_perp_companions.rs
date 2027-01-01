//! The companions of a SeqDEX perpetuals vault, run on the Bit Machine:
//! `seqdex/solvent-release-escrow` (`templates/seqdex_solvent_release_escrow`),
//! `seqdex/principal-anchor` (`templates/seqdex_perp_principal_anchor`) and
//! `seqdex/contest-clock` (`templates/seqdex_perp_contest_clock`). A spend of
//! the anchor and the clock runs both programs over one transaction. The
//! principal is a script only: its programs are not run here. Every refusal is
//! one change away from a spend that is accepted.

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

const TEMPLATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../templates");
const CLOCK_TAG: &str = "SeqDEX/perp/clock";
const C: u64 = 1_000_000;
const FLOOR: u32 = 1_800_000_000;
const EPOCH: u64 = 7;
/// X_T, X_L, WT_T_1 to WT_T_3, WT_L_1 to WT_L_3: the keys of the secrets 1 to 8.
const KEYS: [&str; 8] = ["X_T", "X_L", "WT_T_1", "WT_T_2", "WT_T_3", "WT_L_1", "WT_L_2", "WT_L_3"];

struct Template {
    dir: String,
    compiled: CompiledProgram,
    descriptor: Descriptor,
}

impl Template {
    fn load(name: &str) -> Self {
        let dir = format!("{TEMPLATES}/{name}");
        let raw = std::fs::read_to_string(format!("{dir}/{name}.simf")).unwrap();
        let compiled =
            sequentia_contracts::compile(&sequentia_contracts::expand(&raw).unwrap(), Default::default()).unwrap();
        let descriptor = Descriptor::load(Path::new(&format!("{dir}/descriptor.json"))).unwrap();
        Template { dir, compiled, descriptor }
    }

    fn cmr(&self) -> [u8; 32] {
        self.compiled.commit().cmr().to_byte_array()
    }

    fn program(&self) -> &Value {
        &self.descriptor.template["tree"]["branch"][0]["simplicity"]
    }
}

static ESCROW: LazyLock<Template> = LazyLock::new(|| Template::load("seqdex_solvent_release_escrow"));
static ANCHOR: LazyLock<Template> = LazyLock::new(|| Template::load("seqdex_perp_principal_anchor"));
static CLOCK: LazyLock<Template> = LazyLock::new(|| Template::load("seqdex_perp_contest_clock"));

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
    x(&Secp256k1::new()
        .sign_schnorr_with_aux_rand(&Message::from_digest(digest), &signer(n), &[0; 32])
        .serialize())
}

/// `P2TR(NUMS, TapBranch(TapLeaf_0xbe(cmr), H_TapData(data)))`, put together
/// here and not by the program or the descriptor.
fn covenant(cmr: &[u8], data: &[u8]) -> (Script, ControlBlock) {
    let leaf = tagged("TapLeaf/elements", &[&[0xbe, 32], cmr]);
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

// --- Transactions ---

fn asset(id: [u8; 32]) -> Asset {
    Asset::Explicit(AssetId::from_slice(&id).unwrap())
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
    Script::from([&[0x51, 0x20][..], &h(label)].concat())
}

fn op_return() -> Script {
    Script::from(vec![0x6a])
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

/// A new asset of `amount` atoms and `tokens` reissuance tokens.
fn issuance(amount: Amount, tokens: Amount) -> AssetIssuance {
    AssetIssuance { amount, inflation_keys: tokens, ..AssetIssuance::default() }
}

/// What registering a Bitcoin pledge issues: one atom and no reissuance token.
fn pledge_issuance() -> AssetIssuance {
    issuance(Amount::Explicit(1), Amount::Null)
}

/// An issuance, one of reissuance tokens alone, and a reissuance.
fn issuances() -> Vec<AssetIssuance> {
    let none = AssetIssuance::default();
    vec![
        pledge_issuance(),
        issuance(Amount::Null, Amount::Explicit(1)),
        AssetIssuance {
            amount: Amount::Explicit(1),
            asset_blinding_nonce: Tweak::from_inner(h("reissue")).unwrap(),
            asset_entropy: h("entropy"),
            ..none
        },
    ]
}

/// One program's run over one transaction.
#[derive(Clone)]
struct Spend {
    template: &'static LazyLock<Template>,
    witness: Vec<(&'static str, String)>,
    control_block: ControlBlock,
    tx: Transaction,
    utxos: Vec<TxOut>,
    k: usize,
    genesis: [u8; 32],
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

impl Spend {
    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut s = self.clone();
        change(&mut s);
        s
    }

    fn set(&mut self, name: &str, value: String) {
        self.witness.iter_mut().find(|(n, _)| *n == name).unwrap().1 = value;
    }

    fn run(&self) -> Result<Ran, String> {
        let types = self.template.program()["witness"].as_array().unwrap();
        assert_eq!(types.len(), self.witness.len());
        let mut w = Map::new();
        for (name, value) in &self.witness {
            let ty = &types.iter().find(|t| t["name"] == *name).unwrap()["type"];
            w.insert((*name).into(), json!({"value": value, "type": ty}));
        }
        // A witness that does not parse is a broken test, not a refusal.
        let wv: WitnessValues = serde_json::from_str(&Value::Object(w).to_string()).unwrap();
        let program = &self.template.compiled;
        // The environment reads each input's annex from its witness.
        let env = ElementsEnv::new(
            Arc::new(self.tx.clone()),
            self.utxos.iter().cloned().map(ElementsUtxo::from).collect(),
            self.k as u32,
            program.commit().cmr(),
            self.control_block.clone(),
            None,
            BlockHash::from_byte_array(self.genesis),
        );
        let node = program.satisfy_with_env(wv, Some(&env)).map_err(|e| e.to_string())?.redeem().clone();
        let mut mac = BitMachine::for_program(&node).map_err(|e| e.to_string())?;
        mac.exec(&node, &env).map_err(|e| e.to_string())?;
        let milli: u64 = node.bounds().cost.to_string().parse().unwrap();
        let (program, witness) = node.to_vec_with_witness();
        Ok(Ran { program: program.len(), witness: witness.len(), cost_wu: milli.div_ceil(1000) })
    }

    #[track_caller]
    fn accepted(&self) -> Ran {
        self.run().unwrap_or_else(|e| panic!("refused: {e}"))
    }

    #[track_caller]
    fn refused(&self, why: &str) {
        assert!(self.run().is_err(), "accepted: {why}");
    }

    /// Input i, which the program reads, must be explicit with no annex and no
    /// issuance.
    #[track_caller]
    fn input_must_be_clean(&self, i: usize) {
        self.input_must_be_explicit(i);
        for issuance in issuances() {
            self.with(|s| s.tx.input[i].asset_issuance = issuance).refused(&format!("input {i}: an issuance"));
        }
    }

    /// Input i must be explicit with no annex.
    #[track_caller]
    fn input_must_be_explicit(&self, i: usize) {
        self.accepted();
        self.with(|s| s.tx.input[i].witness.script_witness = vec![vec![], vec![0x50, 1, 2, 3]])
            .refused(&format!("input {i}: an annex"));
        let (blind_asset, blind_amount) = blinded(self.utxos[i].asset, self.utxos[i].value);
        self.with(|s| s.utxos[i].asset = blind_asset).refused(&format!("input {i}: a blinded asset"));
        self.with(|s| s.utxos[i].value = blind_amount).refused(&format!("input {i}: a blinded amount"));
    }

    /// Output i, which the program reads, must be there, explicit and with no
    /// nonce.
    #[track_caller]
    fn output_must_be_clean(&self, i: usize) {
        self.accepted();
        let (blind_asset, blind_amount) = blinded(self.tx.output[i].asset, self.tx.output[i].value);
        self.with(|s| s.tx.output[i].asset = blind_asset).refused(&format!("output {i}: a blinded asset"));
        self.with(|s| s.tx.output[i].value = blind_amount).refused(&format!("output {i}: a blinded amount"));
        self.with(|s| s.tx.output[i].nonce = nonce()).refused(&format!("output {i}: a nonce"));
        self.with(|s| s.tx.output[i].script_pubkey = wallet("thief")).refused(&format!("output {i}: another script"));
        self.with(|s| s.tx.output.truncate(i)).refused(&format!("output {i}: missing"));
    }

    /// Output i must hold exactly `atoms` of its asset.
    #[track_caller]
    fn output_must_be_exact(&self, i: usize, atoms: u64) {
        assert_eq!(self.tx.output[i].value, Amount::Explicit(atoms));
        for other in [0, atoms - 1, atoms + 1, u64::MAX] {
            self.with(|s| s.tx.output[i].value = Amount::Explicit(other)).refused(&format!("output {i}: {other} atoms"));
        }
        self.with(|s| s.tx.output[i].asset = asset(h("USDT"))).refused(&format!("output {i}: another asset"));
    }
}

// --- The solvent release escrow ---

#[derive(Clone)]
struct Escrow {
    asset: [u8; 32],
    h_rel: [u8; 32],
    clearing: [u8; 32],
    trader: [u8; 32],
}

fn spk_hash(s: &Script) -> [u8; 32] {
    sha(&[s.as_bytes()])
}

impl Escrow {
    fn new() -> Self {
        Escrow {
            asset: h("USDT"),
            h_rel: sha(&[&h("t_rel")]),
            clearing: spk_hash(&wallet("clearing")),
            trader: spk_hash(&wallet("trader")),
        }
    }

    fn data(&self) -> Vec<u8> {
        [self.asset, self.h_rel, self.clearing, self.trader].concat()
    }

    fn script(&self) -> (Script, ControlBlock) {
        covenant(&ESCROW.cmr(), &self.data())
    }

    fn witness(&self, path: String) -> Vec<(&'static str, String)> {
        vec![
            ("SETTLE_ASSET", x(&self.asset)),
            ("H_REL", x(&self.h_rel)),
            ("CLEARING_SPK_HASH", x(&self.clearing)),
            ("TRADER_SPK_HASH", x(&self.trader)),
            ("PATH", path),
        ]
    }

    /// A spend of one bond of `c` at input 0, beside a fee sponsor at input 1.
    fn spend(&self, c: u64, path: String, to: Script, sequence: u32) -> Spend {
        let (spk, control_block) = self.script();
        let mut own = input("escrow", 5);
        own.sequence = Sequence::from_consensus(sequence);
        Spend {
            template: &ESCROW,
            witness: self.witness(path),
            control_block,
            tx: Transaction {
                version: 2,
                lock_time: LockTime::ZERO,
                input: vec![own, input("sponsor", 0)],
                output: vec![out(self.asset, c, to), out(h("SEQ"), 50, Script::new())],
            },
            utxos: vec![out(self.asset, c, spk), out(h("SEQ"), 50, wallet("sponsor"))],
            k: 0,
            genesis: h("genesis"),
        }
    }

    fn reveal(&self, c: u64) -> Spend {
        self.spend(c, reveal_path("t_rel"), wallet("clearing"), 0xffff_fffd)
    }

    fn timeout(&self, c: u64, sequence: u32) -> Spend {
        self.spend(c, "Right(())".into(), wallet("trader"), sequence)
    }
}

fn reveal_path(preimage: &str) -> String {
    format!("Left({})", x(&h(preimage)))
}

#[test]
fn escrow_reveal_pays_the_clearing_maker() {
    let e = Escrow::new();
    let ok = e.reveal(C);
    ok.accepted();
    // There is no wait, so no version and no sequence matters.
    ok.with(|s| s.tx.version = 1).accepted();
    ok.with(|s| s.tx.input[0].sequence = Sequence::MAX).accepted();
    ok.with(|s| s.set("PATH", reveal_path("other"))).refused("another preimage");
    ok.with(|s| s.set("PATH", format!("Left({})", x(&e.h_rel)))).refused("the hash for its preimage");
    ok.with(|s| s.set("PATH", format!("Left({})", x(&[0; 32])))).refused("no preimage");
    ok.with(|s| s.tx.output[0].script_pubkey = wallet("trader")).refused("the trader paid by the preimage");
}

#[test]
fn escrow_times_out_after_72_blocks_of_its_own() {
    let e = Escrow::new();
    for d in [72, 73, 0xffff] {
        e.timeout(C, d).accepted();
    }
    for d in [0, 1, 71] {
        e.timeout(C, d).refused("too few blocks");
    }
    let ok = e.timeout(C, 72);
    ok.with(|s| s.tx.version = 3).accepted();
    ok.with(|s| s.tx.version = 1).refused("version 1, whose sequences lock nothing");
    ok.with(|s| s.tx.version = 0).refused("version 0");
    e.timeout(C, 1 << 31 | 72).refused("the lock disabled");
    e.timeout(C, 0xffff_ffff).refused("a final sequence");
    e.timeout(C, 1 << 22 | 72).refused("72 units of 512 seconds");
    e.timeout(C, 1 << 22 | 0xffff).refused("a time, however long");
    ok.with(|s| s.tx.output[0].script_pubkey = wallet("clearing")).refused("the clearing maker paid by the wait");
    // Another input's age does not count.
    let young = e.timeout(C, 71).with(|s| s.tx.input[1].sequence = Sequence::from_consensus(1_000));
    young.refused("another input's age");
    young.with(|s| s.tx.input[0].sequence = Sequence::from_consensus(72)).accepted();
}

#[test]
fn escrow_pays_the_whole_coin_cleanly() {
    let e = Escrow::new();
    for (name, spend) in [
        ("reveal", &(|c| e.reveal(c)) as &dyn Fn(u64) -> Spend),
        ("timeout", &|c| e.timeout(c, 72)),
    ] {
        for c in [1, 2, C, u64::MAX] {
            let ok = spend(c);
            ok.accepted();
            ok.with(|s| s.tx.output[0].value = Amount::Explicit(c - 1)).refused(&format!("{name}: one atom short of {c}"));
            if c < u64::MAX {
                ok.with(|s| s.tx.output[0].value = Amount::Explicit(c + 1)).accepted();
            }
        }
        let ok = spend(C);
        ok.input_must_be_clean(0);
        ok.output_must_be_clean(0);
        ok.with(|s| s.utxos[0].asset = asset(h("other"))).refused("another asset held");
        ok.with(|s| s.tx.output[0].asset = asset(h("other"))).refused("another asset paid");
        // The sponsor's input and the other outputs are not read.
        ok.with(|s| s.tx.input[1].witness.script_witness = vec![vec![], vec![0x50]]).accepted();
        // The data leaf holds these parameters and no others.
        for name in ["SETTLE_ASSET", "H_REL", "CLEARING_SPK_HASH", "TRADER_SPK_HASH"] {
            ok.with(|s| s.set(name, x(&h("other")))).refused(name);
        }
        // The output is 2k: 0, and not 1.
        ok.with(|s| s.tx.output.swap(0, 1)).refused("output 1");
    }
}

#[test]
fn escrows_in_one_transaction_each_own_an_output() {
    // A reveal and two timeouts of one address, at inputs 0, 1 and 2.
    let e = Escrow::new();
    let all = [e.reveal(C), e.timeout(C, 72), e.timeout(C, 80)];
    let tx = Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: all.iter().enumerate().map(|(i, s)| {
            let mut own = s.tx.input[0].clone();
            own.previous_output.vout = i as u32;
            own
        }).collect(),
        output: all.iter().flat_map(|s| [s.tx.output[0].clone(), out(h("SEQ"), 1, wallet("x"))]).collect(),
    };
    let utxos: Vec<TxOut> = all.iter().map(|s| s.utxos[0].clone()).collect();
    for (k, s) in all.iter().enumerate() {
        let s = s.with(|s| (s.tx, s.utxos, s.k) = (tx.clone(), utxos.clone(), k));
        s.accepted();
        for j in 0..3 {
            // One payment never stands in for two coins.
            let moved = s.with(|s| s.tx.output[2 * j].script_pubkey = wallet("x"));
            assert_eq!(moved.run().is_ok(), j != k, "input {k}, output {}", 2 * j);
        }
    }
}

// --- The vault's two atoms ---

/// The roots of the three principal programs, which these tests do not run.
fn cmrs() -> [[u8; 32]; 3] {
    ["seqdex/perp-vault", "seqdex/perp-contest", "seqdex/perp-liq-contest"].map(h)
}

/// The root of `seqdex/liq-init-clock`, which these tests do not run.
fn liq_init_cmr() -> [u8; 32] {
    h("seqdex/liq-init-clock")
}

/// A vault's terms and state, and the atoms its anchor holds: one beside a
/// clock, or both while the vault is idle.
#[derive(Clone)]
struct Vault {
    token: [u8; 32],
    id: [u8; 32],
    epoch: u64,
    anchor_cmr: [u8; 32],
    cmrs: [[u8; 32]; 3],
    liq_init: [u8; 32],
    keys: [u8; 8],
    floor: u32,
    atoms: u64,
}

impl Vault {
    fn new() -> Self {
        Vault {
            token: h("vault token"),
            id: h("vault"),
            epoch: EPOCH,
            anchor_cmr: ANCHOR.cmr(),
            cmrs: cmrs(),
            liq_init: liq_init_cmr(),
            keys: [1, 2, 3, 4, 5, 6, 7, 8],
            floor: FLOOR,
            atoms: 1,
        }
    }

    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut v = self.clone();
        change(&mut v);
        v
    }

    /// The same vault with its anchor holding both atoms.
    fn idle(&self) -> Self {
        self.with(|v| v.atoms = 2)
    }

    fn set(&self) -> [u8; 32] {
        sha(&[&self.cmrs.concat()])
    }

    fn anchor_data(&self) -> Vec<u8> {
        [&self.token[..], &self.id, &self.epoch.to_be_bytes(), &self.set()].concat()
    }

    fn clock_data(&self) -> Vec<u8> {
        let mut d = [&self.token[..], &self.id, &self.epoch.to_be_bytes(), &self.anchor_cmr, &self.set(), &self.liq_init].concat();
        self.keys.iter().for_each(|k| d.extend(xonly(*k)));
        d.extend(self.floor.to_be_bytes());
        d
    }

    fn anchor(&self) -> TxOut {
        out(self.token, self.atoms, covenant(&self.anchor_cmr, &self.anchor_data()).0)
    }

    fn clock(&self) -> TxOut {
        out(self.token, 1, covenant(&CLOCK.cmr(), &self.clock_data()).0)
    }

    /// The clock's atom under the liquidation clock, with `data` in its leaf.
    fn liq_clock(&self, data: &str) -> TxOut {
        out(self.token, 1, covenant(&self.liq_init, data.as_bytes()).0)
    }

    fn anchor_witness(&self, principal: &Principal, path: String) -> Vec<(&'static str, String)> {
        vec![
            ("VAULT_TOKEN_ASSET", x(&self.token)),
            ("VAULT_ID", x(&self.id)),
            ("FUNDING_EPOCH", self.epoch.to_string()),
            ("PRINCIPAL_CMR_SET_HASH", x(&self.set())),
            ("PRINCIPAL_CMRS", format!("({}, {}, {})", x(&self.cmrs[0]), x(&self.cmrs[1]), x(&self.cmrs[2]))),
            ("PRINCIPAL", principal.witness()),
            ("PATH", path),
        ]
    }

    fn clock_witness(&self, path: String) -> Vec<(&'static str, String)> {
        let mut w = vec![
            ("VAULT_TOKEN_ASSET", x(&self.token)),
            ("VAULT_ID", x(&self.id)),
            ("FUNDING_EPOCH", self.epoch.to_string()),
            ("ANCHOR_CMR", x(&self.anchor_cmr)),
            ("PRINCIPAL_CMR_SET_HASH", x(&self.set())),
            ("LIQ_INIT_CLOCK_CMR", x(&self.liq_init)),
        ];
        w.extend(KEYS.iter().zip(self.keys).map(|(n, k)| (*n, x(&xonly(k)))));
        w.extend([("T_FLOOR", self.floor.to_string()), ("PATH", path)]);
        w
    }
}

/// A principal's program and what its data leaf holds.
#[derive(Clone)]
struct Principal {
    cmr: [u8; 32],
    data: Vec<u8>,
}

impl Principal {
    fn new(cmr: [u8; 32], data: &str) -> Self {
        Principal { cmr, data: data.into() }
    }

    fn coin(&self) -> TxOut {
        out(h("USDT"), C, covenant(&self.cmr, &self.data).0)
    }

    fn witness(&self) -> String {
        format!("({}, {})", x(&self.cmr), x(&tagged("TapData", &[&self.data])))
    }
}

/// One transaction that spends a principal at input 0, its anchor at input 1,
/// the clock at input 2 and a fee sponsor at input 3, with both programs' runs.
/// `outcome` is what the clock's path takes beside the anchor's index.
#[derive(Clone)]
struct Pair {
    anchor: Spend,
    clock: Spend,
    outcome: String,
}

impl Pair {
    fn new(v: &Vault, from: &Principal, paths: (String, String), output: Vec<TxOut>) -> Self {
        let tx = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![input("last move", 0), input("last move", 1), input("clock", 3), input("sponsor", 0)],
            output,
        };
        let utxos = vec![from.coin(), v.anchor(), v.clock(), out(h("SEQ"), 50, wallet("sponsor"))];
        let spend = |template: &'static LazyLock<Template>, witness, data: &[u8], k| Spend {
            template,
            witness,
            control_block: covenant(&template.cmr(), data).1,
            tx: tx.clone(),
            utxos: utxos.clone(),
            k,
            genesis: h("genesis"),
        };
        Pair {
            anchor: spend(&ANCHOR, v.anchor_witness(from, paths.0), &v.anchor_data(), 1),
            clock: spend(&CLOCK, v.clock_witness(format!("Right((1, {}))", paths.1)), &v.clock_data(), 2),
            outcome: paths.1,
        }
    }

    fn with(&self, change: impl Fn(&mut Spend)) -> Self {
        Pair { anchor: self.anchor.with(&change), clock: self.clock.with(&change), outcome: self.outcome.clone() }
    }

    /// The clock names input i as the anchor's.
    fn naming(&self, i: u32) -> Self {
        let mut p = self.clone();
        p.clock.set("PATH", format!("Right(({i}, {}))", self.outcome));
        p
    }

    /// The same transaction with its inputs in another order, by their indices
    /// in this one.
    fn in_order(&self, order: &[usize]) -> Self {
        let place = |k: usize| order.iter().position(|i| *i == k).unwrap();
        let p = self.with(|s| {
            s.tx.input = order.iter().map(|i| s.tx.input[*i].clone()).collect();
            s.utxos = order.iter().map(|i| s.utxos[*i].clone()).collect();
            s.k = place(s.k);
        });
        p.naming(place(self.anchor.k) as u32)
    }

    /// The same move beside five oracle beacons: the coin at input k, 1 to 5, is
    /// held again at output 2k. The anchor is input 6 and the clock input 7.
    /// Outputs 0, 1 and 3 stay, 5, 7 and 9 are other coins, and the rest follow.
    fn beside_beacons(&self) -> Self {
        let beacon = |k: usize| out(h(&format!("beacon asset {k}")), 1, wallet(&format!("beacon {k}")));
        self.with(|s| {
            let mut own = std::mem::take(&mut s.tx.output);
            let after = own.split_off(4);
            let change = own.remove(2);
            let mut rest = own.into_iter();
            s.tx.output = (0..11)
                .map(|i| match i {
                    0 | 1 | 3 => rest.next().unwrap(),
                    _ if i % 2 == 0 => beacon(i / 2),
                    _ => out(h("USDT"), 1, wallet("aux")),
                })
                .chain([change])
                .chain(after)
                .collect();
            for k in 1..=5 {
                s.tx.input.insert(k, input(&format!("beacon {k}"), 0));
                s.utxos.insert(k, beacon(k));
            }
            s.k += 5;
        })
        .naming(6)
    }

    /// The anchor's run with no clock among the inputs.
    fn alone(&self) -> Spend {
        self.anchor.with(|s| {
            s.tx.input.remove(2);
            s.utxos.remove(2);
        })
    }

    #[track_caller]
    fn accepted(&self) {
        self.anchor.accepted();
        self.clock.accepted();
    }

    /// The transaction is invalid, and these are the programs that refuse it.
    #[track_caller]
    fn refused_by(&self, anchor: bool, clock: bool, why: &str) {
        assert!(anchor || clock);
        assert_eq!(self.anchor.run().is_err(), anchor, "the anchor: {why}");
        assert_eq!(self.clock.run().is_err(), clock, "the clock: {why}");
    }
}

fn recreate_paths(next: &Vault, to: &Principal) -> (String, String) {
    (
        format!("Left(({}, {}))", next.epoch, to.witness()),
        format!("Left(Left(({}, {})))", next.epoch, next.floor),
    )
}

/// The vault moves to `next`, its principal to `to`.
fn recreate(v: &Vault, next: &Vault, from: &Principal, to: &Principal) -> Pair {
    let output =
        vec![to.coin(), next.anchor(), out(h("SEQ"), 20, wallet("change")), next.clock(), out(h("SEQ"), 30, Script::new())];
    Pair::new(v, from, recreate_paths(next, to), output)
}

/// An exit opens: the vault's principal becomes a contest.
fn exit(v: &Vault) -> Pair {
    let [vault, contest, _] = cmrs();
    recreate(v, v, &Principal::new(vault, "state"), &Principal::new(contest, "contest"))
}

/// A liquidation opens: the clock's atom goes to the liquidation clock.
fn hand_off(v: &Vault) -> Pair {
    let [_, contest, liq_contest] = cmrs();
    let (from, to) = (Principal::new(contest, "contest"), Principal::new(liq_contest, "liquidation"));
    let output = vec![
        to.coin(), v.anchor(), out(h("SEQ"), 20, wallet("change")), v.liq_clock("min t0"), out(h("SEQ"), 30, Script::new()),
    ];
    let hash = x(&tagged("TapData", &[b"min t0"]));
    Pair::new(v, &from, (recreate_paths(v, &to).0, format!("Left(Right({hash}))")), output)
}

/// The vault goes idle again: its anchor at output 1 takes both atoms.
fn merge(v: &Vault, next: &Vault) -> Pair {
    let [vault, contest, _] = cmrs();
    let (from, to) = (Principal::new(contest, "contest"), Principal::new(vault, "next state"));
    let output = vec![
        to.coin(), next.idle().anchor(), out(h("SEQ"), 20, wallet("change")), out(h("USDT"), 1, wallet("trader")),
        out(h("SEQ"), 30, Script::new()),
    ];
    Pair::new(v, &from, (recreate_paths(next, &to).0, format!("Right(Left({}))", next.epoch)), output)
}

/// Every outcome of a move of the vault with its clock apart.
fn outcomes(v: &Vault) -> [(&'static str, Pair); 4] {
    [("kept", exit(v)), ("handed off", hand_off(v)), ("merged", merge(v, v)), ("burned", burn(v, 3))]
}

/// The vault ends: output `at` burns both atoms.
fn burn(v: &Vault, at: usize) -> Pair {
    let from = Principal::new(cmrs()[1], "contest");
    let mut output = vec![
        out(h("USDT"), C - 1, wallet("trader")),
        out(h("USDT"), 1, wallet("clearing")),
        out(h("SEQ"), 20, wallet("change")),
        out(h("SEQ"), 30, Script::new()),
    ];
    output.insert(at, out(v.token, 2, op_return()));
    Pair::new(v, &from, (format!("Right({at})"), format!("Right(Right({at}))")), output)
}

#[test]
fn a_principal_moves_between_the_three_programs() {
    let v = Vault::new();
    for a in cmrs() {
        for b in cmrs() {
            recreate(&v, &v, &Principal::new(a, "state"), &Principal::new(b, "next")).accepted();
        }
    }
    let ok = exit(&v);
    let other = Principal::new(h("another program"), "state");
    // A coin of another program, as the principal spent and as the next one.
    ok.with(|s| s.utxos[0] = other.coin()).refused_by(true, false, "another program's coin spent");
    let named = |p: &Principal| {
        let mut c = ok.clone();
        c.anchor.set("PRINCIPAL", p.witness());
        c.with(|s| s.utxos[0] = p.coin())
    };
    named(&Principal::new(cmrs()[2], "any state")).accepted();
    named(&other).refused_by(true, false, "another program named as the principal");
    recreate(&v, &v, &Principal::new(cmrs()[0], "state"), &other)
        .refused_by(true, false, "another program named as the next principal");
    ok.with(|s| s.utxos[0].script_pubkey = Principal::new(cmrs()[0], "other state").coin().script_pubkey)
        .refused_by(true, false, "another state's script");
    ok.with(|s| s.tx.output[0].script_pubkey = Principal::new(cmrs()[1], "other contest").coin().script_pubkey)
        .refused_by(true, false, "another next state's script");
    // The set is opened by its three roots in order.
    let [a, b, c] = cmrs().map(|c| x(&c));
    for (why, set) in [
        ("another order", format!("({b}, {a}, {c})")),
        ("another root", format!("({a}, {b}, {})", x(&other.cmr))),
    ] {
        let mut s = ok.anchor.clone();
        s.set("PRINCIPAL_CMRS", set);
        s.refused(why);
    }
    // A vault of other programs has another set, and its own clock knows it.
    let others = v.with(|v| v.cmrs[1] = other.cmr);
    recreate(&others, &others, &Principal::new(cmrs()[0], "state"), &other).accepted();
}

#[test]
fn the_anchor_and_the_principal_are_outputs_0_and_1_of_one_transaction() {
    for (name, ok) in outcomes(&Vault::new()) {
        ok.accepted();
        // The anchor refuses, which the clock leaves to it.
        let mismatch = |why: &str, change: &dyn Fn(&mut Transaction)| {
            ok.with(|s| change(&mut s.tx)).refused_by(true, false, &format!("{name}: {why}"));
        };
        let other = Txid::from_byte_array(h("another move"));
        mismatch("a principal of another transaction", &|t| t.input[0].previous_output.txid = other);
        mismatch("an anchor of another transaction", &|t| t.input[1].previous_output.txid = other);
        for n in [1, 2, u32::MAX] {
            mismatch("a principal from another output", &|t| t.input[0].previous_output.vout = n);
        }
        for n in [0, 2, 3, u32::MAX] {
            mismatch("an anchor from another output", &|t| t.input[1].previous_output.vout = n);
        }
        mismatch("the two exchanged", &|t| {
            (t.input[0].previous_output.vout, t.input[1].previous_output.vout) = (1, 0);
        });
        // Where the clock comes from is free: a bump moves it.
        ok.with(|s| s.tx.input[2].previous_output = OutPoint::new(other, 0)).accepted();

        // The principal is input 0, and the anchor is not.
        let moved = ok.in_order(&[1, 0, 2, 3]);
        moved.refused_by(true, true, &format!("{name}: the anchor at input 0"));
        for order in [[3, 0, 1, 2], [3, 1, 2, 0], [2, 1, 0, 3]] {
            assert!(ok.in_order(&order).anchor.run().is_err(), "{name}: the principal not at input 0");
        }
        // The two atoms sit wherever there is room.
        for order in [[0, 1, 3, 2], [0, 2, 1, 3], [0, 2, 3, 1], [0, 3, 1, 2], [0, 3, 2, 1]] {
            ok.in_order(&order).accepted();
        }
    }
}

#[test]
fn five_beacons_sit_at_inputs_1_to_5() {
    let v = Vault::new();
    for (name, ok) in outcomes(&v) {
        let ok = ok.beside_beacons();
        assert_eq!((ok.anchor.k, ok.clock.k), (6, 7));
        for k in 1..=5 {
            assert_eq!(ok.anchor.tx.output[2 * k], ok.anchor.utxos[k], "{name}: beacon {k}");
        }
        ok.accepted();
        // Nothing is asked of the beacons, and everything still is of the rest.
        ok.with(|s| s.tx.input[3].witness.script_witness = vec![vec![], vec![0x50]]).accepted();
        ok.with(|s| s.tx.input[6].previous_output.vout = 6).refused_by(true, false, name);
        ok.anchor.input_must_be_explicit(0);
        ok.anchor.input_must_be_clean(6);
        ok.clock.input_must_be_clean(6);
        ok.clock.input_must_be_clean(7);
        // The clock names the anchor and no other input.
        for i in [0, 1, 5, 7, 8, 9, u32::MAX] {
            ok.naming(i).refused_by(false, true, &format!("{name}: input {i} named as the anchor"));
        }
        // The anchor at every input but 0, up to the last.
        let inputs = ok.anchor.tx.input.len();
        for k in 1..inputs {
            let mut order: Vec<usize> = (0..inputs).filter(|i| *i != 6).collect();
            order.insert(k, 6);
            let moved = ok.in_order(&order);
            assert_eq!(moved.anchor.k, k);
            moved.accepted();
        }
    }
    // The anchor of an idle vault beside the beacons, as an exit opens with one.
    let idle = exit(&v.idle()).with(|s| s.tx.output[1].value = Amount::Explicit(1)).beside_beacons();
    idle.anchor.with(|s| {
        s.tx.input.remove(7);
        s.utxos.remove(7);
    }).accepted();
}

#[test]
fn input_0_issues_nothing_or_one_atom_with_no_reissuance_token() {
    let v = Vault::new();
    let idle = recreate(&v.idle(), &v.idle(), &Principal::new(cmrs()[0], "state"), &Principal::new(cmrs()[0], "registered"));
    let mut moves: Vec<(&str, Spend)> = outcomes(&v).into_iter().map(|(name, p)| (name, p.anchor)).collect();
    moves.push(("idle", idle.alone()));
    let (_, hidden) = blinded(asset(h("pledge")), Amount::Explicit(1));
    let (none, one) = (Amount::Null, Amount::Explicit(1));
    for (name, ok) in moves {
        let issuing = |issuance: AssetIssuance| ok.with(|s| s.tx.input[0].asset_issuance = issuance);
        ok.accepted();
        issuing(pledge_issuance()).accepted();
        for (why, issuance) in [
            ("no atom", issuance(Amount::Explicit(0), none)),
            ("two atoms", issuance(Amount::Explicit(2), none)),
            ("every atom", issuance(Amount::Explicit(u64::MAX), none)),
            ("a hidden amount", issuance(hidden, none)),
            ("one atom and a reissuance token", issuance(one, one)),
            ("one atom and two reissuance tokens", issuance(one, Amount::Explicit(2))),
            ("one atom and hidden reissuance tokens", issuance(one, hidden)),
            ("a reissuance token alone", issuance(none, one)),
            ("hidden reissuance tokens alone", issuance(none, hidden)),
            ("a reissuance", issuances()[2]),
        ] {
            issuing(issuance).refused(&format!("{name}: {why}"));
        }
        // The exception is input 0's, and no annex comes with it.
        ok.with(|s| s.tx.input[s.k].asset_issuance = pledge_issuance()).refused("the anchor's own input issues");
        issuing(pledge_issuance()).input_must_be_explicit(0);
    }
    // The clock reads nothing of input 0, and its own and the anchor's issue nothing.
    for (_, ok) in outcomes(&v) {
        let ok = ok.with(|s| s.tx.input[0].asset_issuance = pledge_issuance());
        ok.accepted();
        ok.clock.input_must_be_clean(1);
        ok.clock.input_must_be_clean(2);
    }
}

#[test]
fn the_anchor_holds_both_atoms_or_the_other_is_at_output_3() {
    let v = Vault::new();
    let (from, to) = (Principal::new(cmrs()[0], "state"), Principal::new(cmrs()[1], "contest"));
    for epochs in [0, 1] {
        let next = v.with(|v| v.epoch += epochs);
        // Output 3 is the clock in `apart`, and another coin in `joined`.
        let apart = recreate(&v, &next, &from, &to).anchor;
        let joined = apart.with(|s| s.tx.output[3] = out(h("SEQ"), 1, wallet("x")));
        for (held, kept) in [1, 2].into_iter().flat_map(|a| [1, 2].map(|b| (a, b))) {
            let amounts = |s: &mut Spend| {
                s.utxos[1].value = Amount::Explicit(held);
                s.tx.output[1].value = Amount::Explicit(kept);
            };
            apart.with(amounts).accepted();
            let joined = joined.with(amounts);
            for s in [&apart.with(amounts), &joined] {
                s.with(|s| s.tx.output[1].asset = asset(h("USDT"))).refused("another asset under the anchor's script");
            }
            assert_eq!(joined.run().is_ok(), kept == 2, "{held} atoms held, {kept} kept, none at output 3");
            if kept == 2 {
                // Output 3 is free, and need not exist.
                joined.with(|s| s.tx.output.truncate(3)).accepted();
                joined.output_must_be_clean(1);
            }
            for other in [0, 3, 4, u64::MAX] {
                for s in [&apart, &joined] {
                    let s = s.with(amounts);
                    s.with(|s| s.utxos[1].value = Amount::Explicit(other)).refused("another amount held");
                    s.with(|s| s.tx.output[1].value = Amount::Explicit(other)).refused("another amount kept");
                }
            }
        }
        for s in [&apart, &apart.with(|s| s.utxos[1].value = Amount::Explicit(2))] {
            s.output_must_be_exact(3, 1);
            s.with(|s| s.tx.output[3].nonce = nonce()).refused("a nonce on the other atom");
            let (blind_asset, blind_amount) = blinded(asset(v.token), Amount::Explicit(1));
            s.with(|s| s.tx.output[3].asset = blind_asset).refused("the other atom's asset blinded");
            s.with(|s| s.tx.output[3].value = blind_amount).refused("the other atom's amount blinded");
            s.with(|s| s.tx.output.truncate(3)).refused("no output 3");
            s.with(|s| s.tx.output.swap(2, 3)).refused("the other atom at output 2");
            // Which program holds it is for the principal to check.
            s.with(|s| s.tx.output[3].script_pubkey = wallet("another clock program")).accepted();
        }
    }
}

#[test]
fn a_liquidation_takes_the_clocks_atom() {
    let v = Vault::new();
    let ok = hand_off(&v);
    ok.accepted();
    ok.clock.output_must_be_clean(1);
    ok.clock.output_must_be_exact(1, 1);
    ok.clock.output_must_be_clean(3);
    ok.clock.output_must_be_exact(3, 1);
    // The anchor is at this clock's epoch and no other.
    for epoch in [EPOCH - 1, EPOCH + 1, u64::MAX] {
        let other = v.with(|v| v.epoch = epoch);
        ok.clock.with(|s| s.tx.output[1] = other.anchor()).refused("the anchor at another epoch");
    }
    ok.clock.with(|s| s.tx.output[1] = v.idle().anchor()).refused("the anchor with both atoms");
    // The program is the one the instance pins, and the leaf the one named.
    for (why, other) in [
        ("another program", v.with(|v| v.liq_init = h("other")).liq_clock("min t0")),
        ("the clock's own program", v.with(|v| v.liq_init = CLOCK.cmr()).liq_clock("min t0")),
        ("another leaf", v.liq_clock("other")),
        ("the clock itself", v.clock()),
    ] {
        ok.with(|s| s.tx.output[3] = other.clone()).refused_by(false, true, why);
    }
    ok.with(|s| s.tx.output.swap(2, 3)).refused_by(true, true, "the liquidation clock at output 2");
    // Any leaf serves, whichever side of the program it falls on.
    for i in 0..8 {
        let data = format!("liquidation {i}");
        let mut any = ok.with(|s| s.tx.output[3] = v.liq_clock(&data));
        any.clock.set("PATH", format!("Right((1, Left(Right({}))))", x(&tagged("TapData", &[data.as_bytes()]))));
        any.accepted();
    }
    // A vault of another liquidation clock hands its atom to that one.
    let others = v.with(|v| v.liq_init = h("other"));
    hand_off(&others).accepted();
    ok.clock.with(|s| s.set("LIQ_INIT_CLOCK_CMR", x(&h("other")))).refused("another root named");

    // The liquidation clock's atom moves on beside the anchor: to a clock of the
    // contest again, or into the burn. Its own program is not run here.
    for next in [exit(&v), burn(&v, 2), merge(&v, &v)] {
        next.anchor.with(|s| s.utxos[2] = v.liq_clock("min t0")).accepted();
    }
}

#[test]
fn a_contest_closes_back_into_an_idle_vault() {
    let v = Vault::new();
    for epoch in [EPOCH, EPOCH + 1, u64::MAX] {
        let ok = merge(&v, &v.with(|v| v.epoch = epoch));
        ok.accepted();
        for s in [&ok.anchor, &ok.clock] {
            s.output_must_be_clean(1);
        }
        ok.clock.output_must_be_exact(1, 2);
    }
    merge(&v, &v.with(|v| v.epoch -= 1)).refused_by(true, true, "an earlier epoch");
    let ok = merge(&v, &v);
    ok.with(|s| s.tx.output[1] = v.anchor()).refused_by(true, true, "one atom lost");
    ok.with(|s| s.tx.output.swap(1, 2)).refused_by(true, true, "the anchor at output 2");
    let others = [
        ("another epoch", v.with(|v| v.epoch += 1)),
        ("another vault", v.with(|v| v.id = h("other"))),
        ("other principals", v.with(|v| v.cmrs[0] = h("other"))),
    ];
    for (why, other) in others {
        ok.with(|s| s.tx.output[1] = other.idle().anchor()).refused_by(true, true, why);
    }
    ok.with(|s| s.tx.output[1].script_pubkey = v.clock().script_pubkey).refused_by(true, true, "both atoms in a clock");
}

#[test]
fn an_idle_vault_is_contested_resumed_and_closed() {
    let contested = Vault::new();
    let idle = contested.idle();
    // The vault's atoms, which consensus conserves until output `burn` burns them.
    let conserved = |s: &Spend| {
        let held = |coins: &[TxOut]| -> u64 {
            coins.iter().filter(|o| o.asset == asset(contested.token)).map(|o| o.value.explicit().unwrap()).sum()
        };
        assert_eq!((held(&s.utxos), held(&s.tx.output)), (2, 2));
    };
    let after = |s: &mut Spend, last: Txid| {
        s.tx.input[0].previous_output = OutPoint::new(last, 0);
        s.tx.input[1].previous_output = OutPoint::new(last, 1);
    };
    let [vault, contest, _] = cmrs();

    // The idle vault moves to its next epoch with both atoms in one coin.
    let (from, to) = (Principal::new(vault, "before"), Principal::new(vault, "state"));
    let roll = recreate(&idle.with(|v| v.epoch -= 1), &idle, &from, &to).alone()
        .with(|s| s.tx.output[3] = out(h("SEQ"), 1, wallet("x")));
    roll.accepted();
    conserved(&roll);

    // An exit splits the clock's atom from the anchor.
    let to = Principal::new(contest, "contest");
    let open = recreate(&idle, &contested, &Principal::new(vault, "state"), &to).alone()
        .with(|s| after(s, roll.tx.txid()));
    open.accepted();
    conserved(&open);
    assert_eq!(open.tx.output[3], contested.clock());

    // The floor rises, with neither the principal nor the anchor spent.
    let raised = contested.with(|v| v.floor += 600);
    let coin = OutPoint::new(open.tx.txid(), 3);
    let digest = bump_digest(1, h("genesis"), coin, raised.floor.to_le_bytes());
    let up = bump(&contested, raised.floor, Auth::Trader(1)).with(|s| {
        s.tx.input[0].previous_output = coin;
        s.set("PATH", Auth::Trader(1).path(raised.floor, digest));
    });
    up.accepted();

    // The parties resume, and the clock's atom goes back into the anchor.
    let join = merge(&raised, &raised.with(|v| v.epoch += 1)).with(|s| {
        after(s, open.tx.txid());
        s.tx.input[2].previous_output = OutPoint::new(up.tx.txid(), 0);
    });
    join.accepted();
    conserved(&join.anchor);

    // The idle vault closes, and its anchor burns both atoms alone.
    let last = idle.with(|v| v.epoch += 1);
    let close = burn(&last, 2).alone().with(|s| {
        after(s, join.anchor.tx.txid());
        s.utxos[1] = join.anchor.tx.output[1].clone();
    });
    close.accepted();
    conserved(&close);
    close.output_must_be_exact(2, 2);
    close.output_must_be_clean(2);

    // From the contest, both coins end in the same burn.
    let end = burn(&raised, 2).with(|s| {
        after(s, open.tx.txid());
        s.tx.input[2].previous_output = OutPoint::new(up.tx.txid(), 0);
    });
    end.accepted();
    conserved(&end.anchor);
}

#[test]
fn a_move_keeps_both_atoms_under_the_same_terms() {
    let v = Vault::new();
    let ok = exit(&v);
    for spend in [&ok.anchor, &ok.clock] {
        spend.output_must_be_clean(1);
    }
    ok.clock.output_must_be_exact(1, 1);
    ok.anchor.output_must_be_clean(0);
    ok.clock.output_must_be_clean(3);
    ok.clock.output_must_be_exact(3, 1);
    ok.with(|s| s.tx.output[0].value = Amount::Explicit(0)).refused_by(true, false, "an empty principal");
    ok.with(|s| s.tx.output[0].value = Amount::Explicit(1)).accepted();
    ok.with(|s| s.tx.output.swap(1, 2)).refused_by(true, true, "the anchor at output 2");
    ok.with(|s| s.tx.output.swap(2, 3)).refused_by(true, true, "the clock at output 2");

    type Change = fn(&mut Vault);
    let terms: [(&str, Change); 3] = [
        ("token", |v| v.token = h("other")),
        ("vault", |v| v.id = h("other")),
        ("principals", |v| v.cmrs[2] = h("other")),
    ];
    for (why, change) in terms {
        let other = v.with(change);
        ok.with(|s| s.tx.output[1].script_pubkey = other.anchor().script_pubkey).refused_by(true, true, why);
        ok.with(|s| s.tx.output[3].script_pubkey = other.clock().script_pubkey).refused_by(false, true, why);
    }
    ok.with(|s| s.tx.output[3].script_pubkey = v.with(|v| v.anchor_cmr = h("other")).clock().script_pubkey)
        .refused_by(false, true, "a clock of another anchor");
    ok.with(|s| s.tx.output[3].script_pubkey = v.with(|v| v.liq_init = h("other")).clock().script_pubkey)
        .refused_by(false, true, "a clock of another liquidation clock");
    for i in 0..8 {
        ok.with(|s| s.tx.output[3].script_pubkey = v.with(|v| v.keys[i] = 9).clock().script_pubkey)
            .refused_by(false, true, KEYS[i]);
    }
}

#[test]
fn the_epoch_and_the_floor_only_rise_and_the_epoch_for_both() {
    let v = Vault::new();
    let (from, to) = (Principal::new(cmrs()[1], "contest"), Principal::new(cmrs()[0], "next epoch"));
    let go = |change: &dyn Fn(&mut Vault)| recreate(&v, &v.with(change), &from, &to);
    go(&|_| ()).accepted();
    go(&|v| v.epoch += 1).accepted();
    go(&|v| v.epoch = u64::MAX).accepted();
    go(&|v| v.floor += 1).accepted();
    go(&|v| v.floor = u32::MAX).accepted();
    go(&|v| (v.epoch, v.floor) = (v.epoch + 1, v.floor + 1)).accepted();
    go(&|v| v.epoch -= 1).refused_by(true, true, "an earlier epoch");
    go(&|v| v.epoch = 0).refused_by(true, true, "epoch 0 again");
    go(&|v| v.floor -= 1).refused_by(false, true, "a lower floor");
    go(&|v| v.floor = 0).refused_by(false, true, "no floor");
    go(&|v| (v.epoch, v.floor) = (v.epoch + 1, v.floor - 1)).refused_by(false, true, "a lower floor in a new epoch");

    // Both atoms move to one epoch.
    let rolled = v.with(|v| v.epoch += 1);
    let roll = recreate(&v, &rolled, &from, &to);
    let mut apart = roll.clone();
    apart.clock = recreate(&v, &rolled.with(|v| v.epoch += 1), &from, &to).clock;
    apart.with(|s| (s.tx.output[1], s.tx.output[3]) = (rolled.anchor(), rolled.with(|v| v.epoch += 1).clock()))
        .refused_by(false, true, "the clock an epoch ahead");
    let mut apart = roll.clone();
    apart.clock = recreate(&v, &v, &from, &to).clock;
    apart.with(|s| (s.tx.output[1], s.tx.output[3]) = (rolled.anchor(), v.clock()))
        .refused_by(false, true, "the clock an epoch behind");

    // A clock left where it was is refused, at the same epoch or a later one.
    for p in [recreate(&v, &v, &from, &to), roll] {
        p.accepted();
        p.alone().with(|s| s.tx.output[3] = out(h("SEQ"), 1, wallet("x"))).refused("the clock left behind");
    }
}

#[test]
fn the_end_burns_exactly_both_atoms() {
    let v = Vault::new();
    for at in 0..5 {
        let ok = burn(&v, at);
        ok.accepted();
        for s in [&ok.anchor, &ok.clock] {
            s.output_must_be_clean(at);
            s.output_must_be_exact(at, 2);
            for spk in [vec![], vec![0x6a, 0x00], vec![0x6a, 0x01, 0x01], vec![0x51]] {
                s.with(|s| s.tx.output[at].script_pubkey = spk.into()).refused("another script");
            }
        }
    }
    // Two burns of one atom are not one of two.
    let ok = burn(&v, 2);
    let split = ok.with(|s| {
        s.tx.output[2].value = Amount::Explicit(1);
        s.tx.output.push(out(s.utxos[1].asset.explicit().unwrap().into_inner().to_byte_array(), 1, op_return()));
    });
    split.refused_by(true, true, "one atom at a time");
    for at in [0, 1, 3, 4, 5, u32::MAX] {
        let mut named = ok.clone();
        named.anchor.set("PATH", format!("Right({at})"));
        named.clock.set("PATH", format!("Right((1, Right(Right({at}))))"));
        named.refused_by(true, true, "another output named");
    }
    // An idle vault's one coin burns both, as the two coins do.
    let idle = burn(&v.idle(), 2).alone();
    idle.accepted();
    idle.output_must_be_exact(2, 2);
    // Neither atom leaves while the other stays.
    let mut half = exit(&v);
    half.anchor.set("PATH", "Right(3)".into());
    half.anchor.refused("the anchor burned and the clock kept");
    let mut half = exit(&v);
    half.clock.set("PATH", "Right((1, Right(Right(1))))".into());
    half.clock.refused("the clock burned and the anchor kept");
}

#[test]
fn every_coin_a_companion_reads_is_explicit_and_clean() {
    for (_, ok) in outcomes(&Vault::new()) {
        ok.anchor.input_must_be_explicit(0);
        ok.anchor.input_must_be_clean(1);
        ok.clock.input_must_be_clean(1);
        ok.clock.input_must_be_clean(2);
        // The sponsor's input is read by neither.
        ok.with(|s| s.tx.input[3].witness.script_witness = vec![vec![], vec![0x50]]).accepted();
        for (s, own, other) in [(&ok.anchor, 1, 3), (&ok.clock, 2, 2), (&ok.clock, 1, 2)] {
            for atoms in [0, other, u64::MAX] {
                s.with(|s| s.utxos[own].value = Amount::Explicit(atoms)).refused("another amount");
            }
            s.with(|s| s.utxos[own].asset = asset(h("USDT"))).refused("another asset");
        }
        // Each data leaf holds these values and no others.
        for name in ["VAULT_TOKEN_ASSET", "VAULT_ID", "PRINCIPAL_CMR_SET_HASH"] {
            ok.anchor.with(|s| s.set(name, x(&h("other")))).refused(name);
            ok.clock.with(|s| s.set(name, x(&h("other")))).refused(name);
        }
        ok.anchor.with(|s| s.set("FUNDING_EPOCH", "6".into())).refused("an earlier epoch named");
        ok.clock.with(|s| s.set("FUNDING_EPOCH", "6".into())).refused("an earlier epoch named");
        ok.clock.with(|s| s.set("ANCHOR_CMR", x(&h("other")))).refused("another anchor named");
        ok.clock.with(|s| s.set("LIQ_INIT_CLOCK_CMR", x(&h("other")))).refused("another liquidation clock named");
        ok.clock.with(|s| s.set("T_FLOOR", "0".into())).refused("no floor named");
        for name in KEYS {
            ok.clock.with(|s| s.set(name, x(&xonly(9)))).refused(name);
        }
    }
}

#[test]
fn the_clock_moves_only_beside_its_own_vaults_anchor() {
    let v = Vault::new();
    type Change = fn(&mut Vault);
    let others: [(&str, Change); 6] = [
        ("another vault", |v| v.id = h("other")),
        ("another token", |v| v.token = h("other")),
        ("an earlier epoch", |v| v.epoch -= 1),
        ("a later epoch", |v| v.epoch += 1),
        ("another set of principals", |v| v.cmrs[0] = h("other")),
        ("another anchor program", |v| v.anchor_cmr = h("other")),
    ];
    for (_, ok) in outcomes(&v) {
        for (why, change) in others {
            ok.clock.with(|s| s.utxos[1].script_pubkey = v.with(change).anchor().script_pubkey).refused(why);
        }
        ok.clock.with(|s| s.utxos[1].script_pubkey = wallet("x")).refused("no anchor");
        ok.clock.with(|s| s.utxos[1] = v.clock()).refused("a clock for an anchor");
        ok.clock.with(|s| {
            s.tx.input.remove(1);
            s.utxos.remove(1);
            s.k = 1;
        }).refused("the clock itself at input 1");
        ok.clock.with(|s| s.utxos[1] = v.idle().anchor()).refused("an anchor that holds both atoms");
    }
}

// --- The clock alone ---

fn bump_digest(kind: u8, genesis: [u8; 32], coin: OutPoint, now: [u8; 4]) -> [u8; 32] {
    tagged(CLOCK_TAG, &[&[kind], &genesis, &coin.txid.to_byte_array(), &coin.vout.to_be_bytes(), &now])
}

/// Who authorizes a bump, by the numbers of the keys that sign.
#[derive(Clone, Copy, Debug)]
enum Auth {
    Trader(u8),
    Clearing(u8),
    WatchT([Option<u8>; 3]),
    WatchL([Option<u8>; 3]),
}

const ALL_FOUR: [Auth; 4] = [
    Auth::Trader(1),
    Auth::Clearing(2),
    Auth::WatchT([Some(3), None, Some(5)]),
    Auth::WatchL([None, Some(7), Some(8)]),
];

impl Auth {
    fn path(self, now: u32, digest: [u8; 32]) -> String {
        let quorum = |keys: [Option<u8>; 3]| {
            let [a, b, c] = keys.map(|k| k.map_or("None".into(), |k| format!("Some({})", sign(k, digest))));
            format!("({a}, {b}, {c})")
        };
        let auth = match self {
            Auth::Trader(n) => format!("Left(Left({}))", sign(n, digest)),
            Auth::Clearing(n) => format!("Left(Right({}))", sign(n, digest)),
            Auth::WatchT(keys) => format!("Right(Left({}))", quorum(keys)),
            Auth::WatchL(keys) => format!("Right(Right({}))", quorum(keys)),
        };
        format!("Left(({now}, {auth}))")
    }
}

/// The floor raised to `now` at input 0, beside a fee sponsor.
fn bump(v: &Vault, now: u32, auth: Auth) -> Spend {
    let coin = input("clock", 3);
    let digest = bump_digest(1, h("genesis"), coin.previous_output, now.to_le_bytes());
    Spend {
        template: &CLOCK,
        witness: v.clock_witness(auth.path(now, digest)),
        control_block: covenant(&CLOCK.cmr(), &v.clock_data()).1,
        tx: Transaction {
            version: 2,
            lock_time: LockTime::from_consensus(now),
            input: vec![coin, input("sponsor", 0)],
            output: vec![v.with(|v| v.floor = now).clock(), out(h("SEQ"), 50, Script::new())],
        },
        utxos: vec![v.clock(), out(h("SEQ"), 50, wallet("sponsor"))],
        k: 0,
        genesis: h("genesis"),
    }
}

#[test]
fn a_bump_is_signed_by_a_party_or_two_watchtowers_of_one_side() {
    let v = Vault::new();
    let go = |auth| bump(&v, FLOOR + 600, auth);
    for auth in ALL_FOUR {
        go(auth).accepted();
    }
    for n in 2..=9 {
        go(Auth::Trader(n)).refused("another key for X_T");
    }
    for n in [1, 3, 6, 9] {
        go(Auth::Clearing(n)).refused("another key for X_L");
    }
    for (side, first) in [(Auth::WatchT as fn([Option<u8>; 3]) -> Auth, 3), (Auth::WatchL, 6)] {
        let keys = [first, first + 1, first + 2];
        for mask in 0u8..8 {
            let some = std::array::from_fn(|i| (mask >> i & 1 == 1).then_some(keys[i]));
            let ran = go(side(some)).run();
            assert_eq!(ran.is_ok(), mask.count_ones() >= 2, "{first}: {some:?}");
        }
        let [a, b, c] = keys.map(Some);
        go(side([b, a, None])).refused("signatures in each other's places");
        go(side([a, a, None])).refused("one watchtower twice");
        go(side([a, Some(9), None])).refused("one watchtower and a stranger");
        go(side([a, b, Some(9)])).refused("two watchtowers and a bad signature");
        go(side([a, None, Some(1)])).refused("one watchtower and the trader");
        go(side([a, b, c])).accepted();
    }
    go(Auth::WatchT([Some(6), Some(7), Some(8)])).refused("the other side's watchtowers");
    go(Auth::WatchL([Some(3), Some(4), Some(5)])).refused("the other side's watchtowers");
    go(Auth::WatchT([Some(3), Some(7), None])).refused("one watchtower of each side");
}

#[test]
fn a_bump_raises_the_floor_by_600_seconds_or_more() {
    let v = Vault::new();
    for auth in ALL_FOUR {
        bump(&v, FLOOR + 600, auth).accepted();
        bump(&v, FLOOR + 599, auth).refused("599 seconds");
    }
    let go = |floor: u32, now: u32| bump(&v.with(|v| v.floor = floor), now, Auth::Trader(1));
    go(FLOOR, FLOOR + 1_000_000).accepted();
    go(FLOOR, FLOOR).refused("the same floor");
    go(FLOOR, FLOOR - 1).refused("a lower floor");
    // FLOOR + 600 never wraps.
    go(u32::MAX - 600, u32::MAX).accepted();
    go(u32::MAX - 600, u32::MAX - 1).refused("599 seconds at the top");
    for floor in [u32::MAX - 599, u32::MAX - 1, u32::MAX] {
        for now in [500_000_000, FLOOR, floor, u32::MAX] {
            go(floor, now).refused("a floor whose next one overflows");
        }
    }
    // A time, never a height.
    go(0, 500_000_000).accepted();
    go(499_999_400, 500_000_000).accepted();
    go(0, 499_999_999).refused("a height");
    go(0, 600).refused("a low height");
    for now in [600, 499_999_999] {
        go(0, now).with(|s| s.tx.lock_time = LockTime::from_consensus(FLOOR)).refused("a height under a lock time");
    }
}

#[test]
fn a_bump_is_no_later_than_the_chains_time() {
    let v = Vault::new();
    let now = FLOOR + 600;
    let ok = bump(&v, now, Auth::Clearing(2));
    let lock = |t: u32| ok.with(|s| s.tx.lock_time = LockTime::from_consensus(t));
    lock(now + 1).accepted();
    lock(now - 1).refused("a lock time below T_now");
    lock(0).refused("no lock time");
    lock(499_999_999).refused("a height");
    // Consensus reads no lock time when every input is final.
    let last = ok.with(|s| s.tx.input[0].sequence = Sequence::MAX);
    last.accepted();
    last.with(|s| s.tx.input[1].sequence = Sequence::MAX).refused("every sequence final");
}

#[test]
fn a_bump_signature_serves_one_coin_on_one_chain_once() {
    let v = Vault::new();
    let now = FLOOR + 600;
    for auth in ALL_FOUR {
        let ok = bump(&v, now, auth);
        ok.accepted();
        ok.with(|s| s.genesis = h("another chain")).refused("another chain");
        ok.with(|s| s.tx.input[0].previous_output.txid = Txid::from_byte_array(h("other"))).refused("another txid");
        ok.with(|s| s.tx.input[0].previous_output.vout = 0).refused("another output");

        let coin = ok.tx.input[0].previous_output;
        let signed = |digest| ok.with(|s| s.set("PATH", auth.path(now, digest)));
        signed(bump_digest(1, h("genesis"), coin, now.to_le_bytes())).accepted();
        signed(bump_digest(1, h("genesis"), coin, (now + 1).to_le_bytes())).refused("another time");
        signed(bump_digest(1, h("genesis"), coin, now.to_be_bytes())).refused("the time big-endian");
        for kind in [0, 2] {
            signed(bump_digest(kind, h("genesis"), coin, now.to_le_bytes())).refused("another path's kind");
        }
        let body = [&[1][..], &h("genesis"), &coin.txid.to_byte_array(), &coin.vout.to_be_bytes(), &now.to_le_bytes()].concat();
        signed(tagged(CLOCK_TAG, &[&body])).accepted();
        signed(tagged("SeqDEX/perp/state", &[&body])).refused("another tag");
        // The signature of one time does not serve a later one.
        let later = bump(&v, now + 1, auth);
        let digest = bump_digest(1, h("genesis"), coin, now.to_le_bytes());
        later.with(|s| s.set("PATH", auth.path(now + 1, digest))).refused("a signature for an earlier time");

        // The bumped coin, at output 0 of the bump, needs its own signature.
        let next = v.with(|v| v.floor = now);
        let again = bump(&next, now + 600, auth).with(|s| {
            s.tx.input[0].previous_output = OutPoint::new(ok.tx.txid(), 0);
        });
        again.refused("the signature of the coin before it");
        let digest = bump_digest(1, h("genesis"), again.tx.input[0].previous_output, (now + 600).to_le_bytes());
        again.with(|s| s.set("PATH", auth.path(now + 600, digest))).accepted();
    }
}

#[test]
fn a_bump_moves_the_clock_from_input_0_to_output_0_and_nothing_else() {
    let v = Vault::new();
    let ok = bump(&v, FLOOR + 600, Auth::Trader(1));
    ok.input_must_be_clean(0);
    ok.output_must_be_clean(0);
    ok.output_must_be_exact(0, 1);
    for atoms in [0, 2] {
        ok.with(|s| s.utxos[0].value = Amount::Explicit(atoms)).refused("not one atom");
    }
    let next = v.with(|v| v.floor = FLOOR + 600);
    for (why, other) in [
        ("the old floor", v.clone()),
        ("another floor", next.with(|v| v.floor += 1)),
        ("another epoch", next.with(|v| v.epoch += 1)),
        ("another vault", next.with(|v| v.id = h("other"))),
        ("another anchor", next.with(|v| v.anchor_cmr = h("other"))),
        ("another liquidation clock", next.with(|v| v.liq_init = h("other"))),
        ("other principals", next.with(|v| v.cmrs[0] = h("other"))),
        ("another trader", next.with(|v| v.keys[0] = 9)),
        ("another watchtower", next.with(|v| v.keys[7] = 9)),
    ] {
        ok.with(|s| s.tx.output[0] = other.clock()).refused(why);
    }
    ok.with(|s| s.tx.output.swap(0, 1)).refused("the clock at output 1");
    // At input 1, with the clock at output 0, 1 and 3.
    ok.with(|s| {
        s.tx.input.swap(0, 1);
        s.utxos.swap(0, 1);
        s.k = 1;
        s.tx.output = vec![next.clock(); 4];
    }).refused("the clock at input 1");

    // The anchor cannot ride along: it moves only behind a principal at input 0.
    let mut ride = exit(&v).anchor;
    ride.accepted();
    ride.tx.input[0] = ok.tx.input[0].clone();
    ride.utxos[0] = v.clock();
    ride.refused("the anchor beside a clock");
    // And the vault moves on beside the bumped clock, from output 0 of the bump.
    let after = exit(&next).with(|s| s.tx.input[2].previous_output = OutPoint::new(ok.tx.txid(), 0));
    after.accepted();
}

// --- The templates ---

fn every_template() -> [&'static LazyLock<Template>; 3] {
    [&ESCROW, &ANCHOR, &CLOCK]
}

#[test]
fn the_covenants_here_are_the_templates() {
    for (t, addresses, length) in [(&ESCROW, 4, 128), (&ANCHOR, 8, 104), (&CLOCK, 8, 428)] {
        t.descriptor.validate(Path::new(&t.dir)).unwrap();
        assert_eq!(t.descriptor.template["internal_key"], NUMS_KEY);
        let held: Value =
            serde_json::from_str(&std::fs::read_to_string(format!("{}/vectors.json", t.dir)).unwrap()).unwrap();
        let held = held["addresses"].as_array().unwrap();
        assert_eq!(held.len(), addresses);
        let program = t.descriptor.template["tree"]["branch"][0]["leaf"].as_str().unwrap();
        for v in held {
            let data: Vec<u8> = t.descriptor.template["tree"]["branch"][1]["data"].as_array().unwrap().iter()
                .flat_map(|n| {
                    let n = n.as_str().unwrap();
                    unhex(v["params"][n].as_str().or(v["slots"][n].as_str()).unwrap())
                })
                .collect();
            assert_eq!(data.len(), length);
            let (spk, cb) = covenant(&t.cmr(), &data);
            assert_eq!(v["script_pubkey"], hex(spk.as_bytes()));
            assert_eq!(v["leaves"][program]["control_block"], hex(&cb.serialize()));
        }
    }
    // The clock's vectors pin this anchor program.
    let clock = std::fs::read_to_string(format!("{}/vectors.json", CLOCK.dir)).unwrap();
    assert_eq!(clock.matches(&format!("\"ANCHOR_CMR\": \"{}\"", hex(&ANCHOR.cmr()))).count(), 8);
}

/// The spends the document measures.
fn measured() -> Vec<(&'static str, Spend)> {
    let v = Vault::new();
    let e = Escrow::new();
    let (from, to) = (Principal::new(cmrs()[0], "state"), Principal::new(cmrs()[0], "next epoch"));
    let (apart, both, end) = (exit(&v), recreate(&v.idle(), &v.idle(), &from, &to).alone(), burn(&v, 2));
    let register = both.with(|s| s.tx.input[0].asset_issuance = pledge_issuance());
    let go = |auth| bump(&v, FLOOR + 600, auth);
    vec![
        ("escrow `reveal`", e.reveal(C)),
        ("escrow `timeout`", e.timeout(C, 72)),
        ("anchor `co_spend_recreate`, one atom kept", apart.anchor),
        ("anchor `co_spend_recreate`, both atoms kept", both),
        ("anchor `co_spend_recreate`, both atoms kept beside an issuance", register),
        ("anchor `terminal_burn`", end.anchor),
        ("clock `bump_time_floor`, a party", go(Auth::Trader(1))),
        ("clock `bump_time_floor`, two watchtowers", go(ALL_FOUR[2])),
        ("clock `bump_time_floor`, three watchtowers", go(Auth::WatchL([Some(6), Some(7), Some(8)]))),
        ("clock `co_spend_with_anchor`, kept", apart.clock),
        ("clock `co_spend_with_anchor`, handed off", hand_off(&v).clock),
        ("clock `co_spend_with_anchor`, merged", merge(&v, &v).clock),
        ("clock `co_spend_with_anchor`, burned", end.clock),
    ]
}

#[test]
fn the_document_states_these_programs() {
    let doc = std::fs::read_to_string(
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/seqdex-perp-companions.md")).unwrap();
    let n = |v: u64| if v < 1_000 { v.to_string() } else { format!("{},{:03}", v / 1_000, v % 1_000) };
    let mut missing = Vec::new();
    let mut shown = |what: &str, value: String| {
        println!("{what}: {value}");
        if !doc.contains(&value) {
            missing.push(value);
        }
    };
    let row = |label: &str, values: Vec<String>| format!("| {label} | {} |", values.join(" | "));
    let code = |f: &dyn Fn(&Template) -> String| every_template().map(|t| format!("`{}`", f(t))).to_vec();
    shown("roots", row("Root (CMR)", code(&|t| hex(&t.cmr()))));
    shown("sources", row("Source SHA256", code(&|t| t.program()["source_sha256"].as_str().unwrap().into())));
    shown("templates", row("Template hash", code(&|t| t.descriptor.template_hash.clone())));
    shown("sizes", row("Committed program, without witness",
        every_template().map(|t| format!("{} bytes", n(t.compiled.commit().to_vec_without_witness().len() as u64))).to_vec()));
    shown("bounds", row("Cost bound, every branch kept",
        every_template().map(|t| format!("{} WU", n(t.program()["max_cost_wu"].as_u64().unwrap()))).to_vec()));
    shown("tag", hex(&h(CLOCK_TAG)));
    for (name, s) in measured() {
        let ran = s.accepted();
        // A node gives 4 weight units a byte of the stack, and 50 more.
        assert!(ran.cost_wu <= 4 * ran.stack() + 50, "{name} needs an annex");
        shown(name, format!("| {name} | {} | {} | {} | {} |", n(ran.program as u64), n(ran.witness as u64),
            n(ran.stack()), n(ran.cost_wu)));
    }
    assert!(missing.is_empty(), "the document does not state:\n{}", missing.join("\n"));
}
