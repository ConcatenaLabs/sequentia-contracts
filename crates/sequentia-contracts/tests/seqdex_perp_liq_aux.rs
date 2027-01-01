//! Two companions of a SeqDEX perpetuals vault, run on the Bit Machine:
//! `seqdex/liq-init-clock` (`templates/seqdex_perp_liq_init_clock`) and
//! `seqdex/perp-aux-escrow` (`templates/seqdex_perp_aux_escrow`). The vault's
//! principal, its anchor and the contest clock are scripts only here: their
//! programs are not run. Every refusal is one change away from a spend that is
//! accepted.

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
const TAG: &str = "SeqDEX/perp/liq-clock";
const MIN_T0: u32 = 1_800_000_000;
/// The first T_now an abort may state.
const STALE: u32 = MIN_T0 + 7_201;
const EPOCH: u64 = 7;
const AUX: u64 = 1_000_000;
/// A sequence that leaves the lock time on and locks nothing itself.
const NO_WAIT: u32 = 0xffff_fffd;
/// The names of the trader's watchtower keys, those of the secrets 3 to 5. X_T
/// is the key of 1 and X_L that of 2.
const WATCH: [&str; 3] = ["WT_T_1", "WT_T_2", "WT_T_3"];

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

static CLOCK: LazyLock<Template> = LazyLock::new(|| Template::load("seqdex_perp_liq_init_clock"));
static ESCROW: LazyLock<Template> = LazyLock::new(|| Template::load("seqdex_perp_aux_escrow"));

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

/// `P2TR(NUMS, TapBranch(TapLeaf_0xbe(cmr), sibling))`, put together here and
/// not by the program or the descriptor.
fn beside(cmr: &[u8], sibling: [u8; 32]) -> (Script, ControlBlock) {
    let leaf = tagged("TapLeaf/elements", &[&[0xbe, 32], cmr]);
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

fn covenant(cmr: &[u8], data: &[u8]) -> (Script, ControlBlock) {
    beside(cmr, tagged("TapData", &[data]))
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
        sequence: Sequence::from_consensus(NO_WAIT),
        asset_issuance: AssetIssuance::default(),
        witness: TxInWitness::default(),
    }
}

fn wallet(label: &str) -> Script {
    Script::from([&[0x51, 0x20][..], &h(label)].concat())
}

fn sponsor() -> TxOut {
    out(h("SEQ"), 50, wallet("sponsor"))
}

fn fee(amount: u64) -> TxOut {
    out(h("SEQ"), amount, Script::new())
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

/// An issuance, one of reissuance tokens alone, and a reissuance.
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

/// One program's run over one transaction.
#[derive(Clone)]
struct Spend {
    template: &'static LazyLock<Template>,
    witness: Vec<(&'static str, String)>,
    /// The two secrets that sign the whole transaction, as it is when it runs.
    both_sign: Option<[u8; 2]>,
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

    fn env(&self) -> ElementsEnv<Arc<Transaction>> {
        // The environment reads each input's annex from its witness.
        ElementsEnv::new(
            Arc::new(self.tx.clone()),
            self.utxos.iter().cloned().map(ElementsUtxo::from).collect(),
            self.k as u32,
            self.template.compiled.commit().cmr(),
            self.control_block.clone(),
            None,
            BlockHash::from_byte_array(self.genesis),
        )
    }

    /// The path in which these two secrets sign this transaction.
    fn cooperative_path(&self, [t, l]: [u8; 2]) -> String {
        let digest = self.env().c_tx_env().sighash_all().to_byte_array();
        format!("Right(({}, {}))", sign(t, digest), sign(l, digest))
    }

    fn run(&self) -> Result<Ran, String> {
        let types = self.template.program()["witness"].as_array().unwrap();
        assert_eq!(types.len(), self.witness.len());
        let mut w = Map::new();
        for (name, value) in &self.witness {
            let ty = &types.iter().find(|t| t["name"] == *name).unwrap()["type"];
            let value = match self.both_sign {
                Some(keys) if *name == "PATH" => self.cooperative_path(keys),
                _ => value.clone(),
            };
            w.insert((*name).into(), json!({"value": value, "type": ty}));
        }
        // A witness that does not parse is a broken test, not a refusal.
        let wv: WitnessValues = serde_json::from_str(&Value::Object(w).to_string()).unwrap();
        let env = self.env();
        let node =
            self.template.compiled.satisfy_with_env(wv, Some(&env)).map_err(|e| e.to_string())?.redeem().clone();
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
        self.accepted();
        self.with(|s| s.tx.input[i].witness.script_witness = vec![vec![], vec![0x50, 1, 2, 3]])
            .refused(&format!("input {i}: an annex"));
        for issuance in issuances() {
            self.with(|s| s.tx.input[i].asset_issuance = issuance).refused(&format!("input {i}: an issuance"));
        }
        let (blind_asset, blind_amount) = blinded(self.utxos[i].asset, self.utxos[i].value);
        self.with(|s| s.utxos[i].asset = blind_asset).refused(&format!("input {i}: a blinded asset"));
        self.with(|s| s.utxos[i].value = blind_amount).refused(&format!("input {i}: a blinded amount"));
        self.with(|s| s.utxos[i].asset = asset(h("other asset"))).refused(&format!("input {i}: another asset"));
    }

    /// Output i must be there and hold exactly `atoms` of its asset, explicitly,
    /// under its script and with no nonce.
    #[track_caller]
    fn output_is_fixed(&self, i: usize, atoms: u64) {
        self.accepted();
        assert_eq!(self.tx.output[i].value, Amount::Explicit(atoms));
        let (blind_asset, blind_amount) = blinded(self.tx.output[i].asset, self.tx.output[i].value);
        self.with(|s| s.tx.output[i].asset = blind_asset).refused(&format!("output {i}: a blinded asset"));
        self.with(|s| s.tx.output[i].value = blind_amount).refused(&format!("output {i}: a blinded amount"));
        self.with(|s| s.tx.output[i].nonce = nonce()).refused(&format!("output {i}: a nonce"));
        self.with(|s| s.tx.output[i].script_pubkey = wallet("thief")).refused(&format!("output {i}: another script"));
        self.with(|s| s.tx.output[i].asset = asset(h("other asset"))).refused(&format!("output {i}: another asset"));
        self.with(|s| s.tx.output.truncate(i)).refused(&format!("output {i}: missing"));
        for other in [0, atoms - 1, atoms + 1, u64::MAX] {
            self.with(|s| s.tx.output[i].value = Amount::Explicit(other)).refused(&format!("output {i}: {other} atoms"));
        }
    }
}

// --- The vault ---

#[derive(Clone)]
struct Vault {
    token: [u8; 32],
    id: [u8; 32],
    epoch: u64,
    anchor_cmr: [u8; 32],
    set: [u8; 32],
    contest_clock_cmr: [u8; 32],
    trader: u8,
    clearing: u8,
    watch: [u8; 3],
    min_t0: u32,
    matured: u8,
    aux: [u8; 32],
}

impl Vault {
    fn new() -> Self {
        Vault {
            token: h("vault token"),
            id: h("vault"),
            epoch: EPOCH,
            anchor_cmr: h("seqdex/principal-anchor"),
            set: h("seqdex perp principals"),
            contest_clock_cmr: h("seqdex/contest-clock"),
            trader: 1,
            clearing: 2,
            watch: [3, 4, 5],
            min_t0: MIN_T0,
            matured: 0,
            aux: h("auxiliary collateral"),
        }
    }

    fn matured() -> Self {
        Vault::new().with(|v| v.matured = 1)
    }

    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut v = self.clone();
        change(&mut v);
        v
    }

    fn clock_data(&self) -> Vec<u8> {
        let [a, b, c] = self.watch.map(xonly);
        [&self.token[..], &self.id, &self.epoch.to_be_bytes(), &self.anchor_cmr, &self.set, &self.contest_clock_cmr,
            &xonly(self.trader), &a, &b, &c, &self.min_t0.to_be_bytes(), &[self.matured]].concat()
    }

    fn escrow_data(&self) -> Vec<u8> {
        [&self.token[..], &self.id, &self.epoch.to_be_bytes(), &self.anchor_cmr, &self.set, &self.aux,
            &xonly(self.trader), &xonly(self.clearing)].concat()
    }

    fn clock(&self) -> TxOut {
        out(self.token, 1, covenant(&CLOCK.cmr(), &self.clock_data()).0)
    }

    fn escrow(&self, amount: u64) -> TxOut {
        out(self.aux, amount, covenant(&ESCROW.cmr(), &self.escrow_data()).0)
    }

    /// The anchor's script, over the four values of its own data leaf.
    fn anchor(&self, atoms: u64) -> TxOut {
        let data = [&self.token[..], &self.id, &self.epoch.to_be_bytes(), &self.set].concat();
        out(self.token, atoms, covenant(&self.anchor_cmr, &data).0)
    }

    fn contest_clock(&self, data_hash: [u8; 32]) -> TxOut {
        out(self.token, 1, beside(&self.contest_clock_cmr, data_hash).0)
    }

    fn clock_witness(&self, path: String) -> Vec<(&'static str, String)> {
        let mut w = vec![
            ("VAULT_TOKEN_ASSET", x(&self.token)),
            ("VAULT_ID", x(&self.id)),
            ("FUNDING_EPOCH", self.epoch.to_string()),
            ("ANCHOR_CMR", x(&self.anchor_cmr)),
            ("PRINCIPAL_CMR_SET_HASH", x(&self.set)),
            ("CONTEST_CLOCK_CMR", x(&self.contest_clock_cmr)),
            ("X_T", x(&xonly(self.trader))),
        ];
        w.extend(WATCH.into_iter().zip(self.watch.map(|n| x(&xonly(n)))));
        w.extend([("MIN_T0", self.min_t0.to_string()), ("MATURED", self.matured.to_string()), ("PATH", path)]);
        w
    }

    fn escrow_witness(&self, path: String) -> Vec<(&'static str, String)> {
        vec![
            ("VAULT_TOKEN_ASSET", x(&self.token)),
            ("VAULT_ID", x(&self.id)),
            ("FUNDING_EPOCH", self.epoch.to_string()),
            ("ANCHOR_CMR", x(&self.anchor_cmr)),
            ("PRINCIPAL_CMR_SET_HASH", x(&self.set)),
            ("AUX_ASSET", x(&self.aux)),
            ("X_T", x(&xonly(self.trader))),
            ("X_L", x(&xonly(self.clearing))),
            ("PATH", path),
        ]
    }

    fn clock_spend(&self, path: String, k: usize, tx: Transaction, utxos: Vec<TxOut>) -> Spend {
        Spend {
            template: &CLOCK,
            witness: self.clock_witness(path),
            both_sign: None,
            control_block: covenant(&CLOCK.cmr(), &self.clock_data()).1,
            tx,
            utxos,
            k,
            genesis: h("genesis"),
        }
    }

    fn escrow_spend(&self, path: String, k: usize, tx: Transaction, utxos: Vec<TxOut>) -> Spend {
        Spend {
            template: &ESCROW,
            witness: self.escrow_witness(path),
            both_sign: None,
            control_block: covenant(&ESCROW.cmr(), &self.escrow_data()).1,
            tx,
            utxos,
            k,
            genesis: h("genesis"),
        }
    }
}

fn transaction(lock_time: u32, input: Vec<TxIn>, output: Vec<TxOut>) -> Transaction {
    Transaction { version: 2, lock_time: LockTime::from_consensus(lock_time), input, output }
}

fn principal() -> TxOut {
    out(h("USDT"), 5_000, wallet("principal"))
}

fn explicit(n: u64) -> Amount {
    Amount::Explicit(n)
}

/// Another anchor at input `i`, each one field away from the clock's or the
/// escrow's own. `i` holds the anchor in `ok`.
#[track_caller]
fn refuses_every_other_anchor(ok: &Spend, v: &Vault, i: usize) {
    type Change = fn(&mut Vault);
    let others: [(&str, Change); 6] = [
        ("another vault's anchor", |v| v.id = h("other")),
        ("another token's anchor", |v| v.token = h("other")),
        ("an anchor an epoch behind", |v| v.epoch -= 1),
        ("an anchor an epoch ahead", |v| v.epoch += 1),
        ("an anchor of other principals", |v| v.set = h("other")),
        ("another anchor program", |v| v.anchor_cmr = h("other")),
    ];
    ok.accepted();
    for (why, change) in others {
        ok.with(|s| s.utxos[i].script_pubkey = v.with(change).anchor(1).script_pubkey).refused(why);
    }
    ok.with(|s| s.utxos[i].script_pubkey = wallet("x")).refused("a wallet's atom");
    ok.with(|s| s.utxos[i].script_pubkey = v.clock().script_pubkey).refused("a clock for an anchor");
}

// --- MATURE_LIQ_CLOCK ---

/// The clock alone, from input 0 to output 0, beside a fee sponsor.
fn mature(v: &Vault, sequence: u32) -> Spend {
    let mut own = input("clock", 3);
    own.sequence = Sequence::from_consensus(sequence);
    let tx = transaction(0, vec![own, input("sponsor", 0)], vec![v.with(|v| v.matured = 1).clock(), fee(50)]);
    v.clock_spend("Left(())".into(), 0, tx, vec![v.clock(), sponsor()])
}

#[test]
fn a_clock_matures_after_30_blocks_of_its_own() {
    let v = Vault::new();
    for d in [30, 31, 0xffff] {
        mature(&v, d).accepted();
    }
    for d in [0, 1, 29] {
        mature(&v, d).refused("too few blocks");
    }
    let ok = mature(&v, 30);
    ok.with(|s| s.tx.version = 3).accepted();
    ok.with(|s| s.tx.version = 1).refused("version 1, whose sequences lock nothing");
    ok.with(|s| s.tx.version = 0).refused("version 0");
    mature(&v, 1 << 31 | 30).refused("the lock disabled");
    mature(&v, NO_WAIT).refused("no lock");
    mature(&v, u32::MAX).refused("a final sequence");
    mature(&v, 1 << 22 | 30).refused("30 units of 512 seconds");
    mature(&v, 1 << 22 | 0xffff).refused("a time, however long");
    // Another input's age does not count.
    let young = mature(&v, 29).with(|s| s.tx.input[1].sequence = Sequence::from_consensus(1_000));
    young.refused("another input's age");
}

#[test]
fn only_an_unmatured_clock_matures() {
    for matured in [1, 2, 255] {
        mature(&Vault::new().with(|v| v.matured = matured), 30).refused("matured already");
    }
    mature(&Vault::new(), 30).with(|s| s.set("MATURED", "1".into())).refused("another state named");
}

#[test]
fn maturing_changes_nothing_else() {
    let v = Vault::new();
    let ok = mature(&v, 30);
    ok.input_must_be_clean(0);
    ok.output_is_fixed(0, 1);
    for atoms in [0, 2, u64::MAX] {
        ok.with(|s| s.utxos[0].value = explicit(atoms)).refused("not one atom");
    }
    type Change = fn(&mut Vault);
    let others: [(&str, Change); 14] = [
        ("still not matured", |v| v.matured = 0),
        ("matured 2", |v| v.matured = 2),
        ("a later MIN_T0", |v| v.min_t0 += 1),
        ("an earlier MIN_T0", |v| v.min_t0 -= 1),
        ("the next epoch", |v| v.epoch += 1),
        ("another token", |v| v.token = h("other")),
        ("another vault", |v| v.id = h("other")),
        ("another anchor", |v| v.anchor_cmr = h("other")),
        ("other principals", |v| v.set = h("other")),
        ("another contest clock", |v| v.contest_clock_cmr = h("other")),
        ("another trader", |v| v.trader = 9),
        ("another watchtower 1", |v| v.watch[0] = 9),
        ("another watchtower 2", |v| v.watch[1] = 9),
        ("another watchtower 3", |v| v.watch[2] = 9),
    ];
    let next = Vault::matured();
    for (why, change) in others {
        ok.with(|s| s.tx.output[0].script_pubkey = next.with(change).clock().script_pubkey).refused(why);
    }
    // From input 0 to output 0 only, which keeps the principal out.
    ok.with(|s| s.tx.output.swap(0, 1)).refused("the clock at output 1");
    ok.with(|s| {
        s.tx.input.swap(0, 1);
        s.utxos.swap(0, 1);
        s.k = 1;
        s.tx.output = vec![next.clock(); 4];
    }).refused("the clock at input 1");
}

// --- Beside the anchor ---

/// A transaction with the principal at input 0, the anchor at `at`, the clock at
/// input 2 and a fee sponsor at the last, filled up with other coins.
fn beside_the_anchor(v: &Vault, at: usize, path: String, lock_time: u32, output: Vec<TxOut>) -> Spend {
    let count = 4.max(at + 2);
    let mut inputs: Vec<TxIn> = (0..count).map(|i| input(&format!("coin {i}"), 0)).collect();
    let mut utxos = vec![sponsor(); count];
    (inputs[0], utxos[0]) = (input("last move", 0), principal());
    (inputs[at], utxos[at]) = (input("last move", 1), v.anchor(1));
    (inputs[2], utxos[2]) = (input("last move", 3), v.clock());
    v.clock_spend(path, 2, transaction(lock_time, inputs, output), utxos)
}

/// The principal, the anchor and a contest clock at outputs 0, 1 and 3.
fn contest_outputs(v: &Vault, data_hash: [u8; 32]) -> Vec<TxOut> {
    vec![principal(), v.anchor(1), out(h("SEQ"), 20, wallet("change")), v.contest_clock(data_hash), fee(30)]
}

fn to_contest_at(v: &Vault, at: usize) -> Spend {
    let hash = h("next clock");
    let path = format!("Right(Right(({at}, Left({}))))", x(&hash));
    beside_the_anchor(v, at, path, 0, contest_outputs(v, hash))
}

fn to_contest(v: &Vault) -> Spend {
    to_contest_at(v, 1)
}

/// The vault ends: output `at` burns both atoms. The clock states `sequence`.
fn burn(v: &Vault, sequence: u32, at: usize) -> Spend {
    let mut output = vec![out(h("USDT"), 4_000, wallet("trader")), out(h("USDT"), 1_000, wallet("clearing")), fee(50)];
    output.insert(at, out(v.token, 2, op_return()));
    beside_the_anchor(v, 1, format!("Right(Right((1, Right(Left({at})))))"), 0, output)
        .with(|s| s.tx.input[2].sequence = Sequence::from_consensus(sequence))
}

/// The path that makes the clock again with MATURED at `next`.
fn recreate_path(next: u8) -> String {
    format!("Right(Right((1, Right(Right({next})))))")
}

/// The liquidation goes on: the anchor at output 1 and the clock again at output
/// 3, with MATURED at `next` in both the path and the output.
fn recreate(v: &Vault, next: u8) -> Spend {
    let output = vec![principal(), v.anchor(1), out(h("SEQ"), 20, wallet("change")), v.with(|v| v.matured = next).clock(), fee(30)];
    beside_the_anchor(v, 1, recreate_path(next), 0, output)
}

fn digest(kind: u8, genesis: [u8; 32], coin: OutPoint, now: [u8; 4]) -> [u8; 32] {
    tagged(TAG, &[&[kind], &genesis, &coin.txid.to_byte_array(), &coin.vout.to_be_bytes(), &now])
}

/// Who aborts, by the numbers of the keys that sign.
#[derive(Clone, Copy, Debug)]
enum Auth {
    Trader(u8),
    Watch([Option<u8>; 3]),
}

const SIDES: [Auth; 4] = [
    Auth::Trader(1),
    Auth::Watch([Some(3), Some(4), None]),
    Auth::Watch([Some(3), None, Some(5)]),
    Auth::Watch([None, Some(4), Some(5)]),
];

fn abort_path(now: u32, at: usize, next: [u8; 32], auth: Auth, digest: [u8; 32]) -> String {
    let auth = match auth {
        Auth::Trader(n) => format!("Left({})", sign(n, digest)),
        Auth::Watch(keys) => {
            let [a, b, c] = keys.map(|k| k.map_or("None".into(), |k| format!("Some({})", sign(k, digest))));
            format!("Right(({a}, {b}, {c}))")
        }
    };
    format!("Right(Left(({now}, {at}, {}, {auth})))", x(&next))
}

fn abort_at(v: &Vault, at: usize, now: u32, auth: Auth) -> Spend {
    let next = h("next clock");
    let signed = digest(1, h("genesis"), input("last move", 3).previous_output, now.to_le_bytes());
    beside_the_anchor(v, at, abort_path(now, at, next, auth, signed), now, contest_outputs(v, next))
}

fn abort(v: &Vault, now: u32, auth: Auth) -> Spend {
    abort_at(v, 1, now, auth)
}

/// Every spend of the clock beside the anchor.
fn beside_spends() -> Vec<(&'static str, Spend)> {
    vec![
        ("abort", abort(&Vault::new(), STALE, Auth::Trader(1))),
        ("abort by watchtowers", abort(&Vault::new(), STALE, SIDES[1])),
        ("contest", to_contest(&Vault::new())),
        ("contest, matured", to_contest(&Vault::matured())),
        ("burn", burn(&Vault::new(), 30, 2)),
        ("burn, matured", burn(&Vault::matured(), NO_WAIT, 2)),
        ("recreate 0 to 0", recreate(&Vault::new(), 0)),
        ("recreate 0 to 1", recreate(&Vault::new(), 1)),
        ("recreate 1 to 1", recreate(&Vault::matured(), 1)),
    ]
}

#[test]
fn the_clock_moves_only_beside_its_own_vaults_anchor() {
    for (name, ok) in beside_spends() {
        println!("{name}");
        let v = if ok.witness.iter().any(|(n, value)| *n == "MATURED" && value == "1") { Vault::matured() } else { Vault::new() };
        refuses_every_other_anchor(&ok, &v, 1);
        ok.input_must_be_clean(1);
        for atoms in [0, 2, 3, u64::MAX] {
            ok.with(|s| s.utxos[1].value = explicit(atoms)).refused("an anchor of other than one atom");
        }
        // The clock's own coin.
        ok.input_must_be_clean(2);
        for atoms in [0, 2, u64::MAX] {
            ok.with(|s| s.utxos[2].value = explicit(atoms)).refused("a clock of other than one atom");
        }
        // The principal and the sponsor are the anchor's to read, or nobody's.
        ok.with(|s| s.tx.input[0].witness.script_witness = vec![vec![], vec![0x50]]).accepted();
        ok.with(|s| s.tx.input[3].witness.script_witness = vec![vec![], vec![0x50]]).accepted();
    }
}

#[test]
fn the_anchor_is_at_the_input_named_which_is_not_0_or_the_clocks_own() {
    for at in [1, 3, 6, 40] {
        to_contest_at(&Vault::new(), at).accepted();
        abort_at(&Vault::new(), at, STALE, SIDES[1]).accepted();
    }
    type Make = fn(&str) -> Spend;
    fn named(i: &str, spend: &Spend, from: &str) -> Spend {
        spend.with(|s| {
            let path = s.witness.iter().find(|(n, _)| *n == "PATH").unwrap().1.replacen(from, &from.replace('1', i), 1);
            s.set("PATH", path);
        })
    }
    let spends: [(&str, Make); 4] = [
        ("contest", |i| named(i, &to_contest(&Vault::new()), "Right(Right((1,")),
        ("burn", |i| named(i, &burn(&Vault::matured(), NO_WAIT, 2), "Right(Right((1,")),
        ("recreate", |i| named(i, &recreate(&Vault::new(), 0), "Right(Right((1,")),
        ("abort", |i| {
            let coin = input("last move", 3).previous_output;
            let signed = digest(1, h("genesis"), coin, STALE.to_le_bytes());
            abort(&Vault::new(), STALE, Auth::Trader(1)).with(|s| {
                s.set("PATH", abort_path(STALE, i.parse().unwrap(), h("next clock"), Auth::Trader(1), signed));
            })
        }),
    ];
    for (name, make) in spends {
        make("1").accepted();
        for i in ["0", "2", "3", "4", "4294967295"] {
            make(i).refused(&format!("{name}: input {i} named"));
        }
        // An anchor that is there, at an input it may not be at.
        make("0").with(|s| {
            s.tx.input.swap(0, 1);
            s.utxos.swap(0, 1);
        }).refused(&format!("{name}: the anchor at input 0"));
        // No coin has both scripts. The rule stands without leaning on that.
        make("2").with(|s| s.utxos[2].script_pubkey = s.utxos[1].script_pubkey.clone())
            .refused(&format!("{name}: the clock named as its own anchor"));
    }
}

#[test]
fn the_clock_goes_to_a_contest_clock_beside_the_same_anchor() {
    let all = [
        ("contest", to_contest(&Vault::new())),
        ("contest, matured", to_contest(&Vault::matured())),
        ("abort", abort(&Vault::new(), STALE, Auth::Trader(1))),
    ];
    for (name, ok) in all {
        println!("{name}");
        let v = Vault::new();
        ok.output_is_fixed(1, 1);
        ok.output_is_fixed(3, 1);
        ok.with(|s| s.tx.output.swap(1, 2)).refused("the anchor at output 2");
        ok.with(|s| s.tx.output.swap(2, 3)).refused("the clock at output 2");
        type Change = fn(&mut Vault);
        let anchors: [(&str, Change); 5] = [
            ("the next epoch", |v| v.epoch += 1),
            ("the last epoch", |v| v.epoch -= 1),
            ("another vault", |v| v.id = h("other")),
            ("other principals", |v| v.set = h("other")),
            ("another anchor program", |v| v.anchor_cmr = h("other")),
        ];
        for (why, change) in anchors {
            ok.with(|s| s.tx.output[1].script_pubkey = v.with(change).anchor(1).script_pubkey).refused(why);
        }
        for (why, script) in [
            ("another clock program", v.with(|v| v.contest_clock_cmr = h("other")).contest_clock(h("next clock"))),
            ("another data hash than the one named", v.contest_clock(h("other"))),
            ("this clock again", v.clock()),
            ("this clock, matured", Vault::matured().clock()),
        ] {
            ok.with(|s| s.tx.output[3].script_pubkey = script.script_pubkey).refused(why);
        }
        // What is at the other outputs is for the anchor and the principal.
        ok.with(|s| s.tx.output[0].script_pubkey = wallet("x")).accepted();
    }
    // Neither its age nor its state holds this path back.
    for v in [Vault::new(), Vault::matured()] {
        for sequence in [0, 1, 29, 30, NO_WAIT, u32::MAX] {
            to_contest(&v).with(|s| s.tx.input[2].sequence = Sequence::from_consensus(sequence)).accepted();
        }
        to_contest(&v).with(|s| s.tx.version = 1).accepted();
    }
}

// --- The clock made again beside the anchor ---

/// The moves of MATURED that the clock allows when it is made again.
const MOVES: [(u8, u8); 3] = [(0, 0), (0, 1), (1, 1)];

fn recreated(from: u8, next: u8) -> Spend {
    recreate(&Vault::new().with(|v| v.matured = from), next)
}

#[test]
fn the_clock_is_made_again_beside_the_same_anchor() {
    for (from, next) in MOVES {
        let ok = recreated(from, next);
        ok.accepted();
        // Neither its age nor a lock time holds this path back.
        for sequence in [0, 1, 29, 30, NO_WAIT, u32::MAX] {
            ok.with(|s| s.tx.input[2].sequence = Sequence::from_consensus(sequence)).accepted();
        }
        ok.with(|s| s.tx.version = 1).accepted();
        // What is at the other outputs is for the anchor and the principal.
        ok.with(|s| s.tx.output[0].script_pubkey = wallet("x")).accepted();
    }
}

#[test]
fn a_clock_made_again_is_0_or_1_and_never_goes_back() {
    // The output always is the clock that the path names, so only the rule on
    // MATURED refuses.
    for from in [0, 1, 2, 3, 255] {
        for next in [0, 1, 2, 3, 254, 255] {
            let accepted = recreated(from, next).run().is_ok();
            assert_eq!(accepted, MOVES.contains(&(from, next)), "{from} to {next}");
        }
    }
    recreated(1, 0).refused("matured, then not");
    recreated(0, 2).refused("next_matured 2");
    recreated(1, 2).refused("next_matured 2 from 1");
    // The output holds the state that the path names.
    for (from, next) in MOVES {
        let other = 1 - next;
        recreated(from, next).with(|s| s.set("PATH", recreate_path(other))).refused("another state named");
    }
}

#[test]
fn a_clock_made_again_changes_only_matured() {
    type Change = fn(&mut Vault);
    let others: [(&str, Change); 15] = [
        ("a later MIN_T0", |v| v.min_t0 += 1),
        ("an earlier MIN_T0", |v| v.min_t0 -= 1),
        ("the next FUNDING_EPOCH", |v| v.epoch += 1),
        ("the last FUNDING_EPOCH", |v| v.epoch -= 1),
        ("another token", |v| v.token = h("other")),
        ("another vault", |v| v.id = h("other")),
        ("another anchor program", |v| v.anchor_cmr = h("other")),
        ("other principals", |v| v.set = h("other")),
        ("another contest clock", |v| v.contest_clock_cmr = h("other")),
        ("another trader", |v| v.trader = 9),
        ("another watchtower 1", |v| v.watch[0] = 9),
        ("another watchtower 2", |v| v.watch[1] = 9),
        ("another watchtower 3", |v| v.watch[2] = 9),
        ("two watchtowers in each other's places", |v| v.watch.swap(0, 1)),
        ("the other MATURED", |v| v.matured = 1 - v.matured),
    ];
    let anchors: [(&str, Change); 5] = [
        ("an anchor at the next epoch", |v| v.epoch += 1),
        ("an anchor at the last epoch", |v| v.epoch -= 1),
        ("another vault's anchor", |v| v.id = h("other")),
        ("an anchor of other principals", |v| v.set = h("other")),
        ("another anchor program", |v| v.anchor_cmr = h("other")),
    ];
    for (from, next) in MOVES {
        println!("{from} to {next}");
        let v = Vault::new().with(|v| v.matured = next);
        let ok = recreated(from, next);
        ok.accepted();
        for (why, change) in others {
            ok.with(|s| s.tx.output[3].script_pubkey = v.with(change).clock().script_pubkey).refused(why);
        }
        for (why, change) in anchors {
            ok.with(|s| s.tx.output[1].script_pubkey = v.with(change).anchor(1).script_pubkey).refused(why);
        }
        // Both move to the next epoch together.
        let later = v.with(|v| v.epoch += 1);
        ok.with(|s| (s.tx.output[1], s.tx.output[3]) = (later.anchor(1), later.clock())).refused("a later epoch for both");
        // The same data beside another program, and a contest clock.
        ok.with(|s| s.tx.output[3].script_pubkey = covenant(&ESCROW.cmr(), &v.clock_data()).0).refused("another program");
        ok.with(|s| s.tx.output[3] = v.contest_clock(h("next clock"))).refused("a contest clock");
    }
}

#[test]
fn a_clock_made_again_is_one_atom_at_output_3_and_the_anchor_one_at_output_1() {
    for (from, next) in MOVES {
        let ok = recreated(from, next);
        ok.output_is_fixed(1, 1);
        ok.output_is_fixed(3, 1);
        for atoms in [0, 2, 3, u64::MAX] {
            ok.with(|s| s.tx.output[3].value = explicit(atoms)).refused("a clock of other than one atom");
        }
        ok.with(|s| s.tx.output.swap(1, 2)).refused("the anchor at output 2");
        ok.with(|s| s.tx.output.swap(2, 3)).refused("the clock at output 2");
        ok.with(|s| s.tx.output.swap(1, 3)).refused("the two in each other's places");
    }
}

// --- The burn ---

#[test]
fn an_unmatured_clock_burns_after_30_blocks_and_a_matured_one_at_once() {
    let (young, old) = (Vault::new(), Vault::matured());
    for d in [30, 31, 0xffff] {
        burn(&young, d, 2).accepted();
    }
    for (why, sequence) in [
        ("no wait", 0),
        ("29 blocks", 29),
        ("the lock disabled", 1 << 31 | 30),
        ("no lock", NO_WAIT),
        ("a final sequence", u32::MAX),
        ("30 units of 512 seconds", 1 << 22 | 30),
        ("a time, however long", 1 << 22 | 0xffff),
    ] {
        burn(&young, sequence, 2).refused(why);
        burn(&old, sequence, 2).accepted();
    }
    burn(&young, 30, 2).with(|s| s.tx.version = 1).refused("version 1, whose sequences lock nothing");
    burn(&young, 30, 2).with(|s| s.tx.version = 3).accepted();
    burn(&old, NO_WAIT, 2).with(|s| s.tx.version = 1).accepted();
    // The age is the clock's own, not the principal's, the anchor's or another's.
    for i in [0, 1, 3] {
        burn(&young, 29, 2).with(|s| s.tx.input[i].sequence = Sequence::from_consensus(1_000))
            .refused(&format!("input {i}'s age"));
    }
    // Only 1 is matured.
    for matured in [2, 255] {
        let v = Vault::new().with(|v| v.matured = matured);
        burn(&v, 29, 2).refused("neither matured nor old");
        burn(&v, 30, 2).accepted();
    }
    burn(&young, 29, 2).with(|s| s.set("MATURED", "1".into())).refused("another state named");
}

#[test]
fn the_end_burns_exactly_both_atoms() {
    for (v, sequence) in [(Vault::new(), 30), (Vault::matured(), NO_WAIT)] {
        for at in 0..4 {
            let ok = burn(&v, sequence, at);
            ok.output_is_fixed(at, 2);
            for spk in [vec![], vec![0x6a, 0x00], vec![0x6a, 0x01, 0x01], vec![0x51]] {
                ok.with(|s| s.tx.output[at].script_pubkey = spk.into()).refused("another script");
            }
        }
        let ok = burn(&v, sequence, 2);
        for at in [0, 1, 3, 4, u32::MAX] {
            ok.with(|s| s.set("PATH", format!("Right(Right((1, Right(Left({at})))))"))).refused("another output named");
        }
        let token = v.token;
        ok.with(|s| {
            s.tx.output[2].value = explicit(1);
            s.tx.output.push(out(token, 1, op_return()));
        }).refused("one atom at a time");
    }
}

// --- ABORT_STALE_LIQ ---

#[test]
fn an_abort_is_signed_by_the_trader_or_two_of_its_watchtowers() {
    let go = |auth| abort(&Vault::new(), STALE, auth);
    for auth in SIDES {
        go(auth).accepted();
    }
    for n in 2..=9 {
        go(Auth::Trader(n)).refused("another key for X_T");
    }
    for mask in 0u8..8 {
        let some = std::array::from_fn(|i| (mask >> i & 1 == 1).then_some(i as u8 + 3));
        assert_eq!(go(Auth::Watch(some)).run().is_ok(), mask.count_ones() >= 2, "{some:?}");
    }
    let [a, b, c] = [Some(3), Some(4), Some(5)];
    go(Auth::Watch([b, a, None])).refused("signatures in each other's places");
    go(Auth::Watch([a, a, None])).refused("one watchtower twice");
    go(Auth::Watch([a, Some(9), None])).refused("one watchtower and a stranger");
    go(Auth::Watch([a, b, Some(9)])).refused("two watchtowers and a bad signature");
    go(Auth::Watch([Some(9), b, c])).refused("two watchtowers and a bad signature first");
    go(Auth::Watch([a, None, Some(1)])).refused("one watchtower and the trader");
    go(Auth::Watch([Some(6), Some(7), Some(8)])).refused("another side's watchtowers");
}

#[test]
fn an_abort_waits_for_more_than_7200_seconds() {
    for auth in [SIDES[0], SIDES[1]] {
        abort(&Vault::new(), MIN_T0 + 7_201, auth).accepted();
        abort(&Vault::new(), MIN_T0 + 7_200, auth).refused("7,200 seconds exactly");
        abort(&Vault::new(), MIN_T0 + 7_199, auth).refused("7,199 seconds");
        abort(&Vault::new(), MIN_T0, auth).refused("no time");
        abort(&Vault::new(), MIN_T0 - 1, auth).refused("a time before");
    }
    let go = |min_t0: u32, now: u32| abort(&Vault::new().with(|v| v.min_t0 = min_t0), now, Auth::Trader(1));
    // MIN_T0 + 7,200 never wraps.
    go(u32::MAX - 7_201, u32::MAX).accepted();
    go(u32::MAX - 7_200, u32::MAX).refused("7,200 seconds at the top");
    for min_t0 in [u32::MAX - 7_199, u32::MAX - 1, u32::MAX] {
        for now in [500_000_000, MIN_T0, min_t0, u32::MAX] {
            go(min_t0, now).refused("a MIN_T0 whose sum overflows");
        }
    }
    // A time, never a height.
    go(0, 500_000_000).accepted();
    go(500_000_000 - 7_201, 500_000_000).accepted();
    go(500_000_000 - 7_200, 500_000_000).refused("7,200 seconds at the bottom");
    for now in [7_201, 499_999_999] {
        go(0, now).refused("a height");
        go(0, now).with(|s| s.tx.lock_time = LockTime::from_consensus(MIN_T0)).refused("a height under a lock time");
    }
}

#[test]
fn an_abort_is_no_later_than_the_chains_time() {
    let ok = abort(&Vault::new(), STALE, Auth::Trader(1));
    let lock = |t: u32| ok.with(|s| s.tx.lock_time = LockTime::from_consensus(t));
    lock(STALE + 1).accepted();
    lock(STALE - 1).refused("a lock time below T_now");
    lock(0).refused("no lock time");
    lock(499_999_999).refused("a height");
    // Consensus reads no lock time when every input is final.
    ok.with(|s| s.tx.input.iter_mut().for_each(|i| i.sequence = Sequence::MAX)).refused("every sequence final");
}

#[test]
fn only_an_unmatured_clock_aborts() {
    for matured in [1, 2, 255] {
        for auth in [SIDES[0], SIDES[1]] {
            abort(&Vault::new().with(|v| v.matured = matured), STALE, auth).refused("matured");
        }
    }
    // Age alone does not end the abort. Someone must mature the clock.
    abort(&Vault::new(), STALE, Auth::Trader(1))
        .with(|s| s.tx.input[2].sequence = Sequence::from_consensus(0xffff)).accepted();
}

#[test]
fn an_abort_signature_serves_one_coin_on_one_chain_at_one_time() {
    let v = Vault::new();
    let next = h("next clock");
    for auth in [SIDES[0], SIDES[1]] {
        let ok = abort(&v, STALE, auth);
        ok.accepted();
        ok.with(|s| s.genesis = h("another chain")).refused("another chain");
        ok.with(|s| s.tx.input[2].previous_output.txid = Txid::from_byte_array(h("other"))).refused("another txid");
        ok.with(|s| s.tx.input[2].previous_output.vout = 0).refused("another output");

        let coin = ok.tx.input[2].previous_output;
        let signed = |digest| ok.with(|s| s.set("PATH", abort_path(STALE, 1, next, auth, digest)));
        signed(digest(1, h("genesis"), coin, STALE.to_le_bytes())).accepted();
        signed(digest(1, h("genesis"), coin, (STALE + 1).to_le_bytes())).refused("another time");
        signed(digest(1, h("genesis"), coin, STALE.to_be_bytes())).refused("the time big-endian");
        for kind in [0, 2] {
            signed(digest(kind, h("genesis"), coin, STALE.to_le_bytes())).refused("another path's kind");
        }
        let body = |vout: [u8; 4]| [&[1][..], &h("genesis"), &coin.txid.to_byte_array(), &vout, &STALE.to_le_bytes()].concat();
        signed(tagged(TAG, &[&body(coin.vout.to_be_bytes())])).accepted();
        signed(tagged(TAG, &[&body(coin.vout.to_le_bytes())])).refused("the output's index little-endian");
        signed(tagged("SeqDEX/perp/clock", &[&body(coin.vout.to_be_bytes())])).refused("the contest clock's tag");
        signed(ok.env().c_tx_env().sighash_all().to_byte_array()).refused("the whole transaction signed instead");
    }
}

/// What the document warns a principal of: nothing the clock checks of an abort
/// binds a spender who takes the other path to the same outputs.
#[test]
fn a_co_spend_makes_an_aborts_outputs_with_no_signature_and_no_wait() {
    let refused = abort(&Vault::new(), MIN_T0, Auth::Trader(9));
    refused.refused("no one's signature, too early");
    let path = format!("Right(Right((1, Left({}))))", x(&h("next clock")));
    refused.with(|s| s.set("PATH", path)).accepted();
    // And the hash beside the contest clock's program is not in the signature.
    let other = h("another state or another leaf");
    let coin = input("last move", 3).previous_output;
    let signed = digest(1, h("genesis"), coin, STALE.to_le_bytes());
    abort(&Vault::new(), STALE, Auth::Trader(1)).with(|s| {
        s.set("PATH", abort_path(STALE, 1, other, Auth::Trader(1), signed));
        s.tx.output[3] = Vault::new().contest_clock(other);
    }).accepted();
}

#[test]
fn the_clocks_witness_is_its_data_leaf() {
    let mut all = beside_spends();
    all.push(("mature", mature(&Vault::new(), 30)));
    for (name, ok) in all {
        ok.accepted();
        for field in ["VAULT_TOKEN_ASSET", "VAULT_ID", "ANCHOR_CMR", "PRINCIPAL_CMR_SET_HASH", "CONTEST_CLOCK_CMR"] {
            ok.with(|s| s.set(field, x(&h("other")))).refused(&format!("{name}: {field}"));
        }
        for field in WATCH.into_iter().chain(["X_T"]) {
            ok.with(|s| s.set(field, x(&xonly(9)))).refused(&format!("{name}: {field}"));
        }
        for field in ["FUNDING_EPOCH", "MIN_T0", "MATURED"] {
            ok.with(|s| s.set(field, "9".into())).refused(&format!("{name}: {field}"));
        }
    }
    // A data leaf that says something else, with the spender's witness for it.
    let (real, forged) = (Vault::new(), Vault::new().with(|v| v.trader = 9));
    let mut theft = abort(&forged, STALE, Auth::Trader(9));
    theft.accepted();
    theft.control_block = covenant(&CLOCK.cmr(), &real.clock_data()).1;
    theft.refused("another trader's key for this coin");
}

// --- The auxiliary escrow ---

/// The escrow at input 2 beside the principal at input 0 and the anchor, holding
/// `atoms`, at input `at`.
fn escrow_beside(v: &Vault, amount: u64, atoms: u64, at: usize) -> Spend {
    let count = 4.max(at + 2);
    let mut inputs: Vec<TxIn> = (0..count).map(|i| input(&format!("coin {i}"), 0)).collect();
    let mut utxos = vec![sponsor(); count];
    (inputs[0], utxos[0]) = (input("last move", 0), principal());
    (inputs[at], utxos[at]) = (input("last move", 1), v.anchor(atoms));
    (inputs[2], utxos[2]) = (input("last move", 5), v.escrow(amount));
    let output = vec![principal(), v.anchor(atoms), v.escrow(amount), fee(50)];
    v.escrow_spend(format!("Left({at})"), 2, transaction(0, inputs, output), utxos)
}

/// The escrow alone, signed by both, beside a fee sponsor.
fn cooperative(v: &Vault, amount: u64) -> Spend {
    let tx = transaction(0, vec![input("last move", 5), input("sponsor", 0)],
        vec![out(v.aux, amount, wallet("trader")), fee(50)]);
    let unsigned = "Left(0)".into();
    v.escrow_spend(unsigned, 0, tx, vec![v.escrow(amount), sponsor()]).with(|s| s.both_sign = Some([1, 2]))
}

#[test]
fn the_escrow_moves_beside_an_anchor_of_one_atom_or_both() {
    let v = Vault::new();
    for atoms in [1, 2] {
        for at in [1, 3, 6, 40] {
            escrow_beside(&v, AUX, atoms, at).accepted();
        }
        let ok = escrow_beside(&v, AUX, atoms, 1);
        refuses_every_other_anchor(&ok, &v, 1);
        ok.input_must_be_clean(1);
        ok.input_must_be_clean(2);
        for other in [0, 3, 4, u64::MAX] {
            ok.with(|s| s.utxos[1].value = explicit(other)).refused("an anchor of neither one atom nor two");
        }
        for i in [0u32, 2, 3, 4, u32::MAX] {
            ok.with(|s| s.set("PATH", format!("Left({i})"))).refused(&format!("input {i} named"));
        }
        ok.with(|s| {
            s.tx.input.swap(0, 1);
            s.utxos.swap(0, 1);
            s.set("PATH", "Left(0)".into());
        }).refused("the anchor at input 0");
        // No coin is both. The rule stands without leaning on that.
        let twin = v.with(|v| v.aux = v.token);
        let own = escrow_beside(&twin, 1, atoms, 1);
        own.accepted();
        own.with(|s| {
            s.utxos[2] = s.utxos[1].clone();
            s.set("PATH", "Left(2)".into());
        }).refused("the escrow named as its own anchor");
    }
}

#[test]
fn the_escrow_reads_no_output_beside_the_anchor() {
    // Where the collateral goes is the principal's to say, and only its.
    let ok = escrow_beside(&Vault::new(), AUX, 1, 1);
    ok.with(|s| s.tx.output[2].script_pubkey = wallet("anyone")).accepted();
    ok.with(|s| s.tx.output.truncate(1)).accepted();
    ok.with(|s| s.tx.version = 1).accepted();
}

#[test]
fn the_escrow_holds_its_own_asset_and_at_least_one_atom() {
    let v = Vault::new();
    for make in [|v: &Vault, c| escrow_beside(v, c, 1, 1), |v: &Vault, c| escrow_beside(v, c, 2, 1), cooperative] {
        for amount in [1, 2, AUX, u64::MAX] {
            make(&v, amount).accepted();
        }
        make(&v, 0).refused("nothing");
        let ok = make(&v, AUX);
        ok.input_must_be_clean(ok.k);
        for asset_id in [v.token, h("SEQ"), h("USDT")] {
            ok.with(|s| s.utxos[s.k].asset = asset(asset_id)).refused("another asset");
        }
    }
}

#[test]
fn both_parties_together_move_the_escrow_anywhere() {
    let v = Vault::new();
    let ok = cooperative(&v, AUX);
    ok.accepted();
    for keys in [[2, 1], [1, 1], [2, 2], [1, 9], [9, 2], [9, 9]] {
        ok.with(|s| s.both_sign = Some(keys)).refused(&format!("{keys:?}"));
    }
    // Anything they sign, and no anchor beside it.
    ok.with(|s| s.tx.output = vec![v.with(|v| v.epoch += 1).escrow(AUX), fee(50)]).accepted();
    ok.with(|s| {
        s.tx.input.swap(0, 1);
        s.utxos.swap(0, 1);
        s.k = 1;
    }).accepted();
    // The signatures are of this one transaction.
    let fixed = ok.with(|s| {
        s.set("PATH", s.cooperative_path([1, 2]));
        s.both_sign = None;
    });
    fixed.accepted();
    fixed.with(|s| s.tx.output[0].script_pubkey = wallet("thief")).refused("another payee");
    fixed.with(|s| s.tx.output[0].value = explicit(AUX - 1)).refused("another amount");
    fixed.with(|s| s.tx.output.push(fee(1))).refused("another output");
    fixed.with(|s| s.tx.lock_time = LockTime::from_consensus(1)).refused("another lock time");
    fixed.with(|s| s.tx.input[0].previous_output.vout = 6).refused("another coin");
    fixed.with(|s| s.tx.input[0].sequence = Sequence::MAX).refused("another sequence");
    fixed.with(|s| s.utxos[1].value = explicit(51)).refused("another sponsor");
    fixed.with(|s| s.genesis = h("another chain")).refused("another chain");
}

#[test]
fn the_escrows_witness_is_its_data_leaf() {
    for ok in [escrow_beside(&Vault::new(), AUX, 1, 1), escrow_beside(&Vault::new(), AUX, 2, 1), cooperative(&Vault::new(), AUX)] {
        ok.accepted();
        for field in ["VAULT_TOKEN_ASSET", "VAULT_ID", "ANCHOR_CMR", "PRINCIPAL_CMR_SET_HASH", "AUX_ASSET"] {
            ok.with(|s| s.set(field, x(&h("other")))).refused(field);
        }
        for field in ["X_T", "X_L"] {
            ok.with(|s| s.set(field, x(&xonly(9)))).refused(field);
        }
        ok.with(|s| s.set("FUNDING_EPOCH", "9".into())).refused("another epoch named");
    }
    // A data leaf that says something else, with the spender's witness for it.
    let (real, forged) = (Vault::new(), Vault::new().with(|v| (v.trader, v.clearing) = (9, 9)));
    let mut theft = cooperative(&forged, AUX).with(|s| s.both_sign = Some([9, 9]));
    theft.accepted();
    theft.control_block = covenant(&ESCROW.cmr(), &real.escrow_data()).1;
    theft.refused("other keys for this coin");
}

#[test]
fn a_clock_and_its_escrows_move_in_one_transaction() {
    // The principal, the clock, five beacons' places, the anchor, two escrows.
    let v = Vault::matured();
    let other = v.with(|v| v.aux = h("second collateral"));
    let hash = h("next clock");
    let mut inputs: Vec<TxIn> = (0..10).map(|i| input(&format!("coin {i}"), 0)).collect();
    inputs[6] = input("last move", 1);
    let mut utxos = vec![sponsor(); 10];
    (utxos[0], utxos[6], utxos[7]) = (principal(), v.anchor(1), v.clock());
    (utxos[8], utxos[9]) = (v.escrow(AUX), other.escrow(3));
    let mut output = contest_outputs(&v, hash);
    output.extend([v.escrow(AUX), fee(1), other.escrow(3)]);
    let tx = transaction(0, inputs, output);
    v.clock_spend(format!("Right(Right((6, Left({}))))", x(&hash)), 7, tx.clone(), utxos.clone()).accepted();
    v.escrow_spend("Left(6)".into(), 8, tx.clone(), utxos.clone()).accepted();
    other.escrow_spend("Left(6)".into(), 9, tx, utxos).accepted();
}

// --- The templates ---

fn every_template() -> [&'static LazyLock<Template>; 2] {
    [&CLOCK, &ESCROW]
}

#[test]
fn the_covenants_here_are_the_templates() {
    for (t, length) in [(&CLOCK, 301), (&ESCROW, 232)] {
        t.descriptor.validate(Path::new(&t.dir)).unwrap();
        assert_eq!(t.descriptor.template["internal_key"], NUMS_KEY);
        let held: Value =
            serde_json::from_str(&std::fs::read_to_string(format!("{}/vectors.json", t.dir)).unwrap()).unwrap();
        let held = held["addresses"].as_array().unwrap();
        assert_eq!(held.len(), 8);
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
    assert_eq!(Vault::new().clock_data().len(), 301);
    assert_eq!(Vault::new().escrow_data().len(), 232);
}

/// The spends the document measures.
fn measured() -> Vec<(&'static str, Spend)> {
    let (young, old) = (Vault::new(), Vault::matured());
    vec![
        ("clock `mature_liq_clock`", mature(&young, 30)),
        ("clock `abort_stale_liq`, the trader", abort(&young, STALE, Auth::Trader(1))),
        ("clock `abort_stale_liq`, two watchtowers", abort(&young, STALE, SIDES[1])),
        ("clock `abort_stale_liq`, three watchtowers", abort(&young, STALE, Auth::Watch([Some(3), Some(4), Some(5)]))),
        ("clock `co_spend_with_anchor`, to a contest clock", to_contest(&young)),
        ("clock `co_spend_with_anchor`, burned by age", burn(&young, 30, 2)),
        ("clock `co_spend_with_anchor`, burned once matured", burn(&old, NO_WAIT, 2)),
        ("clock `co_spend_with_anchor`, made again", recreate(&young, 0)),
        ("escrow `co_spend_with_anchor`", escrow_beside(&young, AUX, 1, 1)),
        ("escrow `cooperative_close_or_roll`", cooperative(&young, AUX)),
    ]
}

#[test]
fn the_document_states_these_programs() {
    let doc = std::fs::read_to_string(
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/seqdex-perp-liq-aux.md")).unwrap();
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
    shown("tag", hex(&h(TAG)));
    for (name, s) in measured() {
        let ran = s.accepted();
        // A node gives 4 weight units a byte of the stack, and 50 more.
        assert!(ran.cost_wu <= 4 * ran.stack() + 50, "{name} needs an annex");
        shown(name, format!("| {name} | {} | {} | {} | {} |", n(ran.program as u64), n(ran.witness as u64),
            n(ran.stack()), n(ran.cost_wu)));
    }
    assert!(missing.is_empty(), "the document does not state:\n{}", missing.join("\n"));
}
