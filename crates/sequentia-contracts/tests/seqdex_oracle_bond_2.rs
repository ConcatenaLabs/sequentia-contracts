//! `seqdex/oracle-bond-v2` (`templates/seqdex_oracle_bond_2`): a perpetuals
//! oracle signer's bond, run on the Bit Machine. The oracle messages are
//! checked against `vectors/perp-format3.json`, the Bitcoin digests and the
//! script they spend against `rust-bitcoin`. Every refusal is one change away
//! from a spend that is accepted.

use std::path::Path;
use std::sync::{Arc, LazyLock};

use secp256k1::{Keypair, Message, Scalar, Secp256k1, SecretKey, XOnlyPublicKey};
use sequentia_contracts::bond::{digest as bond_digest, NOTICE, WITHDRAW};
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

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../templates/seqdex_oracle_bond_2");
const VECTORS: &str = include_str!("../../../vectors/perp-format3.json");
const PIN: &str = include_str!("../../../vectors/PIN.json");

const ROOT_TAG: &str = "Sequentia/oracle/perp-root";
const QC_TAG: &str = "Sequentia/oracle/perp-qc";
/// 7 days in units of 512 seconds, with the time flag.
const DELAY: u32 = 0x0040_049e;
const BOND: u64 = 1_000_000;
const TIME: u32 = 1_800_000_000;
/// A receipt's status.
const ACTIVE: u8 = 0;
const RELEASED: u8 = 1;
const CERTIFIED: u8 = 2;

static PROGRAM: LazyLock<CompiledProgram> = LazyLock::new(|| {
    let raw = std::fs::read_to_string(format!("{DIR}/seqdex_oracle_bond_2.simf")).unwrap();
    let expanded = sequentia_contracts::expand(&raw).unwrap();
    sequentia_contracts::compile(&expanded, Default::default()).unwrap()
});
/// The root of `seqdex/btc-pledge-receipt`, from its descriptor.
static RECEIPT_CMR: LazyLock<[u8; 32]> = LazyLock::new(|| {
    let d = Descriptor::load(Path::new(&format!("{DIR}/../seqdex_btc_pledge_receipt/descriptor.json"))).unwrap();
    unhex(d.template["tree"]["branch"][0]["simplicity"]["cmr"].as_str().unwrap()).try_into().unwrap()
});
/// The root of `seqdex/principal-anchor`.
const ANCHOR_CMR: &str = "f416e96297125dc81095fe01ec013358b5af1650da94d68de8799a00346f272c";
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

fn tagged(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    sha(&[&h(tag), &h(tag), &parts.concat()])
}

/// The key of the secret `n`. The vectors' committee holds the keys 1 to 7.
fn signer(n: u8) -> Keypair {
    let mut secret = [0u8; 32];
    secret[31] = n;
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&secret).unwrap())
}

fn xonly(n: u8) -> [u8; 32] {
    signer(n).x_only_public_key().0.serialize()
}

fn sign(n: u8, digest: [u8; 32]) -> [u8; 64] {
    Secp256k1::new()
        .sign_schnorr_with_aux_rand(&Message::from_digest(digest), &signer(n), &[0; 32])
        .serialize()
}

fn asset(id: [u8; 32]) -> Asset {
    Asset::Explicit(AssetId::from_slice(&id).unwrap())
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

// --- The bond ---

#[derive(Clone)]
struct Bond {
    oracle: u8,
    asset: [u8; 32],
    notice: u32,
    receipt_cmr: [u8; 32],
    state: u8,
}

impl Bond {
    fn of(oracle: u8) -> Self {
        Bond {
            oracle,
            asset: h("SEQ"),
            notice: DELAY,
            receipt_cmr: *RECEIPT_CMR,
            state: 0,
        }
    }

    fn data(&self) -> Vec<u8> {
        [&xonly(self.oracle)[..], &self.asset, &self.notice.to_be_bytes(), &self.receipt_cmr, &[self.state]].concat()
    }

    fn script(&self) -> (Script, ControlBlock) {
        covenant(PROGRAM.commit().cmr().as_ref(), &self.data())
    }

    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut b = self.clone();
        change(&mut b);
        b
    }
}

/// floor(9,500 * c / 10,000), in 128 bits.
fn burn(c: u64) -> u64 {
    (9_500 * u128::from(c) / 10_000) as u64
}

// --- Witness values ---

fn x(b: &[u8]) -> String {
    format!("0x{}", hex(b))
}

fn opt(v: Option<String>) -> String {
    v.map_or("None".into(), |v| format!("Some({v})"))
}

// --- Format 3 ---

#[derive(Clone)]
struct RootMsg {
    version: u8,
    key: [u8; 32],
    time: u32,
    depth: u8,
    root: [u8; 32],
    seq: u64,
    beacon: [u8; 32],
}

impl RootMsg {
    fn new(oracle: u8, time: u32, seq: u64, root: &str) -> Self {
        RootMsg { version: 3, key: xonly(oracle), time, depth: 8, root: h(root), seq, beacon: h("beacon") }
    }

    fn message(&self) -> Vec<u8> {
        [&[self.version][..], &self.key, &self.time.to_le_bytes(), &[self.depth], &self.root,
            &self.seq.to_le_bytes(), &self.beacon].concat()
    }

    fn digest(&self) -> [u8; 32] {
        tagged(ROOT_TAG, &[&self.message()])
    }

    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut m = self.clone();
        change(&mut m);
        m
    }

    fn signed(&self, n: u8) -> String {
        self.under(&sign(n, self.digest()))
    }

    fn under(&self, sig: &[u8; 64]) -> String {
        format!("({}, {}, {}, {}, {})", self.time, x(&self.root), self.seq, x(&self.beacon), x(sig))
    }
}

fn roots(one: &str, two: &str) -> String {
    format!("Right(Left(({one}, {two})))")
}

// --- QuorumStepCert ---

#[derive(Clone)]
struct Checkpoint {
    chain: [u8; 32],
    committee: [u8; 32],
    epoch: u64,
    step: u32,
    count: u16,
    rows: Vec<Option<[u8; 50]>>,
}

/// A row as `perp_quorum.Anchor` packs it.
fn row(id: u16, fund: i128) -> [u8; 50] {
    let mut r = [0u8; 50];
    r[..2].copy_from_slice(&id.to_le_bytes());
    r[2..18].copy_from_slice(&fund.to_le_bytes());
    r[18..26].copy_from_slice(&7i64.to_le_bytes());
    r[34..42].copy_from_slice(&(-9i64).to_le_bytes());
    r
}

impl Checkpoint {
    fn new(count: u16, fund: i128) -> Self {
        Checkpoint {
            chain: h("chain"),
            committee: h("committee"),
            epoch: 7,
            step: TIME,
            count,
            rows: (0..count).map(|i| Some(row(i, fund))).collect(),
        }
    }

    /// The message with the count as it is stated and the rows there are.
    fn message(&self) -> Vec<u8> {
        let mut m = [&self.chain[..], &self.committee, &self.epoch.to_le_bytes(),
            &self.step.to_le_bytes(), &self.count.to_le_bytes()].concat();
        self.rows.iter().flatten().for_each(|r| m.extend(r));
        m
    }

    fn digest(&self) -> [u8; 32] {
        tagged(QC_TAG, &[&self.message()])
    }

    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut c = self.clone();
        change(&mut c);
        c
    }

    fn signed(&self, n: u8) -> String {
        self.under(&sign(n, self.digest()))
    }

    fn under(&self, sig: &[u8; 64]) -> String {
        let rows: Vec<String> = (0..25)
            .map(|i| opt(self.rows.get(i).copied().flatten()
                .map(|r| format!("({}, {}, {})", x(&r[..32]), x(&r[32..48]), x(&r[48..])))))
            .collect();
        format!("({}, {}, [{}], {})", self.epoch, self.count, rows.join(", "), x(sig))
    }
}

/// Two votes under the first one's chain, committee and step.
fn votes(c: &Checkpoint, one: &str, two: &str) -> String {
    format!("Right(Right(Left(({}, {}, {}, {one}, {two}))))", x(&c.chain), x(&c.committee), c.step)
}

// --- The pledge, its receipt and the Bitcoin script ---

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
    fn new() -> Self {
        Pledge {
            asset: h("pledge token"),
            registration: (h("registration"), 1),
            sats: 250_000,
            coin: (h("btc coin"), 3),
            trader: h("trader"),
            clearing: xonly(40),
            clearing_spk: [&[0x51, 0x20][..], &h("clearing wallet")].concat(),
            h_rel: h("h_rel"),
            fund: 950_000,
            longstop: 954_400,
            bond: 10_000_000_000,
            q_vault: xonly(41),
            vault: h("vault"),
            keys: std::array::from_fn(|i| xonly(i as u8 + 1)),
        }
    }

    /// The preimage of `pledge_static_hash`.
    fn encoded(&self) -> Vec<u8> {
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
        m
    }

    /// Section 5.4's L_liquidate, by rust-bitcoin's script builder.
    fn script(&self) -> bitcoin::ScriptBuf {
        use bitcoin::opcodes::all::*;
        let size_64 = |b: bitcoin::script::Builder| b.push_opcode(OP_SIZE).push_int(64).push_opcode(OP_EQUALVERIFY);
        let empty_or_64 = |b: bitcoin::script::Builder| {
            size_64(b.push_opcode(OP_SIZE).push_opcode(OP_0NOTEQUAL).push_opcode(OP_IF)).push_opcode(OP_ENDIF)
        };
        let b = bitcoin::script::Builder::new()
            .push_slice(self.vault)
            .push_opcode(OP_DROP)
            .push_slice(self.asset)
            .push_opcode(OP_DROP);
        let b = size_64(b).push_slice(self.clearing).push_opcode(OP_CHECKSIGVERIFY);
        let mut b = empty_or_64(b).push_slice(self.keys[0]).push_opcode(OP_CHECKSIG);
        for k in &self.keys[1..] {
            b = empty_or_64(b.push_opcode(OP_SWAP)).push_opcode(OP_SWAP).push_slice(k).push_opcode(OP_CHECKSIGADD);
        }
        b.push_int(5).push_opcode(OP_GREATERTHANOREQUAL).into_script()
    }

    fn leaf(&self) -> [u8; 32] {
        bitcoin::TapLeafHash::from_script(&self.script(), bitcoin::taproot::LeafVersion::TapScript).to_byte_array()
    }

    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut p = self.clone();
        change(&mut p);
        p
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

#[derive(Clone)]
struct Receipt {
    cmr: [u8; 32],
    binding: [u8; 32],
    epoch: u64,
    credit_expired: u8,
    seize_expired: u8,
    status: u8,
    expected: [u8; 32],
}

impl Receipt {
    fn data(&self, pledge: &Pledge) -> Vec<u8> {
        [&sha(&[&pledge.encoded()])[..], &self.binding, &self.epoch.to_le_bytes(),
            &[self.credit_expired, self.seize_expired, self.status], &self.expected].concat()
    }

    fn script(&self, pledge: &Pledge) -> Script {
        covenant(&self.cmr, &self.data(pledge)).0
    }

    fn witness(&self) -> String {
        format!("({}, {}, {}, {}, {}, {})", x(&self.binding), self.epoch, self.credit_expired, self.seize_expired,
            self.status, x(&self.expected))
    }
}

// --- BIP341 ---

#[derive(Clone)]
enum Spent {
    All { prevouts: [u8; 32], amounts: [u8; 32], scripts: [u8; 32], sequences: [u8; 32], index: u32 },
    One { coin: ([u8; 32], u32), sats: u64, key: [u8; 32], sequence: u32 },
}

/// A digest's fields, which may be ones no Bitcoin transaction has.
#[derive(Clone)]
struct Digest {
    hash_type: u8,
    version: u32,
    lock_time: u32,
    spent: Spent,
    annex: Option<[u8; 32]>,
    outputs: Option<[u8; 32]>,
    // What the program fixes, to be changed in a digest it must refuse.
    spend_type: Option<u8>,
    key_version: u8,
    codesep: u32,
}

fn p2tr(key: &[u8; 32]) -> Vec<u8> {
    [&[0x22, 0x51, 0x20][..], key].concat()
}

impl Digest {
    /// The one transaction a receipt certifies.
    fn certified(p: &Pledge, r: &Receipt) -> Self {
        Digest {
            hash_type: 0,
            version: 3,
            lock_time: p.longstop - 288,
            spent: Spent::All {
                prevouts: sha(&[&p.coin.0, &p.coin.1.to_le_bytes()]),
                amounts: sha(&[&p.sats.to_le_bytes()]),
                scripts: sha(&[&p2tr(&p.q_vault)]),
                sequences: sha(&[&0xffff_fffdu32.to_le_bytes()]),
                index: 0,
            },
            annex: None,
            outputs: Some(r.expected),
            spend_type: None,
            key_version: 0,
            codesep: 0xffff_ffff,
        }
    }

    fn hash(&self, leaf: &[u8; 32]) -> [u8; 32] {
        let mut m = vec![0, self.hash_type];
        m.extend(self.version.to_le_bytes());
        m.extend(self.lock_time.to_le_bytes());
        if let Spent::All { prevouts, amounts, scripts, sequences, .. } = &self.spent {
            [prevouts, amounts, scripts, sequences].into_iter().for_each(|v| m.extend(v));
        }
        let single = self.hash_type & 3 == 3;
        if !single {
            m.extend(self.outputs.iter().flatten());
        }
        m.push(self.spend_type.unwrap_or(2 + u8::from(self.annex.is_some())));
        match &self.spent {
            Spent::All { index, .. } => m.extend(index.to_le_bytes()),
            Spent::One { coin, sats, key, sequence } => {
                m.extend(coin.0);
                m.extend(coin.1.to_le_bytes());
                m.extend(sats.to_le_bytes());
                m.extend(p2tr(key));
                m.extend(sequence.to_le_bytes());
            }
        }
        m.extend(self.annex.iter().flatten());
        if single {
            m.extend(self.outputs.iter().flatten());
        }
        m.extend(leaf);
        m.push(self.key_version);
        m.extend(self.codesep.to_le_bytes());
        tagged("TapSighash", &[&m])
    }

    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut d = self.clone();
        change(&mut d);
        d
    }

    fn witness(&self) -> String {
        let spent = match &self.spent {
            Spent::All { prevouts, amounts, scripts, sequences, index } =>
                format!("Left(({}, {}, {}, {}, {index}))", x(prevouts), x(amounts), x(scripts), x(sequences)),
            Spent::One { coin, sats, key, sequence } =>
                format!("Right((({}, {}), {sats}, {}, {sequence}))", x(&coin.0), coin.1, x(key)),
        };
        format!("({}, {}, {}, {spent}, {}, {})", self.hash_type, self.version, self.lock_time,
            opt(self.annex.map(|a| x(&a))), opt(self.outputs.map(|o| x(&o))))
    }
}

/// A Bitcoin transaction that spends the pledge at input 0, with what its
/// digest needs.
#[derive(Clone)]
struct Seizure {
    tx: bitcoin::Transaction,
    prevouts: Vec<bitcoin::TxOut>,
    index: usize,
    annex: Option<Vec<u8>>,
}

fn btc_out(sats: u64, spk: Vec<u8>) -> bitcoin::TxOut {
    bitcoin::TxOut { value: bitcoin::Amount::from_sat(sats), script_pubkey: spk.into() }
}

fn btc_in(coin: ([u8; 32], u32)) -> bitcoin::TxIn {
    bitcoin::TxIn {
        previous_output: bitcoin::OutPoint::new(bitcoin::Txid::from_byte_array(coin.0), coin.1),
        script_sig: bitcoin::ScriptBuf::new(),
        sequence: bitcoin::Sequence(0xffff_fffd),
        witness: bitcoin::Witness::new(),
    }
}

impl Seizure {
    /// The clearing maker's share and the trader's surplus.
    fn new(p: &Pledge) -> Self {
        let trader = [&[0x51, 0x20][..], &h("csv 144")].concat();
        Seizure {
            tx: bitcoin::Transaction {
                version: bitcoin::transaction::Version(3),
                lock_time: bitcoin::absolute::LockTime::from_consensus(p.longstop - 288),
                input: vec![btc_in(p.coin)],
                output: vec![btc_out(200_000, p.clearing_spk.clone()), btc_out(50_000, trader)],
            },
            prevouts: vec![btc_out(p.sats, p2tr(&p.q_vault)[1..].to_vec())],
            index: 0,
            annex: None,
        }
    }

    fn serialized<T: bitcoin::consensus::Encodable>(items: impl IntoIterator<Item = T>) -> [u8; 32] {
        sha(&[&items.into_iter().flat_map(|i| bitcoin::consensus::serialize(&i)).collect::<Vec<_>>()])
    }

    fn sha_outputs(&self) -> [u8; 32] {
        Self::serialized(self.tx.output.iter().cloned())
    }

    /// The digest's fields, hashed here.
    fn digest(&self, hash_type: u8) -> Digest {
        let coin = |i: usize| (self.tx.input[i].previous_output.txid.to_byte_array(), self.tx.input[i].previous_output.vout);
        let spent = if hash_type & 0x80 == 0 {
            Spent::All {
                prevouts: Self::serialized(self.tx.input.iter().map(|i| i.previous_output)),
                amounts: Self::serialized(self.prevouts.iter().map(|o| o.value)),
                scripts: Self::serialized(self.prevouts.iter().map(|o| o.script_pubkey.clone())),
                sequences: Self::serialized(self.tx.input.iter().map(|i| i.sequence)),
                index: self.index as u32,
            }
        } else {
            Spent::One {
                coin: coin(self.index),
                sats: self.prevouts[self.index].value.to_sat(),
                key: self.prevouts[self.index].script_pubkey.as_bytes()[2..].try_into().unwrap(),
                sequence: self.tx.input[self.index].sequence.0,
            }
        };
        Digest {
            hash_type,
            version: self.tx.version.0 as u32,
            lock_time: self.tx.lock_time.to_consensus_u32(),
            spent,
            annex: self.annex.as_ref().map(|a| Self::serialized([a.clone()])),
            outputs: match hash_type & 3 {
                2 => None,
                3 => Some(Self::serialized([self.tx.output[self.index].clone()])),
                _ => Some(self.sha_outputs()),
            },
            spend_type: None,
            key_version: 0,
            codesep: 0xffff_ffff,
        }
    }

    /// The digest rust-bitcoin signs for the same spend.
    fn library(&self, leaf: [u8; 32], hash_type: u8) -> [u8; 32] {
        use bitcoin::sighash::{Annex, Prevouts, SighashCache, TapSighashType};
        let prevouts = if hash_type & 0x80 == 0 {
            Prevouts::All(&self.prevouts[..])
        } else {
            Prevouts::One(self.index, self.prevouts[self.index].clone())
        };
        let annex = self.annex.as_ref().map(|a| Annex::new(a).unwrap());
        let leaf = Some((bitcoin::TapLeafHash::from_byte_array(leaf), 0xffff_ffff));
        let ty = TapSighashType::from_consensus_u8(hash_type).unwrap();
        let mut cache = SighashCache::new(&self.tx);
        cache.taproot_signature_hash(self.index, &prevouts, annex, leaf, ty).unwrap().to_byte_array()
    }
}

/// A pledge, its receipt certifying the transaction it is beside, and that
/// transaction.
fn pledge() -> (Pledge, Receipt, Seizure) {
    let p = Pledge::new();
    let btc = Seizure::new(&p);
    let r = Receipt {
        cmr: Bond::of(1).receipt_cmr,
        // The vault's token, the anchor's root, the anchor's set of principals
        // and this program's root.
        binding: sha(&[&h("vault token"), &unhex(ANCHOR_CMR), &h("principals"), PROGRAM.commit().cmr().as_ref()]),
        epoch: 0x0102_0304_0506_0708,
        credit_expired: 1,
        seize_expired: 0,
        status: CERTIFIED,
        expected: btc.sha_outputs(),
    };
    (p, r, btc)
}

// --- One spend ---

#[derive(Clone)]
struct Spend {
    bond: Bond,
    path: String,
    tx: Transaction,
    utxos: Vec<TxOut>,
    control_block: ControlBlock,
    k: usize,
    genesis: [u8; 32],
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

fn op_return() -> Script {
    Script::from(vec![0x6a])
}

fn nonce() -> Nonce {
    let sk = ZkpSecretKey::from_slice(&h("nonce")).unwrap();
    Nonce::Confidential(ZkpPublicKey::from_secret_key(&Default::default(), &sk))
}

/// A spend of one bond coin of `c` at input 0, its output 0 paying `script`.
fn spend(bond: &Bond, c: u64, path: String, amount: u64, script: Script) -> Spend {
    let (spk, control_block) = bond.script();
    Spend {
        bond: bond.clone(),
        path,
        tx: Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![input("bond")],
            output: vec![out(bond.asset, amount, script)],
        },
        utxos: vec![out(bond.asset, c, spk)],
        control_block,
        k: 0,
        genesis: h("genesis"),
    }
}

fn slash(bond: &Bond, c: u64, path: String) -> Spend {
    let mut s = spend(bond, c, path, burn(c), op_return());
    s.tx.output.push(out(bond.asset, c - burn(c), wallet("presenter")));
    s
}

fn own_digest(kind: u8, s: &Spend, dest: Option<&[u8; 32]>) -> [u8; 32] {
    let o = s.tx.input[s.k].previous_output;
    bond_digest(kind, &s.genesis, &o.txid.to_byte_array(), o.vout, dest)
}

fn notice(bond: &Bond) -> Spend {
    let mut s = spend(bond, BOND, String::new(), BOND, bond.with(|b| b.state = 1).script().0);
    s.path = format!("Left(Left({}))", x(&sign(bond.oracle, own_digest(NOTICE, &s, None))));
    s
}

fn withdraw(bond: &Bond, units: u32) -> Spend {
    let dest = sha(&[wallet("dest").as_bytes()]);
    let bond = bond.with(|b| b.state = 1);
    let mut s = spend(&bond, BOND, String::new(), BOND, wallet("dest"));
    s.tx.input[0].sequence = Sequence::from_consensus(units);
    s.path = format!("Left(Right(({}, {})))", x(&dest), x(&sign(bond.oracle, own_digest(WITHDRAW, &s, Some(&dest)))));
    s
}

fn slash_roots(bond: &Bond, c: u64) -> Spend {
    let m = RootMsg::new(bond.oracle, TIME, 9, "a");
    slash(bond, c, roots(&m.signed(bond.oracle), &m.with(|m| m.root = h("b")).signed(bond.oracle)))
}

fn slash_votes(bond: &Bond, c: u64) -> Spend {
    let (a, b) = (Checkpoint::new(3, 1), Checkpoint::new(3, 2));
    slash(bond, c, votes(&a, &a.signed(bond.oracle), &b.signed(bond.oracle)))
}

/// A seizure slash, the receipt at input 1 and again at output 2.
struct Case {
    bond: Bond,
    pledge: Pledge,
    receipt: Receipt,
    digest: Digest,
    /// The leaf that was signed, when it is not the pledge's.
    leaf: Option<[u8; 32]>,
}

impl Case {
    /// An honest signature: the receipt certified this transaction.
    fn honest() -> Self {
        let (pledge, receipt, btc) = pledge();
        let digest = btc.digest(0);
        Case { bond: Bond::of(1), pledge, receipt, digest, leaf: None }
    }

    /// A signature given while the pledge was active.
    fn early() -> Self {
        Self::honest().with(|c| c.receipt.status = ACTIVE)
    }

    fn with(mut self, change: impl FnOnce(&mut Self)) -> Self {
        change(&mut self);
        self
    }

    fn digested(self, change: impl FnOnce(&mut Digest)) -> Self {
        self.with(|c| c.digest = c.digest.with(change))
    }

    fn path(&self, r: u32) -> String {
        let leaf = self.leaf.unwrap_or_else(|| self.pledge.leaf());
        let sig = sign(self.bond.oracle, self.digest.hash(&leaf));
        format!("Right(Right(Right(({r}, {}, {}, {}, {}))))", self.pledge.witness(), self.receipt.witness(),
            self.digest.witness(), x(&sig))
    }

    fn spend(&self, c: u64) -> Spend {
        let mut s = slash(&self.bond, c, self.path(1));
        let receipt = out(self.pledge.asset, 1, self.receipt.script(&self.pledge));
        s.tx.input.push(input("receipt"));
        s.utxos.push(receipt.clone());
        s.tx.output.push(receipt);
        s
    }

    #[track_caller]
    fn slashes(&self, why: &str) {
        self.spend(BOND).run().unwrap_or_else(|e| panic!("refused: {why}: {e}"));
    }

    #[track_caller]
    fn refused(&self, why: &str) {
        self.spend(BOND).refused(why);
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

impl Spend {
    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut s = self.clone();
        change(&mut s);
        s
    }

    fn env(&self) -> ElementsEnv<Arc<Transaction>> {
        // The environment reads each input's annex from its witness.
        ElementsEnv::new(
            Arc::new(self.tx.clone()),
            self.utxos.iter().cloned().map(ElementsUtxo::from).collect(),
            self.k as u32,
            PROGRAM.commit().cmr(),
            self.control_block.clone(),
            None,
            BlockHash::from_byte_array(self.genesis),
        )
    }

    fn run(&self) -> Result<Ran, String> {
        let b = &self.bond;
        let path_type = DESCRIPTOR.template["tree"]["branch"][0]["simplicity"]["witness"][5]["type"].as_str().unwrap();
        let mut w = Map::new();
        for (name, value, ty) in [
            ("ORACLE", x(&xonly(b.oracle)), "Pubkey"),
            ("BOND_ASSET", x(&b.asset), "u256"),
            ("NOTICE", b.notice.to_string(), "u32"),
            ("RECEIPT_CMR", x(&b.receipt_cmr), "u256"),
            ("STATE", b.state.to_string(), "u8"),
            ("PATH", self.path.clone(), path_type),
        ] {
            w.insert(name.into(), json!({"value": value, "type": ty}));
        }
        // A witness that does not parse is a broken test, not a refusal.
        let wv: WitnessValues = serde_json::from_str(&Value::Object(w).to_string()).unwrap();
        let env = self.env();
        let node = PROGRAM.satisfy_with_env(wv, Some(&env)).map_err(|e| e.to_string())?.redeem().clone();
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
}

fn blinded(id: [u8; 32], amount: u64) -> (Asset, Amount) {
    let secp = sequentia_contracts::elements::secp256k1_zkp::Secp256k1::new();
    let blind = Tweak::from_inner(h("blind")).unwrap();
    let generator = Generator::new_blinded(&secp, AssetTag::from(id), blind);
    (Asset::Confidential(generator), Amount::Confidential(PedersenCommitment::new(&secp, amount, blind, generator)))
}

/// One spend by each path.
fn every_path() -> Vec<(&'static str, Spend)> {
    let b = Bond::of(1);
    vec![
        ("notice", notice(&b)),
        ("withdraw", withdraw(&b, DELAY)),
        ("slash_f3_root", slash_roots(&b, BOND)),
        ("slash_qc", slash_votes(&b, BOND)),
        ("slash_tapsighash", Case::early().spend(BOND)),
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
        let field = |n: &str| unhex(v["params"][n].as_str().unwrap());
        let data = [field("ORACLE"), field("BOND_ASSET"), field("NOTICE"), field("RECEIPT_CMR"),
            unhex(v["slots"]["STATE"].as_str().unwrap())].concat();
        assert_eq!(data.len(), 101);
        let (spk, cb) = covenant(PROGRAM.commit().cmr().as_ref(), &data);
        assert_eq!(v["script_pubkey"], hex(spk.as_bytes()));
        assert_eq!(v["leaves"]["bond"]["control_block"], hex(&cb.serialize()));
    }
}

#[test]
fn the_document_states_this_program() {
    let doc = std::fs::read_to_string(
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/seqdex-oracle-bond-v2.md")).unwrap();
    let n = |v: u64| if v < 1_000 { v.to_string() } else { format!("{},{:03}", v / 1_000, v % 1_000) };
    let mut missing = Vec::new();
    let mut shown = |what: &str, value: String| {
        println!("{what}: {value}");
        if !doc.contains(&value) {
            missing.push(value);
        }
    };
    let program = &DESCRIPTOR.template["tree"]["branch"][0]["simplicity"];
    shown("CMR", sequentia_contracts::cmr_hex(&PROGRAM));
    shown("template hash", DESCRIPTOR.template_hash.clone());
    shown("source hash", program["source_sha256"].as_str().unwrap().into());
    shown("size", format!("| {} bytes |", n(PROGRAM.commit().to_vec_without_witness().len() as u64)));
    shown("cost bound", format!("| {} WU |", n(program["max_cost_wu"].as_u64().unwrap())));
    let (p, r, _) = pledge();
    shown("pledge_static_hash", hex(&sha(&[&p.encoded()])));
    assert_eq!(r.data(&p).len(), 107);
    shown("vault_binding_hash", hex(&r.binding));
    shown("receipt script", hex(r.script(&p).as_bytes()));
    shown("leaf hash", hex(&p.leaf()));
    for (name, s) in measured() {
        let ran = s.accepted();
        // A node gives 4 weight units a byte of the stack, and 50 more.
        assert!(ran.cost_wu <= 4 * ran.stack() + 50, "{name} needs an annex");
        shown(name, format!("| {name} | {} | {} | {} | {} |", n(ran.program as u64), n(ran.witness as u64),
            n(ran.stack()), n(ran.cost_wu)));
    }
    assert!(missing.is_empty(), "the document does not state:\n{}", missing.join("\n"));
}

/// The spends the document measures: each path, the longest votes and the
/// digests with the most and the fewest fields.
fn measured() -> Vec<(&'static str, Spend)> {
    let b = Bond::of(1);
    let vote = |n: u16| {
        let (one, two) = (Checkpoint::new(n, 1), Checkpoint::new(n, 2));
        slash(&b, BOND, votes(&one, &one.signed(1), &two.signed(1)))
    };
    let (p, _, btc) = pledge();
    let acp = |ty: u8, annex: bool| {
        let mut btc = btc.clone();
        btc.annex = annex.then(|| vec![0x50, 1, 2]);
        let digest = btc.digest(ty);
        assert_eq!(digest.hash(&p.leaf()), btc.library(p.leaf(), ty));
        Case::honest().with(|c| c.digest = digest).spend(BOND)
    };
    vec![
        ("`notice`", notice(&b)),
        ("`withdraw`", withdraw(&b, DELAY)),
        ("`slash_f3_root`", slash_roots(&b, BOND)),
        ("`slash_qc`, 1 row a vote", vote(1)),
        ("`slash_qc`, 25 rows a vote", vote(25)),
        ("`slash_tapsighash`, `0x00`", Case::early().spend(BOND)),
        ("`slash_tapsighash`, `0x82`", acp(0x82, false)),
        ("`slash_tapsighash`, `0x83` and an annex", acp(0x83, true)),
    ]
}

// --- Notice and withdrawal ---

#[test]
fn notice_moves_the_whole_bond_to_state_1() {
    let b = Bond::of(1);
    let ok = notice(&b);
    ok.accepted();
    ok.with(|s| s.tx.output[0].value = Amount::Explicit(BOND + 1)).accepted();
    ok.with(|s| s.tx.output[0].value = Amount::Explicit(BOND - 1)).refused("one atom short");
    ok.with(|s| s.tx.output[0].asset = asset(h("USDT"))).refused("another asset");
    ok.with(|s| s.tx.output[0].nonce = nonce()).refused("a nonce");
    for (why, other) in [
        ("still bonded", b.clone()),
        ("another oracle", b.with(|b| (b.state, b.oracle) = (1, 2))),
        ("another notice", b.with(|b| (b.state, b.notice) = (1, DELAY - 1))),
        ("another receipt", b.with(|b| (b.state, b.receipt_cmr) = (1, h("other")))),
        ("another state", b.with(|b| b.state = 2)),
    ] {
        ok.with(|s| s.tx.output[0].script_pubkey = other.script().0).refused(why);
    }
    let signed = |why: &str, n: u8, d: [u8; 32]| {
        ok.with(|s| s.path = format!("Left(Left({}))", x(&sign(n, d)))).refused(why);
    };
    signed("another key", 2, own_digest(NOTICE, &ok, None));
    signed("a withdrawal's kind", 1, own_digest(WITHDRAW, &ok, None));
    signed("another chain", 1, own_digest(NOTICE, &ok.with(|s| s.genesis = h("other")), None));
    signed("another coin", 1, own_digest(NOTICE, &ok.with(|s| s.tx.input[0].previous_output.vout = 6), None));
    // Notice is given once.
    notice(&b.with(|b| b.state = 1)).refused("already in notice");
}

#[test]
fn withdraw_waits_by_the_coins_own_sequence() {
    let b = Bond::of(1);
    let ok = withdraw(&b, DELAY);
    ok.accepted();
    withdraw(&b, DELAY + 1).accepted();
    withdraw(&b, DELAY - 1).refused("one unit early");
    withdraw(&b, DELAY & 0xffff).refused("a count of blocks");
    withdraw(&b, DELAY | 1 << 31).refused("the lock disabled");
    withdraw(&b, 0xffff_ffff).refused("a final sequence");
    ok.with(|s| s.tx.version = 1).refused("version 1");
    // Another input's age does not count.
    let other = withdraw(&b, 0x0040_0000).with(|s| {
        let mut i = input("old");
        i.sequence = Sequence::from_consensus(DELAY);
        s.tx.input.push(i);
        s.utxos.push(out(h("SEQ"), 1, wallet("old")));
    });
    other.refused("another input's age");
    other.with(|s| s.tx.input[0].sequence = Sequence::from_consensus(DELAY)).accepted();
    // A notice in blocks leaves no withdrawal.
    withdraw(&b.with(|b| b.notice = 10), 10).refused("a notice in blocks");
    withdraw(&b.with(|b| b.notice = 10), DELAY).refused("a notice in blocks, waited in time");

    ok.with(|s| s.tx.output[0].value = Amount::Explicit(BOND - 1)).refused("one atom short");
    ok.with(|s| s.tx.output[0].asset = asset(h("USDT"))).refused("another asset");
    ok.with(|s| s.tx.output[0].script_pubkey = wallet("thief")).refused("another destination");
    ok.with(|s| s.tx.output[0].nonce = nonce()).refused("a nonce");
    let dest = sha(&[wallet("dest").as_bytes()]);
    let signed = |why: &str, n: u8, d: [u8; 32]| {
        ok.with(|s| s.path = format!("Left(Right(({}, {})))", x(&dest), x(&sign(n, d)))).refused(why);
    };
    signed("another key", 2, own_digest(WITHDRAW, &ok, Some(&dest)));
    signed("a notice's digest", 1, own_digest(NOTICE, &ok, None));
    signed("another destination signed", 1, own_digest(WITHDRAW, &ok, Some(&h("other"))));
    // A bonded coin cannot skip its notice.
    let bonded = ok.with(|s| {
        s.bond.state = 0;
        let (spk, cb) = s.bond.script();
        s.utxos[0].script_pubkey = spk;
        s.control_block = cb;
    });
    bonded.refused("no notice given");
}

// --- Format 3 ---

fn vectors() -> Value {
    serde_json::from_str(VECTORS).unwrap()
}

#[test]
fn the_oracle_vectors_are_the_pinned_copy() {
    let pin: Value = serde_json::from_str(PIN).unwrap();
    assert_eq!(pin["perp_format3"]["path"], "vectors/perp-format3.json");
    assert_eq!(hex(&sha(&[VECTORS.as_bytes()])), pin["perp_format3"]["sha256"]);
}

#[test]
fn the_vectors_root_is_slashed_beside_another() {
    let v = vectors();
    let m = unhex(v["root"]["message"].as_str().unwrap());
    assert_eq!((v["root"]["tag"].as_str(), m.len()), (Some(ROOT_TAG), 110));
    let msg = RootMsg {
        version: m[0],
        key: m[1..33].try_into().unwrap(),
        time: u32::from_le_bytes(m[33..37].try_into().unwrap()),
        depth: m[37],
        root: m[38..70].try_into().unwrap(),
        seq: u64::from_le_bytes(m[70..78].try_into().unwrap()),
        beacon: m[78..].try_into().unwrap(),
    };
    assert_eq!((msg.version, msg.key, msg.depth), (3, xonly(1), 8));
    assert_eq!(msg.message(), m);
    assert_eq!(hex(&msg.digest()), v["root"]["digest"]);
    assert_eq!(hex(&sign(1, msg.digest())), v["root"]["signature"]);
    // The signature in the file, not one made here.
    let sig: [u8; 64] = unhex(v["root"]["signature"].as_str().unwrap()).try_into().unwrap();
    let other = msg.with(|m| m.root = h("another root"));
    slash(&Bond::of(1), BOND, roots(&msg.under(&sig), &other.signed(1))).accepted();
    slash(&Bond::of(1), BOND, roots(&other.signed(1), &msg.under(&sig))).accepted();
    slash(&Bond::of(1), BOND, roots(&msg.under(&sig), &msg.under(&sig))).refused("one root twice");
}

#[test]
fn two_roots_at_one_time_or_sequence_are_slashed() {
    let b = Bond::of(1);
    let one = RootMsg::new(1, TIME, 9, "a");
    let pair = |two: &RootMsg| slash(&b, BOND, roots(&one.signed(1), &two.signed(1)));
    let two = one.with(|m| m.root = h("b"));
    pair(&two).accepted();
    pair(&two.with(|m| m.seq = 10)).accepted();
    pair(&two.with(|m| m.time = TIME + 60)).accepted();
    pair(&two.with(|m| m.beacon = h("rotated"))).accepted();
    pair(&two.with(|m| (m.time, m.seq) = (TIME + 60, 10))).refused("two observations");
    pair(&one.with(|m| m.seq = 10)).refused("one root at one time");
    pair(&one.with(|m| m.time = TIME + 60)).refused("one root at one sequence number");
    pair(&one.with(|m| m.beacon = h("rotated"))).refused("one root under two beacons");
    // In notice too.
    slash_roots(&b.with(|b| b.state = 1), BOND).accepted();

    // Each side's message must be a valid one, signed by this oracle.
    for (why, bad) in [
        ("version 2", two.with(|m| m.version = 2)),
        ("depth 7", two.with(|m| m.depth = 7)),
        ("another key named", two.with(|m| m.key = xonly(2))),
    ] {
        pair(&bad).refused(why);
        slash(&b, BOND, roots(&bad.signed(1), &one.signed(1))).refused(why);
    }
    pair(&two.with(|m| m.beacon = [0; 32])).refused("no beacon");
    slash(&b, BOND, roots(&one.signed(1), &two.signed(2))).refused("another signer");
    slash(&Bond::of(2), BOND, roots(&one.signed(1), &two.signed(1))).refused("another oracle's bond");
    let price = tagged("Sequentia/oracle/price", &[&two.message()]);
    slash(&b, BOND, roots(&one.signed(1), &two.under(&sign(1, price)))).refused("another tag");
    // The least time a format-3 message has.
    for (time, ok) in [(500_000_000, true), (499_999_999, false)] {
        let m = one.with(|m| m.time = time);
        let s = slash(&b, BOND, roots(&m.signed(1), &m.with(|m| m.root = h("b")).signed(1)));
        assert_eq!(s.run().is_ok(), ok, "time {time}");
    }
}

// --- QuorumStepCert ---

#[test]
fn the_vectors_checkpoint_is_slashed_beside_another() {
    let v = vectors();
    let m = unhex(v["qc"]["message"].as_str().unwrap());
    assert_eq!((v["qc"]["tag"].as_str(), m.len()), (Some(QC_TAG), 78 + 2 * 50));
    let c = Checkpoint {
        chain: m[..32].try_into().unwrap(),
        committee: m[32..64].try_into().unwrap(),
        epoch: u64::from_le_bytes(m[64..72].try_into().unwrap()),
        step: u32::from_le_bytes(m[72..76].try_into().unwrap()),
        count: u16::from_le_bytes(m[76..78].try_into().unwrap()),
        rows: m[78..].chunks(50).map(|r| Some(r.try_into().unwrap())).collect(),
    };
    assert_eq!(hex(&c.chain), v["qc"]["chain_id"]);
    assert_eq!(hex(&c.committee), v["qc"]["committee_hash"]);
    assert_eq!(c.count, 2);
    assert_eq!(c.message(), m);
    assert_eq!(hex(&c.digest()), v["qc"]["digest"]);
    let keys = v["qc"]["committee"].as_array().unwrap();
    let sigs = v["qc"]["signatures"].as_array().unwrap();
    assert_eq!((keys.len(), sigs.len()), (7, 5));
    // Each of the certificate's votes, as the file holds it, slashes its signer
    // beside one other vote.
    let other = c.with(|c| c.rows[1].as_mut().unwrap()[2] ^= 1);
    for (i, sig) in sigs.iter().enumerate() {
        let n = i as u8 + 1;
        assert_eq!(keys[i], hex(&xonly(n)));
        assert_eq!(hex(&sign(n, c.digest())), *sig);
        let sig: [u8; 64] = unhex(sig.as_str().unwrap()).try_into().unwrap();
        slash(&Bond::of(n), BOND, votes(&c, &c.under(&sig), &other.signed(n))).accepted();
        slash(&Bond::of(n), BOND, votes(&c, &c.under(&sig), &c.under(&sig))).refused("one vote twice");
    }
}

#[test]
fn two_votes_for_one_step_are_slashed() {
    let b = Bond::of(1);
    let one = Checkpoint::new(3, 1);
    let pair = |two: &Checkpoint| slash(&b, BOND, votes(&one, &one.signed(1), &two.signed(1)));
    pair(&Checkpoint::new(3, 2)).accepted();
    pair(&one.with(|c| c.epoch = 8)).accepted();
    pair(&Checkpoint::new(2, 1)).accepted();
    slash_votes(&b.with(|b| b.state = 1), BOND).accepted();
    let two = Checkpoint::new(3, 2);
    pair(&two.with(|c| c.step += 60)).refused("another step");
    pair(&two.with(|c| c.chain = h("other"))).refused("another chain");
    pair(&two.with(|c| c.committee = h("other"))).refused("another committee");
    slash(&b, BOND, votes(&one, &one.signed(1), &two.signed(2))).refused("another signer");
    slash(&b, BOND, votes(&one, &one.signed(2), &two.signed(1))).refused("another first signer");
    let root = tagged(ROOT_TAG, &[&two.message()]);
    slash(&b, BOND, votes(&one, &one.signed(1), &two.under(&sign(1, root)))).refused("another tag");
}

#[test]
fn a_vote_has_1_to_25_rows_in_order() {
    let b = Bond::of(1);
    // Signed as stated in each case, so that only the shape can refuse.
    let pair = |one: &Checkpoint, two: &Checkpoint| slash(&b, BOND, votes(one, &one.signed(1), &two.signed(1)));
    for (n, m) in [(1, 1), (1, 25), (24, 25), (25, 25)] {
        pair(&Checkpoint::new(n, 1), &Checkpoint::new(m, 2)).accepted();
    }
    let good = Checkpoint::new(3, 1);
    let full = Checkpoint::new(25, 2);
    for (why, bad) in [
        ("no rows", Checkpoint::new(0, 2)),
        ("a count of 26", full.with(|c| c.count = 26)),
        ("a count of 65,535", full.with(|c| c.count = 65_535)),
        ("a count above the rows", Checkpoint::new(3, 2).with(|c| c.count = 4)),
        ("a count below the rows", Checkpoint::new(3, 2).with(|c| c.count = 2)),
        ("a count of zero over rows", Checkpoint::new(3, 2).with(|c| c.count = 0)),
        ("a gap", Checkpoint::new(3, 2).with(|c| c.rows.insert(1, None))),
        ("a gap at the start", Checkpoint::new(3, 2).with(|c| c.rows.insert(0, None))),
    ] {
        pair(&good, &bad).refused(why);
        pair(&bad, &good).refused(why);
    }
}

// --- The Bitcoin digest ---

#[test]
fn l_liquidate_is_414_bytes() {
    let p = Pledge::new();
    let script = p.script();
    assert_eq!(script.len(), 414);
    // Section 5.4 byte by byte, each push of 64 two bytes (01 40).
    let check = "829263820140886820";
    let member = "7c82926382014088687c20";
    let mut want = format!("20{}7520{}758201408820{}ad{check}{}ac", hex(&p.vault), hex(&p.asset), hex(&p.clearing), hex(&p.keys[0]));
    for k in &p.keys[1..] {
        want += &format!("{member}{}ba", hex(k));
    }
    assert_eq!(hex(script.as_bytes()), want + "55a2");
    // The leaf the program hashes: version 0xc0, the length as 0xfd 9e01.
    assert_eq!(p.leaf(), tagged("TapLeaf", &[&[0xc0, 0xfd, 0x9e, 0x01], script.as_bytes()]));
}

#[test]
fn every_digest_bip341_allows_is_rebuilt_exactly() {
    let (p, r, one) = pledge();
    // One input, and two with the pledge at index 1.
    let mut two = one.clone();
    two.tx.input.insert(0, btc_in((h("another coin"), 0)));
    two.prevouts.insert(0, btc_out(9_999, vec![0x51]));
    two.index = 1;
    for btc in [&one, &two] {
        for annex in [None, Some(vec![0x50]), Some([&[0x50][..], &[7; 300]].concat())] {
            let mut btc = btc.clone();
            btc.annex = annex;
            for ty in [0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83] {
                let digest = btc.digest(ty);
                assert_eq!(digest.hash(&p.leaf()), btc.library(p.leaf(), ty), "hash_type {ty:02x}");
                let case = Case { bond: Bond::of(1), pledge: p.clone(), receipt: r.clone(), digest, leaf: None };
                // Every one but the certified spend itself is a fault.
                if ty == 0 && btc.annex.is_none() && btc.index == 0 {
                    case.refused("the certified transaction");
                    case.with(|c| c.receipt.status = ACTIVE).slashes("the same, not certified");
                } else {
                    case.slashes(&format!("hash_type {ty:02x}"));
                }
            }
        }
    }
}

#[test]
fn a_certified_seizure_is_never_slashed() {
    Case::honest().refused("the certified transaction");
    Case::honest().with(|c| c.bond.state = 1).refused("the certified transaction, in notice");
    Case::honest().with(|c| (c.receipt.credit_expired, c.receipt.seize_expired) = (1, 1)).refused("expired since");
    Case::honest().digested(|d| d.lock_time = 0).refused("an earlier lock time");
    for n in 1..=7 {
        Case::honest().with(|c| c.bond.oracle = n).refused("each signer");
    }
    let c = Case::honest();
    let fields = Digest::certified(&c.pledge, &c.receipt);
    assert_eq!(fields.hash(&h("leaf")), c.digest.hash(&h("leaf")));
}

#[test]
fn each_certified_invariant_is_slashed_alone() {
    for status in [ACTIVE, RELEASED, 3, 255] {
        Case::honest().with(|c| c.receipt.status = status).slashes("not certified");
    }
    Case::honest().digested(|d| d.hash_type = 0x01).slashes("SIGHASH_ALL");
    for v in [0, 1, 2, 4, u32::MAX] {
        Case::honest().digested(|d| d.version = v).slashes("nVersion");
    }
    let last = Pledge::new().longstop - 288;
    Case::honest().digested(|d| d.lock_time = last).refused("the last lock time");
    for t in [last + 1, last + 288, 500_000_000, u32::MAX - 287, u32::MAX] {
        Case::honest().digested(|d| d.lock_time = t).slashes("nLockTime");
    }
    // A longstop below 288 certifies no lock time at all.
    Case::honest().with(|c| (c.pledge.longstop, c.digest.lock_time) = (287, 0)).slashes("no lock time is early enough");
    Case::honest().with(|c| (c.pledge.longstop, c.digest.lock_time) = (288, 0)).refused("lock time 0 is");

    type Change = fn(&mut Spent);
    let spent: [(&str, Change); 5] = [
        ("sha_prevouts", |s| if let Spent::All { prevouts, .. } = s { prevouts[31] ^= 1 }),
        ("sha_amounts", |s| if let Spent::All { amounts, .. } = s { amounts[0] ^= 1 }),
        ("sha_scriptpubkeys", |s| if let Spent::All { scripts, .. } = s { scripts[7] ^= 1 }),
        ("sha_sequences", |s| if let Spent::All { sequences, .. } = s { sequences[9] ^= 1 }),
        ("input_index", |s| if let Spent::All { index, .. } = s { *index = 1 }),
    ];
    for (why, change) in spent {
        Case::honest().digested(|d| change(&mut d.spent)).slashes(why);
    }
    Case::honest().digested(|d| d.annex = Some(h("annex"))).slashes("spend_type 3");
    Case::honest().digested(|d| d.outputs = Some(h("other"))).slashes("sha_outputs");
    Case::honest().with(|c| c.receipt.expected = h("other")).slashes("other outputs certified");

    // The same, each in a whole Bitcoin transaction.
    let (p, r, btc) = pledge();
    let whole = |why: &str, change: &dyn Fn(&mut Seizure)| {
        let mut btc = btc.clone();
        change(&mut btc);
        let digest = btc.digest(0);
        assert_eq!(digest.hash(&p.leaf()), btc.library(p.leaf(), 0));
        Case { bond: Bond::of(1), pledge: p.clone(), receipt: r.clone(), digest, leaf: None }.slashes(why);
    };
    whole("another coin", &|b| b.tx.input[0].previous_output.vout = 4);
    whole("another amount", &|b| b.prevouts[0].value = bitcoin::Amount::from_sat(250_001));
    whole("another script", &|b| b.prevouts[0].script_pubkey = p2tr(&xonly(42))[1..].to_vec().into());
    whole("another sequence", &|b| b.tx.input[0].sequence = bitcoin::Sequence(0xffff_fffe));
    whole("another split", &|b| b.tx.output[0].value = bitcoin::Amount::from_sat(200_001));
    whole("no surplus", &|b| b.tx.output.truncate(1));
}

#[test]
fn digests_bip341_does_not_allow_are_refused() {
    // The same digest under a hash_type it allows is slashed.
    Case::early().slashes("hash_type 00");
    let all = Case::early().digest;
    let (p, _, btc) = pledge();
    let one = btc.digest(0x81);
    for ty in [0x04, 0x05, 0x08, 0x10, 0x20, 0x40, 0x41, 0x7f, 0x80, 0x84, 0x85, 0xc1, 0xff] {
        for base in [&all, &one] {
            for outputs in [base.outputs, None] {
                let digest = base.with(|d| (d.hash_type, d.outputs) = (ty, outputs));
                Case::early().with(|c| c.digest = digest).refused(&format!("hash_type {ty:02x}"));
            }
        }
    }
    // What is committed is what the hash_type commits.
    for (why, ty, base, outputs) in [
        ("81 over every input", 0x81, &all, true),
        ("01 over one input", 0x01, &one, true),
        ("02 with outputs", 0x02, &all, true),
        ("82 with outputs", 0x82, &one, true),
        ("00 without outputs", 0x00, &all, false),
        ("03 without outputs", 0x03, &all, false),
        ("81 without outputs", 0x81, &one, false),
    ] {
        let digest = base.with(|d| {
            d.hash_type = ty;
            d.outputs = d.outputs.filter(|_| outputs);
        });
        Case::early().with(|c| c.digest = digest).refused(why);
    }
    // Key spends, other extensions, and an annex bit that is not the annex's.
    for ty in [0x00, 0x01, 0x03, 0x04, 0x06, 0x82] {
        Case::early().digested(|d| d.spend_type = Some(ty)).refused("spend_type");
    }
    Case::early().digested(|d| (d.annex, d.spend_type) = (Some(h("annex")), Some(0x02))).refused("an annex uncounted");
    Case::early().digested(|d| d.key_version = 1).refused("another key version");
    Case::early().digested(|d| d.codesep = 0).refused("a code separator");
    Case::early().with(|c| c.leaf = Some(tagged("TapLeaf/elements", &[&[0xc4], &p.leaf()]))).refused("an Elements leaf");
}

#[test]
fn a_signature_over_another_leaf_frames_no_one() {
    // The oracle signed for another vault, pledge, clearing maker or
    // committee, or for a script of any other kind. Beside this receipt none
    // of it is a fault, whatever the receipt's status.
    type Change = fn(&mut Pledge);
    let others: [(&str, Change); 6] = [
        ("another vault", |p| p.vault = h("other")),
        ("another pledge token", |p| p.asset = h("other")),
        ("another clearing key", |p| p.clearing = xonly(50)),
        ("another first signer", |p| p.keys[0] = xonly(50)),
        ("another last signer", |p| p.keys[6] = xonly(50)),
        ("the signers in another order", |p| p.keys.swap(1, 2)),
    ];
    Case::early().slashes("this leaf");
    for (why, change) in others {
        let other = Pledge::new().with(change);
        Case::early().with(|c| c.leaf = Some(other.leaf())).refused(why);
        // Giving the program the pledge that was signed for does not help: the
        // receipt's script commits its own.
        let forged = Case::early().with(|c| c.pledge = other.clone());
        let mut s = forged.spend(BOND);
        let held = out(Pledge::new().asset, 1, forged.receipt.script(&Pledge::new()));
        s.utxos[1] = held.clone();
        s.tx.output[2] = held;
        s.refused(why);
        // Nor does a receipt of the forger's own at the forged pledge's
        // script, without that pledge's one atom.
        if other.asset != Pledge::new().asset {
            forged.spend(BOND).with(|s| {
                s.utxos[1].asset = asset(Pledge::new().asset);
                s.tx.output[2].asset = asset(Pledge::new().asset);
            }).refused("the receipt of another asset");
        }
    }
    for leaf in [h("bogus"), [0; 32], Pledge::new().leaf().map(|b| !b)] {
        Case::early().with(|c| c.leaf = Some(leaf)).refused("a bogus tapleaf hash");
    }
    // An honest signature, and a forger's receipt for a token of their own
    // that copies the whole pledge and never certified it.
    let honest = Case::honest();
    let forged = Case::early().with(|c| {
        c.pledge.asset = h("forger's token");
        c.leaf = Some(honest.pledge.leaf());
        c.digest = honest.digest.clone();
    });
    forged.refused("a copied pledge under another token");
}

#[test]
fn every_field_of_the_receipt_is_opened() {
    type Change = fn(&mut Pledge, &mut Receipt);
    let changes: [(&str, Change); 23] = [
        ("registration txid", |p, _| p.registration.0 = h("other")),
        ("registration vout", |p, _| p.registration.1 = 2),
        ("satoshis", |p, _| p.sats += 1),
        ("txid", |p, _| p.coin.0 = h("other")),
        ("vout", |p, _| p.coin.1 = 0),
        ("trader key", |p, _| p.trader = h("other")),
        ("clearing key", |p, _| p.clearing = h("other")),
        ("trader and clearing swapped", |p, _| std::mem::swap(&mut p.trader, &mut p.clearing)),
        ("clearing script", |p, _| p.clearing_spk[5] ^= 1),
        ("a shorter script", |p, _| p.clearing_spk.truncate(33)),
        ("release hash", |p, _| p.h_rel = h("other")),
        ("funding height", |p, _| p.fund += 1),
        ("longstop", |p, _| p.longstop += 1),
        ("release bond", |p, _| p.bond += 1),
        ("output key", |p, _| p.q_vault = h("other")),
        ("vault", |p, _| p.vault = h("other")),
        ("signers", |p, _| p.keys[3] = h("other")),
        ("vault_binding_hash", |_, r| r.binding = h("other")),
        ("epoch", |_, r| r.epoch += 1),
        ("credit_expired", |_, r| r.credit_expired = 0),
        ("seize_expired", |_, r| r.seize_expired = 1),
        ("status", |_, r| r.status = RELEASED),
        ("expected_sha_outputs", |_, r| r.expected = h("other")),
    ];
    let ok = Case::early();
    let held = ok.spend(BOND).utxos[1].clone();
    for (why, change) in changes {
        // The coin is the real receipt, the witness another.
        let c = Case::early().with(|c| change(&mut c.pledge, &mut c.receipt));
        let s = c.spend(BOND);
        assert_ne!(s.utxos[1].script_pubkey, held.script_pubkey, "{why}");
        s.with(|s| (s.utxos[1], s.tx.output[2]) = (held.clone(), held.clone())).refused(why);
        // And its output holds the same receipt, not the changed one.
        ok.spend(BOND).with(|s| s.tx.output[2].script_pubkey = c.receipt.script(&c.pledge)).refused(why);
    }
    // A receipt of another program is a receipt only for a bond that pins it.
    let other = Case::early().with(|c| c.receipt.cmr = h("other"));
    ok.spend(BOND).with(|s| s.tx.output[2].script_pubkey = other.receipt.script(&other.pledge))
        .refused("the receipt moved to another program");
    other.refused("another program's receipt");
    other.with(|c| c.bond.receipt_cmr = h("other")).slashes("the program the bond pins");
    // Every length of the clearing maker's script.
    for n in [0, 22, 23, 25, 34] {
        Case::early().with(|c| c.pledge.clearing_spk = vec![7; n]).slashes("a script's length");
    }
}

#[test]
fn a_receipt_that_binds_no_vault_is_not_one() {
    // The data without vault_binding_hash, or with it elsewhere: the coin
    // would be one whose anchor anyone could forge.
    let c = Case::early();
    let data = c.receipt.data(&c.pledge);
    let ok = c.spend(BOND);
    let held_by = |data: &[u8]| {
        let spk = covenant(&c.receipt.cmr, data).0;
        ok.with(|s| (s.utxos[1].script_pubkey, s.tx.output[2].script_pubkey) = (spk.clone(), spk))
    };
    held_by(&data).accepted();
    held_by(&[&data[..32], &data[64..]].concat()).refused("75 bytes");
    held_by(&[&data[32..64], &data[..32], &data[64..]].concat()).refused("the two hashes swapped");
    held_by(&[&data[..32], &data[64..72], &data[32..64], &data[72..]].concat()).refused("the epoch first");
}

#[test]
fn the_receipt_is_one_clean_atom_held_again() {
    let ok = Case::early().spend(BOND);
    ok.accepted();
    let token = Pledge::new().asset;
    for i in [0u64, 2, BOND] {
        ok.with(|s| s.utxos[1].value = Amount::Explicit(i)).refused("another amount in");
        ok.with(|s| s.tx.output[2].value = Amount::Explicit(i)).refused("another amount out");
    }
    ok.with(|s| s.utxos[1].asset = asset(h("other"))).refused("another asset in");
    ok.with(|s| s.tx.output[2].asset = asset(h("other"))).refused("another asset out");
    let (blind_asset, blind_amount) = blinded(token, 1);
    ok.with(|s| s.utxos[1].asset = blind_asset).refused("a blinded asset in");
    ok.with(|s| s.utxos[1].value = blind_amount).refused("a blinded amount in");
    ok.with(|s| s.tx.output[2].asset = blind_asset).refused("a blinded asset out");
    ok.with(|s| s.tx.output[2].value = blind_amount).refused("a blinded amount out");
    ok.with(|s| s.tx.output[2].nonce = nonce()).refused("a nonce");
    ok.with(|s| s.tx.output[2].script_pubkey = wallet("thief")).refused("the receipt taken");
    ok.with(|s| s.tx.output.truncate(2)).refused("no receipt output");
    ok.with(|s| s.tx.output.insert(2, out(h("SEQ"), 1, wallet("x")))).refused("the receipt at output 3");
    ok.with(|s| s.utxos[1].script_pubkey = wallet("x")).refused("no receipt");
    ok.with(|s| s.tx.input[1].witness.script_witness = vec![vec![1], vec![0x50, 7]]).refused("an annex");
    for issuance in issuances() {
        ok.with(|s| s.tx.input[1].asset_issuance = issuance).refused("an issuance");
    }
    for r in [0, 2, 1 << 31, u32::MAX] {
        ok.with(|s| s.path = Case::early().path(r)).refused("another input named");
    }
    ok.with(|s| {
        s.tx.input.truncate(1);
        s.utxos.truncate(1);
    }).refused("no receipt input");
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

// --- Every path ---

#[test]
fn every_spend_is_explicit_and_clean() {
    for (name, ok) in every_path() {
        ok.accepted();
        ok.with(|s| s.tx.input[0].witness.script_witness = vec![vec![], vec![0x50, 1, 2, 3]])
            .refused(&format!("{name}: an annex"));
        for issuance in issuances() {
            ok.with(|s| s.tx.input[0].asset_issuance = issuance).refused(&format!("{name}: an issuance"));
        }
        ok.with(|s| s.utxos[0].asset = asset(h("USDT"))).refused(&format!("{name}: another asset held"));
        let (blind_asset, blind_amount) = blinded(h("SEQ"), BOND);
        ok.with(|s| s.utxos[0].asset = blind_asset).refused(&format!("{name}: a blinded asset in"));
        ok.with(|s| s.utxos[0].value = blind_amount).refused(&format!("{name}: a blinded amount in"));
        ok.with(|s| s.tx.output[0].asset = blind_asset).refused(&format!("{name}: a blinded asset out"));
        ok.with(|s| s.tx.output[0].value = blind_amount).refused(&format!("{name}: a blinded amount out"));
        ok.with(|s| s.tx.output[0].nonce = nonce()).refused(&format!("{name}: a nonce"));
        ok.with(|s| s.tx.output.clear()).refused(&format!("{name}: no output"));
        // The data leaf holds these parameters and no others.
        for (why, bond) in [
            ("state", ok.bond.with(|b| b.state ^= 1)),
            ("oracle", ok.bond.with(|b| b.oracle = 2)),
            ("asset", ok.bond.with(|b| b.asset = h("USDT"))),
            ("notice", ok.bond.with(|b| b.notice = 0x0040_0000)),
            ("receipt", ok.bond.with(|b| b.receipt_cmr = h("other"))),
        ] {
            ok.with(|s| s.bond = bond).refused(&format!("{name}: another {why}"));
        }
        // The output is the input's own: 2k, and no other.
        ok.with(|s| {
            let o = s.tx.output[0].clone();
            s.tx.output.insert(0, out(h("SEQ"), 1, wallet("x")));
            s.tx.output[1] = o;
        }).refused(&format!("{name}: output 1"));
    }
}

#[test]
fn a_slash_burns_at_least_95_percent() {
    let b = Bond::of(1);
    assert_eq!([1, 19, 20, 21, 100, 10_000].map(burn), [0, 18, 19, 19, 95, 9_500]);
    assert_eq!(burn(u64::MAX), 17_524_406_870_024_074_034);
    let all: [fn(&Bond, u64) -> Spend; 3] = [slash_roots, slash_votes, |b, c| {
        Case::early().with(|k| k.bond = b.clone()).spend(c)
    }];
    for c in [1, 2, 19, 20, 21, 39, 40, 99, 100, 101, 1 << 32, u64::MAX / 19, u64::MAX - 1, u64::MAX] {
        for (i, slash) in all.iter().enumerate() {
            // Each slash at the amounts asked for, and the first at every one.
            if i > 0 && ![1, 19, 20, 21, 100, u64::MAX].contains(&c) {
                continue;
            }
            let ok = slash(&b, c);
            let least = burn(c);
            assert_eq!(ok.tx.output[0].value, Amount::Explicit(least));
            ok.accepted();
            ok.with(|s| s.tx.output[0].value = Amount::Explicit(c)).accepted();
            if least > 0 {
                ok.with(|s| s.tx.output[0].value = Amount::Explicit(least - 1)).refused(&format!("{c}: one atom short"));
            }
        }
    }
    for (name, ok) in every_path().split_off(2) {
        for spk in [vec![], vec![0x6a, 0x00], vec![0x6a, 0x01, 0x01], vec![0x51], vec![0x00]] {
            ok.with(|s| s.tx.output[0].script_pubkey = spk.into()).refused(&format!("{name}: another script"));
        }
        ok.with(|s| s.tx.output[0].asset = asset(h("USDT"))).refused(&format!("{name}: another asset burned"));
    }
}

/// One transaction: the receipt at input `at`, the bonds of signers 1 to 5 at
/// the others in order, each with its own amount, one signature each over the
/// same Bitcoin digest.
fn batch(at: usize) -> Vec<Spend> {
    let case = Case::early();
    let receipt = out(case.pledge.asset, 1, case.receipt.script(&case.pledge));
    let coin = |n: u8| BOND + u64::from(n) * 7;
    let mut order: Vec<Option<u8>> = (1..=5).map(Some).collect();
    order.insert(at, None);
    let (mut inputs, mut utxos, mut outputs) = (vec![], vec![], vec![]);
    for (i, who) in order.iter().enumerate() {
        inputs.push(input(&format!("input {i}")));
        match who {
            None => {
                utxos.push(receipt.clone());
                outputs.extend([receipt.clone(), out(h("SEQ"), 50, Script::new())]);
            }
            Some(n) => {
                utxos.push(out(h("SEQ"), coin(*n), Bond::of(*n).script().0));
                outputs.push(out(h("SEQ"), burn(coin(*n)), op_return()));
                outputs.push(out(h("SEQ"), coin(*n) - burn(coin(*n)) - u64::from(*n == 1) * 50, wallet("presenter")));
            }
        }
    }
    let tx = Transaction { version: 2, lock_time: LockTime::ZERO, input: inputs, output: outputs };
    order.iter().enumerate().filter_map(|(k, who)| who.map(|n| (k, n))).map(|(k, n)| {
        let bond = Bond::of(n);
        Spend {
            path: Case::early().with(|c| c.bond = bond.clone()).path(at as u32),
            control_block: bond.script().1,
            bond,
            tx: tx.clone(),
            utxos: utxos.clone(),
            k,
            genesis: h("genesis"),
        }
    }).collect()
}

#[test]
fn five_signers_are_slashed_in_one_transaction() {
    for at in 0..=5 {
        let all = batch(at);
        assert_eq!((all.len(), all[0].tx.input.len(), all[0].tx.output.len()), (5, 6, 12));
        let sum = |o: &[TxOut]| -> u64 {
            o.iter().filter(|o| o.asset == asset(h("SEQ"))).map(|o| o.value.explicit().unwrap()).sum()
        };
        assert_eq!(sum(&all[0].utxos), sum(&all[0].tx.output));
        for s in &all {
            s.accepted();
        }
    }
    let all = batch(2);
    for (i, s) in all.iter().enumerate() {
        // No burn stands in for another's, and all need the one receipt.
        s.with(|s| s.tx.output[2 * s.k].value = Amount::Explicit(1)).refused("its own burn short");
        s.with(|s| s.tx.output[4].script_pubkey = wallet("thief")).refused("the receipt taken");
        let other = &all[(i + 1) % 5];
        s.with(|s| s.tx.output[2 * other.k].value = Amount::Explicit(1)).accepted();
        s.with(|s| s.path = other.path.clone()).refused("another signer's signature");
    }
}

#[test]
fn different_paths_share_a_transaction() {
    // A notice, a root slash and a vote slash, at inputs 0, 1 and 2.
    let (a, b, c) = (notice(&Bond::of(1)), slash_roots(&Bond::of(2), 400), slash_votes(&Bond::of(3), 600));
    let tx = Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: vec![a.tx.input[0].clone(), input("second"), input("third")],
        output: [&a, &b, &c].iter().flat_map(|s| [s.tx.output[0].clone(), out(h("SEQ"), 20, wallet("x"))]).collect(),
    };
    let utxos: Vec<TxOut> = [&a, &b, &c].iter().map(|s| s.utxos[0].clone()).collect();
    for (k, s) in [a, b, c].into_iter().enumerate() {
        let s = s.with(|s| (s.tx, s.utxos, s.k) = (tx.clone(), utxos.clone(), k));
        s.accepted();
        for j in 0..3 {
            let moved = s.with(|s| s.tx.output[2 * j].script_pubkey = wallet("x"));
            assert_eq!(moved.run().is_ok(), j != k, "input {k}, output {}", 2 * j);
        }
    }
}
