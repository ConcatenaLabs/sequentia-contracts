//! `mint-limiter`: builds and signs spends of a `sequentia/mint-limiter`
//! covenant, the output that holds an asset's reissuance token.
//!
//! ```text
//! mint-limiter key       --mnemonic-file F | --new [--mnemonic-file F]
//! mint-limiter instance  --asset A --token T --entropy E --operator-key K --cold-key K
//!                        --window BLOCKS --allowance ATOMS --recovery-delay UNITS --genesis HASH
//! mint-limiter address   --instance I [--state MINTED,ELAPSED,ARMED]
//! mint-limiter arm-signature --instance I --mnemonic-file COLD
//! mint-limiter build     --instance I [--mnemonic-file F]   < request.json
//! mint-limiter sign      --instance I --mnemonic-file F      < request.json
//! mint-limiter sighash   --instance I                        < request.json
//! mint-limiter follow    --instance I                        < request.json
//! ```
//!
//! The tool reaches no node and holds no credential. A bridge reads the chain
//! and its wallet itself, hands the tool the coins as the transactions that
//! made them, and broadcasts what the tool returns once its wallet has signed
//! the fee coins. `build` returns a transaction whose covenant input is
//! finalized: the program is compiled from the template built into the tool,
//! placed in its tree, run and pruned against the final transaction, so a spend
//! the covenant would refuse is never returned, and its cost is checked against
//! the budget its witness earns. The covenant's signature commits to every
//! input and output, so the wallet's signatures on the fee coins, added after,
//! change nothing it signed, and the transaction id it returns is final.
//!
//! Every command prints one JSON object on success; on failure it prints the
//! reason on stderr and exits 1.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;

use serde_json::{json, Value};

use sequentia_contracts::descriptor::{Descriptor, Model, Node as TreeNode};
use sequentia_contracts::simplicityhl::elements::encode::{deserialize, serialize_hex};
use sequentia_contracts::simplicityhl::elements::hashes::{sha256, Hash};
use sequentia_contracts::simplicityhl::elements::pset::PartiallySignedTransaction;
use sequentia_contracts::simplicityhl::elements::secp256k1_zkp::{
    schnorr, Keypair, Message, Secp256k1, XOnlyPublicKey,
};
use sequentia_contracts::simplicityhl::elements::{
    confidential, AssetId, BlockHash, OutPoint, Script, Sequence, Transaction, TxOut,
};
use sequentia_contracts::simplicityhl::str::WitnessName;
use sequentia_contracts::simplicityhl::{Arguments, Value as HlValue, WitnessValues};

use smplx_sdk::program::{ArgumentsTrait, BudgetRule, Program, ProgramTrait};
use smplx_sdk::provider::SimplicityNetwork;
use smplx_sdk::signer::{Signer, SignerTrait};
use smplx_sdk::taptree::{ContractTree, TapTree};
use smplx_sdk::transaction::partial_input::IssuanceInput;
use smplx_sdk::transaction::{
    FinalTransaction, PartialInput, PartialOutput, RequiredSignature, SigMessage, UTXO,
};

/// The templates this tool spends, by their hashes: `sequentia/mint-limiter`
/// version 1 and version 2.
struct Builtin {
    version: u32,
    template_hash: &'static str,
    descriptor: &'static str,
    source_name: &'static str,
    source: &'static str,
}

const LEAF: &str = "limiter";
const V1: Builtin = Builtin {
    version: 1,
    template_hash: "77218080daacd33cb636f1411920eb5f2d6ee805cb94d8d0651ce1808c0b557b",
    descriptor: include_str!("../../../templates/mint_limiter/descriptor.json"),
    source_name: "mint_limiter.simf",
    source: include_str!("../../../templates/mint_limiter/mint_limiter.simf"),
};
const V2: Builtin = Builtin {
    version: 2,
    template_hash: "54a80ffa511296310acc2fc23bbec8f62010e7d97750d42c53c9bde282d53295",
    descriptor: include_str!("../../../templates/mint_limiter_2/descriptor.json"),
    source_name: "mint_limiter_2.simf",
    source: include_str!("../../../templates/mint_limiter_2/mint_limiter_2.simf"),
};
const BUILTINS: [&Builtin; 2] = [&V1, &V2];
const HELPERS: &[(&str, &str)] = &[(
    "output_reader",
    include_str!("../../../helpers/output_reader.simf"),
)];
/// BIP68's type flag: a relative lock in units of 512 seconds.
const TIME_FLAG: u32 = 1 << 22;
/// The least age, in blocks, of a coin a mint spends.
const MIN_AGE: u16 = 2;
/// The witness type of PATH and its value for each path.
const PATHS: [(&str, &str); 4] = [
    ("mint", "Left(())"),
    ("arm", "Right(Left(()))"),
    ("disarm", "Right(Right(Left(())))"),
    ("recover", "Right(Right(Right(())))"),
];
/// The witness that carries each path's signature.
const SIGS: [(&str, &str); 4] = [
    ("mint", "OPERATOR_SIG"),
    ("arm", "ARM_SIG"),
    ("disarm", "COLD_SIG"),
    ("recover", "RECOVER_SIG"),
];
/// The tag of the arm message: SHA256("sequentia/mint-limiter/arm").
const ARM_TAG: &str = "sequentia/mint-limiter/arm";

type Res<T> = Result<T, String>;

fn fail<T>(m: impl Into<String>) -> Res<T> {
    Err(m.into())
}

fn e<E: std::fmt::Display>(x: E) -> String {
    x.to_string()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Res<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return fail(format!("{s:.20}…: not hex"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(e))
        .collect()
}

// ---------------------------------------------------------------------------
// Arguments

struct Args {
    command: String,
    values: BTreeMap<String, String>,
    flags: Vec<String>,
}

impl Args {
    fn parse() -> Res<Self> {
        let mut it = std::env::args().skip(1);
        let command = it.next().ok_or(USAGE)?;
        let (mut values, mut flags) = (BTreeMap::new(), Vec::new());
        while let Some(a) = it.next() {
            match a.as_str() {
                "--new" => flags.push(a),
                s if s.starts_with("--") => {
                    let v = it.next().ok_or_else(|| format!("{s} wants a value"))?;
                    if values.insert(s[2..].to_string(), v).is_some() {
                        return fail(format!("{s} is given twice"));
                    }
                }
                _ => return fail(format!("unexpected argument {a}\n{USAGE}")),
            }
        }
        Ok(Args {
            command,
            values,
            flags,
        })
    }

    fn get(&self, k: &str) -> Res<&str> {
        self.values
            .get(k)
            .map(String::as_str)
            .ok_or_else(|| format!("--{k} is required"))
    }

    fn opt(&self, k: &str) -> Option<&str> {
        self.values.get(k).map(String::as_str)
    }

    fn only(&self, allowed: &[&str]) -> Res<()> {
        for k in self.values.keys() {
            if !allowed.contains(&k.as_str()) {
                return fail(format!("{} does not take --{k}", self.command));
            }
        }
        Ok(())
    }
}

const USAGE: &str =
    "usage: mint-limiter (key | instance | address | arm-signature | build | sign | sighash | follow) [options]; see tools/mint-limiter/README.md";

// ---------------------------------------------------------------------------
// The template and the instance

struct Template {
    descriptor: Descriptor,
    model: Model,
    /// Each Simplicity leaf's source by name, its helper includes resolved.
    sources: BTreeMap<String, String>,
}

/// The built-in template's sources, expanded from the helpers built in.
fn builtin_sources(b: &Builtin) -> Res<BTreeMap<String, String>> {
    let text = sequentia_contracts::expand_with(b.source, &mut |name| {
        HELPERS
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, t)| t.to_string())
            .ok_or_else(|| format!("no helper {name} is built into this tool"))
    })?;
    Ok(BTreeMap::from([(b.source_name.to_string(), text)]))
}

fn builtin_by_hash(hash: &str) -> Option<&'static Builtin> {
    BUILTINS.into_iter().find(|b| b.template_hash == hash)
}

fn builtin_by_version(ver: u32) -> Res<&'static Builtin> {
    BUILTINS
        .into_iter()
        .find(|b| b.version == ver)
        .ok_or_else(|| format!("unsupported mint-limiter version {ver}: expected 1 or 2"))
}

/// The template: the one built in (matching `--instance` or `--version`,
/// defaulting to version 2), or with `--template DIR` a directory's copy,
/// which must be one of the pinned mint-limiter templates.
fn template(a: &Args) -> Res<Template> {
    let want_from_inst = match a.opt("instance") {
        Some(path) => Some(instance_from_path(path)?.template_hash),
        None => None,
    };
    let want_from_ver = match a.opt("version") {
        Some(v) => Some(
            builtin_by_version(v.parse::<u32>().map_err(e)?)?
                .template_hash
                .to_string(),
        ),
        None => None,
    };
    let (descriptor, sources, at) = match a.opt("template") {
        Some(d) => {
            let dir = PathBuf::from(d);
            let descriptor = Descriptor::load(&dir.join("descriptor.json"))?;
            let b = builtin_by_hash(&descriptor.template_hash).ok_or_else(|| {
                format!(
                    "{}: template {} is not a mint limiter this tool spends",
                    dir.display(),
                    descriptor.template_hash
                )
            })?;
            let raw = std::fs::read_to_string(dir.join(b.source_name)).map_err(e)?;
            let sources =
                BTreeMap::from([(b.source_name.to_string(), sequentia_contracts::expand(&raw)?)]);
            (descriptor, sources, dir.display().to_string())
        }
        None => {
            let b = match want_from_inst.as_deref().or(want_from_ver.as_deref()) {
                Some(h) => builtin_by_hash(h)
                    .ok_or_else(|| format!("template {h} is not a mint limiter this tool spends"))?,
                None => &V2,
            };
            (
                Descriptor::parse(b.descriptor)?,
                builtin_sources(b)?,
                "the built-in template".to_string(),
            )
        }
    };
    if let Some(want) = want_from_inst.as_deref().or(want_from_ver.as_deref()) {
        if descriptor.template_hash != want {
            return fail(format!(
                "{at}: template {} does not match expected {want}",
                descriptor.template_hash
            ));
        }
    }
    // Compiles each source with the pinned compiler and checks its source
    // hash, root, lints, witness and cost bound against the descriptor.
    descriptor.validate_sources(&sources)?;
    let model = descriptor.model()?;
    Ok(Template {
        descriptor,
        model,
        sources,
    })
}

#[derive(Clone)]
struct Instance {
    template_hash: String,
    params: BTreeMap<String, String>,
    genesis: BlockHash,
}

fn strings(v: &Value, at: &str) -> Res<BTreeMap<String, String>> {
    let obj = v
        .as_object()
        .ok_or_else(|| format!("{at} is not an object"))?;
    obj.iter()
        .map(|(k, v)| {
            v.as_str()
                .map(|s| (k.clone(), s.to_string()))
                .ok_or_else(|| format!("{at}.{k} is not a string"))
        })
        .collect()
}

fn instance_from_path(path: &str) -> Res<Instance> {
    let text = std::fs::read_to_string(path).map_err(|x| format!("{path}: {x}"))?;
    let v = sequentia_contracts::descriptor::parse_json(&text)?;
    let obj = v.as_object().ok_or("an instance is a JSON object")?;
    for k in obj.keys() {
        if !["instance", "template_hash", "params", "slots", "genesis"].contains(&k.as_str()) {
            return fail(format!("{path}: unknown field {k}"));
        }
    }
    if v["instance"] != json!(2) {
        return fail(format!("{path}: instance is not 2"));
    }
    let th = v["template_hash"]
        .as_str()
        .ok_or_else(|| format!("{path}: template_hash is not a string"))?;
    if builtin_by_hash(th).is_none() {
        return fail(format!(
            "{path}: the instance is of template {th}, not {} or {}",
            V1.template_hash, V2.template_hash
        ));
    }
    let genesis = match &v["genesis"] {
        Value::String(s) => BlockHash::from_str(s).map_err(e)?,
        _ => return fail(format!("{path}: genesis names the chain: a block hash")),
    };
    check_genesis(genesis)?;
    let inst = Instance {
        template_hash: th.to_string(),
        params: strings(&v["params"], "params")?,
        genesis,
    };
    check_params(&inst)?;
    Ok(inst)
}

fn instance(a: &Args) -> Res<Instance> {
    instance_from_path(a.get("instance")?)
}

fn param_hex<'a>(inst: &'a Instance, name: &str) -> Res<&'a str> {
    inst.params
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| format!("no parameter {name}"))
}

fn param_u64(inst: &Instance, name: &str) -> Res<u64> {
    u64::from_str_radix(param_hex(inst, name)?, 16).map_err(e)
}

/// An asset parameter, held in internal byte order as the program reads it.
fn param_asset(inst: &Instance, name: &str) -> Res<AssetId> {
    AssetId::from_slice(&unhex(param_hex(inst, name)?)?).map_err(e)
}

/// The values a well-formed instance holds: keys of their own, a window the
/// relative lock can count, a recovery delay that is a delay.
fn check_params(inst: &Instance) -> Res<()> {
    if param_hex(inst, "OPERATOR_KEY")? == param_hex(inst, "COLD_KEY")? {
        return fail(
            "the operator key and the cold key are one key: the operator could lift its own brake",
        );
    }
    let window = param_u64(inst, "WINDOW")?;
    if window < u64::from(MIN_AGE) {
        return fail(format!(
            "a window of {window} blocks is shorter than the {MIN_AGE} blocks between mints"
        ));
    }
    if param_u64(inst, "RECOVERY_DELAY")? == 0 {
        return fail(
            "a recovery delay of zero lets the cold key take the token the moment it brakes",
        );
    }
    if param_u64(inst, "ALLOWANCE")? == 0 {
        return fail("an allowance of zero mints nothing");
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct State {
    minted: u64,
    elapsed: u16,
    armed: u8,
}

impl State {
    fn slots(self) -> BTreeMap<String, String> {
        [
            ("MINTED".to_string(), format!("{:016x}", self.minted)),
            ("ELAPSED".to_string(), format!("{:04x}", self.elapsed)),
            ("ARMED".to_string(), format!("{:02x}", self.armed)),
        ]
        .into_iter()
        .collect()
    }

    /// The count as a decimal string: a JSON number above 2^53 is not read
    /// exactly by every reader (JavaScript's among them).
    fn json(self) -> Value {
        json!({"minted": self.minted.to_string(), "elapsed": self.elapsed, "armed": self.armed})
    }

    fn from_json(v: &Value) -> Res<Self> {
        let n = |k: &str| {
            v[k].as_u64()
                .ok_or_else(|| format!("state.{k} is not a number"))
        };
        let s = State {
            minted: atoms(&v["minted"], "state.minted")?,
            elapsed: u16::try_from(n("elapsed")?).map_err(e)?,
            armed: u8::try_from(n("armed")?).map_err(e)?,
        };
        if s.armed > 1 {
            return fail("state.armed is 0 or 1");
        }
        Ok(s)
    }

    fn from_arg(s: &str) -> Res<Self> {
        let parts: Vec<&str> = s.split(',').map(str::trim).collect();
        let &[m, el, ar] = parts.as_slice() else {
            return fail("--state is MINTED,ELAPSED,ARMED");
        };
        Self::from_json(
            &json!({"minted": m.to_string(), "elapsed": el.parse::<u64>().map_err(e)?, "armed": ar.parse::<u64>().map_err(e)?}),
        )
    }
}

/// An amount of atoms: a decimal string, as this tool writes them, or a JSON
/// number no larger than 2^53, which every reader parses exactly.
fn atoms(v: &Value, what: &str) -> Res<u64> {
    match v {
        Value::String(s) if !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) && (s == "0" || !s.starts_with('0')) => {
            s.parse::<u64>().map_err(|x| format!("{what}: {x}"))
        }
        Value::Number(n) => match n.as_u64() {
            Some(x) if x <= 1 << 53 => Ok(x),
            _ => fail(format!("{what}: a number above 2^53 is not read exactly everywhere; give it as a decimal string")),
        },
        _ => fail(format!("{what}: a whole number of atoms, as a decimal string")),
    }
}

/// The state a mint of `amount`, from a coin declared `age` blocks old, leads
/// to: as the program computes it. None when the program refuses the mint.
fn mint_next(inst: &Instance, s: State, age: u16, amount: u64) -> Res<State> {
    let window = param_u64(inst, "WINDOW")?;
    let allowance = param_u64(inst, "ALLOWANCE")?;
    if s.armed != 0 {
        return fail("the brake is on: no mint until the cold key lifts it");
    }
    if age < MIN_AGE {
        return fail(format!(
            "a mint spends a coin at least {MIN_AGE} blocks old; this one is declared {age}"
        ));
    }
    let ended = u64::from(s.elapsed) + u64::from(age) >= window;
    let next = if ended {
        State {
            minted: amount,
            elapsed: 0,
            armed: 0,
        }
    } else {
        State {
            minted: s
                .minted
                .checked_add(amount)
                .ok_or("the count would overflow")?,
            elapsed: s.elapsed + age,
            armed: 0,
        }
    };
    if next.minted > allowance {
        return fail(format!(
            "a mint of {amount} would bring the window's count to {}, above its allowance of {allowance}{}",
            next.minted,
            if ended { "" } else { " (the window has not ended)" }
        ));
    }
    Ok(next)
}

#[derive(Clone)]
struct NoArguments;

impl ArgumentsTrait for NoArguments {
    fn build_arguments(&self) -> Arguments {
        Arguments::default()
    }
}

/// The covenant's contract tree for `state`, built with the framework from the
/// descriptor's tree and checked against the descriptor's own derivation.
fn contract(
    t: &Template,
    inst: &Instance,
    state: State,
) -> Res<(ContractTree, sequentia_contracts::descriptor::TreeDerived)> {
    let slots = state.slots();
    let derived = t.model.derive(&inst.params, &slots)?;
    let mut values = inst.params.clone();
    values.extend(slots);
    fn walk(t: &Template, n: &TreeNode, values: &BTreeMap<String, String>) -> Res<TapTree> {
        Ok(match n {
            TreeNode::Branch(a, b) => TapTree::branch(walk(t, a, values)?, walk(t, b, values)?),
            TreeNode::Simplicity { name, program } => {
                let text = t
                    .sources
                    .get(&program.source)
                    .ok_or_else(|| format!("leaf {name}: no source {}", program.source))?;
                let p = Program::new(text.clone(), &NoArguments).with_debug_symbols(false);
                let cmr = hex(&p.try_cmr().map_err(e)?);
                if cmr != program.cmr {
                    return fail(format!(
                        "leaf {name}: the framework compiles it to {cmr}, the descriptor says {}",
                        program.cmr
                    ));
                }
                TapTree::simplicity(name.clone(), p)
            }
            TreeNode::Tapscript { name, items } => {
                TapTree::tapscript(name.clone(), Script::from(t.model.script(items, values)?))
            }
            TreeNode::Data { values: names, .. } => TapTree::data(&t.model.data(names, values)?),
        })
    }
    let key = XOnlyPublicKey::from_str(&t.model.internal_key).map_err(e)?;
    let tree = ContractTree::new(key, walk(t, &t.model.tree, &values)?).map_err(e)?;
    if hex(tree.script_pubkey().as_bytes()) != derived.script_pubkey {
        return fail("the framework's tree and the descriptor derive different scripts");
    }
    if hex(&tree.control_block(LEAF).map_err(e)?.serialize())
        != derived.leaves[LEAF]
            .control_block
            .clone()
            .unwrap_or_default()
    {
        return fail("the framework's control block is not the descriptor's");
    }
    Ok((tree, derived))
}

/// Placeholder Sequentia mainnet genesis in the node's chainparams.cpp before
/// mainnet launch; never silently treat it as a local regtest chain.
const SEQUENTIA_MAINNET_PLACEHOLDER_GENESIS: &str =
    "35770fd00f7a4ce6cc550b3682ca9cd5b07e2cff4f0478ac0ecaf29de5638660";
const BITCOIN_MAINNET_GENESIS: &str =
    "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";

fn check_genesis(genesis: BlockHash) -> Res<()> {
    let seq_mainnet = BlockHash::from_str(SEQUENTIA_MAINNET_PLACEHOLDER_GENESIS).map_err(e)?;
    if genesis == seq_mainnet {
        return fail(
            "Sequentia mainnet is not supported by this build yet: mainnet key derivation (m/8383h/0h) \
             and network parameters are not finalised; refusing to treat it as regtest",
        );
    }
    if genesis == SimplicityNetwork::Liquid.genesis_block_hash()
        || genesis == SimplicityNetwork::LiquidTestnet.genesis_block_hash()
    {
        return fail("Liquid networks are not supported by this Sequentia build");
    }
    let btc_mainnet = BlockHash::from_str(BITCOIN_MAINNET_GENESIS).map_err(e)?;
    if genesis == btc_mainnet {
        return fail("Bitcoin mainnet is not a Sequentia chain");
    }
    Ok(())
}

fn network(inst: &Instance) -> Res<SimplicityNetwork> {
    check_genesis(inst.genesis)?;
    if inst.genesis == SimplicityNetwork::SequentiaTestnet.genesis_block_hash() {
        return Ok(SimplicityNetwork::SequentiaTestnet);
    }
    // A local chain. Its policy asset is one fee asset among any, and nothing
    // here pays a fee through the framework, so the minted asset stands in.
    Ok(SimplicityNetwork::SequentiaRegtest {
        policy_asset: param_asset(inst, "ASSET")?,
        genesis_hash: inst.genesis,
    })
}

fn mnemonic(a: &Args) -> Res<String> {
    let path = a.get("mnemonic-file")?;
    let text = std::fs::read_to_string(path).map_err(|x| format!("{path}: {x}"))?;
    Ok(text.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// The contract key a mnemonic derives (m/8383h/1h/0h/0/0 on the testnet and
/// local chains), checked to be the parameter `name`.
fn signer_for(a: &Args, inst: &Instance, net: SimplicityNetwork, name: &str) -> Res<Signer> {
    let words = mnemonic(a)?;
    let signer = std::panic::catch_unwind(|| Signer::from_mnemonic(&words, net))
        .map_err(|_| "the mnemonic does not parse".to_string())?;
    if hex(&signer.get_schnorr_public_key().serialize()) != param_hex(inst, name)? {
        return fail(format!(
            "this mnemonic's contract key is not the instance's {name}"
        ));
    }
    Ok(signer)
}

/// The message COLD_KEY signs to apply the brake: the program's arm_message.
fn arm_message(
    inst: &Instance,
    derived: &sequentia_contracts::descriptor::TreeDerived,
) -> Res<[u8; 32]> {
    let tag = sha256::Hash::hash(ARM_TAG.as_bytes());
    let mut m = Vec::new();
    m.extend_from_slice(tag.as_ref());
    m.extend_from_slice(tag.as_ref());
    m.extend_from_slice(inst.genesis.as_ref());
    m.extend_from_slice(&unhex(&derived.leaves[LEAF].hash)?);
    for p in [
        "ASSET",
        "TOKEN",
        "OPERATOR_KEY",
        "COLD_KEY",
        "WINDOW",
        "ALLOWANCE",
        "RECOVERY_DELAY",
    ] {
        m.extend_from_slice(&unhex(param_hex(inst, p)?)?);
    }
    Ok(sha256::Hash::hash(&m).to_byte_array())
}

// ---------------------------------------------------------------------------
// Coins

struct Coin {
    outpoint: OutPoint,
    txout: TxOut,
}

fn coin(v: &Value, what: &str) -> Res<Coin> {
    let raw = v["tx"]
        .as_str()
        .ok_or_else(|| format!("{what}.tx: the hex of the transaction that made it"))?;
    let tx: Transaction = deserialize(&unhex(raw)?).map_err(|x| format!("{what}.tx: {x}"))?;
    let vout =
        u32::try_from(v["vout"].as_u64().ok_or_else(|| format!("{what}.vout"))?).map_err(e)?;
    let txout = tx
        .output
        .get(vout as usize)
        .ok_or_else(|| format!("{what}: vout {vout} out of range"))?
        .clone();
    Ok(Coin {
        outpoint: OutPoint::new(tx.txid(), vout),
        txout,
    })
}

fn explicit(o: &TxOut) -> Option<(AssetId, u64)> {
    match (o.asset, o.value) {
        (confidential::Asset::Explicit(a), confidential::Value::Explicit(v)) => Some((a, v)),
        _ => None,
    }
}

fn script_arg(v: &Value, what: &str) -> Res<Script> {
    Ok(Script::from(unhex(v.as_str().ok_or_else(|| {
        format!("{what}: a scriptPubKey in hex")
    })?)?))
}

// ---------------------------------------------------------------------------
// The spend

/// The program's witness values for `path` in `state`, with `sig` at the
/// path's signature and zeros at the others, which pruning removes.
fn witness(
    program: &Program,
    inst: &Instance,
    state: State,
    path: &str,
    sig: &[u8; 64],
) -> Res<WitnessValues> {
    let types = program.get_witness_types().map_err(e)?;
    let slots = state.slots();
    let mut map = std::collections::HashMap::new();
    let path_value = PATHS
        .iter()
        .find(|(p, _)| *p == path)
        .ok_or("unknown path")?
        .1;
    let sig_name = SIGS
        .iter()
        .find(|(p, _)| *p == path)
        .ok_or("unknown path")?
        .1;
    for (name, ty) in types.iter() {
        let n: &str = name.as_ref();
        let literal = if n == "PATH" {
            path_value.to_string()
        } else if n.ends_with("_SIG") {
            format!("0x{}", hex(if n == sig_name { sig } else { &[0; 64] }))
        } else {
            let h = inst
                .params
                .get(n)
                .or_else(|| slots.get(n))
                .ok_or_else(|| format!("no value for witness {n}"))?;
            match ty.to_string().as_str() {
                "u8" | "u16" | "u32" | "u64" => u64::from_str_radix(h, 16).map_err(e)?.to_string(),
                _ => format!("0x{h}"),
            }
        };
        let value =
            HlValue::parse_from_str(&literal, ty).map_err(|x| format!("witness {n}: {x}"))?;
        map.insert(WitnessName::from_str_unchecked(n), value);
    }
    Ok(WitnessValues::from(map))
}

fn cmd_build(a: &Args) -> Res<Value> {
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text).map_err(e)?;
    let req = sequentia_contracts::descriptor::parse_json(&text)?;
    build_request(a, &req)
}

fn build_request(a: &Args, req: &Value) -> Res<Value> {
    a.only(&["instance", "template", "mnemonic-file"])?;
    let t = template(a)?;
    let inst = instance(a)?;
    let net = network(&inst)?;
    let path = req["path"]
        .as_str()
        .ok_or("path: mint, arm, disarm or recover")?;
    if !PATHS.iter().any(|(p, _)| *p == path) {
        return fail(format!("path {path}: mint, arm, disarm or recover"));
    }
    let state = State::from_json(&req["state"])?;
    let (tree, derived) = contract(&t, &inst, state)?;
    let token = param_asset(&inst, "TOKEN")?;
    let asset = param_asset(&inst, "ASSET")?;

    // The coin: this instance in this state, holding the token explicitly.
    let c = coin(&req["coin"], "coin")?;
    if c.txout.script_pubkey != tree.script_pubkey() {
        return fail(format!(
            "the coin's script is not the instance's in state {:?}: {}",
            state,
            hex(c.txout.script_pubkey.as_bytes())
        ));
    }
    let (held, amount) = explicit(&c.txout)
        .ok_or("the coin is confidential; the covenant reads only explicit coins")?;
    if held != token {
        return fail(format!("the coin holds {held}, not the token {token}"));
    }

    // What the path leads to.
    let (sequence, next, issue) = match path {
        "mint" => {
            let age = u16::try_from(
                req["age"]
                    .as_u64()
                    .ok_or("age: the coin's age in blocks, as the next block finds it")?,
            )
            .map_err(e)?;
            let x = atoms(&req["amount"], "amount: the atoms to mint")?;
            if x == 0 {
                return fail("a reissuance of zero is not valid");
            }
            let entropy = sha256::Midstate::from_str(
                req["entropy"]
                    .as_str()
                    .ok_or("entropy: the asset's issuance entropy")?,
            )
            .map_err(e)?;
            if AssetId::from_entropy(entropy) != asset {
                return fail("this entropy issues another asset than the instance's");
            }
            if AssetId::reissuance_token_from_entropy(entropy, false) != token {
                return fail(
                    "this entropy's explicit reissuance token is not the instance's token",
                );
            }
            (
                u32::from(age),
                Some(mint_next(&inst, state, age, x)?),
                Some((x, entropy)),
            )
        }
        "arm" => {
            if state.armed != 0 {
                return fail("the brake is already on");
            }
            (0, Some(State { armed: 1, ..state }), None)
        }
        "disarm" => {
            if state.armed != 1 {
                return fail("the brake is not on");
            }
            (0, Some(State { armed: 0, ..state }), None)
        }
        _ => {
            if state.armed != 1 {
                return fail("only a braked coin is recovered: apply the brake first");
            }
            (
                TIME_FLAG | u32::try_from(param_u64(&inst, "RECOVERY_DELAY")?).map_err(e)?,
                None,
                None,
            )
        }
    };

    let mut ft = FinalTransaction::new();
    let input = PartialInput::new(UTXO {
        outpoint: c.outpoint,
        txout: c.txout.clone(),
        secrets: None,
    })
    .with_sequence(Sequence::from_consensus(sequence));
    match issue {
        Some((x, entropy)) => {
            ft.add_issuance_input(
                input,
                IssuanceInput::new_reissuance(x, entropy.to_byte_array()),
                RequiredSignature::None,
            );
        }
        None => ft.add_input(input, RequiredSignature::None),
    }
    // The fee coins, all of one asset, unsigned: the bridge's wallet signs them.
    let fee = &req["fee"];
    let fee_atoms = atoms(&fee["atoms"], "fee.atoms")?;
    let mut fee_asset: Option<AssetId> = None;
    let mut fee_in = 0u64;
    for (i, f) in fee["coins"]
        .as_array()
        .ok_or("fee.coins: the coins that pay the fee")?
        .iter()
        .enumerate()
    {
        let fc = coin(f, &format!("fee.coins[{i}]"))?;
        let (fa, fv) = explicit(&fc.txout).ok_or("a fee coin is confidential")?;
        if fee_asset.is_some_and(|x| x != fa) {
            return fail(
                "the fee coins hold more than one asset; one asset pays a transaction's fee",
            );
        }
        if fa == token {
            return fail("a fee coin holds the token");
        }
        fee_asset = Some(fa);
        fee_in = fee_in.checked_add(fv).ok_or("fee coins overflow")?;
        ft.add_input(
            PartialInput::new(UTXO {
                outpoint: fc.outpoint,
                txout: fc.txout,
                secrets: None,
            }),
            RequiredSignature::None,
        );
    }
    let fee_asset =
        fee_asset.ok_or("no fee coin: a covenant spend takes its fee from another coin")?;
    let change = fee_in
        .checked_sub(fee_atoms)
        .ok_or_else(|| format!("the fee coins hold {fee_in}, less than the fee of {fee_atoms}"))?;

    // The outputs: the successor first, as the covenant requires.
    let successor = match next {
        Some(n) => {
            let (succ, sd) = contract(&t, &inst, n)?;
            ft.add_output(PartialOutput::new(succ.script_pubkey(), amount, token));
            Some((n, succ, sd))
        }
        None => None,
    };
    match (path, issue) {
        ("mint", Some((x, _))) => ft.add_output(PartialOutput::new(
            script_arg(&req["mint_to"], "mint_to")?,
            x,
            asset,
        )),
        ("recover", _) => ft.add_output(PartialOutput::new(
            script_arg(&req["recover_to"], "recover_to")?,
            amount,
            token,
        )),
        _ => {}
    }
    if change > 0 {
        ft.add_output(PartialOutput::new(
            script_arg(&fee["change_to"], "fee.change_to")?,
            change,
            fee_asset,
        ));
    }
    ft.add_output(PartialOutput::new(Script::new(), fee_atoms, fee_asset));

    let (mut pst, _) = ft.extract_pst();
    let program = tree.program(LEAF).map_err(e)?;
    let secp = Secp256k1::new();
    let sig: [u8; 64] = match path {
        "arm" => {
            let s = unhex(
                req["arm_signature"]
                    .as_str()
                    .ok_or("arm_signature: the cold key's signature over the arm message")?,
            )?;
            let s = schnorr::Signature::from_slice(&s).map_err(e)?;
            let msg = Message::from_digest(arm_message(&inst, &derived)?);
            let cold = XOnlyPublicKey::from_str(param_hex(&inst, "COLD_KEY")?).map_err(e)?;
            secp.verify_schnorr(&s, &msg, &cold).map_err(|_| {
                "arm_signature is not the cold key's signature over this instance's arm message"
            })?;
            s.serialize()
        }
        "mint" => signer_for(a, &inst, net, "OPERATOR_KEY")?
            .sign_program(&pst, &program, 0, &net, None, &SigMessage::Sighash)
            .map_err(e)?
            .serialize(),
        _ => signer_for(a, &inst, net, "COLD_KEY")?
            .sign_program(&pst, &program, 0, &net, None, &SigMessage::Sighash)
            .map_err(e)?
            .serialize(),
    };
    let wv = witness(&program, &inst, state, path, &sig)?;
    let spend = program
        .finalize_spend(&pst, &wv, 0, &net)
        .map_err(|x| format!("the covenant refuses this spend: {x}"))?;
    let rule: BudgetRule = net.simplicity_budget();
    if !rule.covers(spend.cost, &spend.stack) {
        return fail("the spend's witness does not earn its cost bound; this tool does not pad");
    }
    let budget = rule.report(spend.cost, &spend.stack);
    pst.inputs_mut()[0].final_script_witness = Some(spend.stack.clone());
    let tx = pst.extract_tx().map_err(e)?;
    let txid = tx.txid().to_string();
    let mut out = json!({
        "path": path,
        "txid": txid,
        "hex": serialize_hex(&tx),
        "state": state.json(),
        "coin": {"txid": c.outpoint.txid.to_string(), "vout": c.outpoint.vout},
        "sequence": sequence,
        "fee": {"asset": fee_asset.to_string(), "atoms": fee_atoms, "change": change},
        "weight_before_wallet_signatures": tx.weight(),
        "program_bytes": spend.stack[1].len(),
        "witness_bytes": spend.stack[0].len(),
        "cost_bound_milli_wu": budget.cost_milliweight,
        "budget_wu": budget.budget,
    });
    if let Some((n, succ, sd)) = successor {
        out["next_state"] = n.json();
        out["successor"] = json!({
            "txid": txid, "vout": 0, "amount": amount,
            "script_pubkey": hex(succ.script_pubkey().as_bytes()),
            "address": t.descriptor.addresses(&sd.output_key)?,
        });
    }
    if let Some((x, _)) = issue {
        out["minted"] = json!(x.to_string());
    }
    Ok(out)
}

/// A transaction built elsewhere whose input 0 spends the covenant's coin,
/// with the output each input spends, read from a `sign` or `sighash`
/// request; and the transaction as a PSET carrying those outputs, the form
/// the program's environment is read from.
struct Given {
    tx: Transaction,
    prevouts: Vec<TxOut>,
    pst: PartiallySignedTransaction,
}

fn given(req: &Value) -> Res<Given> {
    let raw = req["tx"]
        .as_str()
        .ok_or("tx: the hex of the transaction, its covenant input not yet signed")?;
    let tx: Transaction = deserialize(&unhex(raw)?).map_err(|x| format!("tx: {x}"))?;
    let list = req["prevouts"]
        .as_array()
        .ok_or("prevouts: the hex of the output each input spends, in input order")?;
    if list.len() != tx.input.len() {
        return fail(format!(
            "{} spent outputs for {} inputs: every input's is needed, the signature covers them all",
            list.len(),
            tx.input.len()
        ));
    }
    let mut prevouts = Vec::with_capacity(list.len());
    for (i, p) in list.iter().enumerate() {
        let h = p
            .as_str()
            .ok_or_else(|| format!("prevouts[{i}]: the hex of an output"))?;
        prevouts.push(deserialize::<TxOut>(&unhex(h)?).map_err(|x| format!("prevouts[{i}]: {x}"))?);
    }
    if tx.version < 2 {
        return fail("the transaction's version is below 2: consensus enforces no relative lock, so no mint's age holds");
    }
    // Sequentia's PSET carries no issuance denomination and reads every one
    // as 8, so the transaction the program is run against is this one only
    // when each of its issuances says 8 (the denomination is not in the
    // program's signature hash either way).
    for (i, input) in tx.input.iter().enumerate() {
        if input.has_issuance() && input.asset_issuance.denomination != 8 {
            return fail(format!(
                "input {i}'s issuance has denomination {}; this tool signs only beside issuances of denomination 8",
                input.asset_issuance.denomination
            ));
        }
    }
    let mut pst = PartiallySignedTransaction::from_tx(tx.clone());
    for (i, (input, p)) in pst.inputs_mut().iter_mut().zip(&prevouts).enumerate() {
        // The PSET marks an issuance (and a peg-in) in the high bits of the
        // output index; the transaction it gives back must name the outpoint
        // spent.
        input.previous_output_index = tx.input[i].previous_output.vout;
        input.witness_utxo = Some(p.clone());
    }
    let back = pst.extract_tx().map_err(e)?;
    if back.txid() != tx.txid() {
        return fail("the transaction does not survive the PSET's encoding unchanged");
    }
    Ok(Given { tx, prevouts, pst })
}

/// The program's tree in `state`, with the covenant's coin at input 0 of `g`:
/// the instance in that state, holding the token explicitly. Returns the
/// tree and the token's amount.
fn covenant_input(
    t: &Template,
    inst: &Instance,
    state: State,
    g: &Given,
) -> Res<(ContractTree, u64)> {
    let (tree, _) = contract(t, inst, state)?;
    let coin = &g.prevouts[0];
    if coin.script_pubkey != tree.script_pubkey() {
        return fail(format!(
            "input 0 does not spend the instance in state {:?}: it spends {}",
            state,
            hex(coin.script_pubkey.as_bytes())
        ));
    }
    let token = param_asset(inst, "TOKEN")?;
    match explicit(coin) {
        Some((a, amount)) if a == token => Ok((tree, amount)),
        Some((a, _)) => fail(format!("input 0's coin holds {a}, not the token {token}")),
        None => fail("input 0's coin is confidential; the covenant reads only explicit coins"),
    }
}

/// A mint at input 0 of a transaction built elsewhere, such as an Arca round
/// that reissues straight into the outputs it pays: checked as `build`
/// checks the mints it builds, then signed and satisfied in place.
fn cmd_sign(a: &Args) -> Res<Value> {
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text).map_err(e)?;
    let req = sequentia_contracts::descriptor::parse_json(&text)?;
    sign_request(a, &req)
}

fn sign_request(a: &Args, req: &Value) -> Res<Value> {
    a.only(&["instance", "template", "mnemonic-file"])?;
    let t = template(a)?;
    let inst = instance(a)?;
    let net = network(&inst)?;
    let state = State::from_json(&req["state"])?;
    let mut g = given(req)?;
    if !g.tx.input[0].witness.script_witness.is_empty() {
        return fail(
            "input 0 already carries a witness; pass the transaction with its covenant input unsigned",
        );
    }
    g.pst.inputs_mut()[0].final_script_witness = None;
    let (tree, amount) = covenant_input(&t, &inst, state, &g)?;
    let asset = param_asset(&inst, "ASSET")?;
    let token = param_asset(&inst, "TOKEN")?;

    // Input 0's reissuance: the asset, of an explicit amount, against the
    // explicit token.
    let input = &g.tx.input[0];
    if !input.has_issuance() {
        return fail(
            "input 0 carries no issuance: a mint reissues the asset on the covenant's input",
        );
    }
    let issuance = input.asset_issuance;
    let entropy = sha256::Midstate::from_str(
        req["entropy"]
            .as_str()
            .ok_or("entropy: the asset's issuance entropy")?,
    )
    .map_err(e)?;
    if AssetId::from_entropy(entropy) != asset {
        return fail("this entropy issues another asset than the instance's");
    }
    if AssetId::reissuance_token_from_entropy(entropy, false) != token {
        return fail("this entropy's explicit reissuance token is not the instance's token");
    }
    // A reissuance from an explicit token carries any nonce but zero, which
    // marks a new issuance; the token itself is the coin's, explicitly.
    if issuance.asset_blinding_nonce.as_ref() == &[0u8; 32] {
        return fail(
            "input 0's issuance is a new issuance, not a reissuance: its blinding nonce is zero",
        );
    }
    if issuance.asset_entropy != entropy.to_byte_array() {
        return fail("input 0 reissues under another entropy than the asset's");
    }
    let x = match issuance.amount {
        confidential::Value::Explicit(x) if x > 0 => x,
        confidential::Value::Explicit(_) => return fail("a reissuance of zero is not valid"),
        _ => return fail(
            "input 0's reissued amount is not explicit; the covenant counts explicit mints only",
        ),
    };
    if !matches!(
        issuance.inflation_keys,
        confidential::Value::Null | confidential::Value::Explicit(0)
    ) {
        return fail("input 0's issuance also issues reissuance tokens");
    }

    // The age the input's own sequence declares: a relative lock in blocks.
    let d = input.sequence.to_consensus_u32();
    if d & (1 << 31) != 0 {
        return fail("input 0's sequence has its disable bit set: it declares no age");
    }
    if d & TIME_FLAG != 0 {
        return fail(
            "input 0's sequence is a lock in time; a mint declares its coin's age in blocks",
        );
    }
    let age = u16::try_from(d & 0xffff).map_err(e)?;
    let next = mint_next(&inst, state, age, x)?;

    // Output 0: the successor, the token's whole amount in the next state.
    let (succ, sd) = contract(&t, &inst, next)?;
    let out0 = g.tx.output.first().ok_or("the transaction pays nothing")?;
    if out0.script_pubkey != succ.script_pubkey()
        || explicit(out0) != Some((token, amount))
        || !out0.nonce.is_null()
    {
        return fail(format!(
            "output 0 is not the covenant's successor: the token's whole amount, {amount}, explicitly and with no nonce, at the instance in state {next:?}"
        ));
    }

    let program = tree.program(LEAF).map_err(e)?;
    let sig = signer_for(a, &inst, net, "OPERATOR_KEY")?
        .sign_program(&g.pst, &program, 0, &net, None, &SigMessage::Sighash)
        .map_err(e)?
        .serialize();
    let wv = witness(&program, &inst, state, "mint", &sig)?;
    let spend = program
        .finalize_spend(&g.pst, &wv, 0, &net)
        .map_err(|x| format!("the covenant refuses this spend: {x}"))?;
    let rule: BudgetRule = net.simplicity_budget();
    if !rule.covers(spend.cost, &spend.stack) {
        return fail("the spend's witness does not earn its cost bound; this tool does not pad");
    }
    let budget = rule.report(spend.cost, &spend.stack);
    let mut tx = g.tx.clone();
    tx.input[0].witness.script_witness = spend.stack.clone();
    Ok(json!({
        "path": "mint",
        "txid": tx.txid().to_string(),
        "hex": serialize_hex(&tx),
        "witness": spend.stack.iter().map(|w| hex(w)).collect::<Vec<_>>(),
        "signature": hex(&sig),
        "state": state.json(),
        "next_state": next.json(),
        "age": age,
        "minted": x.to_string(),
        "successor": {
            "txid": tx.txid().to_string(), "vout": 0, "amount": amount,
            "script_pubkey": hex(succ.script_pubkey().as_bytes()),
            "address": t.descriptor.addresses(&sd.output_key)?,
        },
        "program_bytes": spend.stack[1].len(),
        "witness_bytes": spend.stack[0].len(),
        "cost_bound_milli_wu": budget.cost_milliweight,
        "budget_wu": budget.budget,
    }))
}

/// The message a signature on input 0 covers: the program's `sig_all_hash`
/// for the covenant in `state`. It signs nothing and checks no path: a
/// reviewer uses it to see what a spend's signature commits to, and a test
/// harness to sign a spend the covenant must refuse.
fn cmd_sighash(a: &Args) -> Res<Value> {
    a.only(&["instance", "template"])?;
    let t = template(a)?;
    let inst = instance(a)?;
    let net = network(&inst)?;
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text).map_err(e)?;
    let req = sequentia_contracts::descriptor::parse_json(&text)?;
    let state = State::from_json(&req["state"])?;
    let g = given(&req)?;
    let (tree, _) = covenant_input(&t, &inst, state, &g)?;
    let program = tree.program(LEAF).map_err(e)?;
    let env = program.get_env(&g.pst, 0, &net).map_err(e)?;
    Ok(json!({
        "sig_all_hash": hex(&env.c_tx_env().sighash_all().to_byte_array()),
        "txid": g.tx.txid().to_string(),
    }))
}

/// What a transaction that spends the covenant's coin did to it.
fn cmd_follow(a: &Args) -> Res<Value> {
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text).map_err(e)?;
    let req = sequentia_contracts::descriptor::parse_json(&text)?;
    follow_request(a, &req)
}

fn follow_request(a: &Args, req: &Value) -> Res<Value> {
    a.only(&["instance", "template"])?;
    let t = template(a)?;
    let inst = instance(a)?;
    let state = State::from_json(&req["state"])?;
    let c = coin(&req["coin"], "coin")?;
    let (tree, _) = contract(&t, &inst, state)?;
    if c.txout.script_pubkey != tree.script_pubkey() {
        return fail("the coin's script is not the instance's in that state");
    }
    let raw = req["tx"]
        .as_str()
        .ok_or("tx: the hex of the transaction that spent the coin")?;
    let tx: Transaction = deserialize(&unhex(raw)?).map_err(|x| format!("tx: {x}"))?;
    let at = tx
        .input
        .iter()
        .position(|i| i.previous_output == c.outpoint)
        .ok_or("the transaction does not spend the coin")?;
    let input = &tx.input[at];
    let out0 = tx.output.first().map(|o| o.script_pubkey.clone());
    let txid = tx.txid().to_string();
    let found = |path: &str, n: State| -> Res<Option<Value>> {
        let (succ, sd) = contract(&t, &inst, n)?;
        Ok((Some(succ.script_pubkey()) == out0).then(|| {
            json!({"path": path, "state": state.json(), "next_state": n.json(),
                   "successor": {"txid": txid, "vout": 0,
                                 "address": t.descriptor.addresses(&sd.output_key).ok()}})
        }))
    };
    if input.has_issuance() {
        let d = input.sequence.to_consensus_u32();
        if d & (1 << 31 | TIME_FLAG) == 0 {
            if let confidential::Value::Explicit(x) = input.asset_issuance.amount {
                if let Ok(n) = mint_next(&inst, state, u16::try_from(d & 0xffff).map_err(e)?, x) {
                    if let Some(v) = found("mint", n)? {
                        let mut v = v;
                        v["minted"] = json!(x.to_string());
                        return Ok(v);
                    }
                }
            }
        }
    } else if state.armed == 0 {
        if let Some(v) = found("arm", State { armed: 1, ..state })? {
            return Ok(v);
        }
    } else if let Some(v) = found("disarm", State { armed: 0, ..state })? {
        return Ok(v);
    }
    if state.armed == 1 {
        let token = param_asset(&inst, "TOKEN")?;
        let to: Vec<Value> = tx
            .output
            .iter()
            .enumerate()
            .filter(|(_, o)| explicit(o).is_some_and(|(asset, _)| asset == token))
            .map(|(i, o)| json!({"vout": i, "script_pubkey": hex(o.script_pubkey.as_bytes()), "amount": explicit(o).map(|x| x.1)}))
            .collect();
        return Ok(json!({"path": "recover", "state": state.json(), "txid": txid, "token_to": to}));
    }
    fail("the transaction spends the coin by no path of the covenant")
}

fn cmd_arm_signature(a: &Args) -> Res<Value> {
    a.only(&["instance", "template", "mnemonic-file"])?;
    let t = template(a)?;
    let inst = instance(a)?;
    let net = network(&inst)?;
    let (_, derived) = contract(
        &t,
        &inst,
        State {
            minted: 0,
            elapsed: 0,
            armed: 0,
        },
    )?;
    let signer = signer_for(a, &inst, net, "COLD_KEY")?;
    let msg = arm_message(&inst, &derived)?;
    let secp = Secp256k1::new();
    let key = signer.get_contract_private_key_at(None);
    let keypair = Keypair::from_secret_key(&secp, &key.inner);
    let sig = secp.sign_schnorr_no_aux_rand(&Message::from_digest(msg), &keypair);
    Ok(
        json!({"message": hex(&msg), "arm_signature": hex(&sig.serialize()), "cold_key": param_hex(&inst, "COLD_KEY")?}),
    )
}

fn cmd_address(a: &Args) -> Res<Value> {
    a.only(&["instance", "template", "state"])?;
    let t = template(a)?;
    let inst = instance(a)?;
    let state = match a.opt("state") {
        Some(s) => State::from_arg(s)?,
        None => State {
            minted: 0,
            elapsed: 0,
            armed: 0,
        },
    };
    let (_, derived) = contract(&t, &inst, state)?;
    Ok(json!({
        "template_hash": t.descriptor.template_hash,
        "state": state.json(),
        "address": t.descriptor.addresses(&derived.output_key)?,
        "script_pubkey": derived.script_pubkey,
        "leaves": derived.leaves,
    }))
}

fn cmd_key(a: &Args) -> Res<Value> {
    a.only(&["mnemonic-file"])?;
    // The contract key at m/8383h/1h/0h/0/0, the account every Sequentia chain
    // but the mainnet derives under.
    let key = |words: &str| -> Res<String> {
        let w = words.to_string();
        let signer = std::panic::catch_unwind(move || {
            Signer::from_mnemonic(&w, SimplicityNetwork::SequentiaTestnet)
        })
        .map_err(|_| "the mnemonic does not parse".to_string())?;
        Ok(hex(&signer.get_schnorr_public_key().serialize()))
    };
    if !a.flags.iter().any(|f| f == "--new") {
        return Ok(json!({"key": key(&mnemonic(a)?)?}));
    }
    // A new mnemonic: twelve words from the operating system's randomness,
    // printed once or written once to a new file readable by its owner alone,
    // never to stderr.
    let words = smplx_sdk::utils::random_mnemonic();
    let k = key(&words)?;
    match a.opt("mnemonic-file") {
        None => Ok(json!({"mnemonic": words, "key": k})),
        Some(path) => {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .map_err(|x| format!("{path}: {x}; a new mnemonic is never written over a file"))?;
            writeln!(f, "{words}")
                .and_then(|()| f.sync_all())
                .map_err(e)?;
            Ok(json!({"mnemonic_file": path, "key": k}))
        }
    }
}

fn cmd_instance(a: &Args) -> Res<Value> {
    a.only(&[
        "template",
        "version",
        "asset",
        "token",
        "entropy",
        "operator-key",
        "cold-key",
        "window",
        "allowance",
        "recovery-delay",
        "genesis",
    ])?;
    let t = template(a)?;
    let asset = AssetId::from_str(a.get("asset")?).map_err(e)?;
    let token = AssetId::from_str(a.get("token")?).map_err(e)?;
    let entropy = sha256::Midstate::from_str(a.get("entropy")?).map_err(e)?;
    if AssetId::from_entropy(entropy) != asset {
        return fail("the entropy issues another asset than --asset");
    }
    if AssetId::reissuance_token_from_entropy(entropy, false) != token {
        return fail("--token is not the explicit reissuance token of --asset: an explicit mint could never spend it");
    }
    let genesis = BlockHash::from_str(a.get("genesis")?).map_err(e)?;
    check_genesis(genesis)?;
    let window: u16 = a.get("window")?.parse().map_err(e)?;
    let allowance: u64 = a.get("allowance")?.parse().map_err(e)?;
    let delay: u16 = a.get("recovery-delay")?.parse().map_err(e)?;
    // An asset id, as the program reads it, in internal byte order: the
    // reverse of the hex an RPC prints.
    let internal = |x: AssetId| {
        hex(&unhex(&x.to_string())
            .unwrap_or_default()
            .into_iter()
            .rev()
            .collect::<Vec<_>>())
    };
    let params = json!({
        "ASSET": internal(asset), "TOKEN": internal(token),
        "OPERATOR_KEY": a.get("operator-key")?, "COLD_KEY": a.get("cold-key")?,
        "WINDOW": format!("{window:04x}"), "ALLOWANCE": format!("{allowance:016x}"),
        "RECOVERY_DELAY": format!("{delay:04x}"),
    });
    let initial = State {
        minted: 0,
        elapsed: 0,
        armed: 0,
    };
    let inst = Instance {
        template_hash: t.descriptor.template_hash.clone(),
        params: strings(&params, "params")?,
        genesis,
    };
    check_params(&inst)?;
    // The instance must derive: every value of its width and allowed by its role.
    let derived = t.model.derive(&inst.params, &initial.slots())?;
    Ok(json!({
        "instance": 2, "template_hash": t.descriptor.template_hash, "params": params,
        "slots": serde_json::to_value(initial.slots()).map_err(e)?, "genesis": genesis.to_string(),
        "address": t.descriptor.addresses(&derived.output_key)?,
    }))
}

fn run() -> Res<Value> {
    let a = Args::parse()?;
    match a.command.as_str() {
        "key" => cmd_key(&a),
        "instance" => cmd_instance(&a),
        "address" => cmd_address(&a),
        "arm-signature" => cmd_arm_signature(&a),
        "build" => cmd_build(&a),
        "follow" => cmd_follow(&a),
        "sign" => cmd_sign(&a),
        "sighash" => cmd_sighash(&a),
        _ => fail(USAGE),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(v) => {
            let _ = writeln!(
                std::io::stdout(),
                "{}",
                serde_json::to_string_pretty(&v).unwrap_or_default()
            );
            ExitCode::SUCCESS
        }
        Err(m) => {
            let _ = writeln!(std::io::stderr(), "mint-limiter: {m}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inst() -> Instance {
        let p = |k: &str, v: &str| (k.to_string(), v.to_string());
        Instance {
            template_hash: V1.template_hash.to_string(),
            params: [
                p(
                    "ASSET",
                    "54a2cfc4ecd61c94bc1e51000139ea528f2835365ce123e0e1abd6e1bb3cdb4f",
                ),
                p(
                    "TOKEN",
                    "3451dc1e07263404995266b7ba2df763bae70984936b6edf7bd149d913d2f874",
                ),
                p(
                    "OPERATOR_KEY",
                    "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
                ),
                p(
                    "COLD_KEY",
                    "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
                ),
                p("WINDOW", "0014"),
                p("ALLOWANCE", "00000000000003e8"),
                p("RECOVERY_DELAY", "0002"),
            ]
            .into_iter()
            .collect(),
            genesis: SimplicityNetwork::SequentiaTestnet.genesis_block_hash(),
        }
    }

    #[test]
    fn the_next_state_is_the_programs() {
        let i = inst();
        let s = |m, el| State {
            minted: m,
            elapsed: el,
            armed: 0,
        };
        assert_eq!(mint_next(&i, s(0, 0), 2, 500).ok(), Some(s(500, 2)));
        assert_eq!(mint_next(&i, s(500, 2), 2, 500).ok(), Some(s(1000, 4)));
        assert!(mint_next(&i, s(500, 2), 2, 501).is_err());
        // The window ends once ELAPSED and the age reach WINDOW (20 blocks).
        assert!(mint_next(&i, s(1000, 4), 15, 1).is_err());
        assert_eq!(mint_next(&i, s(1000, 4), 16, 1000).ok(), Some(s(1000, 0)));
        assert!(mint_next(&i, s(0, 0), 1, 1).is_err());
        assert!(mint_next(
            &i,
            State {
                armed: 1,
                ..s(0, 0)
            },
            2,
            1
        )
        .is_err());
    }

    #[test]
    fn instances_refuse_shared_keys_and_empty_limits() {
        let mut i = inst();
        i.params
            .insert("COLD_KEY".into(), i.params["OPERATOR_KEY"].clone());
        assert!(check_params(&i).is_err());
        let mut i = inst();
        i.params.insert("RECOVERY_DELAY".into(), "0000".into());
        assert!(check_params(&i).is_err());
        let mut i = inst();
        i.params.insert("WINDOW".into(), "0001".into());
        assert!(check_params(&i).is_err());
        assert!(check_params(&inst()).is_ok());
    }

    #[test]
    fn amounts_read_as_strings_and_small_numbers() {
        assert_eq!(
            atoms(&json!("18446744073709551615"), "x").ok(),
            Some(u64::MAX)
        );
        assert_eq!(atoms(&json!(1000), "x").ok(), Some(1000));
        assert_eq!(atoms(&json!("0"), "x").ok(), Some(0));
        assert!(atoms(&json!(9_007_199_254_740_993u64), "x").is_err());
        assert!(atoms(&json!("012"), "x").is_err());
        assert!(atoms(&json!("1.5"), "x").is_err());
        assert!(atoms(&json!("-1"), "x").is_err());
        assert!(atoms(&json!(null), "x").is_err());
        let s = State {
            minted: u64::MAX,
            elapsed: 3,
            armed: 0,
        };
        assert_eq!(State::from_json(&s.json()).ok(), Some(s));
    }

    #[test]
    fn the_template_is_the_pinned_one() {
        for (b, rel) in [(&V1, "../../templates/mint_limiter"), (&V2, "../../templates/mint_limiter_2")] {
            let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
            let d = Descriptor::load(&dir.join("descriptor.json")).unwrap();
            assert_eq!(d.template_hash, b.template_hash);
            d.validate(&dir).unwrap();
        }
    }

    #[test]
    fn the_built_in_template_is_the_checkouts() {
        let args = |values: BTreeMap<String, String>| Args {
            command: "build".to_string(),
            values,
            flags: Vec::new(),
        };
        for (b, rel) in [(&V1, "../../templates/mint_limiter"), (&V2, "../../templates/mint_limiter_2")] {
            let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
            let file = std::fs::read_to_string(dir.join(b.source_name)).unwrap();
            let built = builtin_sources(b).unwrap();
            assert_eq!(
                built[b.source_name],
                sequentia_contracts::expand(&file).unwrap()
            );
            let ver_args = BTreeMap::from([("version".to_string(), b.version.to_string())]);
            let t = template(&args(ver_args)).unwrap();
            assert_eq!(t.descriptor.template_hash, b.template_hash);
            let given = BTreeMap::from([("template".to_string(), dir.display().to_string())]);
            assert_eq!(template(&args(given)).unwrap().sources, t.sources);
        }
        assert_eq!(
            template(&args(BTreeMap::new())).unwrap().descriptor.template_hash,
            V2.template_hash
        );
    }

    #[test]
    fn v2_default_instance_builds_signs_arms_follows_and_refuses_prepopulated_witness() {
        use sequentia_contracts::simplicityhl::elements::secp256k1_zkp::Tweak;
        use sequentia_contracts::simplicityhl::elements::{
            AssetIssuance, LockTime, TxIn, TxInWitness,
        };

        let dir = std::env::temp_dir().join(format!("mint-limiter-v2-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let op_path = dir.join("op.words");
        let cold_path = dir.join("cold.words");
        let inst_path = dir.join("instance.json");

        let op_key = cmd_key(&Args {
            command: "key".into(),
            values: BTreeMap::from([("mnemonic-file".into(), op_path.display().to_string())]),
            flags: vec!["--new".into()],
        })
        .unwrap()["key"]
            .as_str()
            .unwrap()
            .to_string();
        let cold_key = cmd_key(&Args {
            command: "key".into(),
            values: BTreeMap::from([("mnemonic-file".into(), cold_path.display().to_string())]),
            flags: vec!["--new".into()],
        })
        .unwrap()["key"]
            .as_str()
            .unwrap()
            .to_string();

        let entropy = sha256::Midstate::from_byte_array([0x42; 32]);
        let asset = AssetId::from_entropy(entropy);
        let token = AssetId::reissuance_token_from_entropy(entropy, false);
        let fee_asset = AssetId::from_entropy(sha256::Midstate::from_byte_array([0x99; 32]));
        let genesis = SimplicityNetwork::SequentiaTestnet.genesis_block_hash();

        // Omitting --version defaults `instance` to V2.
        let created = cmd_instance(&Args {
            command: "instance".into(),
            values: BTreeMap::from([
                ("asset".into(), asset.to_string()),
                ("token".into(), token.to_string()),
                ("entropy".into(), hex(&entropy.to_byte_array())),
                ("operator-key".into(), op_key),
                ("cold-key".into(), cold_key),
                ("window".into(), "20".into()),
                ("allowance".into(), "1000".into()),
                ("recovery-delay".into(), "2".into()),
                ("genesis".into(), genesis.to_string()),
            ]),
            flags: Vec::new(),
        })
        .unwrap();
        assert_eq!(created["template_hash"], V2.template_hash);
        let mut saved = created.clone();
        saved.as_object_mut().unwrap().remove("address");
        std::fs::write(&inst_path, serde_json::to_string_pretty(&saved).unwrap()).unwrap();

        let addr0 = cmd_address(&Args {
            command: "address".into(),
            values: BTreeMap::from([("instance".into(), inst_path.display().to_string())]),
            flags: Vec::new(),
        })
        .unwrap();
        assert_eq!(addr0["template_hash"], V2.template_hash);
        let spk0 = Script::from(unhex(addr0["script_pubkey"].as_str().unwrap()).unwrap());

        let mk_out = |a: AssetId, v: u64, spk: Script| TxOut {
            asset: confidential::Asset::Explicit(a),
            value: confidential::Value::Explicit(v),
            nonce: confidential::Nonce::Null,
            script_pubkey: spk,
            witness: Default::default(),
        };
        let fund_tx = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![
                mk_out(token, 1, spk0),
                mk_out(fee_asset, 10_000, Script::from(vec![0x51])),
                mk_out(fee_asset, 10_000, Script::from(vec![0x51])),
            ],
        };
        let fund_hex = serialize_hex(&fund_tx);

        // 1. `build` mint on V2 + `follow`.
        let built_mint = build_request(
            &Args {
                command: "build".into(),
                values: BTreeMap::from([
                    ("instance".into(), inst_path.display().to_string()),
                    ("mnemonic-file".into(), op_path.display().to_string()),
                ]),
                flags: Vec::new(),
            },
            &json!({
                "path": "mint",
                "coin": {"tx": fund_hex, "vout": 0},
                "state": {"minted": "0", "elapsed": 0, "armed": 0},
                "entropy": hex(&entropy.to_byte_array()),
                "age": 2,
                "amount": "400",
                "mint_to": "51",
                "fee": {"coins": [{"tx": fund_hex, "vout": 1}], "atoms": "300", "change_to": "51"}
            }),
        )
        .unwrap();
        assert_eq!(built_mint["next_state"], json!({"minted": "400", "elapsed": 2, "armed": 0}));

        let followed_mint = follow_request(
            &Args {
                command: "follow".into(),
                values: BTreeMap::from([("instance".into(), inst_path.display().to_string())]),
                flags: Vec::new(),
            },
            &json!({
                "coin": {"tx": fund_hex, "vout": 0},
                "state": {"minted": "0", "elapsed": 0, "armed": 0},
                "tx": built_mint["hex"]
            }),
        )
        .unwrap();
        assert_eq!(followed_mint["path"], "mint");
        assert_eq!(followed_mint["minted"], "400");

        // 2. `sign` on V2 succeeds cleanly on an unsigned covenant input, and
        //    refuses a pre-populated witness on input 0 (such as `[0x50]`).
        let addr_after_sign = cmd_address(&Args {
            command: "address".into(),
            values: BTreeMap::from([
                ("instance".into(), inst_path.display().to_string()),
                ("state".into(), "400,2,0".into()),
            ]),
            flags: Vec::new(),
        })
        .unwrap();
        let spk_next =
            Script::from(unhex(addr_after_sign["script_pubkey"].as_str().unwrap()).unwrap());
        let mut ext_tx = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: OutPoint::new(fund_tx.txid(), 0),
                    is_pegin: false,
                    script_sig: Script::new(),
                    sequence: Sequence::from_consensus(2),
                    asset_issuance: AssetIssuance {
                        asset_blinding_nonce: Tweak::from_slice(&[1u8; 32]).unwrap(),
                        asset_entropy: entropy.to_byte_array(),
                        amount: confidential::Value::Explicit(400),
                        inflation_keys: confidential::Value::Null,
                        denomination: 8,
                    },
                    witness: TxInWitness::default(),
                },
                TxIn {
                    previous_output: OutPoint::new(fund_tx.txid(), 1),
                    is_pegin: false,
                    script_sig: Script::new(),
                    sequence: Sequence::MAX,
                    asset_issuance: AssetIssuance::default(),
                    witness: TxInWitness::default(),
                },
            ],
            output: vec![
                mk_out(token, 1, spk_next),
                mk_out(asset, 400, Script::from(vec![0x51])),
                mk_out(fee_asset, 9_700, Script::from(vec![0x51])),
                mk_out(fee_asset, 300, Script::new()),
            ],
        };
        let prevouts = json!([
            serialize_hex(&fund_tx.output[0]),
            serialize_hex(&fund_tx.output[1]),
        ]);
        let sign_args = Args {
            command: "sign".into(),
            values: BTreeMap::from([
                ("instance".into(), inst_path.display().to_string()),
                ("mnemonic-file".into(), op_path.display().to_string()),
            ]),
            flags: Vec::new(),
        };
        let signed = sign_request(
            &sign_args,
            &json!({
                "tx": serialize_hex(&ext_tx),
                "prevouts": prevouts,
                "state": {"minted": "0", "elapsed": 0, "armed": 0},
                "entropy": hex(&entropy.to_byte_array()),
            }),
        )
        .unwrap();
        assert_eq!(signed["witness"].as_array().unwrap().len(), 4);

        ext_tx.input[0].witness.script_witness = vec![vec![0x50, 0xaa]];
        let err = sign_request(
            &sign_args,
            &json!({
                "tx": serialize_hex(&ext_tx),
                "prevouts": prevouts,
                "state": {"minted": "0", "elapsed": 0, "armed": 0},
                "entropy": hex(&entropy.to_byte_array()),
            }),
        )
        .unwrap_err();
        assert!(err.contains("already carries a witness"), "unexpected error: {err}");

        // 3. `arm-signature`, `build` arm, and `follow` arm on V2.
        let arm_sig = cmd_arm_signature(&Args {
            command: "arm-signature".into(),
            values: BTreeMap::from([
                ("instance".into(), inst_path.display().to_string()),
                ("mnemonic-file".into(), cold_path.display().to_string()),
            ]),
            flags: Vec::new(),
        })
        .unwrap()["arm_signature"]
            .as_str()
            .unwrap()
            .to_string();
        let built_arm = build_request(
            &Args {
                command: "build".into(),
                values: BTreeMap::from([("instance".into(), inst_path.display().to_string())]),
                flags: Vec::new(),
            },
            &json!({
                "path": "arm",
                "coin": {"tx": built_mint["hex"], "vout": 0},
                "state": {"minted": "400", "elapsed": 2, "armed": 0},
                "arm_signature": arm_sig,
                "fee": {"coins": [{"tx": fund_hex, "vout": 2}], "atoms": "300", "change_to": "51"}
            }),
        )
        .unwrap();
        assert_eq!(built_arm["next_state"]["armed"], 1);
        let followed_arm = follow_request(
            &Args {
                command: "follow".into(),
                values: BTreeMap::from([("instance".into(), inst_path.display().to_string())]),
                flags: Vec::new(),
            },
            &json!({
                "coin": {"tx": built_mint["hex"], "vout": 0},
                "state": {"minted": "400", "elapsed": 2, "armed": 0},
                "tx": built_arm["hex"]
            }),
        )
        .unwrap();
        assert_eq!(followed_arm["path"], "arm");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn network_refuses_mainnet_and_liquid_and_accepts_testnet_or_regtest() {
        let testnet = inst();
        assert_eq!(network(&testnet).unwrap(), SimplicityNetwork::SequentiaTestnet);

        let mut custom = inst();
        custom.genesis = BlockHash::from_str(
            "1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap();
        assert!(matches!(
            network(&custom).unwrap(),
            SimplicityNetwork::SequentiaRegtest { genesis_hash, .. } if genesis_hash == custom.genesis
        ));

        for forbidden in [
            SEQUENTIA_MAINNET_PLACEHOLDER_GENESIS,
            BITCOIN_MAINNET_GENESIS,
        ] {
            let mut bad = inst();
            bad.genesis = BlockHash::from_str(forbidden).unwrap();
            assert!(network(&bad).is_err(), "must refuse {forbidden}");
        }
        for liquid in [
            SimplicityNetwork::Liquid.genesis_block_hash(),
            SimplicityNetwork::LiquidTestnet.genesis_block_hash(),
        ] {
            let mut bad = inst();
            bad.genesis = liquid;
            assert!(network(&bad).is_err(), "must refuse Liquid genesis {liquid}");
        }
    }
}
