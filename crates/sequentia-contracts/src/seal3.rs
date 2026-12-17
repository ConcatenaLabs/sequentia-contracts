//! Sealing a version 3 descriptor: compiling each Simplicity leaf's source
//! with the pinned compiler and writing what a reader checks, so that a reader
//! needs none of it. This is the repository's own sealer (`seqc descriptor
//! seal`); `docs/outside-builders.md` lists what any sealer computes, in order.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use serde_json::Value;

use simplicityhl::ast::ElementsJetHinter;
use simplicityhl::parse::ParseFromStrWithErrors;
use simplicityhl::simplicity::node::Inner;
use simplicityhl::simplicity::BitWriter;
use simplicityhl::{Arguments, UnstableFeatures};

use crate::descriptor::template_hash;
use crate::descriptor3::{base64_encode, milli_to_wu, read_program, Structure};
use crate::scan3::{self, ForeignProgramBounds, Scanned};
use crate::{hex, COMPILER_VERSION};

/// A program compiled for a version 3 leaf.
#[derive(Debug, Clone)]
pub struct Compiled3 {
    pub program: Vec<u8>,
    pub cmr: String,
    /// The witness nodes' names, in the order the encoding lists the nodes.
    pub witness_nodes: Vec<String>,
    /// Each witness node's inferred type, in the same order.
    pub witness_types: Vec<Structure>,
    pub max_cost_wu: u64,
    /// SHA-256 of the text compiled.
    pub source_sha256: String,
}

/// Compiles a source whose helper includes are resolved, and names each
/// witness node of its encoding.
///
/// The names come from walking the compiler's named program beside the
/// program decoded from its own encoding, by position from the root: the
/// decoded program has one node per encoded node, so each witness node of
/// the encoding is reached and named.
///
/// # Errors
/// When the source does not compile, or one encoded witness node would take
/// two names.
pub fn compile3(text: &str) -> Result<Compiled3, String> {
    crate::refuse_includes(text)?;
    let mut diagnostics = simplicityhl::error::DiagnosticManager::default();
    let parsed = simplicityhl::parse::Program::parse_from_str_with_errors(
        0,
        text,
        &UnstableFeatures::none(),
        &mut diagnostics,
    )
    .ok_or_else(|| diagnostics.to_string())?;
    let ast = simplicityhl::ast::Program::analyze(&parsed, Box::new(ElementsJetHinter::new()))
        .map_err(|d| d.to_string())?;
    let named = ast
        .compile(Arguments::default(), false, Box::new(ElementsJetHinter::new()))
        .map_err(|d| d.to_string())?;

    let mut program = Vec::new();
    {
        let sink: &mut dyn std::io::Write = &mut program;
        let mut w = BitWriter::new(sink);
        simplicityhl::simplicity::encode::encode_program(named.as_ref(), &mut w)
            .map_err(|e| e.to_string())?;
        w.flush_all().map_err(|e| e.to_string())?;
    }
    // The same encoding the compiler's own interface gives.
    let compiled = crate::compile_expanded(text, Arguments::default())?;
    if compiled.commit().to_vec_without_witness() != program {
        return Err("the named program encodes differently from the compiled one".into());
    }

    let decoded = crate::budget::utility(|| {
        scan3::decode_with_bounds(&program, true, true, false, &ForeignProgramBounds::DEFAULT)
            .map_err(|e| format!("the compiled program does not decode: {e}"))
    })?;
    let mut order: Vec<Option<usize>> = vec![None; decoded.nodes.len()];
    for (k, &idx) in decoded.witness_indices.iter().enumerate() {
        order[idx] = Some(k);
    }
    let mut names: Vec<Option<String>> = vec![None; decoded.witness_indices.len()];
    let root_idx = decoded
        .nodes
        .len()
        .checked_sub(1)
        .ok_or("the compiled program has no node")?;
    let mut stack: Vec<(&simplicityhl::named::CommitNode, usize)> =
        vec![(named.as_ref(), root_idx)];
    let mut seen = BTreeSet::new();
    let is_hidden = |i: usize| matches!(decoded.nodes.get(i), Some(Scanned::Hidden(_)));
    while let Some((n, di)) = stack.pop() {
        if !seen.insert((n as *const _ as usize, di)) {
            continue;
        }
        let d = decoded.nodes.get(di).ok_or("a node index is out of range")?;
        match (n.inner(), d) {
            (Inner::Witness(name), Scanned::Witness) => {
                let k = order[di].ok_or("a witness node was not indexed")?;
                let name: &str = name.as_ref();
                match &names[k] {
                    Some(prev) if prev != name => {
                        return Err(format!(
                            "witness node {k} would be named both {prev} and {name}"
                        ))
                    }
                    _ => names[k] = Some(name.to_string()),
                }
            }
            (Inner::InjL(a), Scanned::InjL(b))
            | (Inner::InjR(a), Scanned::InjR(b))
            | (Inner::Take(a), Scanned::Take(b))
            | (Inner::Drop(a), Scanned::Drop(b)) => stack.push((a, *b)),
            (Inner::Comp(a, b), Scanned::Comp(c, d2))
            | (Inner::Pair(a, b), Scanned::Pair(c, d2)) => {
                stack.push((a, *c));
                stack.push((b, *d2));
            }
            (Inner::Case(a, b), Scanned::Case(c, d2)) if !is_hidden(*c) && !is_hidden(*d2) => {
                stack.push((a, *c));
                stack.push((b, *d2));
            }
            (Inner::AssertL(a, _), Scanned::Case(c, d2)) if is_hidden(*d2) => stack.push((a, *c)),
            (Inner::AssertR(_, b), Scanned::Case(c, d2)) if is_hidden(*c) => stack.push((b, *d2)),
            (Inner::Iden, Scanned::Iden)
            | (Inner::Unit, Scanned::Unit)
            | (Inner::Fail(_), Scanned::Fail(_))
            | (Inner::Jet(_), Scanned::Jet(_))
            | (Inner::Word(_), Scanned::Word(_)) => {}
            _ => return Err("the decoded program differs from the compiled one".into()),
        }
    }
    let witness_nodes = names
        .into_iter()
        .enumerate()
        .map(|(k, n)| n.ok_or_else(|| format!("witness node {k} was not reached")))
        .collect::<Result<Vec<_>, _>>()?;
    let facts = read_program(&program)?;
    Ok(Compiled3 {
        cmr: facts.cmr,
        max_cost_wu: milli_to_wu(facts.cost_milli),
        witness_types: facts.witness_types,
        program,
        witness_nodes,
        source_sha256: hex(
            simplicityhl::elements::hashes::sha256::Hash::hash(text.as_bytes()).as_ref(),
        ),
    })
}

use simplicityhl::elements::hashes::Hash as _;

/// Fills in a version 3 descriptor's computed fields: for each Simplicity leaf
/// that names a source, its program, root, witness node names, cost bound,
/// source hash and compiler; then the template hash. `read` gives a source's
/// text with its helper includes resolved.
///
/// # Errors
/// When a source cannot be read or compiled.
pub fn seal_value(
    d: &mut Value,
    read: &mut dyn FnMut(&str) -> Result<String, String>,
) -> Result<(), String> {
    crate::budget::utility(|| {
        fn walk(
            node: &mut Value,
            read: &mut dyn FnMut(&str) -> Result<String, String>,
        ) -> Result<(), String> {
            if let Some(children) = node.get_mut("branch").and_then(Value::as_array_mut) {
                for c in children {
                    walk(c, read)?;
                }
                return Ok(());
            }
            let name = node.get("leaf").and_then(Value::as_str).unwrap_or("").to_string();
            if let Some(s) = node.get_mut("simplicity") {
                let Some(source) = s.get("source").and_then(Value::as_str).map(str::to_string) else {
                    return Ok(());
                };
                let text = read(&source)?;
                let c = compile3(&text).map_err(|e| format!("leaf {name}: {e}"))?;
                // Each declared type is the one the program gives the name: the
                // written type, with `()` for any part the program never reads.
                if let Some(ws) = s.get_mut("witness").and_then(Value::as_array_mut) {
                    for w in ws {
                        let Some(wname) = w.get("name").and_then(Value::as_str).map(str::to_string) else {
                            continue;
                        };
                        let Some(written) = w.get("type").and_then(Value::as_str).map(str::to_string) else {
                            continue;
                        };
                        let inferred: Vec<&Structure> = c
                            .witness_nodes
                            .iter()
                            .zip(&c.witness_types)
                            .filter(|(n, _)| **n == wname)
                            .map(|(_, t)| t)
                            .collect();
                        let Some(&first) = inferred.first() else { continue };
                        if inferred.iter().any(|t| t.tmr() != first.tmr()) {
                            return Err(format!("leaf {name}: witness {wname}'s nodes have two types"));
                        }
                        let ty = crate::descriptor3::parse_type(&written)?;
                        let Some(narrowed) = crate::descriptor3::narrow_type(&ty, first)? else {
                            return Err(format!(
                                "leaf {name}: witness {wname}: no type of the grammar has the type the program gives it, {}",
                                crate::descriptor3::structure_brief(first)?
                            ));
                        };
                        w["type"] = narrowed.to_string().into();
                    }
                }
                s["program"] = base64_encode(&c.program).into();
                s["cmr"] = c.cmr.into();
                s["witness_nodes"] = c.witness_nodes.into();
                s["max_cost_wu"] = c.max_cost_wu.into();
                s["source_sha256"] = c.source_sha256.into();
                s["compiler"] = serde_json::json!({"name": "simplicityhl", "version": COMPILER_VERSION});
            }
            Ok(())
        }
        walk(&mut d["template"]["tree"], read)?;
        let hash = template_hash(&d["template"]);
        d["template_hash"] = hash.into();
        Ok(())
    })
}

/// Seals the version 3 descriptor at `path`, reading sources beside it.
///
/// # Errors
/// When the file or a source cannot be read, or a source does not compile.
pub fn seal_file(path: &Path) -> Result<String, String> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let text = crate::descriptor::read_file_text(path)?;
    let mut d = crate::descriptor::parse_descriptor_json(text.as_bytes())?;
    seal_value(&mut d, &mut |source| {
        let p = dir.join(source);
        let raw = crate::descriptor::read_source(&p)?;
        crate::expand(&raw)
    })?;
    Ok(pretty(&d))
}

/// Checks that each Simplicity leaf naming a source carries what that source
/// compiles to with the pinned compiler. This is the repository's check of
/// its own templates; a reader takes the program as given.
///
/// # Errors
/// When one does not.
pub fn check_sources(d: &Value, dir: &Path) -> Result<(), String> {
    crate::budget::utility(|| {
        let mut sealed = d.clone();
        seal_value(&mut sealed, &mut |source| {
            let p = dir.join(source);
            let raw = crate::descriptor::read_source(&p)?;
            crate::expand(&raw)
        })?;
        if &sealed != d {
            return Err("a leaf's program, root, witness nodes or cost differ from what its source compiles to (seqc descriptor seal)".into());
        }
        Ok(())
    })
}

/// A descriptor written as the repository writes its files: two-space indent,
/// keys in their order, and a final newline.
#[must_use]
pub fn pretty(v: &Value) -> String {
    let mut s = serde_json::to_string_pretty(v).expect("JSON");
    s.push('\n');
    s
}

/// Values used by the vector builder.
pub type Values = BTreeMap<String, String>;

/// An `Arc` of a compiled program, for callers that keep several.
pub type Shared = Arc<Compiled3>;
