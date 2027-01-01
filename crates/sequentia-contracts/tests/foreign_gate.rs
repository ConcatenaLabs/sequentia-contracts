//! Verification of zero upstream library decoding or type inference in reading
//! paths, cross-checks against every compiled template and spend vector, and
//! unit/integration tests for `gate_foreign_program`.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::Value;

use sequentia_contracts::descriptor3::{
    base64_decode, read_program, read_pruned_cost, Structure,
};
use sequentia_contracts::{
    gate_foreign_program, template, zero_arguments, ForeignProgramBounds, ForeignProgramError,
};
use simplicityhl::simplicity::dag::{DagLike, InternalSharing};
use simplicityhl::simplicity::encode::encode_natural;
use simplicityhl::simplicity::jet::{Elements, Jet};
use simplicityhl::simplicity::node::{
    ConstructNode, CoreConstructible, Inner, JetConstructible, WitnessConstructible,
};
use simplicityhl::simplicity::types::{Context, Final};
use simplicityhl::simplicity::{
    BitIter, BitWriter, Cmr, CommitNode, Cost, RedeemNode, Value as SValue,
};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn parse_cost_milli(cost: Cost) -> u64 {
    let s = format!("{cost:?}");
    s.trim_start_matches("Cost(")
        .trim_end_matches(')')
        .parse()
        .expect("Cost(n)")
}

fn library_commit_bound(node: &CommitNode) -> u64 {
    const CAP: u64 = 0xffff_ffff;
    const OH: u64 = 100;
    let wc = |t: &Final| (t.bit_width() as u64).min(CAP);
    let mut cost: HashMap<*const CommitNode, u64> = HashMap::new();
    let mut last = 0u64;
    for item in node.post_order_iter::<InternalSharing>() {
        let n = item.node;
        let arrow = n.arrow();
        let g = |c: &Arc<CommitNode>| cost[&(c.as_ref() as *const CommitNode)];
        let c = match n.inner() {
            Inner::Fail(_) | Inner::Disconnect(..) => 0,
            Inner::Iden => OH.saturating_add(wc(&arrow.source)),
            Inner::Unit => OH,
            Inner::Witness(_) | Inner::Word(_) => OH.saturating_add(wc(&arrow.target)),
            Inner::Jet(j) => OH.saturating_add(parse_cost_milli(j.cost())),
            Inner::InjL(a) | Inner::InjR(a) | Inner::Take(a) | Inner::Drop(a) => {
                OH.saturating_add(g(a))
            }
            Inner::AssertL(a, _) | Inner::AssertR(_, a) => OH.saturating_add(g(a)),
            Inner::Case(a, b) => OH.saturating_add(g(a).max(g(b))),
            Inner::Pair(a, b) => OH.saturating_add(g(a)).saturating_add(g(b)),
            Inner::Comp(a, b) => OH
                .saturating_add(wc(&a.arrow().target))
                .saturating_add(g(a))
                .saturating_add(g(b)),
        };
        last = c.min(CAP);
        cost.insert(n as *const CommitNode, last);
    }
    last
}

fn assert_structure_matches_final(ours: &Structure, theirs: &Final, where_: &str) {
    let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut stack = vec![(ours.clone(), theirs)];
    while let Some((o, t)) = stack.pop() {
        assert_eq!(
            o.tmr(),
            t.tmr().to_byte_array(),
            "{where_}: TMR mismatch"
        );
        if !seen.insert(o.tmr()) {
            continue;
        }
        assert_eq!(
            o.bit_width(),
            t.bit_width() as u64,
            "{where_}: bit_width mismatch"
        );
        assert_eq!(
            o.is_unit(),
            t.is_unit(),
            "{where_}: unit kind mismatch"
        );
        match (o.as_sum(), t.as_sum()) {
            (Some((oa, ob)), Some((ta, tb))) => {
                stack.push((ob, tb));
                stack.push((oa, ta));
            }
            (None, None) => {}
            _ => panic!("{where_}: sum shape mismatch"),
        }
        match (o.as_product(), t.as_product()) {
            (Some((oa, ob)), Some((ta, tb))) => {
                stack.push((ob, tb));
                stack.push((oa, ta));
            }
            (None, None) => {}
            _ => panic!("{where_}: product shape mismatch"),
        }
    }
}

fn check_committed_program_against_library(where_: &str, bytes: &[u8]) {
    let summary = gate_foreign_program(bytes, None, &ForeignProgramBounds::DEFAULT)
        .unwrap_or_else(|e| panic!("{where_}: gate_foreign_program failed: {e}"));
    let facts = read_program(bytes)
        .unwrap_or_else(|e| panic!("{where_}: read_program failed: {e}"));
    let commit = CommitNode::decode::<_, Elements>(BitIter::from(bytes))
        .unwrap_or_else(|e| panic!("{where_}: CommitNode::decode failed: {e}"));

    assert_eq!(summary.cmr, commit.cmr(), "{where_}: CMR mismatch");
    assert_eq!(
        facts.cmr,
        sequentia_contracts::hex(commit.cmr().as_ref()),
        "{where_}: hex CMR mismatch"
    );
    assert_eq!(summary.ih_root, commit.ihr(), "{where_}: IHR mismatch");
    assert_eq!(
        facts.fail_at_zero_milli,
        library_commit_bound(&commit),
        "{where_}: unpruned cost bound mismatch"
    );
    assert!(summary.steps > 0, "{where_}: zero steps charged");
    assert!(summary.node_count > 0, "{where_}: zero nodes");
    assert!(summary.node_depth >= 1, "{where_}: zero node depth");
    assert!(summary.max_type_depth >= 1, "{where_}: zero type depth");

    let lib_witness_types: Vec<Arc<Final>> = commit
        .as_ref()
        .post_order_iter::<InternalSharing>()
        .filter_map(|item| match item.node.inner() {
            simplicityhl::simplicity::node::Inner::Witness(..) => {
                Some(Arc::clone(&item.node.arrow().target))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        summary.witness_types.len(),
        lib_witness_types.len(),
        "{where_}: witness count mismatch"
    );
    assert_eq!(
        facts.witness_types.len(),
        lib_witness_types.len(),
        "{where_}: read_program witness count mismatch"
    );
    for (idx, ((ours, from_read), theirs)) in summary
        .witness_types
        .iter()
        .zip(&facts.witness_types)
        .zip(&lib_witness_types)
        .enumerate()
    {
        assert_eq!(ours, from_read, "{where_} witness {idx}: summary vs read_program");
        assert_structure_matches_final(
            ours,
            theirs,
            &format!("{where_} witness {idx}"),
        );
    }
}

fn collect_v3_simplicity_leaves(node: &Value, out: &mut Vec<(String, Vec<u8>)>) {
    if let Some(branch) = node.get("branch").and_then(Value::as_array) {
        for child in branch {
            collect_v3_simplicity_leaves(child, out);
        }
        return;
    }
    if let Some(sim) = node.get("simplicity") {
        let leaf = node["leaf"].as_str().unwrap_or("leaf").to_string();
        let prog = base64_decode(sim["program"].as_str().expect("program base64"))
            .expect("valid base64");
        out.push((leaf, prog));
    }
}

// `seal3.rs` compiles `.simf` sources via `simplicityhl` during authoring and
// sealing, whereas `scan3.rs`, `descriptor3.rs`, `budget.rs`, `api.rs`, and
// `seal3.rs`'s reading paths perform zero upstream library decoding or type
// inference.
#[test]
fn zero_library_decode_or_inference_in_readings() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let forbidden_reader = [
        "ConstructNode",
        "RedeemNode",
        "CommitNode",
        "finalize_types",
        "finalize_unpruned",
        "finalize_pruned",
        "types::Final",
        "::Final",
        "types::Context",
        "with_context",
        "is_shared_as",
        "simplicity::Word",
        "to_final",
    ];
    for file in ["descriptor3.rs", "scan3.rs", "budget.rs", "api.rs"] {
        let text = std::fs::read_to_string(src.join(file)).expect(file);
        for symbol in forbidden_reader {
            assert!(
                !text.contains(symbol),
                "{file} still references `{symbol}`"
            );
        }
    }

    let seal_text = std::fs::read_to_string(src.join("seal3.rs")).expect("seal3.rs");
    for symbol in [
        "ConstructNode",
        "RedeemNode",
        "CommitNode::decode",
        "simplicity::CommitNode",
        "finalize_types",
        "finalize_unpruned",
        "finalize_pruned",
        "types::Final",
        "::Final",
        "types::Context",
        "with_context",
        "is_shared_as",
        "simplicity::Word",
        "to_final",
    ] {
        assert!(
            !seal_text.contains(symbol),
            "seal3.rs still references `{symbol}`"
        );
    }
}

#[test]
fn every_compiled_template_agrees_with_library_roots_types_widths_and_costs() {
    let templates_dir = repo_root().join("templates");
    let mut simf_count = 0usize;
    let mut v3_leaf_count = 0usize;

    let mut entries: Vec<PathBuf> = std::fs::read_dir(&templates_dir)
        .expect("templates dir")
        .map(|e| e.expect("dir entry").path())
        .collect();
    entries.sort();

    for dir in entries {
        if !dir.is_dir() {
            continue;
        }
        let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
            .expect("template subdir")
            .map(|e| e.expect("file entry").path())
            .collect();
        files.sort();

        for path in &files {
            if path.extension().and_then(|e| e.to_str()) == Some("simf") {
                let raw = std::fs::read_to_string(path).expect("read .simf");
                let tp = template(&raw).expect("parse template");
                let args = zero_arguments(&tp);
                let compiled = tp
                    .instantiate(args, false)
                    .unwrap_or_else(|e| panic!("{}: compile failed: {e}", path.display()));
                let bytes = compiled.commit().to_vec_without_witness();
                check_committed_program_against_library(
                    &path.strip_prefix(repo_root()).unwrap_or(path).display().to_string(),
                    &bytes,
                );
                simf_count += 1;
            }
        }

        let v3_path = dir.join("descriptor.v3.json");
        if v3_path.exists() {
            let v: Value = serde_json::from_str(
                &std::fs::read_to_string(&v3_path).expect("read descriptor.v3.json"),
            )
            .expect("parse descriptor.v3.json");
            let mut leaves = Vec::new();
            collect_v3_simplicity_leaves(&v["template"]["tree"], &mut leaves);
            for (leaf_name, bytes) in leaves {
                let label = format!(
                    "{}:{leaf_name}",
                    v3_path
                        .strip_prefix(repo_root())
                        .unwrap_or(&v3_path)
                        .display()
                );
                check_committed_program_against_library(&label, &bytes);
                v3_leaf_count += 1;
            }
        }
    }

    assert_eq!(
        simf_count, 40,
        "expected 40 .simf templates, checked {simf_count}"
    );
    assert_eq!(
        v3_leaf_count, 12,
        "expected 12 v3 Simplicity leaves, checked {v3_leaf_count}"
    );

    // Also check all valid committed programs without raw Fail nodes in programs.json.
    let programs_json: Value = serde_json::from_str(
        &std::fs::read_to_string(repo_root().join("docs/descriptor-vectors/programs.json"))
            .expect("programs.json"),
    )
    .expect("parse programs.json");
    let mut vec_checked = 0usize;
    for p in programs_json["programs"].as_array().expect("programs array") {
        if p.get("refused").is_some() {
            continue;
        }
        let bytes = base64_decode(p["program"].as_str().expect("program")).expect("base64");
        if CommitNode::decode::<_, Elements>(BitIter::from(&bytes[..])).is_ok() {
            check_committed_program_against_library(
                &format!("programs.json:{}", p["name"].as_str().unwrap_or("?")),
                &bytes,
            );
            vec_checked += 1;
        }
    }
    assert!(vec_checked >= 10, "checked {vec_checked} programs.json entries");
}

#[test]
fn every_vector_spend_agrees_with_library_redeem_decode_ihr_and_cost() {
    let vec_dir = repo_root().join("docs/descriptor-vectors");
    let mut valid_spends = 0usize;
    let mut rejected_spends = 0usize;

    for file in ["stacks.json", "walk.json", "continues.json"] {
        let v: Value = serde_json::from_str(
            &std::fs::read_to_string(vec_dir.join(file)).expect(file),
        )
        .expect("json");
        for c in v["cases"].as_array().expect("cases") {
            let stack: Vec<Vec<u8>> = c["stack"]
                .as_array()
                .expect("stack")
                .iter()
                .map(|s| unhex(s.as_str().expect("hex str")))
                .collect();
            if stack.len() < 4 {
                continue;
            }
            let witness = &stack[0];
            let program = &stack[1];
            let label = format!("{file}:{}", c["name"].as_str().unwrap_or("?"));

            let gate_res =
                gate_foreign_program(program, Some(witness), &ForeignProgramBounds::DEFAULT);
            let redeem_res = RedeemNode::decode::<_, _, Elements>(
                BitIter::from(program.as_slice()),
                BitIter::from(witness.as_slice()),
            );

            assert_eq!(
                gate_res.is_ok(),
                redeem_res.is_ok(),
                "{label}: gate={gate_res:?}, redeem={:?}",
                redeem_res.as_ref().err()
            );

            if let (Ok(summary), Ok(redeem)) = (gate_res, redeem_res) {
                assert_eq!(summary.cmr, redeem.cmr(), "{label}: CMR mismatch");
                assert_eq!(
                    summary.ih_root,
                    Some(redeem.ihr()),
                    "{label}: redeem IHR mismatch"
                );
                assert_eq!(
                    summary.estimated_cost,
                    parse_cost_milli(redeem.bounds().cost),
                    "{label}: redeem cost mismatch"
                );
                let lib_witness_types: Vec<Arc<Final>> = redeem
                    .as_ref()
                    .post_order_iter::<InternalSharing>()
                    .filter_map(|item| match item.node.inner() {
                        simplicityhl::simplicity::node::Inner::Witness(..) => {
                            Some(Arc::clone(&item.node.arrow().target))
                        }
                        _ => None,
                    })
                    .collect();
                assert_eq!(
                    summary.witness_types.len(),
                    lib_witness_types.len(),
                    "{label}: witness count mismatch"
                );
                for (i, (ours, theirs)) in summary
                    .witness_types
                    .iter()
                    .zip(&lib_witness_types)
                    .enumerate()
                {
                    assert_structure_matches_final(ours, theirs, &format!("{label} witness {i}"));
                }
                valid_spends += 1;
            } else {
                rejected_spends += 1;
            }
        }
    }

    assert!(
        valid_spends >= 20,
        "expected at least 20 valid vector spends, checked {valid_spends}"
    );
    assert!(
        rejected_spends >= 2,
        "expected rejected malformed/unshared vector spends, checked {rejected_spends}"
    );
}

#[test]
fn jet_polish_parser_matches_library_final_types_for_all_elements_jets() {
    type CNode<'a> = Arc<ConstructNode<'a>>;

    for jet in Elements::ALL {
        let bytes = Context::with_context(|ctx| {
            let sel = CNode::witness(&ctx, None);
            let w_src = CNode::witness(&ctx, None);
            let w_tgt = CNode::witness(&ctx, None);
            let j_node = CNode::jet(&ctx, &jet);
            let call = CNode::comp(&w_src, &j_node).expect("comp(w_src, jet)");
            let both = CNode::pair(&call, &w_tgt).expect("pair(call, w_tgt)");
            let input = CNode::pair(&sel, &both).expect("pair(sel, both)");

            let iden_l = CNode::iden(&ctx);
            let take_l = CNode::take(&iden_l);
            let left_arm = CNode::drop_(&take_l);

            let iden_r = CNode::iden(&ctx);
            let drop_r = CNode::drop_(&iden_r);
            let right_arm = CNode::drop_(&drop_r);

            let pick = CNode::case(&left_arm, &right_arm).expect("case");
            let end = CNode::comp(&pick, &CNode::unit(&ctx)).expect("comp(pick, unit)");
            let root = CNode::comp(&input, &end).expect("root");
            root.finalize_types()
                .expect("finalize jet harness")
                .to_vec_without_witness()
        });

        let summary = gate_foreign_program(&bytes, None, &ForeignProgramBounds::DEFAULT)
            .unwrap_or_else(|e| panic!("jet {jet:?}: gate failed: {e}"));
        let commit = CommitNode::decode::<_, Elements>(BitIter::from(bytes.as_slice()))
            .unwrap_or_else(|e| panic!("jet {jet:?}: CommitNode::decode failed: {e}"));
        assert_eq!(summary.cmr, commit.cmr(), "jet {jet:?}: CMR mismatch");
        assert_eq!(
            summary.estimated_cost,
            library_commit_bound(&commit),
            "jet {jet:?}: cost mismatch"
        );
        assert_eq!(summary.witness_types.len(), 3, "jet {jet:?}");
        let want_src = jet.source_ty().to_final();
        let want_tgt = jet.target_ty().to_final();
        assert_structure_matches_final(
            &summary.witness_types[1],
            &want_src,
            &format!("jet {jet:?} source"),
        );
        assert_structure_matches_final(
            &summary.witness_types[2],
            &want_tgt,
            &format!("jet {jet:?} target"),
        );
    }
}

/// Helper to build raw encoded bitstreams for malformed/non-canonical DAG tests.
fn encode_bits<F: FnOnce(&mut BitWriter<&mut dyn std::io::Write>)>(f: F) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let sink: &mut dyn std::io::Write = &mut out;
        let mut w = BitWriter::new(sink);
        f(&mut w);
        w.flush_all().expect("flush");
    }
    out
}

#[test]
fn malformed_bitstreams_and_non_canonical_dags_are_rejected() {
    let bounds = ForeignProgramBounds::DEFAULT;

    // 1. Empty slice.
    assert!(matches!(
        gate_foreign_program(&[], None, &bounds),
        Err(ForeignProgramError::Malformed(_))
    ));

    // 2. Single `Unit` node is valid and has `ih_root: Some(...)`.
    let unit_prog = encode_bits(|w| {
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b01001, 5).unwrap(); // Unit
    });
    let unit_ok = gate_foreign_program(&unit_prog, None, &bounds).expect("single unit");
    let lib_unit = CommitNode::decode::<_, Elements>(BitIter::from(unit_prog.as_slice())).unwrap();
    assert_eq!(unit_ok.cmr, lib_unit.cmr());
    assert_eq!(unit_ok.ih_root, lib_unit.ihr());

    // 3. Non-zero padding bits in final byte of a valid 1-node program.
    let mut bad_pad = unit_prog.clone();
    *bad_pad.last_mut().unwrap() |= 1;
    assert!(matches!(
        gate_foreign_program(&bad_pad, None, &bounds),
        Err(ForeignProgramError::Malformed(_))
    ));

    // 4. Extra trailing byte after valid program.
    let mut trailing = unit_prog.clone();
    trailing.push(0x00);
    assert!(matches!(
        gate_foreign_program(&trailing, None, &bounds),
        Err(ForeignProgramError::Malformed(_))
    ));

    // 5. Truncated natural / node count claiming 50 nodes with 1 byte.
    let truncated = encode_bits(|w| {
        encode_natural(50, w).unwrap();
    });
    assert!(matches!(
        gate_foreign_program(&truncated, None, &bounds),
        Err(ForeignProgramError::Malformed(_))
    ));

    // 6. Child delta referring past index 0 (`InjL` at index 0 with delta 1).
    let bad_child = encode_bits(|w| {
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b00100, 5).unwrap(); // InjL
        encode_natural(1, w).unwrap();
    });
    assert!(matches!(
        gate_foreign_program(&bad_child, None, &bounds),
        Err(ForeignProgramError::Malformed(_))
    ));

    // 7. Disconnect node tag (`00011`) and reserved code (`01011` = `0x2c`).
    let disconnect_bin = encode_bits(|w| {
        encode_natural(2, w).unwrap();
        w.write_bits_be(0b01001, 5).unwrap(); // 0: Unit
        w.write_bits_be(0b00011, 5).unwrap(); // 1: Disconnect
        encode_natural(1, w).unwrap();
        encode_natural(1, w).unwrap();
    });
    assert!(matches!(
        gate_foreign_program(&disconnect_bin, None, &bounds),
        Err(ForeignProgramError::Malformed(m)) if m == "the program has a disconnect node"
    ));

    let reserved_code = encode_bits(|w| {
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b01011, 5).unwrap();
    });
    assert_eq!(reserved_code, vec![0x2c]);
    assert!(matches!(
        gate_foreign_program(&reserved_code, None, &bounds),
        Err(ForeignProgramError::Malformed(m)) if m == "the program does not decode: a reserved code"
    ));
    assert!(matches!(
        gate_foreign_program(&reserved_code, Some(&[]), &bounds),
        Err(ForeignProgramError::Malformed(m)) if m == "the program does not decode: a reserved code"
    ));
    let read_reserved_err = read_program(&reserved_code).unwrap_err();
    assert_eq!(read_reserved_err, "the program does not decode: a reserved code");
    let read_disconnect_err = read_program(&disconnect_bin).unwrap_err();
    assert_eq!(read_disconnect_err, "the program has a disconnect node");

    // 8. Unreachable dead node (`[Iden, Unit]`: node 0 is never referenced).
    let dead_node = encode_bits(|w| {
        encode_natural(2, w).unwrap();
        w.write_bits_be(0b01000, 5).unwrap(); // 0: Iden
        w.write_bits_be(0b01001, 5).unwrap(); // 1: Unit (root)
    });
    assert!(matches!(
        gate_foreign_program(&dead_node, None, &bounds),
        Err(ForeignProgramError::Malformed(m)) if m.contains("canonical order")
    ));

    // 9. Non-canonical post-order: right child encoded before left child
    // (`[Unit, Iden, Comp(Iden=1, Unit=0)]`: delta_left=1 (idx 1), delta_right=2 (idx 0)).
    let swapped_order = encode_bits(|w| {
        encode_natural(3, w).unwrap();
        w.write_bits_be(0b01001, 5).unwrap(); // 0: Unit
        w.write_bits_be(0b01000, 5).unwrap(); // 1: Iden
        w.write_bits_be(0b00000, 5).unwrap(); // 2: Comp(1, 0)
        encode_natural(1, w).unwrap(); // left = 2 - 1 = 1
        encode_natural(2, w).unwrap(); // right = 2 - 2 = 0
    });
    assert!(matches!(
        gate_foreign_program(&swapped_order, None, &bounds),
        Err(ForeignProgramError::Malformed(m)) if m.contains("canonical order")
    ));

    // 10. Hidden node at root, hidden node under InjL, and Case with two Hidden children.
    let hidden_root = encode_bits(|w| {
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b0110, 4).unwrap();
        for b in Cmr::unit().as_ref() {
            w.write_bits_be(u64::from(*b), 8).unwrap();
        }
    });
    assert!(matches!(
        gate_foreign_program(&hidden_root, None, &bounds),
        Err(ForeignProgramError::Malformed(_))
    ));

    let hidden_under_injl = encode_bits(|w| {
        encode_natural(2, w).unwrap();
        w.write_bits_be(0b0110, 4).unwrap();
        for b in Cmr::unit().as_ref() {
            w.write_bits_be(u64::from(*b), 8).unwrap();
        }
        w.write_bits_be(0b00100, 5).unwrap(); // InjL(0)
        encode_natural(1, w).unwrap();
    });
    assert!(matches!(
        gate_foreign_program(&hidden_under_injl, None, &bounds),
        Err(ForeignProgramError::Malformed(_))
    ));

    let case_both_hidden = encode_bits(|w| {
        encode_natural(3, w).unwrap();
        w.write_bits_be(0b0110, 4).unwrap();
        for b in Cmr::unit().as_ref() {
            w.write_bits_be(u64::from(*b), 8).unwrap();
        }
        w.write_bits_be(0b0110, 4).unwrap();
        for b in Cmr::iden().as_ref() {
            w.write_bits_be(u64::from(*b), 8).unwrap();
        }
        w.write_bits_be(0b00001, 5).unwrap(); // Case(0, 1)
        encode_natural(2, w).unwrap();
        encode_natural(1, w).unwrap();
    });
    assert!(matches!(
        gate_foreign_program(&case_both_hidden, None, &bounds),
        Err(ForeignProgramError::Malformed(_))
    ));

    // 11. Duplicate Hidden(cmr) nodes in two Cases -> NonMaximalSharing.
    let dup_hidden = encode_bits(|w| {
        // 0: Witness, 1: Unit, 2: Pair(0, 1),
        // 3: Unit, 4: Hidden(H), 5: Case(3, 4),
        // 6: Hidden(H), 7: Case(5, 6), 8: Comp(2, 7)
        // Wait: 5 is Case(3, 4): (1+1)*1 -> 1; to feed two cases with same Hidden(H):
        // 0: Witness, 1: Unit, 2: Hidden(H), 3: Case(1, 2),
        // 4: Hidden(H), 5: Case(1_or_3...), let's use Pair of two Cases:
        // 0: Witness, 1: Unit, 2: Hidden(H), 3: Case(1, 2), 4: Comp(0, 3),
        // 5: Witness, 6: Hidden(H), 7: Case(1, 6), 8: Comp(5, 7),
        // 9: Pair(4, 8), 10: Comp(9, 1)
        let h = Cmr::unit();
        encode_natural(11, w).unwrap();
        w.write_bits_be(0b0111, 4).unwrap(); // 0: Witness
        w.write_bits_be(0b01001, 5).unwrap(); // 1: Unit
        w.write_bits_be(0b0110, 4).unwrap(); // 2: Hidden(H)
        for &b in h.as_ref() {
            w.write_bits_be(u64::from(b), 8).unwrap();
        }
        w.write_bits_be(0b00001, 5).unwrap(); // 3: Case(1, 2)
        encode_natural(2, w).unwrap();
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b00000, 5).unwrap(); // 4: Comp(0, 3)
        encode_natural(4, w).unwrap();
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b0111, 4).unwrap(); // 5: Witness
        w.write_bits_be(0b0110, 4).unwrap(); // 6: Hidden(H) (duplicate!)
        for &b in h.as_ref() {
            w.write_bits_be(u64::from(b), 8).unwrap();
        }
        w.write_bits_be(0b00001, 5).unwrap(); // 7: Case(1, 6)
        encode_natural(6, w).unwrap();
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b00000, 5).unwrap(); // 8: Comp(5, 7)
        encode_natural(3, w).unwrap();
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b00010, 5).unwrap(); // 9: Pair(4, 8)
        encode_natural(5, w).unwrap();
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b00000, 5).unwrap(); // 10: Comp(9, 1)
        encode_natural(1, w).unwrap();
        encode_natural(9, w).unwrap();
    });
    assert!(matches!(
        gate_foreign_program(&dup_hidden, None, &bounds),
        Err(ForeignProgramError::NonMaximalSharing(_))
    ));

    // 12. Duplicate non-witness IHR: `[Unit, Unit, Comp(0, 1)]` (both Units are 1 -> 1).
    let unshared_units = encode_bits(|w| {
        encode_natural(3, w).unwrap();
        w.write_bits_be(0b01001, 5).unwrap(); // 0: Unit (1 -> 1)
        w.write_bits_be(0b01001, 5).unwrap(); // 1: Unit (1 -> 1)
        w.write_bits_be(0b00000, 5).unwrap(); // 2: Comp(0, 1)
        encode_natural(2, w).unwrap();
        encode_natural(1, w).unwrap();
    });
    assert!(matches!(
        gate_foreign_program(&unshared_units, None, &bounds),
        Err(ForeignProgramError::NonMaximalSharing(_))
    ));

    // 13. Committed program referring twice to a Witness node without witness data:
    // `[Witness, Pair(0, 0), Unit, Comp(1, 2)]`.
    let shared_witness = encode_bits(|w| {
        encode_natural(4, w).unwrap();
        w.write_bits_be(0b0111, 4).unwrap(); // 0: Witness
        w.write_bits_be(0b00010, 5).unwrap(); // 1: Pair(0, 0)
        encode_natural(1, w).unwrap();
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b01001, 5).unwrap(); // 2: Unit
        w.write_bits_be(0b00000, 5).unwrap(); // 3: Comp(1, 2)
        encode_natural(2, w).unwrap();
        encode_natural(1, w).unwrap();
    });
    assert!(matches!(
        gate_foreign_program(&shared_witness, None, &bounds),
        Err(ForeignProgramError::NonMaximalSharing(_))
    ));
    // With witness data supplied (spend / redeem), a shared witness node IS valid!
    let shared_witness_redeem =
        gate_foreign_program(&shared_witness, Some(&[]), &bounds).expect("redeem allows shared witness");
    let lib_redeem = RedeemNode::decode::<_, _, Elements>(
        BitIter::from(shared_witness.as_slice()),
        BitIter::from([].as_slice()),
    )
    .expect("RedeemNode::decode shared witness");
    assert_eq!(shared_witness_redeem.cmr, lib_redeem.cmr());
    assert_eq!(shared_witness_redeem.ih_root, Some(lib_redeem.ihr()));

    // 14. Type mismatch: `Comp(InjL(Unit), Take(Unit))` unifies `(1 + B)` with `(1 * C)`.
    let sum_vs_prod = encode_bits(|w| {
        encode_natural(4, w).unwrap();
        w.write_bits_be(0b01001, 5).unwrap(); // 0: Unit
        w.write_bits_be(0b00100, 5).unwrap(); // 1: InjL(0)
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b00110, 5).unwrap(); // 2: Take(0)
        encode_natural(2, w).unwrap();
        w.write_bits_be(0b00000, 5).unwrap(); // 3: Comp(1, 2)
        encode_natural(2, w).unwrap();
        encode_natural(1, w).unwrap();
    });
    assert!(matches!(
        gate_foreign_program(&sum_vs_prod, None, &bounds),
        Err(ForeignProgramError::TypeMismatch(_))
    ));

    // 15. Cyclic / occurs-check failure:
    // 0: Witness (1 -> A), 1: Iden (A -> A), 2: Drop(1) ((B * A) -> A),
    // 3: Pair(1, 2) forces A = B * A! 4: Comp(0, 3), 5: Unit, 6: Comp(4, 5).
    let infinite_ty = encode_bits(|w| {
        encode_natural(7, w).unwrap();
        w.write_bits_be(0b0111, 4).unwrap(); // 0: Witness
        w.write_bits_be(0b01000, 5).unwrap(); // 1: Iden
        w.write_bits_be(0b00111, 5).unwrap(); // 2: Drop(1)
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b00010, 5).unwrap(); // 3: Pair(1, 2)
        encode_natural(2, w).unwrap();
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b00000, 5).unwrap(); // 4: Comp(0, 3)
        encode_natural(4, w).unwrap();
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b01001, 5).unwrap(); // 5: Unit
        w.write_bits_be(0b00000, 5).unwrap(); // 6: Comp(4, 5)
        encode_natural(2, w).unwrap();
        encode_natural(1, w).unwrap();
    });
    assert!(matches!(
        gate_foreign_program(&infinite_ty, None, &bounds),
        Err(ForeignProgramError::TypeMismatch(m)) if m.contains("infinite")
    ));
}

#[test]
fn every_foreign_program_bound_is_enforced_with_structured_error() {
    type CNode<'a> = Arc<ConstructNode<'a>>;

    // Build a normal small spendable program: `witness: u32 == 7`, satisfied with 7.
    let (prog, wit) = Context::with_context(|ctx| {
        let w = CNode::witness(&ctx, Some(SValue::u32(7)));
        let seven_bytes = 7u32.to_be_bytes();
        let mut bits = BitIter::from(&seven_bytes[..]);
        let word = simplicityhl::simplicity::Word::from_bits(&mut bits, 5).unwrap();
        let c7 = CNode::const_word(&ctx, word);
        let pair = CNode::pair(&w, &c7).unwrap();
        let eq = CNode::jet(&ctx, &Elements::Eq32);
        let cmp = CNode::comp(&pair, &eq).unwrap();
        let verify = CNode::jet(&ctx, &Elements::Verify);
        let root = CNode::comp(&cmp, &verify).unwrap();
        root.finalize_unpruned().unwrap().to_vec_with_witness()
    });

    let full = gate_foreign_program(&prog, Some(&wit), &ForeignProgramBounds::DEFAULT)
        .expect("baseline program passes");
    assert_eq!(full.witness_types.len(), 1);
    assert_eq!(full.witness_types[0].bit_width(), 32);

    // 1. max_program_bytes
    let b = ForeignProgramBounds {
        max_program_bytes: prog.len() - 1,
        ..ForeignProgramBounds::DEFAULT
    };
    assert_eq!(
        gate_foreign_program(&prog, Some(&wit), &b),
        Err(ForeignProgramError::ProgramBytesExceeded {
            len: prog.len(),
            max: prog.len() - 1,
        })
    );

    // 2. max_witness_bytes
    let b = ForeignProgramBounds {
        max_witness_bytes: wit.len() - 1,
        ..ForeignProgramBounds::DEFAULT
    };
    assert_eq!(
        gate_foreign_program(&prog, Some(&wit), &b),
        Err(ForeignProgramError::WitnessBytesExceeded {
            len: wit.len(),
            max: wit.len() - 1,
        })
    );

    // 3. max_nodes
    let b = ForeignProgramBounds {
        max_nodes: full.node_count - 1,
        ..ForeignProgramBounds::DEFAULT
    };
    assert_eq!(
        gate_foreign_program(&prog, Some(&wit), &b),
        Err(ForeignProgramError::NodeCountExceeded {
            count: full.node_count,
            max: full.node_count - 1,
        })
    );

    // 4. max_node_depth
    let b = ForeignProgramBounds {
        max_node_depth: full.node_depth - 1,
        ..ForeignProgramBounds::DEFAULT
    };
    assert!(matches!(
        gate_foreign_program(&prog, Some(&wit), &b),
        Err(ForeignProgramError::NodeDepthExceeded { max, .. }) if max == full.node_depth - 1
    ));

    // 5. max_type_vars
    let b = ForeignProgramBounds {
        max_type_vars: 4,
        ..ForeignProgramBounds::DEFAULT
    };
    assert_eq!(
        gate_foreign_program(&prog, Some(&wit), &b),
        Err(ForeignProgramError::TypeVarsExceeded { max: 4 })
    );

    // 6. max_type_depth
    let b = ForeignProgramBounds {
        max_type_depth: full.max_type_depth - 1,
        ..ForeignProgramBounds::DEFAULT
    };
    assert!(matches!(
        gate_foreign_program(&prog, Some(&wit), &b),
        Err(ForeignProgramError::TypeDepthExceeded { max, .. }) if max == full.max_type_depth - 1
    ));

    // 7. max_witness_bits
    let b = ForeignProgramBounds {
        max_witness_bits: 31,
        ..ForeignProgramBounds::DEFAULT
    };
    assert_eq!(
        gate_foreign_program(&prog, Some(&wit), &b),
        Err(ForeignProgramError::WitnessWidthExceeded {
            index: 0,
            width: 32,
            max: 31,
        })
    );

    // 8. max_cost_milli & for_budget_wu
    let b = ForeignProgramBounds {
        max_cost_milli: Some(full.estimated_cost - 1),
        ..ForeignProgramBounds::DEFAULT
    };
    assert_eq!(
        gate_foreign_program(&prog, Some(&wit), &b),
        Err(ForeignProgramError::CostExceeded {
            cost_milli: full.estimated_cost,
            max_cost_milli: full.estimated_cost - 1,
        })
    );
    let exact_cost = ForeignProgramBounds {
        max_cost_milli: Some(full.estimated_cost),
        ..ForeignProgramBounds::DEFAULT
    };
    assert!(gate_foreign_program(&prog, Some(&wit), &exact_cost).is_ok());
    assert!(gate_foreign_program(&prog, Some(&wit), &ForeignProgramBounds::for_budget_wu(0)).is_err());

    // 9. max_steps: exact `full.steps` succeeds; `full.steps - 1` stops with StepLimitExceeded!
    let exact_steps = ForeignProgramBounds {
        max_steps: full.steps,
        ..ForeignProgramBounds::DEFAULT
    };
    assert!(gate_foreign_program(&prog, Some(&wit), &exact_steps).is_ok());

    let one_short = ForeignProgramBounds {
        max_steps: full.steps - 1,
        ..ForeignProgramBounds::DEFAULT
    };
    assert_eq!(
        gate_foreign_program(&prog, Some(&wit), &one_short),
        Err(ForeignProgramError::StepLimitExceeded {
            max_steps: full.steps - 1,
        })
    );
}

#[test]
fn witness_and_arm_pruning_edge_cases() {
    type CNode<'a> = Arc<ConstructNode<'a>>;
    let bounds = ForeignProgramBounds::DEFAULT;

    // 1. Pruned Case arm with arbitrary non-fail hidden branch CMR (foreign spend):
    // `assertl(unit, arbitrary_branch_cmr)` fed by `(injl(unit), unit)`.
    let arbitrary_cmr = Cmr::jet(&Elements::Add32);
    let (pruned_prog, pruned_wit) = Context::with_context(|ctx| {
        let sel = CNode::witness(&ctx, Some(SValue::u1(0)));
        let u_in = CNode::unit(&ctx);
        let u_arm = CNode::unit(&ctx);
        let pair = CNode::pair(&sel, &u_in).unwrap();
        let case = CNode::assertl(&u_arm, arbitrary_cmr).unwrap();
        let root = CNode::comp(&pair, &case).unwrap();
        root.finalize_unpruned().unwrap().to_vec_with_witness()
    });
    let summary = gate_foreign_program(&pruned_prog, Some(&pruned_wit), &bounds)
        .expect("foreign pruned program with arbitrary hidden branch CMR");
    let lib_redeem = RedeemNode::decode::<_, _, Elements>(
        BitIter::from(pruned_prog.as_slice()),
        BitIter::from(pruned_wit.as_slice()),
    )
    .expect("RedeemNode::decode pruned");
    assert_eq!(summary.cmr, lib_redeem.cmr());
    assert_eq!(summary.ih_root, Some(lib_redeem.ihr()));
    assert_eq!(
        summary.estimated_cost,
        parse_cost_milli(lib_redeem.bounds().cost)
    );

    // Witness bitstream errors on `pruned_prog` (which expects 1 bit -> 1 byte `0x00`):
    assert!(matches!(
        gate_foreign_program(&pruned_prog, Some(&[]), &bounds),
        Err(ForeignProgramError::Malformed(m)) if m.contains("the bits end early")
    ));
    assert!(matches!(
        gate_foreign_program(&pruned_prog, Some(&[0x01]), &bounds),
        Err(ForeignProgramError::Malformed(m)) if m.contains("padding that is not zero")
    ));
    assert!(matches!(
        gate_foreign_program(&pruned_prog, Some(&[0x00, 0x00]), &bounds),
        Err(ForeignProgramError::Malformed(m)) if m.contains("bytes left over")
    ));

    // 2. Two distinct witness nodes of type `u1` (`1 + 1`):
    //    - distinct values (0 and 1): distinct redeem IHRs -> accepted;
    //    - equal values (1 and 1): duplicate redeem IHRs -> rejected!
    let two_witness_prog = Context::with_context(|ctx| {
        let w1 = CNode::witness(&ctx, None);
        let w2 = CNode::witness(&ctx, None);
        let pair = CNode::pair(&w1, &w2).unwrap();
        let eq = CNode::jet(&ctx, &Elements::Eq1);
        let cmp = CNode::comp(&pair, &eq).unwrap();
        let root = CNode::comp(&cmp, &CNode::unit(&ctx)).unwrap();
        root.finalize_types().unwrap().to_vec_without_witness()
    });
    // Distinct values: bit 0, bit 1 -> `0b0100_0000 = 0x40`.
    let distinct_wit = [0x40u8];
    let ok_distinct = gate_foreign_program(&two_witness_prog, Some(&distinct_wit), &bounds)
        .expect("distinct witness values have distinct IHRs");
    let lib_distinct = RedeemNode::decode::<_, _, Elements>(
        BitIter::from(two_witness_prog.as_slice()),
        BitIter::from(distinct_wit.as_slice()),
    )
    .expect("RedeemNode accepts distinct witness values");
    assert_eq!(ok_distinct.ih_root, Some(lib_distinct.ihr()));

    // Identical values: bit 1, bit 1 -> `0b1100_0000 = 0xc0`.
    let equal_wit = [0xc0u8];
    assert!(matches!(
        gate_foreign_program(&two_witness_prog, Some(&equal_wit), &bounds),
        Err(ForeignProgramError::NonMaximalSharing(_))
    ));
    assert!(
        RedeemNode::decode::<_, _, Elements>(
            BitIter::from(two_witness_prog.as_slice()),
            BitIter::from(equal_wit.as_slice()),
        )
        .is_err(),
        "RedeemNode also rejects unshared equal witness nodes"
    );

    // 3. Zero-width product witness (`1 * 1`): `typeSkip` reads 0 bits from `&[]`.
    let (zero_width_prog, zero_width_wit) = Context::with_context(|ctx| {
        let prod_unit = SValue::product(SValue::unit(), SValue::unit());
        let w = CNode::witness(&ctx, Some(prod_unit));
        let u = CNode::unit(&ctx);
        let take_u = CNode::take(&u);
        let drop_u = CNode::drop_(&u);
        let consume = CNode::pair(&take_u, &drop_u).unwrap();
        let step = CNode::comp(&w, &consume).unwrap();
        let root = CNode::comp(&step, &u).unwrap();
        root.finalize_unpruned().unwrap().to_vec_with_witness()
    });
    assert!(zero_width_wit.is_empty());
    let zw_summary = gate_foreign_program(&zero_width_prog, Some(&zero_width_wit), &bounds)
        .expect("zero-width product witness");
    assert_eq!(zw_summary.witness_types[0].bit_width(), 0);
    let lib_zw = RedeemNode::decode::<_, _, Elements>(
        BitIter::from(zero_width_prog.as_slice()),
        BitIter::from(zero_width_wit.as_slice()),
    )
    .expect("RedeemNode zero-width product witness");
    assert_eq!(zw_summary.ih_root, Some(lib_zw.ihr()));
}

#[test]
fn gate_charges_active_budget_reading_and_works_standalone() {
    let path = repo_root().join("templates/one_key/descriptor.v3.json");
    let v: Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut leaves = Vec::new();
    collect_v3_simplicity_leaves(&v["template"]["tree"], &mut leaves);
    let bytes = &leaves[0].1;

    sequentia_contracts::budget::record_readings(true);
    let _ = sequentia_contracts::budget::take_finished();

    // Standalone call creates and finishes one reading of its own, charging all steps.
    let summary = gate_foreign_program(bytes, None, &ForeignProgramBounds::DEFAULT)
        .expect("standalone gate");
    assert!(summary.steps > 100);
    let finished = sequentia_contracts::budget::take_finished();
    assert!(
        finished
            .iter()
            .any(|(terms, m)| terms.iter().sum::<u64>() == summary.steps
                && m.programs == 1
                && m.program_bytes == bytes.len() as u64),
        "expected recorded reading matching summary.steps={}, got {finished:?}",
        summary.steps
    );
}

#[test]
fn hostile_child_offsets_and_word_length_bounds() {
    let bounds = ForeignProgramBounds::DEFAULT;

    // Boundary child back-offsets: wire naturals encode positive integers (>= 1),
    // so the smallest representable back-offset is 1 (bit `0`); any offset past
    // the current node index must be rejected immediately as `Malformed`, never
    // `StepLimitExceeded`.
    let bad_offset_cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "injl_at_0_back_1",
            encode_bits(|w| {
                encode_natural(1, w).unwrap();
                w.write_bits_be(0b00100, 5).unwrap(); // InjL
                encode_natural(1, w).unwrap();
            }),
        ),
        (
            "comp_at_0_back_1_1",
            encode_bits(|w| {
                encode_natural(1, w).unwrap();
                w.write_bits_be(0b00000, 5).unwrap(); // Comp
                encode_natural(1, w).unwrap();
                encode_natural(1, w).unwrap();
            }),
        ),
        (
            "unit_injl_back_2",
            encode_bits(|w| {
                encode_natural(2, w).unwrap();
                w.write_bits_be(0b01001, 5).unwrap(); // 0: Unit
                w.write_bits_be(0b00100, 5).unwrap(); // 1: InjL
                encode_natural(2, w).unwrap();
            }),
        ),
        (
            "unit_comp_back_2_1",
            encode_bits(|w| {
                encode_natural(2, w).unwrap();
                w.write_bits_be(0b01001, 5).unwrap(); // 0: Unit
                w.write_bits_be(0b00000, 5).unwrap(); // 1: Comp
                encode_natural(2, w).unwrap();
                encode_natural(1, w).unwrap();
            }),
        ),
        (
            "unit_comp_back_1_2",
            encode_bits(|w| {
                encode_natural(2, w).unwrap();
                w.write_bits_be(0b01001, 5).unwrap(); // 0: Unit
                w.write_bits_be(0b00000, 5).unwrap(); // 1: Comp
                encode_natural(1, w).unwrap();
                encode_natural(2, w).unwrap();
            }),
        ),
    ];

    sequentia_contracts::budget::record_readings(true);
    for (name, bytes) in &bad_offset_cases {
        let _ = sequentia_contracts::budget::take_finished();
        let res = gate_foreign_program(bytes, None, &bounds);
        assert!(
            matches!(res, Err(ForeignProgramError::Malformed(_))),
            "{name}: expected Malformed, got {res:?}"
        );
        let took: u64 = sequentia_contracts::budget::take_finished()
            .into_iter()
            .map(|(terms, _)| terms.iter().sum::<u64>())
            .sum();
        assert!(took < 64, "{name}: expected negligible steps, took {took}");
        assert!(
            read_program(bytes).is_err(),
            "{name}: read_program must also refuse"
        );
        assert!(
            CommitNode::decode::<_, Elements>(BitIter::from(bytes.as_slice())).is_err(),
            "{name}: library decoder must also refuse"
        );
    }

    // Word length natural `1` (wire bit `0` -> 1-bit word): accepted and matches library.
    let word_1bit = encode_bits(|w| {
        encode_natural(3, w).unwrap();
        w.write_bits_be(0b10, 2).unwrap(); // 0: Word
        encode_natural(1, w).unwrap(); // n = 1 -> log = 0 -> 1 bit
        w.write_bit(true).unwrap(); // payload bit = 1
        w.write_bits_be(0b01001, 5).unwrap(); // 1: Unit
        w.write_bits_be(0b00000, 5).unwrap(); // 2: Comp(0, 1)
        encode_natural(2, w).unwrap();
        encode_natural(1, w).unwrap();
    });
    check_committed_program_against_library("word_1bit", &word_1bit);

    // Word length natural `33` (exceeds max 32 -> log 32): rejected immediately on both paths.
    let word_too_wide = encode_bits(|w| {
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b10, 2).unwrap(); // Word
        encode_natural(33, w).unwrap();
    });
    let _ = sequentia_contracts::budget::take_finished();
    assert!(matches!(
        gate_foreign_program(&word_too_wide, None, &bounds),
        Err(ForeignProgramError::Malformed(_))
    ));
    let took: u64 = sequentia_contracts::budget::take_finished()
        .into_iter()
        .map(|(terms, _)| terms.iter().sum::<u64>())
        .sum();
    assert!(took < 64, "word_too_wide: expected negligible steps, took {took}");
    assert!(read_program(&word_too_wide).is_err());
    assert!(CommitNode::decode::<_, Elements>(BitIter::from(word_too_wide.as_slice())).is_err());

    // Word length natural `4` (`log = 3`, 8-bit payload) with only 7 trailing bits left in the
    // final byte: rejected immediately as `Malformed` on both paths.
    let word_truncated = encode_bits(|w| {
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b10, 2).unwrap(); // Word
        encode_natural(4, w).unwrap(); // 6 bits -> 9 bits total (2 bytes), only 7 bits remain < 8
    });
    assert!(matches!(
        gate_foreign_program(&word_truncated, None, &bounds),
        Err(ForeignProgramError::Malformed(_))
    ));
    assert!(read_program(&word_truncated).is_err());
    assert!(CommitNode::decode::<_, Elements>(BitIter::from(word_truncated.as_slice())).is_err());
}

/// Builds a canonical maximally-shared DAG producing a 1-bit sum doubled
/// `doublings` times (`width = 2^doublings`), then discarding it via `Comp(..., Unit)`.
fn build_doubled_product_program(doublings: usize) -> Vec<u8> {
    // 0: Unit (1 -> 1)
    // 1: InjL(0) (1 -> 1 + 1, width = 1, depth = 2)
    // 2..=doublings+1: Pair(k-1, k-1) (1 -> T_k, width = 2^(k-1), depth = k+1)
    // doublings+2: Unit (T_doublings -> 1)
    // doublings+3: Comp(doublings+1, doublings+2) (1 -> 1)
    let total = doublings + 4;
    encode_bits(|w| {
        encode_natural(total, w).unwrap();
        w.write_bits_be(0b01001, 5).unwrap(); // 0: Unit
        w.write_bits_be(0b00100, 5).unwrap(); // 1: InjL(0)
        encode_natural(1, w).unwrap();
        for _ in 0..doublings {
            w.write_bits_be(0b00010, 5).unwrap(); // Pair(prev, prev)
            encode_natural(1, w).unwrap();
            encode_natural(1, w).unwrap();
        }
        w.write_bits_be(0b01001, 5).unwrap(); // doublings+2: Unit (T_d -> 1)
        w.write_bits_be(0b00000, 5).unwrap(); // doublings+3: Comp(doublings+1, doublings+2)
        encode_natural(2, w).unwrap();
        encode_natural(1, w).unwrap();
    })
}

#[test]
fn deep_doubled_product_saturates_cost_like_c_analyse_bounds() {
    const UBOUNDED_MAX: u64 = 0xffff_ffff;

    // Depth 32 (`2^32` bits, overflows `u32::MAX`) and depth 64 (`2^64` bits,
    // overflows `u64::MAX`, well within `MAX_TYPE_DEPTH = 512`): C
    // `simplicity_computeTypeAnalyses` saturates `bitSize` at `UBOUNDED_MAX`
    // (`0xffff_ffff`), and `simplicity_analyseBounds` saturates cost at `0xffff_ffff`.
    for doublings in [32usize, 64usize] {
        let prog = build_doubled_product_program(doublings);
        let summary = gate_foreign_program(&prog, None, &ForeignProgramBounds::DEFAULT)
            .unwrap_or_else(|e| panic!("doublings={doublings}: gate failed: {e}"));
        let facts = read_program(&prog)
            .unwrap_or_else(|e| panic!("doublings={doublings}: read_program failed: {e}"));
        let commit = CommitNode::decode::<_, Elements>(BitIter::from(prog.as_slice()))
            .unwrap_or_else(|e| panic!("doublings={doublings}: CommitNode::decode failed: {e}"));

        assert_eq!(summary.cmr, commit.cmr(), "doublings={doublings}: CMR mismatch");
        assert_eq!(summary.ih_root, commit.ihr(), "doublings={doublings}: IHR mismatch");
        assert_eq!(
            summary.max_type_depth,
            doublings + 2,
            "doublings={doublings}: type depth mismatch"
        );
        assert_eq!(
            summary.estimated_cost, UBOUNDED_MAX,
            "doublings={doublings}: gate cost must saturate at UBOUNDED_MAX"
        );
        assert_eq!(
            facts.cost_milli, UBOUNDED_MAX,
            "doublings={doublings}: cost_program_milli must saturate at UBOUNDED_MAX"
        );
        assert_eq!(
            facts.fail_at_zero_milli, UBOUNDED_MAX,
            "doublings={doublings}: bound_of must saturate at UBOUNDED_MAX"
        );

        let tight = ForeignProgramBounds {
            max_cost_milli: Some(UBOUNDED_MAX - 1),
            ..ForeignProgramBounds::DEFAULT
        };
        assert_eq!(
            gate_foreign_program(&prog, None, &tight),
            Err(ForeignProgramError::CostExceeded {
                cost_milli: UBOUNDED_MAX,
                max_cost_milli: UBOUNDED_MAX - 1,
            })
        );
    }
}

#[test]
fn fail_nodes_are_refused_in_spends_and_permitted_in_committed_programs() {
    let bounds = ForeignProgramBounds::DEFAULT;

    // 1. Bare `fail` program (1 node, 512-bit zero entropy).
    let bare_fail = encode_bits(|w| {
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b01010, 5).unwrap(); // Fail
        for _ in 0..64 {
            w.write_bits_be(0, 8).unwrap();
        }
    });
    assert!(matches!(
        gate_foreign_program(&bare_fail, Some(&[]), &bounds),
        Err(ForeignProgramError::Malformed(m)) if m == "the program contains a fail node"
    ));
    let pruned_err = read_pruned_cost(&[], &bare_fail).unwrap_err();
    assert!(
        pruned_err.contains("the program contains a fail node"),
        "unexpected read_pruned_cost error: {pruned_err}"
    );

    // 2. Program with a `case` whose right arm is a `fail` node (0 witnesses):
    //    0: Unit (1 -> 1)
    //    1: InjL(0) (1 -> 1 + 1)
    //    2: Pair(1, 0) (1 -> (1 + 1) * 1)
    //    3: Unit (1 * 1 -> 1)
    //    4: Fail(ZERO) (1 * 1 -> 1)
    //    5: Case(3, 4) ((1 + 1) * 1 -> 1)
    //    6: Comp(2, 5) (1 -> 1)
    let case_with_fail = encode_bits(|w| {
        encode_natural(7, w).unwrap();
        w.write_bits_be(0b01001, 5).unwrap(); // 0: Unit
        w.write_bits_be(0b00100, 5).unwrap(); // 1: InjL(0)
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b00010, 5).unwrap(); // 2: Pair(1, 0)
        encode_natural(1, w).unwrap();
        encode_natural(2, w).unwrap();
        w.write_bits_be(0b01001, 5).unwrap(); // 3: Unit
        w.write_bits_be(0b01010, 5).unwrap(); // 4: Fail(ZERO)
        for _ in 0..64 {
            w.write_bits_be(0, 8).unwrap();
        }
        w.write_bits_be(0b00001, 5).unwrap(); // 5: Case(3, 4)
        encode_natural(2, w).unwrap();
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b00000, 5).unwrap(); // 6: Comp(2, 5)
        encode_natural(4, w).unwrap();
        encode_natural(1, w).unwrap();
    });

    // As a spend (witness supplied): refused just like consensus spend decoding.
    assert!(matches!(
        gate_foreign_program(&case_with_fail, Some(&[]), &bounds),
        Err(ForeignProgramError::Malformed(m)) if m == "the program contains a fail node"
    ));
    let case_pruned_err = read_pruned_cost(&[], &case_with_fail).unwrap_err();
    assert!(
        case_pruned_err.contains("the program contains a fail node"),
        "unexpected read_pruned_cost error: {case_pruned_err}"
    );

    // As an unpruned committed program (`witness = None`): accepted and cost-pruned.
    let summary = gate_foreign_program(&case_with_fail, None, &bounds)
        .expect("committed program with fail arm is accepted");
    let facts = read_program(&case_with_fail)
        .expect("read_program accepts committed program with fail arm");
    let commit = CommitNode::decode::<_, Elements>(BitIter::from(case_with_fail.as_slice()))
        .expect("CommitNode decodes committed program with fail arm");
    assert_eq!(summary.cmr, commit.cmr());
    assert_eq!(summary.ih_root, commit.ihr());
    assert_eq!(summary.estimated_cost, facts.cost_milli);

    // 3. Committed program with a witness and a `fail` arm: accepted without witness,
    //    refused when witness data is supplied.
    let witness_case_with_fail = encode_bits(|w| {
        // 0: Witness (1 -> 1 + 1)
        // 1: Unit (1 -> 1)
        // 2: Pair(0, 1) (1 -> (1 + 1) * 1)
        // 3: Unit (1 * 1 -> 1)
        // 4: Fail(ZERO) (1 * 1 -> 1)
        // 5: Case(3, 4) ((1 + 1) * 1 -> 1)
        // 6: Comp(2, 5) (1 -> 1)
        encode_natural(7, w).unwrap();
        w.write_bits_be(0b0111, 4).unwrap(); // 0: Witness
        w.write_bits_be(0b01001, 5).unwrap(); // 1: Unit
        w.write_bits_be(0b00010, 5).unwrap(); // 2: Pair(0, 1)
        encode_natural(2, w).unwrap();
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b01001, 5).unwrap(); // 3: Unit
        w.write_bits_be(0b01010, 5).unwrap(); // 4: Fail(ZERO)
        for _ in 0..64 {
            w.write_bits_be(0, 8).unwrap();
        }
        w.write_bits_be(0b00001, 5).unwrap(); // 5: Case(3, 4)
        encode_natural(2, w).unwrap();
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b00000, 5).unwrap(); // 6: Comp(2, 5)
        encode_natural(4, w).unwrap();
        encode_natural(1, w).unwrap();
    });
    assert!(matches!(
        gate_foreign_program(&witness_case_with_fail, Some(&[0x00]), &bounds),
        Err(ForeignProgramError::Malformed(m)) if m == "the program contains a fail node"
    ));
    let wit_pruned_err = read_pruned_cost(&[0x00], &witness_case_with_fail).unwrap_err();
    assert!(
        wit_pruned_err.contains("the program contains a fail node"),
        "unexpected read_pruned_cost error: {wit_pruned_err}"
    );
    let wit_summary = gate_foreign_program(&witness_case_with_fail, None, &bounds)
        .expect("committed witness program with fail arm is accepted");
    let wit_facts = read_program(&witness_case_with_fail)
        .expect("read_program accepts committed witness program with fail arm");
    assert_eq!(wit_summary.estimated_cost, wit_facts.cost_milli);
    assert_eq!(wit_summary.ih_root, None);
}

/// Builds a canonical DAG containing two distinct `Hidden` nodes (`h1` and `h2`)
/// under two distinct `Case` parents (`AssertL(Unit, h1)` and `AssertR(h2, Unit)`),
/// so every non-hidden node has a unique IHR even when `h1 == h2`.
fn build_two_hidden_cases_program(h1: Cmr, h2: Cmr) -> Vec<u8> {
    // 0: Unit (1 -> 1)
    // 1: InjL(0) (1 -> 1 + 1)
    // 2: Pair(1, 0) (1 -> (1 + 1) * 1)
    // 3: Unit (1 * 1 -> 1)
    // 4: Hidden(h1)
    // 5: Case(3, 4) (AssertL: (1 + 1) * 1 -> 1)
    // 6: Comp(2, 5) (1 -> 1)
    // 7: InjR(0) (1 -> 1 + 1)
    // 8: Pair(7, 0) (1 -> (1 + 1) * 1)
    // 9: Hidden(h2)
    // 10: Case(9, 3) (AssertR: (1 + 1) * 1 -> 1)
    // 11: Comp(8, 10) (1 -> 1)
    // 12: Pair(6, 11) (1 -> 1 * 1)
    // 13: Comp(12, 3) (1 -> 1)
    encode_bits(|w| {
        encode_natural(14, w).unwrap();
        w.write_bits_be(0b01001, 5).unwrap(); // 0: Unit
        w.write_bits_be(0b00100, 5).unwrap(); // 1: InjL(0)
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b00010, 5).unwrap(); // 2: Pair(1, 0)
        encode_natural(1, w).unwrap();
        encode_natural(2, w).unwrap();
        w.write_bits_be(0b01001, 5).unwrap(); // 3: Unit (1*1 -> 1)
        w.write_bits_be(0b0110, 4).unwrap(); // 4: Hidden(h1)
        for &b in h1.as_ref() {
            w.write_bits_be(u64::from(b), 8).unwrap();
        }
        w.write_bits_be(0b00001, 5).unwrap(); // 5: Case(3, 4)
        encode_natural(2, w).unwrap();
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b00000, 5).unwrap(); // 6: Comp(2, 5)
        encode_natural(4, w).unwrap();
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b00101, 5).unwrap(); // 7: InjR(0)
        encode_natural(7, w).unwrap();
        w.write_bits_be(0b00010, 5).unwrap(); // 8: Pair(7, 0)
        encode_natural(1, w).unwrap();
        encode_natural(8, w).unwrap();
        w.write_bits_be(0b0110, 4).unwrap(); // 9: Hidden(h2)
        for &b in h2.as_ref() {
            w.write_bits_be(u64::from(b), 8).unwrap();
        }
        w.write_bits_be(0b00001, 5).unwrap(); // 10: Case(9, 3)
        encode_natural(1, w).unwrap();
        encode_natural(7, w).unwrap();
        w.write_bits_be(0b00000, 5).unwrap(); // 11: Comp(8, 10)
        encode_natural(3, w).unwrap();
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b00010, 5).unwrap(); // 12: Pair(6, 11)
        encode_natural(6, w).unwrap();
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b00000, 5).unwrap(); // 13: Comp(12, 3)
        encode_natural(1, w).unwrap();
        encode_natural(10, w).unwrap();
    })
}

#[test]
fn duplicate_hidden_cmr_with_distinct_cases_is_refused() {
    let bounds = ForeignProgramBounds::DEFAULT;
    let h1 = Cmr::from_byte_array([0x42; 32]);
    let h2 = Cmr::from_byte_array([0x43; 32]);

    let dup = build_two_hidden_cases_program(h1, h1);
    assert!(matches!(
        gate_foreign_program(&dup, None, &bounds),
        Err(ForeignProgramError::NonMaximalSharing(_))
    ));
    assert!(matches!(
        gate_foreign_program(&dup, Some(&[]), &bounds),
        Err(ForeignProgramError::NonMaximalSharing(_))
    ));
    assert!(
        CommitNode::decode::<_, Elements>(BitIter::from(dup.as_slice())).is_err(),
        "CommitNode refuses duplicate Hidden CMR"
    );
    assert!(
        RedeemNode::decode::<_, _, Elements>(
            BitIter::from(dup.as_slice()),
            BitIter::from([].as_slice()),
        )
        .is_err(),
        "RedeemNode refuses duplicate Hidden CMR"
    );

    // Control with two distinct Hidden CMRs: accepted on both paths and matches library.
    let ctrl = build_two_hidden_cases_program(h1, h2);
    let ctrl_commit = gate_foreign_program(&ctrl, None, &bounds)
        .expect("distinct Hidden CMR control accepted without witness");
    let ctrl_spend = gate_foreign_program(&ctrl, Some(&[]), &bounds)
        .expect("distinct Hidden CMR control accepted with empty witness");
    let lib_commit = CommitNode::decode::<_, Elements>(BitIter::from(ctrl.as_slice()))
        .expect("CommitNode accepts distinct Hidden CMR control");
    let lib_redeem = RedeemNode::decode::<_, _, Elements>(
        BitIter::from(ctrl.as_slice()),
        BitIter::from([].as_slice()),
    )
    .expect("RedeemNode accepts distinct Hidden CMR control");
    assert_eq!(ctrl_commit.cmr, lib_commit.cmr());
    assert_eq!(ctrl_commit.ih_root, lib_commit.ihr());
    assert_eq!(ctrl_spend.cmr, lib_redeem.cmr());
    assert_eq!(ctrl_spend.ih_root, Some(lib_redeem.ihr()));
}
