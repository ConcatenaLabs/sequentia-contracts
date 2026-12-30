//! The Simplicity toolchain for Sequentia contracts.
//!
//! This crate pins one SimplicityHL compiler and re-exports it. A program's
//! commitment Merkle root, and therefore its address, depends on the compiler
//! that built it, so every repository that compiles a Sequentia contract
//! depends on this crate instead of naming `simplicityhl` itself.
//!
//! It also carries the lints that refuse the jets which are wrong on this
//! chain (see [`lint`]).

pub mod api;
pub mod attestation;
pub mod budget;
pub mod bond;
pub mod descriptor;
pub mod descriptor3;
pub mod fee_drip;
pub mod scan3;
pub mod seal3;
pub mod vectors3;
pub mod lint;
pub mod pool;
pub mod round;
pub mod sale;
pub mod simplex;
pub mod staker_fee;
pub mod vault;

use std::collections::HashMap;
use std::sync::Arc;

pub use scan3::{
    gate_foreign_program, ForeignProgramBounds, ForeignProgramError, ForeignProgramSummary,
    Structure,
};
pub use simplicityhl;
pub use simplicityhl::elements;
pub use simplicityhl::simplicity;

use simplicityhl::ast::ElementsJetHinter;
use simplicityhl::str::WitnessName;
use simplicityhl::types::StructuralType;
use simplicityhl::value::StructuralValue;
use simplicityhl::{Arguments, CompiledProgram, TemplateProgram, Value};

/// The exact SimplicityHL version this repository compiles with.
///
/// `Cargo.toml` pins the same version with `=`; a unit test fails if the two
/// ever disagree.
pub const COMPILER_VERSION: &str = "0.7.2";

/// The line that includes a helper: `// include <name>` splices in
/// `helpers/<name>.simf`.
pub const INCLUDE_DIRECTIVE: &str = "// include ";

/// The directory helpers are included from: `SEQC_HELPERS` when set, else the
/// `helpers` directory of this repository.
pub fn helpers_dir() -> std::path::PathBuf {
    match std::env::var_os("SEQC_HELPERS") {
        Some(dir) => dir.into(),
        None => std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../helpers"),
    }
}

/// Resolve the helper includes of a source.
///
/// SimplicityHL's own imports are behind an unstable compiler flag, so shared
/// helpers are spliced in as text. A line that is exactly
/// `// include <name>` is replaced by the contents of `helpers/<name>.simf`,
/// whose own includes are resolved in turn; a helper is included once however
/// often it is named. A source with no include is returned unchanged. The
/// compiled program, and so its commitment root, depends only on the text this
/// returns.
pub fn expand(source: &str) -> Result<String, String> {
    let dir = helpers_dir();
    expand_with(source, &mut |name| {
        let path = dir.join(format!("{name}.simf"));
        crate::descriptor::read_source(&path)
    })
}

/// [`expand`] with the helpers' texts from `helper`, which is given a helper's
/// name and returns its text, rather than from `helpers/`. The same splicing,
/// so the two never resolve one source differently. A program that carries its
/// helpers inside its binary expands with this and reads no file.
///
/// # Errors
/// A bad helper name, or the first error `helper` returns.
pub fn expand_with(
    source: &str,
    helper: &mut dyn FnMut(&str) -> Result<String, String>,
) -> Result<String, String> {
    let mut seen = std::collections::BTreeSet::new();
    expand_in(source, helper, &mut seen)
}

fn expand_in(
    source: &str,
    helper: &mut dyn FnMut(&str) -> Result<String, String>,
    seen: &mut std::collections::BTreeSet<String>,
) -> Result<String, String> {
    if !source
        .lines()
        .any(|l| l.trim_end().starts_with(INCLUDE_DIRECTIVE))
    {
        return Ok(source.to_string());
    }
    let mut out = String::new();
    for line in source.lines() {
        match line.trim_end().strip_prefix(INCLUDE_DIRECTIVE) {
            Some(name) => {
                let name = name.trim();
                if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    return Err(format!("include: bad helper name {name:?}"));
                }
                if seen.insert(name.to_string()) {
                    let text = helper(name).map_err(|e| format!("include {name}: {e}"))?;
                    out.push_str(&expand_in(&text, helper, seen)?);
                    if !out.ends_with('\n') {
                        out.push('\n');
                    }
                }
            }
            None => {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    Ok(out)
}

/// Parse a SimplicityHL source, with its helper includes resolved, into a
/// template for the Elements jet set.
pub fn template(source: &str) -> Result<TemplateProgram, String> {
    let source = expand(source)?;
    TemplateProgram::new(source.as_str(), Box::new(ElementsJetHinter::new()))
        .map_err(|d| d.to_string())
}

/// Compile a SimplicityHL source with the given arguments, without debug
/// symbols, for the Elements jet set.
pub fn compile(source: &str, arguments: Arguments) -> Result<CompiledProgram, String> {
    template(source)?.instantiate(arguments, false)
}

/// Compile a source whose helper includes are already resolved (`seqc
/// expand`'s output), without debug symbols, for the Elements jet set. It
/// reads no file, so it runs where there is no file system, such as a browser.
/// A line that still names a helper is refused rather than left as a comment,
/// since the program would then not be the one its source hash describes.
pub fn compile_expanded(source: &str, arguments: Arguments) -> Result<CompiledProgram, String> {
    refuse_includes(source)?;
    TemplateProgram::new(source, Box::new(ElementsJetHinter::new()))
        .map_err(|d| d.to_string())?
        .instantiate(arguments, false)
}

/// Refuses a source that still names a helper: it is not resolved.
pub(crate) fn refuse_includes(source: &str) -> Result<(), String> {
    match source
        .lines()
        .find(|l| l.trim_end().starts_with(INCLUDE_DIRECTIVE))
    {
        Some(line) => Err(format!(
            "the source still includes a helper ({}); give it with its includes resolved",
            line.trim_end()
        )),
        None => Ok(()),
    }
}

/// Arguments that give every parameter of `template` its all-zero value.
///
/// The jets a program calls do not depend on its parameter values, so a
/// template instantiated with these arguments is enough to inspect which jets
/// it uses without knowing a real instance.
pub fn zero_arguments(template: &TemplateProgram) -> Arguments {
    let mut map: HashMap<WitnessName, Value> = HashMap::new();
    for (name, ty) in template.parameters().iter() {
        let structural = StructuralType::from(ty);
        let zero = simplicity::Value::zero(structural.as_ref());
        let value = Value::reconstruct(&StructuralValue::from(zero), ty)
            .expect("an all-zero value exists for every parameter type");
        map.insert(name.shallow_clone(), value);
    }
    Arguments::from(map)
}

/// The commitment Merkle root of a compiled program, as lowercase hex.
pub fn cmr_hex(program: &CompiledProgram) -> String {
    hex(program.commit().cmr().as_ref())
}

/// Lowercase hex encoding.
#[deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::arithmetic_side_effects)]
pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        out.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(b & 0x0f), 16).unwrap_or('0'));
    }
    out
}

/// Shared handle to a compiled program's commitment node.
pub type CommitNode = Arc<simplicity::CommitNode>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_compiler_is_the_declared_one() {
        let program = compile("fn main() {}", Arguments::default()).unwrap();
        assert_eq!(program.compiler_version(), COMPILER_VERSION);
    }

    #[test]
    fn includes_are_spliced_once_and_a_source_without_one_is_unchanged() {
        let plain = "fn main() {}\n";
        assert_eq!(expand(plain).unwrap(), plain);
        let src = "// include fee_cap\n// include fee_cap\nfn main() {}\n";
        let text = expand(src).unwrap();
        assert_eq!(text.matches("fn fee_cap_require").count(), 1);
        assert!(expand("// include ../secret\nfn main() {}").is_err());
        assert!(expand("// include no_such_helper\nfn main() {}").is_err());
    }

    #[test]
    fn zero_arguments_instantiate_a_parameterised_template() {
        let source = "fn main() { assert!(jet::eq_32(param::N, 0)); \
                      jet::bip_0340_verify((param::PK, jet::sig_all_hash()), witness::SIG) }";
        let t = template(source).unwrap();
        let args = zero_arguments(&t);
        assert!(t.instantiate(args, false).is_ok());
    }
}
