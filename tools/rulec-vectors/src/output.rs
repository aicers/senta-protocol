//! The committed output: the cases, and the lists of them in two documents.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};

use crate::{
    inputs::Group,
    judge::{CASE_PREFIX, Case},
};

/// The cases, read by `tests/test_vectors/rules_cases.rs` of the crate.
pub const CASES: &str = "tests/test_vectors/rulec_cases.json";

/// The documents that list the inputs, between the markers below.
pub const DOCUMENTS: [&str; 2] = ["tests/vectors/README.md", "tools/rulec-vectors/README.md"];

const BEGIN: &str = "<!-- BEGIN rulec inputs -->\n";
const END: &str = "<!-- END rulec inputs -->\n";

/// The longest line of the list.
const LINE_WIDTH: usize = 76;

/// Returns the root of the checkout.
#[must_use]
pub fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Returns the bytes of every committed file the generator makes or keeps a
/// part of, by path from the root. `root` is where the documents are read.
///
/// # Errors
///
/// Returns an error when a document does not read or lacks the markers.
pub fn files(root: &Path, groups: &[Group], cases: &[Case]) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut json = serde_json::to_vec_pretty(cases)?;
    json.push(b'\n');
    let mut files = BTreeMap::from([(CASES.to_owned(), json)]);
    let list = list(groups);
    for document in DOCUMENTS {
        let path = root.join(document);
        let text =
            fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
        let (head, rest) = text
            .split_once(BEGIN)
            .with_context(|| format!("{document} has no {BEGIN:?}"))?;
        let (_, tail) = rest
            .split_once(END)
            .with_context(|| format!("{document} has no {END:?}"))?;
        files.insert(
            document.to_owned(),
            format!("{head}{BEGIN}\n{list}\n{END}{tail}").into_bytes(),
        );
    }
    Ok(files)
}

/// Lists the groups with their rules and records, as Markdown.
fn list(groups: &[Group]) -> String {
    let code = |names: Vec<&str>| {
        let names: Vec<_> = names.iter().map(|name| format!("`{name}`")).collect();
        names.join(", ")
    };
    groups
        .iter()
        .map(|group| {
            wrap(&format!(
                "- `{CASE_PREFIX}{}_*`: rule{} {}; record{} {}.",
                group.name,
                if group.rules.len() == 1 { "" } else { "s" },
                code(group.rules.iter().map(|rule| rule.name.as_str()).collect()),
                if group.records.len() == 1 { "" } else { "s" },
                code(group.records.iter().map(|r| r.name.as_str()).collect()),
            ))
        })
        .collect()
}

/// Breaks a list item at spaces into lines of at most [`LINE_WIDTH`].
fn wrap(item: &str) -> String {
    let mut out = String::new();
    let mut width = 0;
    for word in item.split(' ') {
        if width == 0 {
            width = word.len();
        } else if width + 1 + word.len() > LINE_WIDTH {
            out.push_str("\n  ");
            width = 2 + word.len();
        } else {
            out.push(' ');
            width += 1 + word.len();
        }
        out.push_str(word);
    }
    out.push('\n');
    out
}
