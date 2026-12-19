//! Makes the endpoint evaluation cases whose expected matches come from the
//! Hog matcher of rulec. See the README beside this crate.

mod giganto;
mod inputs;
mod judge;
mod output;
#[cfg(test)]
mod tests;

use std::{env, fs};

use anyhow::{Context, Result, bail};

/// How the program is called.
const USAGE: &str = "usage: rulec-vectors write|check";

fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    let (Some(command), None) = (args.next(), args.next()) else {
        bail!(USAGE);
    };
    let root = output::root();
    let groups = inputs::load(&inputs::dir())?;
    let cases = judge::cases(&groups)?;
    let files = output::files(&root, &groups, &cases)?;
    match command.as_str() {
        "write" => {
            for (name, bytes) in &files {
                fs::write(root.join(name), bytes).with_context(|| format!("writing {name}"))?;
            }
        }
        "check" => {
            for (name, bytes) in &files {
                let committed =
                    fs::read(root.join(name)).with_context(|| format!("reading {name}"))?;
                if committed != *bytes {
                    bail!("{name} is not what the generator makes; run it with `write`");
                }
            }
        }
        _ => bail!(USAGE),
    }
    Ok(())
}
