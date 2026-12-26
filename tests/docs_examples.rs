//! The documents against the binary: every `cardanowall …` invocation inside a
//! ```bash fence of README.md and docs/GUIDE.md is parsed by the argument
//! parser of the binary, with its placeholders and shell variables filled in.
//! An option that does not exist, a value the parser refuses and a required
//! argument that is missing all fail here until the document follows.
//!
//! The examples are not run (they need gateways, seeds and funds), so what a
//! command refuses after parsing is not seen here.
//!
//! A configuration example is different: it can be loaded, so every ```toml
//! fence of the two documents goes through the loader the binary uses.

use std::path::{Path, PathBuf};

use cardanowall_cli::config::parse_config_str;
use clap::error::ErrorKind;

/// What stands for a `<placeholder>` of the documents. A new placeholder
/// has to be added here, with a value of the kind the option takes.
const PLACEHOLDERS: &[(&str, &str)] = &[
    (
        "tx-hash",
        "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b",
    ),
    (
        "hex32",
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    ),
    (
        "sha256-hex",
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    ),
    (
        "digest",
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    ),
    (
        "digest-one",
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    ),
    (
        "digest-two",
        "60303ae22b998861bce3b28f33eec1be758a213c86c93c076dbe9f558c11c752",
    ),
    (
        "ed25519-pubkey-hex",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    ),
    (
        "pub",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    ),
    (
        "64-byte-signature-hex",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    ("address", "age1example"),
    ("43-char-txid", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
    ("cid", "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"),
];

/// What stands for a shell variable of the documents.
const VARIABLES: &[(&str, &str)] = &[
    (
        "SEED",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    ),
    (
        "KEY_HEX",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    ),
    ("PASSPHRASE", "correct horse battery staple"),
    ("BLOCKFROST_PROJECT_ID", "mainnetExampleProjectId"),
    ("RECIPIENT", "age1example"),
];

/// The image whose arguments are an invocation of the binary.
const IMAGE: &str = "ghcr.io/cardanowall/label-309-cli";

/// The logical lines of every ```bash fence of a markdown document, with
/// backslash continuations joined.
fn bash_lines(markdown: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut in_bash = false;
    let mut pending = String::new();
    for raw_line in markdown.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("```") {
            in_bash = trimmed.trim_start_matches('`').trim().starts_with("bash");
            pending.clear();
            continue;
        }
        if !in_bash {
            continue;
        }
        match trimmed.strip_suffix('\\') {
            Some(head) => {
                pending.push_str(head);
                pending.push(' ');
            }
            None => {
                pending.push_str(trimmed);
                lines.push(std::mem::take(&mut pending));
            }
        }
    }
    lines
}

/// The words of a pipeline while it is read.
#[derive(Default)]
struct Pipeline {
    stages: Vec<Vec<String>>,
    word: Option<String>,
    /// The next word is the target of a redirection.
    redirected: bool,
}

impl Pipeline {
    fn push(&mut self, c: char) {
        self.word.get_or_insert_with(String::new).push(c);
    }

    fn end_word(&mut self) {
        let Some(word) = self.word.take() else {
            return;
        };
        if !std::mem::take(&mut self.redirected) {
            self.stages.last_mut().expect("a stage").push(word);
        }
    }
}

/// The words of each stage of a pipeline, as a shell would split them:
/// quotes group, a `#` that starts a word starts a comment, and a
/// redirection is dropped together with its target. Variables stay as they
/// are written.
fn pipeline(line: &str) -> Vec<Vec<String>> {
    let mut read = Pipeline {
        stages: vec![Vec::new()],
        ..Pipeline::default()
    };
    let mut quote: Option<char> = None;
    let mut chars = line.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        match quote {
            Some(open) if c == open => quote = None,
            Some(_) => read.push(c),
            None => match c {
                '\'' | '"' => {
                    quote = Some(c);
                    read.word.get_or_insert_with(String::new);
                }
                c if c.is_whitespace() => read.end_word(),
                '|' => {
                    read.end_word();
                    read.stages.push(Vec::new());
                }
                '#' if read.word.is_none() => break,
                '>' | '<' if read.word.is_none() && !starts_placeholder(&line[at..]) => {
                    while chars
                        .next_if(|(_, next)| matches!(next, '>' | '<'))
                        .is_some()
                    {}
                    read.redirected = true;
                }
                c => read.push(c),
            },
        }
    }
    read.end_word();
    read.stages
}

/// Whether text begins with a `<placeholder>` and not with a redirection.
fn starts_placeholder(text: &str) -> bool {
    text.strip_prefix('<')
        .and_then(|rest| rest.split_once('>'))
        .is_some_and(|(name, _)| {
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Replace every `<placeholder>` and `$VARIABLE` of a word.
fn filled_in(word: &str) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = word;
    while let Some(at) = rest.find(['<', '$']) {
        out.push_str(&rest[..at]);
        let (name, after, table, shown) = if rest[at..].starts_with('<') {
            let Some(end) = rest[at..].find('>') else {
                return Err(format!("a placeholder that is not closed in {word:?}"));
            };
            let name = &rest[at + 1..at + end];
            (
                name,
                &rest[at + end + 1..],
                PLACEHOLDERS,
                format!("<{name}>"),
            )
        } else {
            let name_len = rest[at + 1..]
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len() - at - 1);
            let name = &rest[at + 1..at + 1 + name_len];
            (
                name,
                &rest[at + 1 + name_len..],
                VARIABLES,
                format!("${name}"),
            )
        };
        let (_, value) = table
            .iter()
            .find(|(known, _)| *known == name)
            .ok_or_else(|| format!("nothing is known to stand for {shown}"))?;
        out.push_str(value);
        rest = after;
    }
    out.push_str(rest);
    Ok(out)
}

/// The arguments of the binary in one stage of a pipeline, when the stage
/// runs it: directly, or as the arguments of its container image.
fn invocation(stage: &[String]) -> Option<&[String]> {
    let first_word = stage.iter().position(|word| !is_assignment(word))?;
    let stage = &stage[first_word..];
    if stage[0] == "cardanowall" {
        return Some(&stage[1..]);
    }
    let image = stage.iter().position(|word| word.starts_with(IMAGE))?;
    Some(&stage[image + 1..])
}

fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty() && name.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
    })
}

/// Every invocation of the binary in the ```bash fences of a document, each
/// with what the argument parser says to it: `Ok` when it is accepted.
fn parsed_invocations(markdown: &str) -> Vec<(String, Result<(), String>)> {
    let mut seen = Vec::new();
    for line in bash_lines(markdown) {
        for stage in pipeline(&line) {
            let Some(arguments) = invocation(&stage) else {
                continue;
            };
            let shown = format!("cardanowall {}", arguments.join(" "));
            let filled: Result<Vec<String>, String> =
                arguments.iter().map(|word| filled_in(word)).collect();
            let verdict = filled.and_then(|arguments| {
                let argv = std::iter::once("cardanowall".to_string()).chain(arguments);
                match cardanowall_cli::cli::command().try_get_matches_from(argv) {
                    Ok(_) => Ok(()),
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
                        ) =>
                    {
                        Ok(())
                    }
                    Err(e) => Err(e.to_string()),
                }
            });
            seen.push((shown, verdict));
        }
    }
    seen
}

#[test]
fn every_documented_invocation_is_one_the_binary_parses() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut checked = 0usize;
    let mut refused = Vec::new();
    for name in ["README.md", "docs/GUIDE.md"] {
        let markdown = std::fs::read_to_string(root.join(name))
            .unwrap_or_else(|e| panic!("cannot read {name}: {e}"));
        for (shown, verdict) in parsed_invocations(&markdown) {
            checked += 1;
            if let Err(why) = verdict {
                refused.push(format!("{name}: {shown}\n  {}", why.trim()));
            }
        }
    }
    assert!(refused.is_empty(), "{}", refused.join("\n"));
    // The documents carry many examples. Far fewer would mean that the
    // extraction looks past them.
    assert!(checked >= 60, "only {checked} invocations were found");
}

/// What the check above is for: each of these was once the kind of line a
/// document could show without anything noticing.
#[test]
fn an_invocation_the_binary_would_refuse_is_found() {
    let verdict_of = |example: &str| {
        let markdown = format!("```bash\n{example}\n```\n");
        let mut seen = parsed_invocations(&markdown);
        assert_eq!(seen.len(), 1, "{example}");
        seen.remove(0).1
    };
    // An example the binary takes, in each of the shapes the documents use.
    for accepted in [
        "cardanowall verify <tx-hash> --json",
        "printf '%s' \"$SEED\" | cardanowall identity --seed-stdin",
        "cardanowall merkle build --file a.bin --json | jq -r .root > root.txt",
        "cardanowall attest --paths \"dist/**/*\" \\\n  --max-usd 1.00   # a comment",
        "docker run --rm ghcr.io/cardanowall/label-309-cli:latest gateway list",
    ] {
        assert_eq!(verdict_of(accepted), Ok(()), "{accepted}");
    }
    for refused in [
        // An option the command does not have.
        "cardanowall verify <tx-hash> --file ./artifact.bin",
        // A value its option does not take.
        "cardanowall submit --file ./a.bin --wait soon",
        "cardanowall verify <tx-hash> --timeout later",
        // A required argument that is missing.
        "cardanowall merkle verify --root <hex32> --leaf <hex32>",
        // A command that does not exist.
        "cardanowall publish --file ./a.bin",
        // A placeholder nothing stands for.
        "cardanowall verify <transaction>",
    ] {
        assert!(verdict_of(refused).is_err(), "{refused}");
    }
}

/// The contents of every ```toml fence of a markdown document.
fn toml_blocks(markdown: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut open: Option<String> = None;
    for line in markdown.lines() {
        let fence = line.trim().strip_prefix("```");
        match (&mut open, fence) {
            (Some(_), Some(_)) => blocks.extend(open.take()),
            (Some(block), None) => {
                block.push_str(line);
                block.push('\n');
            }
            (None, Some(language)) if language.trim() == "toml" => open = Some(String::new()),
            (None, _) => {}
        }
    }
    blocks
}

#[test]
fn every_configuration_example_loads_and_means_what_it_shows() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut loaded = Vec::new();
    for name in ["README.md", "docs/GUIDE.md"] {
        let markdown = std::fs::read_to_string(root.join(name)).unwrap();
        for block in toml_blocks(&markdown) {
            let config = parse_config_str(&block, Path::new(name)).unwrap_or_else(|e| {
                panic!("{name}: the binary refuses a documented configuration: {e}\n{block}")
            });
            loaded.push(config);
        }
    }

    // The guide shows a whole file: a default profile next to the public
    // data sources. Each setting has to arrive where the text says it does,
    // not inside the profile above it.
    let whole_file = loaded
        .iter()
        .find(|config| config.default_gateway.is_some())
        .expect("the guide shows a configuration file with a default profile");
    let profile = &whole_file.gateways["prod"];
    assert!(profile.address("prod").is_ok());
    assert!(profile.api_key.is_some());
    assert!(whole_file.cardano_gateway.is_some());
    assert!(whole_file.arweave_gateway.is_some());
    assert!(whole_file.ipfs_gateway.is_some());
}
