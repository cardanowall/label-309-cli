//! Standard input has one reader per run.
//!
//! Several options can take their value from stdin (`--seed-stdin`,
//! `--api-key-stdin`, `--record -`, a record piped to `sign`, ...). Whichever
//! reads first takes everything; a second reader finds nothing and fails with
//! a text about an empty value, or takes what was meant for the first. So each
//! command names the options that read stdin on its command line, and
//! [`single_reader`] refuses more than one before anything is read.
//!
//! Every read of stdin goes through this module. What is read is bounded by
//! the kind of input the option takes, as the same input is in a file: a
//! seed or a record is small, a leaves-list is as long as it is
//! ([`crate::util::files::ANY_LENGTH`]).

use std::io::IsTerminal;

use crate::util::files::{read_at_most, text_of};
use crate::util::CliError;

/// Refuse a command line on which more than one option reads stdin.
///
/// # Errors
///
/// Returns [`CliError`] (exit `4`) naming the first two readers.
pub fn single_reader(command: &str, readers: &[String]) -> Result<(), CliError> {
    match readers {
        [first, second, ..] => Err(CliError::input(format!(
            "{command}: {first} and {second} both read standard input, and only one option \
             can; give the other a file or an environment variable"
        ))),
        _ => Ok(()),
    }
}

/// Everything on stdin, as bytes, up to `limit` of them.
///
/// # Errors
///
/// Returns [`CliError`]: exit `4` when stdin holds more than `limit` bytes,
/// exit `2` when it cannot be read.
pub fn read_bytes(limit: u64) -> Result<Vec<u8>, CliError> {
    read_at_most(std::io::stdin().lock(), limit).map_err(|e| unreadable(&e))
}

/// Everything on stdin, as text, up to `limit` bytes of it.
///
/// # Errors
///
/// Returns [`CliError`]: exit `4` when stdin holds more than `limit` bytes
/// or bytes that are not UTF-8, as the same bytes in a file are; exit `2`
/// when it cannot be read.
pub fn read_text(limit: u64) -> Result<String, CliError> {
    read_at_most(std::io::stdin().lock(), limit)
        .and_then(text_of)
        .map_err(|e| unreadable(&e))
}

/// Whether stdin is a terminal, where a hidden prompt can ask for a secret.
#[must_use]
pub fn is_terminal() -> bool {
    std::io::stdin().is_terminal()
}

// There is one reader, so the text needs no option name to be clear.
fn unreadable(error: &std::io::Error) -> CliError {
    CliError::unreadable("cannot read standard input", error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_reader_or_none_passes_and_two_are_refused_by_name() {
        assert!(single_reader("seal", &[]).is_ok());
        assert!(single_reader("seal", &["--seed-stdin".to_string()]).is_ok());
        let err = single_reader(
            "seal",
            &[
                "--seed-stdin".to_string(),
                "--api-key-stdin".to_string(),
                "--passphrase -".to_string(),
            ],
        )
        .unwrap_err();
        assert_eq!(err.code, 4);
        assert!(err.message.starts_with("seal: "));
        assert!(err.message.contains("--seed-stdin"));
        assert!(err.message.contains("--api-key-stdin"));
    }
}
