//! The CLI error type that drives the process exit code.
//!
//! Every subcommand handler returns `Result<(), CliError>`. A `CliError` carries
//! the numeric exit code and an optional diagnostic message; `main` prints the
//! message to stderr (prefixed `cardanowall: `) and exits with the code.
//!
//! What each code means is written once, in [`EXIT_CODES`], and shown by
//! `--help`.

use std::fmt;

/// What each exit code means, for every command. `--help` prints this text;
/// nothing else in the crate restates it.
pub const EXIT_CODES: &str = "\
Exit codes (the same for every command):
  0  Done. For a verification: the record is valid and the blockchain
     confirms it.
  1  A negative answer: an invalid record, a wrong proof, a request the
     gateway refused, a price above the cap, a publish that failed for good.
  2  Could not be determined or done now: a network failure, a gateway that
     answers HTTP 408, 425, 429 or 5xx, a file that cannot be read or
     written, output that cannot be written. The same command may work later.
  3  Nothing wrong was found, but the blockchain does not confirm it: it is
     not deep enough yet, a wait ended before its target, or the blockchain
     was not asked (a clean `verify --record` ends with 3, never with 0).
  4  Wrong input or setup: arguments, malformed files, configuration, an API
     key the gateway does not accept (HTTP 401 or 403).";

/// A subcommand failure carrying its process exit code and a diagnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    /// The process exit code (`1`–`4`; `0` never travels as an error).
    pub code: i32,
    /// The diagnostic. It is never empty: a script reads it from the error
    /// object of `--json`.
    pub message: String,
    /// Whether the command has said what happened already, as a report or as
    /// lines of its own. A reader is then not told again; the error object of
    /// `--json` carries the message all the same.
    pub told: bool,
}

impl CliError {
    /// Build an error with an explicit code and message.
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            told: false,
        }
    }

    /// An exit status whose reason the command has printed already.
    /// `message` sums it up for the error object of `--json`.
    pub fn told(code: i32, message: impl Into<String>) -> Self {
        Self {
            told: true,
            ..Self::new(code, message)
        }
    }

    /// Wrong input or setup (`4`).
    pub fn input(message: impl Into<String>) -> Self {
        Self::new(4, message)
    }

    /// A negative answer (`1`).
    pub fn integrity(message: impl Into<String>) -> Self {
        Self::new(1, message)
    }

    /// Could not be determined or done now (`2`).
    pub fn network(message: impl Into<String>) -> Self {
        Self::new(2, message)
    }

    /// A local input that could not be read: `what` says which one, `error`
    /// is what the read returned. Bytes that are not UTF-8, and more bytes
    /// than an input of its kind can hold, make it the wrong input (`4`);
    /// any other failure comes from the file system (`2`).
    pub fn unreadable(what: impl fmt::Display, error: &std::io::Error) -> Self {
        use std::io::ErrorKind::{FileTooLarge, InvalidData};
        let code = if matches!(error.kind(), InvalidData | FileTooLarge) {
            4
        } else {
            2
        };
        Self::new(code, format!("{what}: {error}"))
    }

    /// Not confirmed yet (`3`): nothing is wrong, but the blockchain does not
    /// confirm it, or a wait ended before its target.
    pub fn pending(message: impl Into<String>) -> Self {
        Self::new(3, message)
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for CliError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unreadable_file_is_not_wrong_input_unless_its_bytes_are_not_text() {
        let dir = tempfile::tempdir().unwrap();
        let missing = std::fs::read_to_string(dir.path().join("absent")).unwrap_err();
        assert_eq!(CliError::unreadable("cannot read x", &missing).code, 2);

        let binary = dir.path().join("binary");
        std::fs::write(&binary, [0xff, 0xfe, 0x00]).unwrap();
        let not_text = std::fs::read_to_string(&binary).unwrap_err();
        assert_eq!(CliError::unreadable("cannot read x", &not_text).code, 4);

        let too_long = crate::util::files::read_bounded(&binary, 2).unwrap_err();
        assert_eq!(CliError::unreadable("cannot read x", &too_long).code, 4);
    }

    #[test]
    fn the_description_covers_every_exit_code() {
        for code in 0..=4 {
            assert!(
                EXIT_CODES.contains(&format!("\n  {code}  ")),
                "exit code {code} is not described"
            );
        }
    }
}
