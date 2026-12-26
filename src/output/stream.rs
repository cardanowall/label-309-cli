//! The two process streams, each behind one writer.
//!
//! Everything a command sends to stdout goes through this module, so the
//! rules hold everywhere at once:
//!
//! - A reader that closes the pipe early (`… | head -1`) is not a failure. The
//!   rest of the output is dropped and the command keeps its own exit code.
//!   The one exception is the outcome of a paid publish, which cannot be
//!   produced again ([`stdout_delivered`]).
//! - Any other failure to write stdout is exit `2`: the result could not be
//!   delivered.
//! - Human text is checked once more for terminal control characters on the
//!   way out. Machine output (`--json`, raw bytes) is written as it is.
//!
//! Stderr has two writers. [`stderr_note`] is for progress: what was written
//! where, what is stored, which check passed. `--quiet` silences it.
//! [`stderr_text`] is for everything a reader must not miss, and `--quiet`
//! leaves it alone: warnings, errors, and every line that says something was
//! not checked, not compared, left out, incomplete or taken on somebody's
//! word. When in doubt a line belongs there: a quiet run that looks like a
//! clean one must be a clean one. A stderr that cannot be written is
//! ignored: there is nowhere left to report it.

use std::fmt;
use std::io::{ErrorKind, Write};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::Serialize;

use crate::output::foreign::{sanitize_human_text, sanitize_json_text};
use crate::util::CliError;

/// Set once the reader of stdout has gone away; later writes are dropped.
static STDOUT_CLOSED: AtomicBool = AtomicBool::new(false);

/// Set by `--quiet`: progress lines are left out.
static QUIET: AtomicBool = AtomicBool::new(false);

/// Leave out progress lines from here on (`--quiet`). Everything written
/// through [`stderr_text`] is written as before: a quiet run may not hide
/// what went wrong, nor what was not checked.
pub fn be_quiet() {
    QUIET.store(true, Ordering::Relaxed);
}

/// Write bytes to stdout, verbatim.
///
/// # Errors
///
/// Returns [`CliError`] (exit `2`) when stdout cannot be written for a reason
/// other than a closed pipe.
pub fn stdout_bytes(bytes: &[u8]) -> Result<(), CliError> {
    if STDOUT_CLOSED.load(Ordering::Relaxed) {
        return Ok(());
    }
    let mut out = std::io::stdout().lock();
    match out.write_all(bytes).and_then(|()| out.flush()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::BrokenPipe => {
            STDOUT_CLOSED.store(true, Ordering::Relaxed);
            Ok(())
        }
        Err(e) => Err(CliError::network(format!("cannot write to stdout: {e}"))),
    }
}

/// Write a result that cannot be produced again, and say whether it reached
/// stdout. For the outcome of a paid publish a reader that has gone away is a
/// failure like any other: the caller then reports the result on stderr.
#[must_use]
pub fn stdout_delivered(bytes: &[u8]) -> bool {
    if STDOUT_CLOSED.load(Ordering::Relaxed) {
        return false;
    }
    let mut out = std::io::stdout().lock();
    match out.write_all(bytes).and_then(|()| out.flush()) {
        Ok(()) => true,
        Err(e) => {
            if e.kind() == ErrorKind::BrokenPipe {
                STDOUT_CLOSED.store(true, Ordering::Relaxed);
            }
            false
        }
    }
}

/// [`stdout_delivered`] for a block of human text that ends its own lines.
#[must_use]
pub fn stdout_delivered_text(text: &str) -> bool {
    stdout_delivered(sanitize_human_text(text).as_bytes())
}

/// Write one block of human text to stdout, followed by a line break.
///
/// # Errors
///
/// As [`stdout_bytes`].
pub fn stdout_text(args: fmt::Arguments<'_>) -> Result<(), CliError> {
    let mut text = args.to_string();
    text.push('\n');
    stdout_bytes(sanitize_human_text(&text).as_bytes())
}

/// Write a block of human text that already ends its own lines.
///
/// # Errors
///
/// As [`stdout_bytes`].
pub fn stdout_block(text: &str) -> Result<(), CliError> {
    stdout_bytes(sanitize_human_text(text).as_bytes())
}

/// Write one JSON document to stdout on a single line (or indented when
/// `pretty`), followed by a line break.
///
/// # Errors
///
/// As [`stdout_bytes`].
pub fn stdout_json<T: Serialize + ?Sized>(value: &T, pretty: bool) -> Result<(), CliError> {
    let mut text = json_text(value, pretty);
    text.push('\n');
    stdout_bytes(text.as_bytes())
}

/// Serialize `value` as JSON text that is safe to show on a terminal.
///
/// # Panics
///
/// Panics when `value` cannot be represented as JSON, which is a bug in the
/// caller's type (a map with non-string keys), never a runtime condition.
#[must_use]
pub fn json_text<T: Serialize + ?Sized>(value: &T, pretty: bool) -> String {
    let text = if pretty {
        serde_json::to_string_pretty(value)
    } else {
        serde_json::to_string(value)
    }
    .expect("the output type serialises to JSON");
    sanitize_json_text(&text).into_owned()
}

/// Write a progress line to stderr, unless the run is quiet. Only for a
/// line whose absence takes nothing from what the reader knows about the
/// result: never for one that says something was not checked, not compared,
/// left out, incomplete or taken on somebody's word.
pub fn stderr_note(args: fmt::Arguments<'_>) {
    if !QUIET.load(Ordering::Relaxed) {
        stderr_text(args);
    }
}

/// Write one block of human text (a warning, an error, a finding, a caveat)
/// to stderr, followed by a line break. `--quiet` does not silence it.
pub fn stderr_text(args: fmt::Arguments<'_>) {
    let mut text = args.to_string();
    text.push('\n');
    let _ = std::io::stderr()
        .lock()
        .write_all(sanitize_human_text(&text).as_bytes());
}

/// Write bytes to stderr verbatim. For the structured error object and for
/// text that carries the binary's own colour sequences.
pub fn stderr_bytes(bytes: &[u8]) {
    let _ = std::io::stderr().lock().write_all(bytes);
}

/// Print a line of human text to stdout through the single writer. Expands to
/// a `Result<(), CliError>`.
#[macro_export]
macro_rules! outln {
    () => {
        $crate::output::stream::stdout_text(format_args!(""))
    };
    ($($arg:tt)*) => {
        $crate::output::stream::stdout_text(format_args!($($arg)*))
    };
}

/// Print a note or a progress line to stderr: what a run did, where it
/// wrote, what it left out on purpose. `--quiet` leaves these out.
#[macro_export]
macro_rules! noteln {
    ($($arg:tt)*) => {
        $crate::output::stream::stderr_note(format_args!($($arg)*))
    };
}

/// Print a warning, an error or a finding to stderr. `--quiet` does not
/// silence it.
#[macro_export]
macro_rules! errln {
    () => {
        $crate::output::stream::stderr_text(format_args!(""))
    };
    ($($arg:tt)*) => {
        $crate::output::stream::stderr_text(format_args!($($arg)*))
    };
}
