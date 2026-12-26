//! `cardanowall inbox`: sealed records addressed to one identity.
//!
//! Three verbs:
//!
//! - `sync` scans the records feed of a service gateway, tries every sealed
//!   item against the identity's keys, and keeps the matches in the local
//!   bookmark, feed by feed. It works from the record bytes alone and
//!   fetches no content.
//! - `list` prints the bookmark, and on request asks the chain how deep each
//!   transaction is now.
//! - `decrypt` is a recipient verifier: it reads the transaction from the
//!   chain through explorers, checks the record the way `verify` does, and
//!   writes the content of the items the credentials open.
//!
//! The identity is a seed (the full key set, which also names the bookmark)
//! or a raw recipient secret key (enough to decrypt, not to keep a bookmark).

mod decrypt;
mod list;
mod sync;

use std::collections::BTreeMap;

use cardanowall::poe_standard::ItemEntry;
use clap::{Args, Subcommand};

pub use decrypt::InboxDecryptArgs;
pub use list::InboxListArgs;
pub use sync::InboxSyncArgs;

use crate::inbox::identity::ResolvedIdentity;
use crate::inbox::IdentitySource;
use crate::secret::SystemSecretEnv;
use crate::util::CliError;

/// Arguments for `cardanowall inbox`.
#[derive(Debug, Args)]
pub struct InboxArgs {
    /// The inbox verb to run.
    #[command(subcommand)]
    pub verb: InboxVerb,
}

/// The three inbox verbs.
///
/// The variants differ in size because `decrypt` takes every option of the
/// verifier; the enum is parsed once and never held in a hot path.
#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum InboxVerb {
    /// Scan a gateway's records feed for items sealed to your identity.
    Sync(InboxSyncArgs),
    /// Print the matches the local bookmark holds.
    List(InboxListArgs),
    /// Verify the record of a transaction and decrypt the items sealed to you.
    Decrypt(InboxDecryptArgs),
}

impl InboxArgs {
    /// Whether the active verb was invoked with `--json`.
    #[must_use]
    pub fn json_mode(&self) -> bool {
        match &self.verb {
            InboxVerb::Sync(a) => a.json,
            InboxVerb::List(a) => a.json,
            InboxVerb::Decrypt(a) => a.json,
        }
    }

    /// The verb's full name and the options that read stdin on this command
    /// line.
    #[must_use]
    pub fn stdin_readers(&self) -> (&'static str, Vec<String>) {
        match &self.verb {
            InboxVerb::Sync(a) => (
                "inbox sync",
                a.identity
                    .stdin_readers()
                    .into_iter()
                    .chain(a.gateway.stdin_reader())
                    .collect(),
            ),
            InboxVerb::List(a) => ("inbox list", a.identity.stdin_readers()),
            InboxVerb::Decrypt(a) => (
                "inbox decrypt",
                a.identity
                    .stdin_readers()
                    .into_iter()
                    .chain(a.passphrase.stdin_reader())
                    .collect(),
            ),
        }
    }
}

/// Run the `inbox` command.
///
/// # Errors
///
/// Returns [`CliError`] with the verb's mapped exit code.
pub fn run(args: InboxArgs) -> Result<(), CliError> {
    match args.verb {
        InboxVerb::Sync(a) => sync::run(a),
        InboxVerb::List(a) => list::run(a),
        InboxVerb::Decrypt(a) => decrypt::run(a),
    }
}

/// Resolve the identity and require the seed-derived Ed25519 key that names
/// the bookmark.
fn resolve_identity_with_ed25519(
    source: &IdentitySource,
    cmd: &str,
) -> Result<(ResolvedIdentity, Vec<u8>), CliError> {
    let identity = source.resolve(cmd, &SystemSecretEnv)?;
    let Some(ed25519) = identity.ed25519_public_key.clone() else {
        return Err(CliError::input(format!(
            "{cmd}: --secret-key alone is insufficient to locate the bookmark file \
             (no Ed25519 derivation path; the bookmark path is keyed by the Ed25519 public key). \
             Use --seed instead."
        )));
    };
    Ok((identity, ed25519))
}

/// The item's content-hash map in the shape the sealed-PoE transcript consumes.
fn item_hashes_map(item: &ItemEntry) -> BTreeMap<String, Vec<u8>> {
    item.hashes.iter().cloned().collect()
}

/// The current UTC time as an RFC 3339 / ISO-8601 string (second precision).
fn current_iso8601() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (now / 86_400) as i64;
    let secs_of_day = now % 86_400;
    let (y, m, d) = civil_from_days(days);
    let (hh, mm, ss) = (
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60,
    );
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Days since the Unix epoch → `(year, month, day)` (Howard Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}
