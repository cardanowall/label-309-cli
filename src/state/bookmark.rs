//! The local inbox bookmark: what `inbox sync` found for one identity, feed
//! by feed.
//!
//! The bookmark lives at `<HOME>/.cardanowall/<ed25519_prefix>/inbox.json`, where
//! the prefix is the lowercase-hex first 8 bytes (16 hex chars) of the Ed25519
//! public key. It never leaves the device, and a new version takes the place
//! of the old one in one step, so a reader sees one or the other. On Unix it
//! is readable by its owner only.
//!
//! A match belongs to the feed it was found in: two gateways index the chain
//! independently, so how far one was scanned says nothing about the other.
//! Scans of two feeds may end at the same moment, so the one that writes
//! holds a lock on `inbox.lock`, a file beside the bookmark, from before it
//! reads the bookmark until the new version is in place. The lock file is
//! empty and stays where it is.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::errln;
use crate::output::Foreign;
use crate::util::files::{
    create_private_dir, read_text_bounded, write_file, Access, LARGE_INPUT_BYTES,
};
use crate::util::CliError;

/// The bookmark schema version this build writes.
pub const BOOKMARK_SCHEMA_VERSION: u32 = 2;

/// One item sealed to the identity: `(tx_hash, item_idx, slot_idx)`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SealedMatchEntry {
    /// The carrying transaction hash (lowercase hex).
    pub tx_hash: String,
    /// The matched item index.
    pub item_idx: usize,
    /// The matched slot index.
    pub slot_idx: usize,
    /// When a scan first found the match (RFC 3339, UTC).
    pub first_seen: String,
    /// The block of the transaction, as the feed stated it.
    pub block_height: u64,
    /// The confirmation depth the feed stated when the match was first found.
    pub num_confirmations_at_first_seen: u64,
}

impl SealedMatchEntry {
    /// What makes two entries the same match.
    #[must_use]
    pub fn key(&self) -> (&str, usize, usize) {
        (&self.tx_hash, self.item_idx, self.slot_idx)
    }
}

/// What the scans of one feed found.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeedBookmark {
    /// The tip of the feed at the last complete scan.
    pub scanned_to_block: u64,
    /// Matches at or above the confirmation threshold.
    pub matched: Vec<SealedMatchEntry>,
    /// Matches the last complete scan found below the threshold. Each lies
    /// inside the window the next scan reads again.
    #[serde(default)]
    pub pending: Vec<SealedMatchEntry>,
}

/// The full on-disk bookmark.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InboxBookmark {
    /// The schema version (always [`BOOKMARK_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// The identity Ed25519 public key the bookmark belongs to (lowercase hex).
    pub identity_pubkey_ed25519_hex: String,
    /// Per feed, keyed by the gateway address in its one spelling.
    pub feeds: BTreeMap<String, FeedBookmark>,
}

impl InboxBookmark {
    /// An empty bookmark for a fresh identity.
    #[must_use]
    pub fn empty(identity_pubkey_ed25519_hex: String) -> Self {
        Self {
            schema_version: BOOKMARK_SCHEMA_VERSION,
            identity_pubkey_ed25519_hex,
            feeds: BTreeMap::new(),
        }
    }
}

const PREFIX_HEX_LEN: usize = 16;

/// The 16-hex-char (8-byte) lowercase prefix of an Ed25519 public key.
///
/// # Errors
///
/// Returns [`CliError`] (exit `4`) when the key is not 32 bytes.
pub fn ed25519_prefix(pubkey: &[u8]) -> Result<String, CliError> {
    if pubkey.len() != 32 {
        return Err(CliError::input(format!(
            "inbox: Ed25519 public key MUST be 32 bytes; got {}",
            pubkey.len()
        )));
    }
    Ok(crate::util::bytes_to_hex(&pubkey[..PREFIX_HEX_LEN / 2]))
}

/// The full lowercase-hex Ed25519 public key.
///
/// # Errors
///
/// Returns [`CliError`] (exit `4`) when the key is not 32 bytes.
pub fn ed25519_pubkey_hex(pubkey: &[u8]) -> Result<String, CliError> {
    if pubkey.len() != 32 {
        return Err(CliError::input(format!(
            "inbox: Ed25519 public key MUST be 32 bytes; got {}",
            pubkey.len()
        )));
    }
    Ok(crate::util::bytes_to_hex(pubkey))
}

/// The home directory, for locating the per-identity bookmark dir.
fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

/// The bookmark directory for an Ed25519 prefix.
///
/// # Errors
///
/// Returns [`CliError`] (exit `4`) for a malformed prefix or no home directory.
pub fn bookmark_dir(prefix_hex: &str) -> Result<PathBuf, CliError> {
    if prefix_hex.len() != PREFIX_HEX_LEN
        || !prefix_hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(CliError::input(format!(
            "inbox: identity prefix MUST be 16 lowercase-hex chars; got \"{}\"",
            Foreign::from(prefix_hex)
        )));
    }
    let home = home_dir()
        .ok_or_else(|| CliError::input("inbox: no home directory to locate the bookmark"))?;
    Ok(home.join(".cardanowall").join(prefix_hex))
}

/// The bookmark file path for an Ed25519 prefix.
///
/// # Errors
///
/// Returns [`CliError`] (exit `4`) for a malformed prefix.
pub fn bookmark_path(prefix_hex: &str) -> Result<PathBuf, CliError> {
    Ok(bookmark_dir(prefix_hex)?.join("inbox.json"))
}

/// The two fields every version of the file has.
#[derive(Deserialize)]
struct BookmarkHead {
    schema_version: u32,
    identity_pubkey_ed25519_hex: String,
}

/// What the file at a bookmark path holds.
enum OnDisk {
    Absent,
    /// A file of schema version 1. It knows neither feeds nor block heights,
    /// so nothing in it says where a scan may resume.
    Older,
    Current(InboxBookmark),
}

/// Read the file at `path` for the identity it must belong to.
fn read(path: &Path, identity_pubkey_ed25519_hex: &str) -> Result<OnDisk, CliError> {
    refuse_if_symlink(path)?;
    if !path.exists() {
        return Ok(OnDisk::Absent);
    }
    let raw = read_text_bounded(path, LARGE_INPUT_BYTES).map_err(|e| {
        CliError::unreadable(
            format_args!(
                "inbox: cannot read bookmark file at {}",
                Foreign::path(path)
            ),
            &e,
        )
    })?;
    let malformed = |e: serde_json::Error| {
        CliError::input(format!(
            "inbox: bookmark file at {} is malformed: {}",
            Foreign::path(path),
            Foreign::new(e.to_string())
        ))
    };
    let head: BookmarkHead = serde_json::from_str(&raw).map_err(malformed)?;
    if head.identity_pubkey_ed25519_hex != identity_pubkey_ed25519_hex {
        return Err(CliError::input(format!(
            "inbox: bookmark identity mismatch at {}: expected {identity_pubkey_ed25519_hex}, got {}",
            Foreign::path(path),
            Foreign::from(&head.identity_pubkey_ed25519_hex)
        )));
    }
    match head.schema_version {
        BOOKMARK_SCHEMA_VERSION => serde_json::from_str(&raw)
            .map(OnDisk::Current)
            .map_err(malformed),
        1 => Ok(OnDisk::Older),
        other => Err(CliError::input(format!(
            "inbox: bookmark file at {} has unsupported schema_version {other}",
            Foreign::path(path)
        ))),
    }
}

/// Load the bookmark at `path`, or return an empty one if the file is absent.
///
/// A file of schema version 1 reads as an empty bookmark, with a note that
/// the full scan that follows replaces it.
///
/// Emits a permission-drift nudge on stderr when the on-disk mode is not
/// `0600` (Unix only).
///
/// # Errors
///
/// Returns [`CliError`] (exit `4`) for a symlink path, a malformed file, a
/// schema version this build does not know, or an identity mismatch.
pub fn load_or_init(
    path: &Path,
    identity_pubkey_ed25519_hex: &str,
) -> Result<InboxBookmark, CliError> {
    let empty = || InboxBookmark::empty(identity_pubkey_ed25519_hex.to_string());
    match read(path, identity_pubkey_ed25519_hex)? {
        OnDisk::Absent => Ok(empty()),
        OnDisk::Older => {
            check_perms_and_nudge(path);
            errln!(
                "inbox: the bookmark at {} is of an older format; the next 'cardanowall inbox \
                 sync' scans the feed from its start and replaces it",
                Foreign::path(path)
            );
            Ok(empty())
        }
        OnDisk::Current(bookmark) => {
            check_perms_and_nudge(path);
            Ok(bookmark)
        }
    }
}

/// What became of the result of a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Saved {
    /// The bookmark holds it.
    Replaced,
    /// Another scan of the same feed ended meanwhile and got further, up to
    /// this block. The bookmark holds what that one found.
    Overtaken(u64),
}

/// Put `entry` in place of what the bookmark at `path` holds for `feed`, and
/// leave every other feed as the file has it at this moment. A scan takes
/// its time, and another scan may have ended meanwhile: what the caller read
/// when it started says nothing about the file any more.
///
/// `started_from` is what the caller read for this feed. When the file holds
/// something else by now, another scan of this feed has written it, and when
/// that one got to a higher block it stays: the blocks below it are not read
/// again, so a match among them would be lost with it.
///
/// # Errors
///
/// As [`load_or_init`], and exit `2` when the file cannot be written.
pub fn replace_feed(
    path: &Path,
    identity_pubkey_ed25519_hex: &str,
    feed: &str,
    started_from: &FeedBookmark,
    entry: FeedBookmark,
) -> Result<Saved, CliError> {
    // Held until this function returns: what is read here is still what the
    // file holds when the new version replaces it.
    let _lock = lock_beside(path)?;
    let mut bookmark = match read(path, identity_pubkey_ed25519_hex)? {
        OnDisk::Current(bookmark) => bookmark,
        OnDisk::Absent | OnDisk::Older => {
            InboxBookmark::empty(identity_pubkey_ed25519_hex.to_string())
        }
    };
    let overtaken = bookmark.feeds.get(feed).filter(|written| {
        *written != started_from && written.scanned_to_block > entry.scanned_to_block
    });
    if let Some(written) = overtaken {
        return Ok(Saved::Overtaken(written.scanned_to_block));
    }
    bookmark.feeds.insert(feed.to_string(), entry);
    save(path, &bookmark)?;
    Ok(Saved::Replaced)
}

/// The name of the lock file beside a bookmark.
const LOCK_FILE_NAME: &str = "inbox.lock";

/// Create the directory of the bookmark, private to the owner.
fn create_bookmark_dir(path: &Path) -> Result<(), CliError> {
    let Some(dir) = path.parent() else {
        return Ok(());
    };
    create_private_dir(dir).map_err(|e| {
        CliError::network(format!(
            "inbox: cannot create bookmark dir {}: {e}",
            Foreign::path(dir)
        ))
    })
}

/// Wait for the lock beside the bookmark at `path` and take it. It is held
/// for as long as the returned file lives. Every run that writes the
/// bookmark takes it, and each holds it for one read and one write only, so
/// the wait is short.
fn lock_beside(path: &Path) -> Result<File, CliError> {
    create_bookmark_dir(path)?;
    let lock_path = path.with_file_name(LOCK_FILE_NAME);
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(&lock_path)
        .and_then(|file| file.lock().map(|()| file))
        .map_err(|e| {
            CliError::network(format!(
                "inbox: cannot lock {} to write the bookmark: {e}",
                Foreign::path(&lock_path)
            ))
        })
}

/// Persist the bookmark to `path`: the new version replaces the old one in
/// one step, in a directory private to the owner, and on Unix it is readable
/// by the owner only.
fn save(path: &Path, bookmark: &InboxBookmark) -> Result<(), CliError> {
    refuse_if_symlink(path)?;
    create_bookmark_dir(path)?;
    let serialised = serde_json::to_string_pretty(bookmark)
        .map_err(|e| CliError::input(format!("inbox: cannot serialise bookmark: {e}")))?;
    write_file(
        path,
        format!("{serialised}\n").as_bytes(),
        Access::OwnerOnly,
    )
    .map_err(|e| {
        CliError::network(format!(
            "inbox: cannot write bookmark at {}: {e}",
            Foreign::path(path)
        ))
    })
}

fn refuse_if_symlink(path: &Path) -> Result<(), CliError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(CliError::input(format!(
            "inbox: bookmark path {} is a symbolic link; refusing to read/write through it",
            Foreign::path(path)
        ))),
        _ => Ok(()),
    }
}

#[cfg(unix)]
fn check_perms_and_nudge(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::metadata(path) {
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            let shown = Foreign::path(path);
            errln!(
                "inbox: bookmark file {shown} has permissions {mode:04o}; expected 0600. Run \
                 'chmod 600 {shown}' to restore."
            );
        }
    }
}

#[cfg(not(unix))]
fn check_perms_and_nudge(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_is_16_hex_of_pubkey() {
        let pubkey = [0xabu8; 32];
        assert_eq!(ed25519_prefix(&pubkey).unwrap(), "abababababababab");
    }

    #[test]
    fn rejects_wrong_pubkey_length() {
        assert_eq!(ed25519_prefix(&[0u8; 31]).unwrap_err().code, 4);
    }

    #[test]
    fn rejects_bad_prefix_for_dir() {
        assert_eq!(bookmark_dir("XYZ").unwrap_err().code, 4);
    }

    fn entry(tx_fill: &str, block_height: u64) -> SealedMatchEntry {
        SealedMatchEntry {
            tx_hash: tx_fill.repeat(32),
            item_idx: 0,
            slot_idx: 1,
            first_seen: "2026-06-01T00:00:00Z".to_string(),
            block_height,
            num_confirmations_at_first_seen: 20,
        }
    }

    #[test]
    fn round_trips_through_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inbox.json");
        let mut bm = InboxBookmark::empty("aa".repeat(32));
        bm.feeds.insert(
            "https://gateway.example/api/v1".to_string(),
            FeedBookmark {
                scanned_to_block: 100,
                matched: vec![entry("bb", 42)],
                pending: vec![entry("cc", 99)],
            },
        );
        save(&path, &bm).unwrap();
        let loaded = load_or_init(&path, &"aa".repeat(32)).unwrap();
        assert_eq!(loaded, bm);
    }

    /// Two scans that end at the same moment both read the file, and the
    /// one that writes last would drop what the other found. So a scan waits
    /// for the lock beside the bookmark before it reads.
    #[test]
    fn a_scan_that_ends_waits_for_one_that_is_writing() {
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inbox.json");
        let identity = "aa".repeat(32);
        let found = |block| FeedBookmark {
            scanned_to_block: block,
            matched: vec![entry("bb", block)],
            pending: Vec::new(),
        };

        // Another run holds the lock, as it does while it reads and writes.
        let other_run = std::fs::File::create(dir.path().join("inbox.lock")).unwrap();
        other_run.lock().unwrap();
        let (done, result) = mpsc::channel();
        let waiting = {
            let (path, identity) = (path.clone(), identity.clone());
            std::thread::spawn(move || {
                let _ = done.send(replace_feed(
                    &path,
                    &identity,
                    "https://b.example",
                    &FeedBookmark::default(),
                    found(7),
                ));
            })
        };
        assert!(
            result.recv_timeout(Duration::from_millis(150)).is_err(),
            "nothing is read or written while the other run holds the lock"
        );
        let mut first = InboxBookmark::empty(identity.clone());
        first
            .feeds
            .insert("https://a.example".to_string(), found(5));
        save(&path, &first).unwrap();
        other_run.unlock().unwrap();

        assert_eq!(result.recv().unwrap().unwrap(), Saved::Replaced);
        waiting.join().unwrap();
        let both = load_or_init(&path, &identity).unwrap();
        assert_eq!(both.feeds["https://a.example"], found(5));
        assert_eq!(both.feeds["https://b.example"], found(7));
    }

    /// Two scans of one feed that ran side by side: the one that ends last
    /// takes the place of the other only when it got at least as far.
    #[test]
    fn a_scan_that_got_further_is_not_replaced_by_one_that_ended_later() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inbox.json");
        let identity = "aa".repeat(32);
        let feed = "https://a.example";
        let up_to = |block, tx_fill| FeedBookmark {
            scanned_to_block: block,
            matched: vec![entry(tx_fill, block)],
            pending: Vec::new(),
        };
        let start = up_to(100, "aa");
        let end = |started_from: &FeedBookmark, found: &FeedBookmark| {
            replace_feed(&path, &identity, feed, started_from, found.clone()).unwrap()
        };
        let on_disk = || load_or_init(&path, &identity).unwrap().feeds[feed].clone();
        assert_eq!(end(&FeedBookmark::default(), &start), Saved::Replaced);

        // Both read `start`; the longer scan ends first.
        let (longer, shorter) = (up_to(300, "bb"), up_to(200, "cc"));
        assert_eq!(end(&start, &longer), Saved::Replaced);
        assert_eq!(end(&start, &shorter), Saved::Overtaken(300));
        assert_eq!(on_disk(), longer);

        // Nothing ran beside this one: a feed whose tip went back after the
        // chain replaced blocks is taken as it is now.
        assert_eq!(end(&longer, &shorter), Saved::Replaced);
        assert_eq!(on_disk(), shorter);
    }

    #[test]
    fn a_file_of_the_first_schema_reads_as_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inbox.json");
        let identity = "aa".repeat(32);
        let old = serde_json::json!({
            "schema_version": 1,
            "identity_pubkey_ed25519_hex": identity,
            "last_processed_cursor": 7,
            "last_processed_block_height": 7,
            "matched": [{
                "tx_hash": "bb".repeat(32),
                "item_idx": 0,
                "slot_idx": 0,
                "first_seen": "2026-06-01T00:00:00Z",
            }],
            "dismissed": [],
        });
        std::fs::write(&path, old.to_string()).unwrap();
        let loaded = load_or_init(&path, &identity).unwrap();
        assert_eq!(loaded, InboxBookmark::empty(identity));
    }

    #[test]
    fn a_schema_from_the_future_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inbox.json");
        let identity = "aa".repeat(32);
        let newer = serde_json::json!({
            "schema_version": 3,
            "identity_pubkey_ed25519_hex": identity,
        });
        std::fs::write(&path, newer.to_string()).unwrap();
        assert_eq!(load_or_init(&path, &identity).unwrap_err().code, 4);
    }

    #[test]
    fn identity_mismatch_is_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inbox.json");
        save(&path, &InboxBookmark::empty("aa".repeat(32))).unwrap();
        assert_eq!(load_or_init(&path, &"cc".repeat(32)).unwrap_err().code, 4);
    }
}
