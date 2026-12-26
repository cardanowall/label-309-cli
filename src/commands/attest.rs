//! `cardanowall attest` — anchor a build, release, dataset, or commit range as
//! one Label 309 Proof of Existence. Built for CI pipelines, equally usable
//! from a local shell; it composes the existing building blocks (hashing,
//! Merkle commitment, publish, inclusion certificates) and introduces no new
//! crypto or wire format.
//!
//! ## Leaf sources (mutually exclusive, each repeatable within itself)
//!
//! - `--paths <glob>` — files mode. Literal paths and glob patterns; the
//!   selection is deduplicated and **byte-sorted by its normalized relative
//!   path** (stable across operating systems), each leaf is the streamed
//!   SHA-256 of the file bytes, and a deterministic `poe-manifest.json`
//!   companion is always written (`--manifest-out`). File bytes never leave
//!   the machine — only hashes (and, in full-tree mode, the bare leaves list)
//!   do.
//! - `--commits <range>` — git mode. Leaves are SHA-256 of the raw commit
//!   object bytes (`git cat-file commit`), ordered by
//!   `git rev-list --reverse <range>`.
//! - `--leaf <hex32>` — pass-through digests computed elsewhere (OCI image
//!   digests, external hashes), in argument order.
//!
//! One leaf total publishes a plain `items[]` record (the standard forbids a
//! one-leaf tree); two or more publish a `merkle[]` commitment. `--publish
//! full-tree` (default) uploads the canonical leaves-list to storage and binds
//! its `ar://` URI on-chain; `--publish root` keeps the leaves private and
//! publishes only `root`/`leaf_count`.
//!
//! `--uri <ar://|ipfs://>` attaches an already-pinned content-discovery mirror
//! to a **single-leaf** `items[]` record (repeatable, the direct analog of
//! `submit --uri`). It does not apply to a Merkle record (2+ leaves), which
//! binds its leaves-list URI via `--publish full-tree` instead.
//!
//! ## What is selected
//!
//! `--paths` never selects what this program writes: the manifest, the
//! receipt and everything in the certificates directory of this run, and in
//! the current directory a record kept while its publish is unanswered and a
//! resume file of `seal` under its default name. The last two are recognised
//! by name and content together, so a file that only carries such a name is
//! hashed like any other. A wildcard leaves these files out and a note on
//! stderr says so; naming one literally ends the run with exit `2`.
//!
//! Symbolic links are neither followed nor hashed: a pattern that names a
//! link is refused, and links a wildcard meets are left out with a note.
//!
//! ## Determinism and re-runs
//!
//! The manifest and the Merkle root are pure functions of the selected file
//! bytes: two runs over identical trees produce byte-identical manifests and
//! the same root. Running again is safe because the gateway recognises
//! byte-identical record bytes: a CI retry never anchors or charges twice,
//! and the second run reports the first run's record (`replayed`).
//!
//! The order of a publish (outputs, permission, quote, price checks, upload,
//! publish, wait, outcome) is that of [`crate::commands::payment`]. A wait
//! that does not reach its target still writes the receipt and prints the
//! outcome: the publish continues on the gateway.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{BufRead, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use cardanowall::certificate::{
    build_inclusion_certificate, verify_inclusion_certificate, CertificateAnchor,
    CertificateMerkle, CertificateTarget,
};
use cardanowall::client::Signer;
use cardanowall::estimate::{MerkleShape, RecordShape};
use cardanowall::hash::sha256;
use cardanowall::merkle::{encode_leaves_list, merkle_root, MERKLE_ALG_ID};
use cardanowall::poe_standard::{ItemEntry, MerkleCommit, PoeRecord};
use clap::Args;
use serde::Serialize;

use crate::commands::payment::{
    is_kept_record, outcome_line, receipt_text, record_file_location, Content, Order, PaymentArgs,
    PlainRecord, Published, Report, Terms, DEFAULT_WAIT_SECONDS,
};
use crate::commands::publish_common::{
    arweave_uri_placeholder, cohash_content, encode_record_with_signer, parse_supersedes,
    resolve_content_hash_algs, resolve_optional_signer, validate_content_uris, ContentHashAlg,
    ItemHashesMap, WaitTargetArg,
};
use crate::commands::seal_resume::is_default_resume_file;
use crate::commands::verifier_options::NetworkArg;
use crate::errln;
use crate::output::Foreign;
use crate::secret::{SecretArgs, SecretKind, SystemSecretEnv};
use crate::service_gateway::{self, GatewayOptions};
use crate::util::files::{
    inputs_named_by, is_numbered_name, read_bounded, sha256_file, write_file, Access, InputFile,
    OutputLocation, LARGE_INPUT_BYTES,
};
use crate::util::rfc3339::rfc3339_to_epoch_seconds;
use crate::util::{bytes_to_hex, format_usd_micros, CliError};

/// The manifest format literal.
const MANIFEST_FORMAT: &str = "label-309-poe-manifest-v1";
/// The receipt format literal.
const RECEIPT_FORMAT: &str = "label-309-attest-receipt-v1";

/// Arguments for `cardanowall attest`.
///
/// `seed` (the raw argv identity seed) is secret material, so `Debug` is
/// hand-written to redact it; the gateway options redact the API key.
#[derive(Args)]
pub struct AttestArgs {
    /// files mode: a literal path or glob pattern (repeatable). The selection
    /// is deduplicated and byte-sorted by normalized relative path; each leaf
    /// is the SHA-256 of the file bytes.
    #[arg(long = "paths", value_name = "GLOB", num_args = 1..)]
    pub paths: Vec<String>,
    /// git mode: a rev-list range (e.g. 'v1.0..v1.1' or 'HEAD'). Leaves are
    /// SHA-256 of the raw commit object bytes, oldest first.
    #[arg(long = "commits", value_name = "RANGE")]
    pub commits: Option<String>,
    /// pre-hashed mode: a 64-hex digest computed elsewhere (repeatable, kept
    /// in argument order).
    #[arg(long = "leaf", value_name = "HEX32", num_args = 1..)]
    pub leaves: Vec<String>,
    /// what a Merkle record publishes: 'full-tree' uploads the leaves-list and
    /// binds its ar:// URI on-chain; 'root' publishes only root/leaf_count.
    #[arg(long = "publish", value_enum, default_value_t = PublishModeArg::FullTree)]
    pub publish: PublishModeArg,
    /// append SHA-256(manifest bytes) as the final leaf, anchoring the
    /// name↔hash binding itself (files mode only).
    #[arg(long = "anchor-manifest")]
    pub anchor_manifest: bool,
    /// content-discovery URI to attach to a single-leaf items[] record: an
    /// already-pinned `ar://` / `ipfs://` mirror (repeatable). Applies only to
    /// a single-leaf record; a Merkle record (2+ leaves) binds its leaves-list
    /// URI via --publish full-tree.
    #[arg(long = "uri", value_name = "AR-OR-IPFS-URI")]
    pub uri: Vec<String>,
    /// content-hash algorithm for a single-leaf items[] record (repeatable:
    /// co-hash the lone --paths / --commits source under each, e.g. --hash-alg
    /// sha2-256 --hash-alg blake2b-256). A Merkle record (2+ leaves) commits
    /// sha2-256 leaves only. A single --leaf pass-through digest takes exactly
    /// one --hash-alg, which labels it. Default sha2-256.
    #[arg(long = "hash-alg", value_name = "ALG")]
    pub hash_alg: Vec<String>,
    /// where the deterministic manifest is written (files mode).
    #[arg(long = "manifest-out", default_value = "poe-manifest.json")]
    pub manifest_out: String,
    /// 32-byte identity seed for an optional record signature: 64-digit hex or
    /// L309-SEED-1... . Omit to publish unsigned. INSECURE on argv; prefer
    /// --seed-file / --seed-stdin / CARDANOWALL_SEED.
    #[arg(long)]
    pub seed: Option<String>,
    /// read the seed from a file (trailing whitespace trimmed).
    #[arg(long = "seed-file")]
    pub seed_file: Option<String>,
    /// read the seed from stdin (also `--seed -`).
    #[arg(long = "seed-stdin")]
    pub seed_stdin: bool,
    /// the gateway to publish through, and its API key.
    #[command(flatten)]
    pub gateway: GatewayOptions,
    /// lifecycle state to wait for before exiting.
    #[arg(long = "wait", value_enum, default_value_t = WaitTargetArg::Confirmed)]
    pub wait: WaitTargetArg,
    /// wait deadline in seconds. On expiry the outputs are still written and
    /// the process exits 3 (pending): the publish continues on the gateway.
    #[arg(long = "timeout", default_value_t = DEFAULT_WAIT_SECONDS, value_name = "SECONDS")]
    pub timeout: u64,
    /// what the publish may cost, and whether it is asked about.
    #[command(flatten)]
    pub payment: PaymentArgs,
    /// mark this record as superseding an earlier one: the 64-hex Cardano
    /// transaction hash of the record being replaced.
    #[arg(long = "supersedes", value_name = "TX64")]
    pub supersedes: Option<String>,
    /// write a versioned JSON receipt (record, quote, tx, wait snapshot) here.
    #[arg(long = "receipt-out", value_name = "PATH")]
    pub receipt_out: Option<String>,
    /// write one inclusion certificate per leaf into this directory
    /// (Merkle records; requires --wait confirmed).
    #[arg(long = "certificates-dir", value_name = "DIR")]
    pub certificates_dir: Option<String>,
    /// Cardano network recorded in the certificates' anchor and explorer URLs.
    #[arg(long, value_enum, default_value_t = NetworkArg::Mainnet)]
    pub network: NetworkArg,
    /// emit a machine-readable JSON summary on stdout.
    #[arg(long)]
    pub json: bool,
}

impl std::fmt::Debug for AttestArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttestArgs")
            .field("paths", &self.paths)
            .field("commits", &self.commits)
            .field("leaves", &self.leaves)
            .field("publish", &self.publish)
            .field("anchor_manifest", &self.anchor_manifest)
            .field("uri", &self.uri)
            .field("hash_alg", &self.hash_alg)
            .field("manifest_out", &self.manifest_out)
            .field("seed", &self.seed.as_ref().map(|_| "[redacted]"))
            .field("seed_file", &self.seed_file)
            .field("seed_stdin", &self.seed_stdin)
            .field("gateway", &self.gateway)
            .field("wait", &self.wait)
            .field("timeout", &self.timeout)
            .field("payment", &self.payment)
            .field("supersedes", &self.supersedes)
            .field("receipt_out", &self.receipt_out)
            .field("certificates_dir", &self.certificates_dir)
            .field("network", &self.network)
            .field("json", &self.json)
            .finish()
    }
}

/// The `--publish` value surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum PublishModeArg {
    /// Upload the canonical leaves-list and bind its `ar://` URI on-chain.
    FullTree,
    /// Publish only `root`/`leaf_count`; the leaf set stays private.
    Root,
}

impl PublishModeArg {
    fn as_str(self) -> &'static str {
        match self {
            PublishModeArg::FullTree => "full-tree",
            PublishModeArg::Root => "root",
        }
    }
}

/// The selected leaf source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeafSource {
    Paths,
    Commits,
    Leaves,
}

impl LeafSource {
    fn as_str(self) -> &'static str {
        match self {
            LeafSource::Paths => "paths",
            LeafSource::Commits => "commits",
            LeafSource::Leaves => "leaves",
        }
    }
}

impl AttestArgs {
    fn seed_secret_args(&self) -> SecretArgs {
        SecretArgs {
            value: self.seed.clone(),
            file: self.seed_file.clone(),
            stdin: self.seed_stdin,
        }
    }

    /// The options that read stdin on this command line.
    #[must_use]
    pub fn stdin_readers(&self) -> Vec<String> {
        self.seed_secret_args()
            .stdin_reader(SecretKind::Seed)
            .into_iter()
            .chain(self.gateway.stdin_reader())
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Leaf collection
// ---------------------------------------------------------------------------

/// One manifest row: the normalized relative path, byte size, and content hash
/// of a selected file. Field order is the serialization order — it must stay
/// stable, the manifest is a deterministic public artifact.
#[derive(Debug, Clone, Serialize)]
struct ManifestFile {
    path: String,
    size: u64,
    sha2_256: String,
}

/// The manifest document: byte-sorted rows, no timestamps, so two runs over
/// identical files produce byte-identical manifests.
#[derive(Debug, Serialize)]
struct ManifestV1 {
    format: &'static str,
    files: Vec<ManifestFile>,
}

/// The written-manifest facts recorded in the receipt.
#[derive(Debug, Clone, Serialize)]
struct ManifestOutput {
    path: String,
    sha2_256: String,
    anchored: bool,
}

/// One commit leaf, recorded in the receipt so the anchored digests stay
/// attributable to their commits.
#[derive(Debug, Clone, Serialize)]
struct ReceiptCommit {
    commit: String,
    sha2_256: String,
}

/// The resolved leaf set an attest publishes.
#[derive(Debug)]
struct LeafCollection {
    source: LeafSource,
    /// The leaf digests, in publish order.
    leaves: Vec<[u8; 32]>,
    /// Per-leaf labels (file path / commit sha), recorded in certificates.
    labels: Vec<Option<String>>,
    /// The advisory leaves-list `leaf_alg`: the paths/commits leaves are
    /// genuinely SHA-256 of known bytes; `--leaf` pass-through digests carry
    /// no claim about how they were computed.
    leaf_alg: Option<&'static str>,
    /// The manifest (files mode only): what the receipt says about it, and
    /// its bytes, written once the price is agreed.
    manifest: Option<ManifestOutput>,
    manifest_bytes: Option<Vec<u8>>,
    /// The commit shas (git mode only).
    commits: Option<Vec<ReceiptCommit>>,
    /// The lone `--paths` file, retained when the selection is a single file
    /// that stays a single-leaf `items[]` record (no `--anchor-manifest`), so a
    /// `--hash-alg` co-hash can re-hash its bytes without loading them during
    /// collection.
    single_source_path: Option<PathBuf>,
    /// The lone `--commits` commit object bytes, retained when a single commit
    /// is selected, so a `--hash-alg` co-hash can hash them for the item.
    single_source_bytes: Option<Vec<u8>>,
}

/// Pick the leaf source: exactly one of `--paths` / `--commits` / `--leaf`.
fn choose_source(args: &AttestArgs) -> Result<LeafSource, CliError> {
    let mut sources = Vec::new();
    if !args.paths.is_empty() {
        sources.push(LeafSource::Paths);
    }
    if args.commits.is_some() {
        sources.push(LeafSource::Commits);
    }
    if !args.leaves.is_empty() {
        sources.push(LeafSource::Leaves);
    }
    match sources.len() {
        0 => Err(CliError::input(
            "attest: exactly one of --paths / --commits / --leaf is required",
        )),
        1 => Ok(sources[0]),
        _ => Err(CliError::input(format!(
            "attest: --paths / --commits / --leaf are mutually exclusive (got: {})",
            sources
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

/// Whether a `--paths` value is a glob pattern rather than a literal path.
fn contains_glob_meta(pattern: &str) -> bool {
    pattern.bytes().any(|b| matches!(b, b'*' | b'?' | b'['))
}

/// The hard refusal for a path the manifest cannot represent. Named after the
/// offending path so the operator can find and rename it; `{:?}` renders the
/// invalid bytes as escapes instead of a lossy replacement character.
fn non_utf8_path_error(path: &Path) -> CliError {
    CliError::input(format!(
        "attest: path {path:?} is not valid UTF-8 — the manifest and the leaf ordering are a \
         UTF-8 contract, and glob patterns cannot even be tested against such a name; rename \
         the file or exclude its directory from --paths"
    ))
}

/// Normalize a matched path for the manifest: relative to `cwd` when it lies
/// under it, forward slashes on every OS, no `./` prefix. The normalized form
/// is the dedup key and the byte-sort key, so identical trees produce
/// identical manifests regardless of platform or match order.
///
/// A non-UTF-8 component is a hard error, never a lossy projection: two names
/// differing only in invalid bytes would collapse to the same
/// replacement-character string, and one file would silently vanish from the
/// leaf set — the one failure mode a proof tool must never have.
fn normalize_rel_path(path: &Path, cwd: Option<&Path>) -> Result<String, CliError> {
    let relative = cwd.and_then(|c| path.strip_prefix(c).ok()).unwrap_or(path);
    let mut out = String::new();
    for component in relative.components() {
        match component {
            Component::CurDir => {}
            Component::RootDir => out.push('/'),
            Component::Prefix(prefix) => {
                let Some(text) = prefix.as_os_str().to_str() else {
                    return Err(non_utf8_path_error(path));
                };
                out.push_str(text);
            }
            Component::ParentDir => {
                if !out.is_empty() && !out.ends_with('/') {
                    out.push('/');
                }
                out.push_str("..");
            }
            Component::Normal(part) => {
                let Some(text) = part.to_str() else {
                    return Err(non_utf8_path_error(path));
                };
                if !out.is_empty() && !out.ends_with('/') {
                    out.push('/');
                }
                out.push_str(text);
            }
        }
    }
    Ok(out)
}

/// The static (metacharacter-free) directory prefix of a glob pattern — the
/// subtree the pattern can possibly reach. `dist/**/*` → `dist`; `*.bin` and
/// `di*/x.bin` → `.` (the whole working tree).
fn glob_static_prefix(pattern: &str) -> PathBuf {
    let mut prefix = PathBuf::new();
    for component in Path::new(pattern).components() {
        // The pattern arrived as a `String`, so the component is UTF-8.
        if contains_glob_meta(&component.as_os_str().to_string_lossy()) {
            break;
        }
        prefix.push(component.as_os_str());
    }
    if prefix.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        prefix
    }
}

/// How many levels below its static prefix a glob pattern can reach: one for
/// every part that is left, and no limit (`None`) once a part is `**`.
fn glob_levels(pattern: &str) -> Option<usize> {
    let parts = || Path::new(pattern).components();
    if parts().any(|part| part.as_os_str() == "**") {
        return None;
    }
    let is_fixed = |part: &Component<'_>| !contains_glob_meta(&part.as_os_str().to_string_lossy());
    Some(parts().skip_while(is_fixed).count())
}

/// Refuse to expand a glob over a subtree that contains a non-UTF-8 entry
/// name. The glob engine skips such names silently (it cannot match what it
/// cannot decode), which would drop a file from the leaf set without a trace;
/// their presence anywhere the pattern could reach is a hard input error
/// instead. Directory symlinks are not followed, so the scan terminates.
///
/// `levels` says how many levels of entries below `dir` the pattern can reach
/// ([`glob_levels`]); what lies deeper is none of its business.
fn refuse_non_utf8_under(dir: &Path, levels: Option<usize>) -> Result<(), CliError> {
    if levels == Some(0) {
        return Ok(());
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        // A prefix that does not exist or cannot be listed matches nothing;
        // the glob expansion itself surfaces the error or the empty selection.
        return Ok(());
    };
    for entry in entries {
        let entry = entry.map_err(|e| {
            CliError::network(format!("attest: cannot scan {}: {e}", Foreign::path(dir)))
        })?;
        let path = entry.path();
        if entry.file_name().to_str().is_none() {
            return Err(non_utf8_path_error(&path));
        }
        let file_type = entry.file_type().map_err(|e| {
            CliError::network(format!("attest: cannot scan {}: {e}", Foreign::path(&path)))
        })?;
        if file_type.is_dir() {
            refuse_non_utf8_under(&path, levels.map(|levels| levels - 1))?;
        }
    }
    Ok(())
}

/// The files this program writes, which a selection never includes: hashing
/// them would make the root depend on an earlier run.
///
/// A file counts only when it can be shown to be one of them: the outputs of
/// this run by their exact paths, and what an earlier run left in the current
/// directory by its name together with its content. A name alone proves
/// nothing, so anybody's file that merely looks like one is hashed like any
/// other.
struct OwnFiles {
    /// The manifest, as a normalized relative path.
    manifest: String,
    /// The receipt, as a normalized relative path.
    receipt: Option<String>,
    /// The certificates directory, as a normalized relative path.
    certificates_dir: Option<String>,
}

impl OwnFiles {
    fn of(args: &AttestArgs, cwd: Option<&Path>) -> Result<Self, CliError> {
        let normalized = |path: &str| {
            let path = Path::new(path);
            // The same form the selection uses, so the two compare as text.
            let absolute = cwd.map_or_else(|| path.to_path_buf(), |cwd| cwd.join(path));
            normalize_rel_path(&absolute, cwd)
        };
        Ok(Self {
            manifest: normalized(&args.manifest_out)?,
            receipt: args.receipt_out.as_deref().map(normalized).transpose()?,
            certificates_dir: args
                .certificates_dir
                .as_deref()
                .map(normalized)
                .transpose()?,
        })
    }

    /// Which of this program's files `path` is, when it is one. `normalized`
    /// is its path relative to the current directory.
    fn which(&self, normalized: &str, path: &Path) -> Option<&'static str> {
        if self.manifest == normalized {
            return Some("the manifest of this run (--manifest-out)");
        }
        if self.receipt.as_deref() == Some(normalized) {
            return Some("the receipt of this run (--receipt-out)");
        }
        if self
            .certificate_index(normalized)
            .is_some_and(|index| is_certificate_of(path, index))
        {
            return Some("a certificate in the directory of this run (--certificates-dir)");
        }
        // Both kinds below are written into the current directory itself.
        if normalized.contains('/') {
            return None;
        }
        if is_kept_record(path) {
            return Some("a record that a publish without an answer left here");
        }
        if is_default_resume_file(path) {
            return Some("the resume file of a sealed publish");
        }
        None
    }

    /// The leaf position whose certificate this run may write to `normalized`,
    /// when it names one: `<position>.certificate.json` directly in the
    /// certificates directory. The rest of that directory is the user's.
    fn certificate_index(&self, normalized: &str) -> Option<usize> {
        let dir = self.certificates_dir.as_deref()?;
        let path = Path::new(normalized);
        if path.parent() != Some(Path::new(dir)) {
            return None;
        }
        let stem = path.file_name()?.to_str()?;
        let index: usize = stem.strip_suffix(CERTIFICATE_FILE_SUFFIX)?.parse().ok()?;
        // One name per position: `007` and `+7` are not names of this program.
        (certificate_file_name(index) == stem).then_some(index)
    }

    /// Refuse a selected file that the certificates of this run would
    /// overwrite: the record would then cover a file that is gone.
    fn refuse_overwritten(&self, normalized: &str) -> Result<(), CliError> {
        if self.certificate_index(normalized).is_none() {
            return Ok(());
        }
        Err(CliError::network(format!(
            "attest: {} is not a certificate, but carries the name of one that this run may \
             write to --certificates-dir. Name another directory for the certificates.",
            Foreign::from(normalized)
        )))
    }
}

/// What the file name of a certificate ends with, after the leaf position.
const CERTIFICATE_FILE_SUFFIX: &str = ".certificate.json";

/// The file name of the certificate for one leaf position.
fn certificate_file_name(index: usize) -> String {
    format!("{index}{CERTIFICATE_FILE_SUFFIX}")
}

/// Whether `path` holds the certificate of the leaf at `index`: one item, at
/// that position, whose proof verifies. A file that merely carries the name
/// is somebody else's file.
fn is_certificate_of(path: &Path, index: usize) -> bool {
    let file = read_bounded(path, LARGE_INPUT_BYTES)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
    file.is_some_and(|file| {
        let verified = verify_inclusion_certificate(&file);
        verified.ok
            && matches!(verified.items.as_slice(), [item] if usize::try_from(item.index) == Ok(index))
    })
}

/// Whether `path` itself is a symbolic link.
fn is_link(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
}

/// Whether any step of a relative path is a symbolic link.
fn steps_through_link(mut current: PathBuf, below: &Path) -> bool {
    below.components().any(|component| {
        current.push(component);
        is_link(&current)
    })
}

/// Whether the fixed part of a pattern names a link: the path itself, or any
/// directory on the way to it from the current directory, whether the path is
/// written relative to that directory or in full. The directories above any
/// other absolute path are not the user's selection, and some systems make
/// links of them (`/tmp`, `/var`), so only the path itself counts there.
fn names_a_link(path: &Path, cwd: Option<&Path>) -> bool {
    if !path.is_absolute() {
        return steps_through_link(PathBuf::new(), path);
    }
    match cwd.and_then(|cwd| Some((cwd, path.strip_prefix(cwd).ok()?))) {
        Some((cwd, below)) => steps_through_link(cwd.to_path_buf(), below),
        None => is_link(path),
    }
}

/// Whether a path a wildcard found is a link or lies behind one: any step
/// below `prefix`, the fixed part of the pattern.
fn reached_through_link(path: &Path, prefix: &Path) -> bool {
    match path.strip_prefix(prefix) {
        Ok(below) => steps_through_link(prefix.to_path_buf(), below),
        Err(_) if path.is_absolute() => is_link(path),
        Err(_) => steps_through_link(PathBuf::new(), path),
    }
}

/// One line on stderr about paths that were left out: how many, and the
/// first three.
fn note_left_out(what: &str, mut names: Vec<String>) {
    if names.is_empty() {
        return;
    }
    names.sort();
    names.dedup();
    let shown: Vec<String> = names
        .iter()
        .take(3)
        .map(|name| Foreign::from(name).to_string())
        .collect();
    let more = if names.len() > shown.len() {
        ", ..."
    } else {
        ""
    };
    errln!(
        "attest: note: {} {what} left out of the selection: {}{more}",
        names.len(),
        shown.join(", ")
    );
}

/// What one wildcard pattern found, from the least to the most.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Found {
    Nothing,
    DirectoriesOnly,
    /// Links and files this program writes, which are never selected.
    LeftOutOnly,
    Files,
}

impl Found {
    /// A pattern that selects no file is a mistake in the pattern, also when
    /// other patterns select some: whoever wrote it believes its files are
    /// under the root.
    fn refuse_none(self, pattern: &str) -> Result<(), CliError> {
        let shown = Foreign::from(pattern);
        match self {
            Self::Files => Ok(()),
            Self::Nothing => Err(CliError::input(format!(
                "attest: --paths \"{shown}\" selects no file"
            ))),
            Self::DirectoriesOnly => Err(CliError::input(format!(
                "attest: --paths \"{shown}\" selects directories and no file; \"{}/*\" \
                 selects the files inside them",
                Foreign::from(pattern.trim_end_matches('/'))
            ))),
            Self::LeftOutOnly => Err(CliError::input(format!(
                "attest: --paths \"{shown}\" selects only symbolic links and files that this \
                 program writes, and neither is ever hashed"
            ))),
        }
    }
}

/// Expand `--paths` values (literals + globs) into a deduplicated selection,
/// byte-sorted by normalized relative path. Every value selects at least one
/// file, or it is refused, so the selection is never empty. Every key in the selection is a
/// validated-UTF-8 normalization (never a lossy projection), so two distinct
/// files can never collapse onto one entry.
///
/// The files this program writes ([`OwnFiles`]) are never selected: a
/// wildcard leaves them out with a note, and naming one literally is refused.
/// Symbolic links are neither followed nor hashed: a link would make the root
/// depend on what is outside the selection, and a link to a directory can
/// lead anywhere.
fn expand_paths(args: &AttestArgs) -> Result<Vec<(String, PathBuf)>, CliError> {
    let cwd = std::env::current_dir().ok();
    let own = OwnFiles::of(args, cwd.as_deref())?;
    let mut selected: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut own_left_out = Vec::new();
    let mut links_left_out = Vec::new();
    let refuse_link = |pattern: &str| {
        CliError::input(format!(
            "attest: --paths \"{}\" names a symbolic link; links are neither followed nor \
             hashed. Name the file or directory it points to.",
            Foreign::from(pattern)
        ))
    };
    for pattern in &args.paths {
        if contains_glob_meta(pattern) {
            let prefix = glob_static_prefix(pattern);
            if names_a_link(&prefix, cwd.as_deref()) {
                return Err(refuse_link(pattern));
            }
            refuse_non_utf8_under(&prefix, glob_levels(pattern))?;
            let matches = glob::glob(pattern).map_err(|e| {
                CliError::input(format!(
                    "attest: --paths pattern \"{}\": {e}",
                    Foreign::from(pattern)
                ))
            })?;
            let mut found = Found::Nothing;
            for entry in matches {
                let path = entry.map_err(|e| {
                    CliError::network(format!(
                        "attest: --paths \"{}\": {}",
                        Foreign::from(pattern),
                        Foreign::display(&e)
                    ))
                })?;
                if reached_through_link(&path, &prefix) {
                    links_left_out.push(normalize_rel_path(&path, cwd.as_deref())?);
                    found = found.max(Found::LeftOutOnly);
                    continue;
                }
                if !path.is_file() {
                    if path.is_dir() {
                        found = found.max(Found::DirectoriesOnly);
                    }
                    continue;
                }
                let normalized = normalize_rel_path(&path, cwd.as_deref())?;
                if own.which(&normalized, &path).is_some() {
                    own_left_out.push(normalized);
                    found = found.max(Found::LeftOutOnly);
                } else {
                    own.refuse_overwritten(&normalized)?;
                    selected.insert(normalized, path);
                    found = Found::Files;
                }
            }
            found.refuse_none(pattern)?;
        } else {
            let path = PathBuf::from(pattern);
            if names_a_link(&path, cwd.as_deref()) {
                return Err(refuse_link(pattern));
            }
            if path.is_dir() {
                return Err(CliError::input(format!(
                    "attest: --paths \"{pattern}\" is a directory; use a glob such as \
                     \"{pattern}/**/*\" to select the files inside it",
                    pattern = Foreign::from(pattern)
                )));
            }
            if !path.is_file() {
                return Err(CliError::input(format!(
                    "attest: --paths \"{}\": no such file",
                    Foreign::from(pattern)
                )));
            }
            let normalized = normalize_rel_path(&path, cwd.as_deref())?;
            // A file named one by one is never dropped quietly: the caller
            // would believe it is covered by the root.
            if let Some(which) = own.which(&normalized, &path) {
                return Err(CliError::network(format!(
                    "attest: --paths \"{}\" is {which}. This program writes that file, and \
                     hashing it would make the root depend on an earlier run. Leave it out \
                     of the selection, or move it out of the way first.",
                    Foreign::from(pattern)
                )));
            }
            own.refuse_overwritten(&normalized)?;
            selected.insert(normalized, path);
        }
    }
    note_left_out("file(s) that this program writes were", own_left_out);
    note_left_out(
        "symbolic link(s) (never followed or hashed) were",
        links_left_out,
    );
    Ok(selected.into_iter().collect())
}

/// Serialize the manifest to its canonical bytes (2-space-indented JSON + one
/// trailing newline). Determinism contract: same rows in, same bytes out.
fn render_manifest(files: &[ManifestFile]) -> Vec<u8> {
    let manifest = ManifestV1 {
        format: MANIFEST_FORMAT,
        files: files.to_vec(),
    };
    let json = serde_json::to_string_pretty(&manifest).expect("manifest serialises");
    format!("{json}\n").into_bytes()
}

/// Collect the files-mode leaves: hash the selection, render the manifest,
/// and (optionally) append the manifest hash as the final leaf. The manifest
/// is written later, once the price is agreed.
fn collect_path_leaves(
    args: &AttestArgs,
    selected: &[(String, PathBuf)],
) -> Result<LeafCollection, CliError> {
    let mut files = Vec::with_capacity(selected.len());
    let mut leaves = Vec::with_capacity(selected.len() + 1);
    let mut labels = Vec::with_capacity(selected.len() + 1);
    for (normalized, path) in selected {
        let (digest, size) = sha256_file(path).map_err(|e| {
            CliError::network(format!("attest: cannot read {}: {e}", Foreign::path(path)))
        })?;
        files.push(ManifestFile {
            path: normalized.clone(),
            size,
            sha2_256: bytes_to_hex(&digest),
        });
        leaves.push(digest);
        labels.push(Some(normalized.clone()));
    }

    let manifest_bytes = render_manifest(&files);
    let manifest_sha = sha256(&manifest_bytes);
    if args.anchor_manifest {
        leaves.push(manifest_sha);
        labels.push(Some(args.manifest_out.clone()));
    }

    // A single file with no anchored manifest stays a one-leaf items[] record,
    // so retain its path for a possible `--hash-alg` co-hash of the item.
    let single_source_path =
        (selected.len() == 1 && !args.anchor_manifest).then(|| selected[0].1.clone());

    Ok(LeafCollection {
        source: LeafSource::Paths,
        leaves,
        labels,
        leaf_alg: Some("sha2-256"),
        manifest: Some(ManifestOutput {
            path: args.manifest_out.clone(),
            sha2_256: bytes_to_hex(&manifest_sha),
            anchored: args.anchor_manifest,
        }),
        manifest_bytes: Some(manifest_bytes),
        commits: None,
        single_source_path,
        single_source_bytes: None,
    })
}

/// A `git` invocation for reading commits.
///
/// It inherits none of this tool's own variables, whatever their letter case
/// (Windows does not tell `CARDANOWALL_SEED` from `cardanowall_seed`): git
/// runs programs its configuration names, and none of them has any business
/// with the API key or the seed. Replacement objects are switched off, so a
/// commit is hashed as it is stored and not as a `refs/replace` entry of the
/// checkout would have it.
fn git() -> Command {
    let mut command = Command::new("git");
    for (name, _) in std::env::vars_os() {
        if name
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("CARDANOWALL_")
        {
            command.env_remove(name);
        }
    }
    command.env("GIT_NO_REPLACE_OBJECTS", "1");
    command
}

/// Run a git command to its end and return its stdout.
///
/// # Errors
///
/// Returns [`CliError`] exit `4` when git cannot be started or ends with a
/// failure; the text carries what git wrote to stderr.
fn git_output(args: &[&str]) -> Result<String, CliError> {
    let shown = args.join(" ");
    let output = git().args(args).output().map_err(|e| {
        CliError::input(format!(
            "attest: --commits requires git, which could not be run: {e}"
        ))
    })?;
    if !output.status.success() {
        return Err(CliError::input(format!(
            "attest: git {} failed ({}): {}",
            Foreign::from(&shown),
            output.status,
            Foreign::new(String::from_utf8_lossy(&output.stderr).trim())
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Collect the git-mode leaves: `git rev-list --reverse <range>` for the
/// order, then SHA-256 over each raw commit object's bytes via
/// `git cat-file --batch`.
fn collect_commit_leaves(range: &str) -> Result<LeafCollection, CliError> {
    // A shallow clone holds only part of the history, so a range would select
    // fewer commits than the repository has, and the root would differ from
    // one taken on a full clone.
    if git_output(&["rev-parse", "--is-shallow-repository"])?.trim() == "true" {
        return Err(CliError::input(
            "attest: --commits needs the full history, and this is a shallow clone. Fetch all \
             of it first: `git fetch --unshallow`, or in CI `fetch-depth: 0` (GitHub Actions) \
             or `GIT_DEPTH: 0` (GitLab).",
        ));
    }
    // What follows `--end-of-options` is a revision, also when it starts with
    // a dash.
    let rev_list = git_output(&["rev-list", "--reverse", "--end-of-options", range])?;
    let shas: Vec<String> = rev_list
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect();
    if shas.is_empty() {
        return Err(CliError::input(format!(
            "attest: --commits {} selects no commits",
            Foreign::from(range)
        )));
    }

    let mut child = git()
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            CliError::input(format!(
                "attest: --commits requires git, which could not be run: {e}"
            ))
        })?;
    // What git says on stderr is read on its own thread, so that a git that
    // writes much of it never blocks on a full pipe.
    let mut stderr = child.stderr.take().expect("cat-file stderr is piped");
    let complaints = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stderr.read_to_string(&mut text);
        text
    });
    // Feed the object list from a separate thread so a long list cannot
    // deadlock against git's output filling the stdout pipe.
    let mut stdin = child.stdin.take().expect("cat-file stdin is piped");
    let request: String = shas.iter().map(|sha| format!("{sha}\n")).collect();
    let writer = std::thread::spawn(move || {
        use std::io::Write;
        let _ = stdin.write_all(request.as_bytes());
    });

    let read_err =
        |e: std::io::Error| CliError::network(format!("attest: reading git cat-file: {e}"));
    let stdout = child.stdout.take().expect("cat-file stdout is piped");
    let mut reader = std::io::BufReader::new(stdout);
    let mut leaves = Vec::with_capacity(shas.len());
    let mut labels = Vec::with_capacity(shas.len());
    let mut commits = Vec::with_capacity(shas.len());
    // A single commit stays a one-leaf items[] record; retain its object bytes
    // for a possible `--hash-alg` co-hash of the item.
    let mut single_source_bytes: Option<Vec<u8>> = None;
    for sha in &shas {
        let mut header = String::new();
        reader.read_line(&mut header).map_err(read_err)?;
        let fields: Vec<&str> = header.split_whitespace().collect();
        let (object_type, size) = match fields.as_slice() {
            [_, object_type, size] => (*object_type, *size),
            _ => {
                return Err(CliError::input(format!(
                    "attest: git object {sha} could not be read (git said: \"{}\")",
                    Foreign::new(header.trim_end())
                )));
            }
        };
        if object_type != "commit" {
            return Err(CliError::input(format!(
                "attest: git object {sha} is a {}, not a commit",
                Foreign::from(object_type)
            )));
        }
        let size: usize = size.parse().map_err(|_| {
            CliError::network(format!(
                "attest: git cat-file reported a malformed size for {sha}"
            ))
        })?;
        let mut payload = vec![0u8; size];
        reader.read_exact(&mut payload).map_err(read_err)?;
        let mut trailing = [0u8; 1];
        reader.read_exact(&mut trailing).map_err(read_err)?;

        let digest = sha256(&payload);
        if shas.len() == 1 {
            single_source_bytes = Some(payload);
        }
        leaves.push(digest);
        labels.push(Some(sha.clone()));
        commits.push(ReceiptCommit {
            commit: sha.clone(),
            sha2_256: bytes_to_hex(&digest),
        });
    }
    let _ = writer.join();
    drop(reader);
    let status = child.wait().map_err(read_err)?;
    let complaints = complaints.join().unwrap_or_default();
    if !status.success() {
        return Err(CliError::input(format!(
            "attest: git cat-file --batch failed ({status}): {}",
            Foreign::new(complaints.trim())
        )));
    }

    Ok(LeafCollection {
        source: LeafSource::Commits,
        leaves,
        labels,
        leaf_alg: Some("sha2-256"),
        manifest: None,
        manifest_bytes: None,
        commits: Some(commits),
        single_source_path: None,
        single_source_bytes,
    })
}

/// Collect the pass-through `--leaf` digests, in argument order.
fn collect_literal_leaves(values: &[String]) -> Result<LeafCollection, CliError> {
    let mut leaves = Vec::with_capacity(values.len());
    for value in values {
        let trimmed = value.trim().to_lowercase();
        if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CliError::input(
                "attest: every --leaf must be a 64-hex 32-byte digest",
            ));
        }
        let bytes = crate::util::hex_to_bytes(&trimmed)
            .map_err(|e| CliError::input(format!("attest: --leaf {e}")))?;
        let mut leaf = [0u8; 32];
        leaf.copy_from_slice(&bytes);
        leaves.push(leaf);
    }
    let labels = vec![None; leaves.len()];
    Ok(LeafCollection {
        source: LeafSource::Leaves,
        leaves,
        labels,
        leaf_alg: None,
        manifest: None,
        manifest_bytes: None,
        commits: None,
        single_source_path: None,
        single_source_bytes: None,
    })
}

// ---------------------------------------------------------------------------
// Publish
// ---------------------------------------------------------------------------

/// Resolve the `--uri` content-discovery mirrors for the record shape the
/// collected leaves imply.
///
/// A single-leaf `items[]` record (the direct analog of `submit`) carries them,
/// validated against the SAME fetch-set grammar the canonical record validator
/// enforces (an absolute `ar://` / `ipfs://` URI, no fragment) — so the CLI's
/// early check and the on-record check can never diverge. An empty list yields
/// `None` (no `uris` field). A Merkle record (2+ leaves) binds its leaves-list
/// URI via `--publish full-tree`, so any `--uri` is a hard input error there.
fn resolve_item_uris(uris: &[String], leaf_count: usize) -> Result<Option<Vec<String>>, CliError> {
    if leaf_count == 1 {
        validate_content_uris(uris, "attest")?;
        Ok((!uris.is_empty()).then(|| uris.to_vec()))
    } else if uris.is_empty() {
        Ok(None)
    } else {
        Err(CliError::input(
            "attest: --uri applies only to a single-leaf attest record; a Merkle record binds \
             its leaves-list URI via --publish full-tree",
        ))
    }
}

/// The item `hashes` for a single-leaf `items[]` record, resolved from the
/// selected `--hash-alg` set.
///
/// A `--leaf` pass-through digest is the output of exactly one algorithm and
/// carries no source bytes to re-hash, so it takes exactly one `--hash-alg`
/// (which labels it — fixing a latent mislabel of a non-sha2-256 pass-through
/// digest). A `--paths` / `--commits` single source co-hashes its bytes under
/// every algorithm; the common `sha2-256`-only case reuses the primary leaf
/// (already streamed at collection time) rather than re-reading.
fn single_leaf_item_hashes(
    collection: &LeafCollection,
    hash_algs: &[ContentHashAlg],
) -> Result<Vec<(String, Vec<u8>)>, CliError> {
    let leaf = &collection.leaves[0];
    let sha2_only = hash_algs == [ContentHashAlg::Sha2_256];
    match collection.source {
        LeafSource::Leaves => {
            if hash_algs.len() != 1 {
                return Err(CliError::input(
                    "attest: a single --leaf pass-through digest is one algorithm's output; pass \
                     exactly one --hash-alg to label it",
                ));
            }
            Ok(vec![(hash_algs[0].as_str().to_string(), leaf.to_vec())])
        }
        LeafSource::Paths => {
            if sha2_only {
                return Ok(vec![("sha2-256".to_string(), leaf.to_vec())]);
            }
            let path = collection
                .single_source_path
                .as_ref()
                .expect("a single-file paths collection retains its source path");
            // Only the co-hash case reads the file again (the single-leaf
            // shape is one file); the default sha2-256 path above does not.
            let digests = crate::util::files::dual_hash_file(path).map_err(|e| {
                CliError::network(format!(
                    "attest: cannot read {} to co-hash: {e}",
                    Foreign::path(path)
                ))
            })?;
            // The manifest states the first digest and the record would state
            // this one, so the two readings have to agree.
            if digests.sha2_256 != *leaf {
                return Err(CliError::network(format!(
                    "attest: {} changed while the command ran: it is no longer the content that \
                     was hashed. Nothing was published.",
                    Foreign::path(path)
                )));
            }
            Ok(hash_algs
                .iter()
                .map(|alg| (alg.as_str().to_string(), digests.digest(*alg).to_vec()))
                .collect())
        }
        LeafSource::Commits => {
            if sha2_only {
                return Ok(vec![("sha2-256".to_string(), leaf.to_vec())]);
            }
            let bytes = collection
                .single_source_bytes
                .as_ref()
                .expect("a single-commit collection retains its object bytes");
            Ok(cohash_content(bytes, hash_algs))
        }
    }
}

/// The record of a Merkle commitment over the collected leaves, with the
/// address of its leaves list when that is stored.
fn merkle_record(
    root: &[u8; 32],
    leaf_count: u64,
    leaves_uri: Option<&str>,
    signer: Option<&dyn Signer>,
    supersedes: Option<&[u8]>,
) -> Result<Vec<u8>, CliError> {
    let record = PoeRecord {
        v: 1,
        merkle: Some(vec![MerkleCommit {
            alg: MERKLE_ALG_ID.to_string(),
            root: root.to_vec(),
            leaf_count,
            uris: leaves_uri.map(|uri| vec![uri.to_string()]),
        }]),
        supersedes: supersedes.map(<[u8]>::to_vec),
        ..PoeRecord::default()
    };
    encode_record_with_signer(&record, signer, "attest")
}

// ---------------------------------------------------------------------------
// Certificates
// ---------------------------------------------------------------------------

/// Build one inclusion certificate per leaf into `dir` (named
/// `<index>.certificate.json`, index = leaf position), anchored on the
/// confirmed record. Each file is a complete, standalone certificate that
/// `certificate verify` re-verifies offline.
fn write_certificates(
    dir: &str,
    collection: &LeafCollection,
    root: [u8; 32],
    published: &Published,
    network: NetworkArg,
) -> Result<usize, CliError> {
    let wait = published.wait.as_ref();
    let tx_hash = published.tx_hash.as_deref().ok_or_else(|| {
        CliError::network(
            "attest: the confirmed record carries no tx_hash; cannot build certificates",
        )
    })?;
    let block_time_iso = wait
        .and_then(|wait| wait.block_time.as_deref())
        .ok_or_else(|| {
            CliError::network(
                "attest: the confirmed record carries no block_time; cannot build certificates",
            )
        })?;
    let block_time = rfc3339_to_epoch_seconds(block_time_iso)
        .and_then(|seconds| u64::try_from(seconds).map_err(|_| "it is before 1970".to_string()))
        .map_err(|e| {
            CliError::network(format!(
                "attest: cannot parse the block_time \"{}\" of the confirmed record: {e}",
                Foreign::from(block_time_iso)
            ))
        })?;

    let anchor = CertificateAnchor {
        chain: "cardano".to_string(),
        network: network.name().to_string(),
        tx_hash: tx_hash.to_string(),
        metadata_label: 309,
        block_time,
        block_height: wait.and_then(|wait| wait.block_height),
        slot: None,
        confirmations_at_generation: wait.map(|wait| wait.num_confirmations),
        explorer_urls: Some(network.explorer_urls(tx_hash)),
    };
    let merkle = CertificateMerkle {
        tree_alg: MERKLE_ALG_ID.to_string(),
        root,
        tree_size: collection.leaves.len(),
        leaves_list_uri: published.uris.first().cloned(),
        leaves_list_url: None,
    };

    std::fs::create_dir_all(dir).map_err(|e| {
        CliError::network(format!(
            "attest: cannot create --certificates-dir {}: {e}",
            Foreign::from(dir)
        ))
    })?;
    for (index, leaf) in collection.leaves.iter().enumerate() {
        let target = CertificateTarget {
            leaf: *leaf,
            leaf_alg: collection.leaf_alg.map(str::to_string),
            label: collection.labels[index].clone(),
            // Two files with the same bytes are two leaves with one digest.
            // The place tells them apart, so each gets its own proof.
            index: Some(index),
        };
        let cert =
            build_inclusion_certificate(&anchor, &merkle, &collection.leaves, &[target], None)
                .map_err(|e| CliError::network(format!("attest: certificate build failed: {e}")))?;
        let json = serde_json::to_string_pretty(&cert).expect("certificate serialises");
        let path = Path::new(dir).join(certificate_file_name(index));
        write_file(
            &path,
            format!("{json}\n").as_bytes(),
            Access::ProcessDefault,
        )
        .map_err(|e| {
            CliError::network(format!(
                "attest: cannot write {}: {e}",
                Foreign::path(&path)
            ))
        })?;
    }
    Ok(collection.leaves.len())
}

// ---------------------------------------------------------------------------
// Receipt + outcome
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct ReceiptQuoteBreakdown {
    network_usd_micros: String,
    storage_usd_micros: String,
    service_usd_micros: String,
}

#[derive(Debug, Serialize)]
struct ReceiptQuote {
    quote_id: String,
    /// The total locked price in USD micro-cents, as a decimal string.
    amount: String,
    currency: String,
    expires_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    usd_micros: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    breakdown: Option<ReceiptQuoteBreakdown>,
}

#[derive(Debug, Serialize)]
struct ReceiptItem {
    /// The item's digests as the spec's alg→digest map.
    hashes: ItemHashesMap,
    /// Legacy convenience field, present ONLY when the item carries a sha2-256
    /// digest (older receipt consumers read it). It never carries a non-sha2
    /// digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    sha2_256: Option<String>,
}

#[derive(Debug, Serialize)]
struct ReceiptMerkle {
    root: String,
    leaf_count: u64,
    publish: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    ar_uri: Option<String>,
}

#[derive(Debug, Serialize)]
struct ReceiptWait {
    target: &'static str,
    reached: bool,
    timed_out: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    block_height: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    block_time: Option<String>,
    num_confirmations: u64,
}

/// The versioned attest receipt (`label-309-attest-receipt-v1`), a stable
/// public output contract. Carries everything needed to audit and re-verify
/// the anchor later; NEVER the API key or any seed material (the signer's
/// public key is, by definition, public).
#[derive(Debug, Serialize)]
struct AttestReceipt {
    format: &'static str,
    mode: &'static str,
    record_hex: String,
    signed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    signer_ed25519: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    items: Option<Vec<ReceiptItem>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    merkle: Option<ReceiptMerkle>,
    #[serde(skip_serializing_if = "Option::is_none")]
    commits: Option<Vec<ReceiptCommit>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    supersedes: Option<String>,
    poe_id: String,
    tx_hash: Option<String>,
    status: String,
    gateway_base_url: String,
    /// The consumed price lock. Omitted on a replayed run: the freshly
    /// fetched quote was never consumed and nothing was debited, so echoing
    /// its price would misstate what the run cost.
    #[serde(skip_serializing_if = "Option::is_none")]
    quote: Option<ReceiptQuote>,
    replayed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    manifest: Option<ManifestOutput>,
    wait: ReceiptWait,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificates_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificates_written: Option<usize>,
}

/// The machine-readable stdout summary (`--json`), shaped like `submit`'s
/// with the attest-specific fields appended.
#[derive(Debug, Serialize)]
struct AttestOutcome<'a> {
    mode: &'static str,
    record: &'static str,
    id: &'a str,
    tx_hash: Option<&'a str>,
    status: &'a str,
    /// The single-item record's digests as the spec's alg→digest map. Absent
    /// for a Merkle record.
    #[serde(skip_serializing_if = "Option::is_none")]
    item_hashes: Option<ItemHashesMap>,
    /// Legacy convenience field — the sha2-256 digest, present ONLY when the
    /// item carries a sha2-256 entry (the CI wrappers that parse it). It never
    /// carries a non-sha2 digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    item_sha2_256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    root: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    leaf_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ar_uri: Option<&'a str>,
    /// What the publish cost: what storage was charged plus what the publish
    /// charged. Omitted on a replayed run (nothing was charged;
    /// `balance_after_usd_micros` is the authoritative figure).
    #[serde(skip_serializing_if = "Option::is_none")]
    price_usd_micros: Option<&'a str>,
    /// Absent only when the gateway answered with a record that had failed
    /// before: that answer names no balance.
    #[serde(skip_serializing_if = "Option::is_none")]
    balance_after_usd_micros: Option<&'a str>,
    replayed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    manifest_path: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    manifest_sha2_256: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt_path: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificates_written: Option<usize>,
    wait_target: &'static str,
    wait_reached: bool,
    /// Why the record could not be followed, when that ended the wait.
    #[serde(skip_serializing_if = "Option::is_none")]
    wait_error: Option<&'a str>,
}

/// What `attest` knows about its record besides what the gateway said.
struct AttestReport<'a> {
    args: &'a AttestArgs,
    collection: LeafCollection,
    /// The Merkle root, for a `merkle[]` record.
    root: Option<[u8; 32]>,
    /// The single-leaf `items[0]` record's published `hashes` (alg-id →
    /// digest), so the receipt and stdout report each digest under the
    /// algorithm that produced it. `None` for a Merkle record.
    item_hashes: Option<Vec<(String, Vec<u8>)>>,
    signer_pubkey_hex: Option<String>,
    supersedes_hex: Option<String>,
    gateway_base_url: String,
    certificates_written: Option<usize>,
}

impl AttestReport<'_> {
    /// The price the run paid: the consumed quote, unless the gateway
    /// answered with a record it already had, which consumes none.
    fn consumed_quote<'p>(
        &self,
        published: &'p Published,
    ) -> Option<&'p cardanowall::client::QuoteResponse> {
        published.quote.as_ref().filter(|_| !published.replayed)
    }

    fn wait_reached(published: &Published) -> bool {
        published.wait.as_ref().is_some_and(|wait| wait.reached)
    }
}

impl Report for AttestReport<'_> {
    fn before_spending(&mut self) -> Result<(), CliError> {
        let Some(bytes) = &self.collection.manifest_bytes else {
            return Ok(());
        };
        write_file(
            Path::new(&self.args.manifest_out),
            bytes,
            Access::ProcessDefault,
        )
        .map_err(|e| {
            CliError::network(format!(
                "attest: cannot write --manifest-out {}: {e}. Nothing was published.",
                Foreign::from(&self.args.manifest_out)
            ))
        })
    }

    fn files(&mut self, published: &Published) -> Result<(), CliError> {
        // Certificates need a confirmed anchor and a real tree.
        let Some(dir) = &self.args.certificates_dir else {
            return Ok(());
        };
        if !Self::wait_reached(published) {
            return Ok(());
        }
        let Some(root) = self.root else {
            errln!(
                "attest: note: --certificates-dir applies to Merkle records (2+ leaves); a \
                 single-item record needs no inclusion proof: the transaction itself is the \
                 proof"
            );
            self.certificates_written = Some(0);
            return Ok(());
        };
        let written =
            write_certificates(dir, &self.collection, root, published, self.args.network)?;
        self.certificates_written = Some(written);
        Ok(())
    }

    fn not_written_by_a_resend(&self) -> Option<String> {
        let receipt = self.args.receipt_out.is_some();
        let certificates = self.args.certificates_dir.is_some() && self.root.is_some();
        let missing = match (receipt, certificates) {
            (false, false) => return None,
            (true, false) => "receipt",
            (false, true) => "certificates",
            (true, true) => "receipt and no certificates",
        };
        let how = if certificates {
            ". Once the record is confirmed, 'cardanowall certificate build' makes certificates \
             from it"
        } else {
            ""
        };
        Some(format!("attest: that command writes no {missing}{how}."))
    }

    fn receipt(&self, published: &Published) -> Option<(PathBuf, String)> {
        let path = self.args.receipt_out.as_ref()?;
        let wait = published.wait.as_ref();
        let receipt = AttestReceipt {
            format: RECEIPT_FORMAT,
            mode: self.collection.source.as_str(),
            record_hex: bytes_to_hex(&published.record_bytes),
            signed: self.signer_pubkey_hex.is_some(),
            signer_ed25519: self.signer_pubkey_hex.clone(),
            // A single-leaf record's item carries its published `hashes` map;
            // a Merkle record has no `items[]` (its leaves are the tree).
            // Reporting the map, not the bare leaf, keeps a non-sha2 or
            // co-hash digest labelled by its own algorithm.
            items: self.item_hashes.as_ref().map(|hashes| {
                let map = ItemHashesMap::from_item_hashes(hashes);
                vec![ReceiptItem {
                    sha2_256: map.sha2_256(),
                    hashes: map,
                }]
            }),
            merkle: self.root.map(|root| ReceiptMerkle {
                root: bytes_to_hex(&root),
                leaf_count: self.collection.leaves.len() as u64,
                publish: self.args.publish.as_str(),
                ar_uri: published.uris.first().cloned(),
            }),
            commits: self.collection.commits.clone(),
            supersedes: self.supersedes_hex.clone(),
            poe_id: published.id.clone(),
            tx_hash: published.tx_hash.clone(),
            status: published.status.clone(),
            gateway_base_url: self.gateway_base_url.clone(),
            quote: self.consumed_quote(published).map(|quote| ReceiptQuote {
                quote_id: quote.quote_id.clone(),
                amount: quote.amount.clone(),
                currency: quote.currency.clone(),
                expires_at: quote.expires_at.clone(),
                usd_micros: quote.usd_micros.clone(),
                breakdown: quote.breakdown.as_ref().map(|b| ReceiptQuoteBreakdown {
                    network_usd_micros: b.network_usd_micros.clone(),
                    storage_usd_micros: b.storage_usd_micros.clone(),
                    service_usd_micros: b.service_usd_micros.clone(),
                }),
            }),
            replayed: published.replayed,
            manifest: self.collection.manifest.clone(),
            wait: ReceiptWait {
                target: self.args.wait.as_str(),
                reached: Self::wait_reached(published),
                timed_out: wait.is_some_and(|wait| wait.timed_out),
                block_height: wait.and_then(|wait| wait.block_height),
                block_time: wait.and_then(|wait| wait.block_time.clone()),
                num_confirmations: wait.map_or(0, |wait| wait.num_confirmations),
            },
            certificates_dir: self.args.certificates_dir.clone(),
            certificates_written: self.certificates_written,
        };
        Some((PathBuf::from(path), receipt_text(&receipt)))
    }

    fn json(&self, published: &Published) -> String {
        // Both the map and the legacy field derive from the item's published
        // `hashes`, so the sha2-256 convenience field can never carry a
        // non-sha2 digest and is simply absent when the item has none.
        let item_hashes = self
            .item_hashes
            .as_ref()
            .map(|hashes| ItemHashesMap::from_item_hashes(hashes));
        let item_sha2_256 = item_hashes.as_ref().and_then(ItemHashesMap::sha2_256);
        let manifest = self.collection.manifest.as_ref();
        outcome_line(&AttestOutcome {
            mode: self.collection.source.as_str(),
            record: if self.root.is_some() {
                "merkle"
            } else {
                "items"
            },
            id: &published.id,
            tx_hash: published.tx_hash.as_deref(),
            status: &published.status,
            item_hashes,
            item_sha2_256,
            root: self.root.map(|root| bytes_to_hex(&root)),
            leaf_count: self.root.map(|_| self.collection.leaves.len() as u64),
            ar_uri: published.uris.first().map(String::as_str),
            price_usd_micros: published.price_usd_micros.as_deref(),
            balance_after_usd_micros: published.balance_after_usd_micros.as_deref(),
            replayed: published.replayed,
            manifest_path: manifest.map(|m| m.path.as_str()),
            manifest_sha2_256: manifest.map(|m| m.sha2_256.as_str()),
            receipt_path: self.args.receipt_out.as_deref(),
            certificates_written: self.certificates_written,
            wait_target: self.args.wait.as_str(),
            wait_reached: Self::wait_reached(published),
            wait_error: published
                .wait
                .as_ref()
                .and_then(|wait| wait.error.as_deref()),
        })
    }

    fn text(&self, published: &Published) -> String {
        let mut text = String::new();
        let _ = writeln!(
            text,
            "{}: {}",
            published.heading(),
            Foreign::from(&published.id)
        );
        let _ = writeln!(text, "  status:       {}", Foreign::from(&published.status));
        let _ = writeln!(
            text,
            "  tx_hash:      {}",
            Foreign::new(published.tx_hash.as_deref().unwrap_or("<pending>"))
        );
        if let Some(hashes) = &self.item_hashes {
            for (alg, hex) in ItemHashesMap::from_item_hashes(hashes).entries() {
                let _ = writeln!(text, "  {alg}: {hex}");
            }
        }
        if let Some(root) = &self.root {
            let _ = writeln!(text, "  root:         {}", bytes_to_hex(root));
            let _ = writeln!(text, "  leaf_count:   {}", self.collection.leaves.len());
            if let Some(uri) = published.uris.first() {
                let _ = writeln!(text, "  ar_uri:       {}", Foreign::from(uri));
            }
        }
        if let Some(price) = &published.price_usd_micros {
            let _ = writeln!(
                text,
                "  price:        {}",
                Foreign::new(format_usd_micros(price))
            );
        }
        if let Some(balance) = &published.balance_after_usd_micros {
            let _ = writeln!(
                text,
                "  balance:      {}",
                Foreign::new(format_usd_micros(balance))
            );
        }
        if published.replayed {
            text.push_str("  replayed:     true (the gateway had this record; no new charge)\n");
        }
        if let Some(manifest) = &self.collection.manifest {
            let _ = writeln!(
                text,
                "  manifest:     {} (sha2-256 {})",
                Foreign::from(&manifest.path),
                manifest.sha2_256
            );
        }
        if let Some(path) = &self.args.receipt_out {
            let _ = writeln!(text, "  receipt:      {}", Foreign::from(path));
        }
        if let Some(written) = self.certificates_written {
            let _ = writeln!(text, "  certificates: {written}");
        }
        text
    }
}

// ---------------------------------------------------------------------------
// The command
// ---------------------------------------------------------------------------

/// Run the `attest` command.
///
/// # Errors
///
/// Returns [`CliError`] with the mapped exit code (see the module docs).
pub fn run(args: AttestArgs) -> Result<(), CliError> {
    let source = choose_source(&args)?;
    if args.anchor_manifest && source != LeafSource::Paths {
        return Err(CliError::input(
            "attest: --anchor-manifest applies only to --paths (the manifest describes files)",
        ));
    }
    if args.certificates_dir.is_some() && args.wait != WaitTargetArg::Confirmed {
        return Err(CliError::input(
            "attest: --certificates-dir requires --wait confirmed (a certificate anchors on a \
             confirmed block)",
        ));
    }
    let supersedes = args
        .supersedes
        .as_deref()
        .map(|value| parse_supersedes(value, "attest"))
        .transpose()?;
    let hash_algs = resolve_content_hash_algs(&args.hash_alg, "attest")?;
    // A mistake in a pattern is found before a secret is read, and before
    // anything is hashed.
    let selected = match source {
        LeafSource::Paths => expand_paths(&args)?,
        LeafSource::Commits | LeafSource::Leaves => Vec::new(),
    };

    let gateway = service_gateway::resolve(&args.gateway, "attest", &SystemSecretEnv)?;
    let signer = resolve_optional_signer(&args.seed_secret_args(), "attest", &SystemSecretEnv)?;
    let signer_ref: Option<&dyn Signer> = signer.as_ref().map(|s| s as &dyn Signer);
    let supersedes_ref = supersedes.as_deref();

    let collection = match source {
        LeafSource::Paths => collect_path_leaves(&args, &selected)?,
        LeafSource::Commits => collect_commit_leaves(args.commits.as_deref().unwrap())?,
        LeafSource::Leaves => collect_literal_leaves(&args.leaves)?,
    };

    // `--uri` mirrors bind to the single-leaf items[] record only; the decision
    // (validate + thread, or reject on a Merkle record) is settled up front.
    let item_uris = resolve_item_uris(&args.uri, collection.leaves.len())?;

    let mut root = None;
    let mut item_hashes = None;
    let plan = if collection.leaves.len() == 1 {
        // One leaf: a plain `items[]` record carrying the item's hashes and
        // any `--uri` mirrors. It is final now, so the quote prices its exact
        // length.
        let hashes = single_leaf_item_hashes(&collection, &hash_algs)?;
        let record = PoeRecord {
            v: 1,
            items: Some(vec![ItemEntry {
                hashes: hashes.clone(),
                uris: item_uris,
                enc: None,
            }]),
            supersedes: supersedes.clone(),
            ..PoeRecord::default()
        };
        item_hashes = Some(hashes);
        PlainRecord::Final(encode_record_with_signer(&record, signer_ref, "attest")?)
    } else {
        // The Merkle registry is rfc9162-sha256 only, so a Merkle commitment's
        // leaves are always sha2-256; a --hash-alg naming anything else is
        // refused rather than silently ignored.
        if hash_algs != [ContentHashAlg::Sha2_256] {
            return Err(CliError::input(
                "attest: a Merkle record (2+ leaves) commits sha2-256 leaves only; --hash-alg \
                 cannot select another algorithm here",
            ));
        }
        let tree_root =
            merkle_root(&collection.leaves).map_err(|e| CliError::input(format!("attest: {e}")))?;
        let leaf_count = collection.leaves.len() as u64;
        root = Some(tree_root);
        match args.publish {
            // The address of the leaves list exists only after the upload,
            // so the quote prices the record at its exact-width upper bound.
            PublishModeArg::FullTree => {
                let leaves_list =
                    encode_leaves_list(&collection.leaves, &tree_root, collection.leaf_alg)
                        .map_err(|e| CliError::input(format!("attest: {e}")))?;
                let shape = RecordShape {
                    items: vec![],
                    signed: signer_ref.is_some(),
                    supersedes: supersedes.is_some(),
                    merkle: Some(MerkleShape {
                        alg: MERKLE_ALG_ID.to_string(),
                        uris: vec![arweave_uri_placeholder()],
                    }),
                };
                PlainRecord::Storing {
                    record_bytes_at_most: shape.estimate_record_bytes(),
                    content: Content::Bytes(leaves_list),
                    chunk_bytes: None,
                    build: Box::new(move |leaves_uri| {
                        merkle_record(
                            &tree_root,
                            leaf_count,
                            Some(leaves_uri),
                            signer_ref,
                            supersedes_ref,
                        )
                    }),
                }
            }
            // Nothing is stored, so the record is final before the quote.
            PublishModeArg::Root => PlainRecord::Final(merkle_record(
                &tree_root,
                leaf_count,
                None,
                signer_ref,
                supersedes_ref,
            )?),
        }
    };

    // Everything local is done. The order proves that the manifest, the
    // receipt and the certificates can be written before the first request.
    let mut outputs = vec![record_file_location()];
    if collection.manifest.is_some() {
        outputs.push(OutputLocation::File {
            option: "--manifest-out",
            path: Path::new(&args.manifest_out),
        });
    }
    if let Some(path) = args.receipt_out.as_deref() {
        outputs.push(OutputLocation::File {
            option: "--receipt-out",
            path: Path::new(path),
        });
    }
    if let Some(path) = args.certificates_dir.as_deref() {
        outputs.push(OutputLocation::Directory {
            option: "--certificates-dir",
            path: Path::new(path),
            makes: |name| is_numbered_name(name, CERTIFICATE_FILE_SUFFIX),
            replaces: true,
        });
    }
    // A file this program writes is never selected, as far as its path tells.
    // Here the files are held against the outputs once more, by what they
    // are: another name of the same file is that file.
    let inputs: Vec<InputFile<'_>> = selected
        .iter()
        .map(|(_, path)| InputFile {
            option: "--paths",
            path,
        })
        .chain(inputs_named_by([
            ("--seed-file", &args.seed_file),
            ("--api-key-file", &args.gateway.api_key_file),
        ]))
        .collect();
    let order = Order::open(
        &gateway,
        Terms {
            command: "attest",
            payment: &args.payment,
            kept_max_usd_micros: None,
            wait: Some(args.wait),
            timeout_seconds: args.timeout,
            json: args.json,
        },
        &outputs,
        &inputs,
    )?;
    let mut report = AttestReport {
        args: &args,
        collection,
        root,
        item_hashes,
        signer_pubkey_hex: signer.as_ref().map(|s| bytes_to_hex(&s.signer_pubkey())),
        supersedes_hex: supersedes.as_deref().map(bytes_to_hex),
        gateway_base_url: gateway.base_url().to_string(),
        certificates_written: None,
    };
    order.publish_plain(plan, &mut report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_args() -> AttestArgs {
        AttestArgs {
            paths: vec![],
            commits: None,
            leaves: vec![],
            publish: PublishModeArg::FullTree,
            anchor_manifest: false,
            uri: vec![],
            hash_alg: vec![],
            manifest_out: "poe-manifest.json".to_string(),
            seed: None,
            seed_file: None,
            seed_stdin: false,
            gateway: GatewayOptions::default(),
            wait: WaitTargetArg::Confirmed,
            timeout: 600,
            payment: PaymentArgs::default(),
            supersedes: None,
            receipt_out: None,
            certificates_dir: None,
            network: NetworkArg::Mainnet,
            json: false,
        }
    }

    #[test]
    fn requires_exactly_one_leaf_source() {
        let args = base_args();
        assert_eq!(choose_source(&args).unwrap_err().code, 4);
        let mut both = base_args();
        both.paths = vec!["*.txt".to_string()];
        both.commits = Some("HEAD".to_string());
        assert_eq!(choose_source(&both).unwrap_err().code, 4);
        let mut one = base_args();
        one.leaves = vec!["ab".repeat(32)];
        assert_eq!(choose_source(&one).unwrap(), LeafSource::Leaves);
    }

    #[test]
    fn anchor_manifest_requires_paths_mode() {
        let mut args = base_args();
        args.commits = Some("HEAD".to_string());
        args.anchor_manifest = true;
        let err = run(args).unwrap_err();
        assert_eq!(err.code, 4);
        assert!(err.message.contains("--anchor-manifest"));
    }

    #[test]
    fn certificates_dir_requires_wait_confirmed() {
        let mut args = base_args();
        args.leaves = vec!["ab".repeat(32)];
        // Never written: the flag validation rejects the combination first.
        args.certificates_dir = Some("certs".to_string());
        args.wait = WaitTargetArg::Submitted;
        let err = run(args).unwrap_err();
        assert_eq!(err.code, 4);
        assert!(err.message.contains("--certificates-dir"));
    }

    #[test]
    fn normalizes_paths_relative_with_forward_slashes() {
        let cwd = Path::new("/work/repo");
        assert_eq!(
            normalize_rel_path(Path::new("/work/repo/dist/a.bin"), Some(cwd)).unwrap(),
            "dist/a.bin"
        );
        assert_eq!(
            normalize_rel_path(Path::new("./dist/a.bin"), Some(cwd)).unwrap(),
            "dist/a.bin"
        );
        // Outside the cwd the absolute form is preserved (still deterministic).
        assert_eq!(
            normalize_rel_path(Path::new("/elsewhere/b.bin"), Some(cwd)).unwrap(),
            "/elsewhere/b.bin"
        );
    }

    /// Two names differing only in an invalid byte must never collapse onto
    /// one manifest entry: normalization refuses non-UTF-8 outright (exit 4,
    /// naming the path) instead of projecting both to the same
    /// replacement-character string and silently dropping a file.
    #[cfg(unix)]
    #[test]
    fn non_utf8_path_components_are_refused_not_lossily_collapsed() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let first = PathBuf::from(OsStr::from_bytes(b"data/bad\x80.bin"));
        let second = PathBuf::from(OsStr::from_bytes(b"data/bad\x81.bin"));
        // The lossy projections WOULD have been identical — the exact trap.
        assert_eq!(first.to_string_lossy(), second.to_string_lossy());
        for path in [&first, &second] {
            let err = normalize_rel_path(path, None).unwrap_err();
            assert_eq!(err.code, 4);
            assert!(err.message.contains("not valid UTF-8"), "{}", err.message);
            // The offending path is named (invalid bytes render as escapes).
            assert!(err.message.contains("bad"), "{}", err.message);
        }
    }

    #[cfg(unix)]
    #[test]
    fn subtree_scan_names_a_non_utf8_entry_or_skips_on_strict_filesystems() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ok.bin"), b"x").unwrap();
        // Some filesystems (notably APFS) refuse to create non-UTF-8 names at
        // all; there the hazard cannot exist and the scan has nothing to find.
        let bad = dir.path().join(OsStr::from_bytes(b"bad\x80.bin"));
        if std::fs::write(&bad, b"x").is_err() {
            refuse_non_utf8_under(dir.path(), None).unwrap();
            return;
        }
        let err = refuse_non_utf8_under(dir.path(), Some(1)).unwrap_err();
        assert_eq!(err.code, 4);
        assert!(err.message.contains("not valid UTF-8"));
        assert!(err.message.contains("bad"), "{}", err.message);

        // A name below what the pattern can reach is none of its business.
        let above = tempfile::tempdir().unwrap();
        let sub = above.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::rename(&bad, sub.join(bad.file_name().unwrap())).unwrap();
        refuse_non_utf8_under(above.path(), Some(1)).unwrap();
        assert_eq!(
            refuse_non_utf8_under(above.path(), Some(2))
                .unwrap_err()
                .code,
            4
        );
        assert_eq!(
            refuse_non_utf8_under(above.path(), None).unwrap_err().code,
            4
        );
    }

    #[test]
    fn a_pattern_reaches_as_many_levels_as_it_has_parts_left() {
        assert_eq!(glob_levels("dist/*.js"), Some(1));
        assert_eq!(glob_levels("*.js"), Some(1));
        assert_eq!(glob_levels("dist/*/static/*.js"), Some(3));
        assert_eq!(glob_levels("/abs/dist/a**/*"), Some(2));
        assert_eq!(glob_levels("dist/**/*"), None);
        assert_eq!(glob_levels("*/a/**"), None);
    }

    #[test]
    fn glob_static_prefix_stops_at_the_first_metacharacter() {
        assert_eq!(glob_static_prefix("dist/**/*"), PathBuf::from("dist"));
        assert_eq!(glob_static_prefix("dist/a[0].bin"), PathBuf::from("dist"));
        assert_eq!(glob_static_prefix("*.bin"), PathBuf::from("."));
        assert_eq!(glob_static_prefix("di*/x.bin"), PathBuf::from("."));
        assert_eq!(glob_static_prefix("a/b/c?.txt"), PathBuf::from("a/b"));
    }

    #[test]
    fn expands_dedupes_and_byte_sorts_paths() {
        let dir = tempfile::tempdir().unwrap();
        // Created out of byte order; a numeric ("natural") sort would put
        // 2.txt before 10.txt, byte order puts "1" < "2" < "a".
        for name in ["a.txt", "2.txt", "10.txt"] {
            std::fs::write(dir.path().join(name), name).unwrap();
        }
        let pattern = format!("{}/*.txt", dir.path().display());
        // The same selection twice (glob + literal) must not duplicate.
        let literal = dir.path().join("a.txt").display().to_string();
        let selected = expand_paths(&AttestArgs {
            paths: vec![pattern, literal],
            ..base_args()
        })
        .unwrap();
        let names: Vec<&str> = selected
            .iter()
            .map(|(n, _)| n.rsplit('/').next().unwrap())
            .collect();
        assert_eq!(names, vec!["10.txt", "2.txt", "a.txt"]);
    }

    #[test]
    fn literal_directory_path_is_an_input_error() {
        let dir = tempfile::tempdir().unwrap();
        let err = expand_paths(&AttestArgs {
            paths: vec![dir.path().display().to_string()],
            ..base_args()
        })
        .unwrap_err();
        assert_eq!(err.code, 4);
        assert!(err.message.contains("directory"));
    }

    #[test]
    fn manifest_rendering_is_deterministic_and_timestamp_free() {
        let rows = vec![
            ManifestFile {
                path: "dist/a.bin".to_string(),
                size: 3,
                sha2_256: "ab".repeat(32),
            },
            ManifestFile {
                path: "dist/b.bin".to_string(),
                size: 5,
                sha2_256: "cd".repeat(32),
            },
        ];
        let first = render_manifest(&rows);
        let second = render_manifest(&rows);
        assert_eq!(first, second);
        let text = String::from_utf8(first).unwrap();
        assert!(text.contains("\"format\": \"label-309-poe-manifest-v1\""));
        // Determinism: no clock-derived content.
        assert!(!text.to_lowercase().contains("time"));
        assert!(text.ends_with('\n'));
    }

    #[test]
    fn leaf_values_are_validated_and_ordered() {
        let a = "ab".repeat(32);
        let b = "cd".repeat(32);
        let collection = collect_literal_leaves(&[b.clone(), a.clone()]).unwrap();
        // Argument order is preserved (no sorting for pass-through digests).
        assert_eq!(bytes_to_hex(&collection.leaves[0]), b);
        assert_eq!(bytes_to_hex(&collection.leaves[1]), a);
        assert!(collection.leaf_alg.is_none());
        assert_eq!(
            collect_literal_leaves(&["zz".to_string()])
                .unwrap_err()
                .code,
            4
        );
    }

    #[test]
    fn single_leaf_hashes_label_pass_through_and_reject_multi_alg() {
        let leaf = [0xab; 32];
        let collection = LeafCollection {
            source: LeafSource::Leaves,
            leaves: vec![leaf],
            labels: vec![None],
            leaf_alg: None,
            manifest: None,
            manifest_bytes: None,
            commits: None,
            single_source_path: None,
            single_source_bytes: None,
        };
        // A single --hash-alg labels the pass-through digest (no hardcoded sha2-256).
        assert_eq!(
            single_leaf_item_hashes(&collection, &[ContentHashAlg::Blake2b256]).unwrap(),
            vec![("blake2b-256".to_string(), leaf.to_vec())]
        );
        // Several algorithms for a lone pass-through digest is refused.
        assert_eq!(
            single_leaf_item_hashes(
                &collection,
                &[ContentHashAlg::Sha2_256, ContentHashAlg::Blake2b256]
            )
            .unwrap_err()
            .code,
            4
        );
    }

    #[test]
    fn single_leaf_hashes_cohash_a_byte_backed_source() {
        let bytes = b"commit object bytes".to_vec();
        let leaf = sha256(&bytes);
        let collection = LeafCollection {
            source: LeafSource::Commits,
            leaves: vec![leaf],
            labels: vec![None],
            leaf_alg: Some("sha2-256"),
            manifest: None,
            manifest_bytes: None,
            commits: None,
            single_source_path: None,
            single_source_bytes: Some(bytes.clone()),
        };
        // sha2-256 alone reuses the primary leaf without re-hashing.
        assert_eq!(
            single_leaf_item_hashes(&collection, &[ContentHashAlg::Sha2_256]).unwrap(),
            vec![("sha2-256".to_string(), leaf.to_vec())]
        );
        // Co-hash re-hashes the retained bytes under every algorithm.
        let algs = [ContentHashAlg::Sha2_256, ContentHashAlg::Blake2b256];
        let hashes = single_leaf_item_hashes(&collection, &algs).unwrap();
        assert_eq!(hashes, cohash_content(&bytes, &algs));
        assert_eq!(hashes.len(), 2);
    }

    #[test]
    fn single_leaf_uri_is_validated_threaded_and_defaults_to_none() {
        let ar = format!("ar://{}", "a".repeat(43));
        // A single-leaf record carries the validated mirror on its item.
        assert_eq!(
            resolve_item_uris(std::slice::from_ref(&ar), 1).unwrap(),
            Some(vec![ar.clone()])
        );
        // No --uri means no `uris` field at all.
        assert_eq!(resolve_item_uris(&[], 1).unwrap(), None);
    }

    #[test]
    fn uri_on_a_merkle_record_is_refused() {
        let ar = format!("ar://{}", "a".repeat(43));
        // 2+ leaves publish a Merkle record, which binds its leaves-list URI via
        // --publish full-tree; a --uri item mirror has no meaning there.
        let err = resolve_item_uris(std::slice::from_ref(&ar), 2).unwrap_err();
        assert_eq!(err.code, 4);
        assert!(err.message.contains("single-leaf"), "{}", err.message);
        // An empty --uri list on a Merkle record is fine (nothing to bind).
        assert_eq!(resolve_item_uris(&[], 3).unwrap(), None);
    }

    #[test]
    fn single_leaf_uri_rejects_a_malformed_mirror() {
        // Reuses submit's fetch-set grammar: a fragment (and a too-short txid)
        // is rejected before any network call.
        let err = resolve_item_uris(&["ar://bad#fragment".to_string()], 1).unwrap_err();
        assert_eq!(err.code, 4);
        assert!(err.message.contains("ar:// or ipfs://"), "{}", err.message);
    }

    #[test]
    fn attest_args_debug_redacts_seed_and_api_key() {
        let mut args = base_args();
        args.seed = Some("ab".repeat(32));
        args.gateway.api_key = Some("super-secret-bearer".to_string());
        args.gateway.base_url = Some("https://gw.example/api/v1".to_string());
        let rendered = format!("{args:?}");
        assert!(!rendered.contains(&"ab".repeat(32)));
        assert!(!rendered.contains("super-secret-bearer"));
        assert!(rendered.contains("[redacted]"));
        assert!(rendered.contains("https://gw.example/api/v1"));
    }
}
