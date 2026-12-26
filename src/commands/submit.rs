//! `cardanowall submit` — anchor a Label 309 PoE from the command line.
//!
//! Wraps the record-building and publish plumbing as one subcommand with four
//! mutually exclusive modes:
//!
//! - `--hash <spec>`           anchor precomputed digests (repeatable: one
//!   `items[i]` per `--hash`). A spec is a comma-separated list of one or more
//!   `alg:digest` pairs — co-hashing one item under several algorithms
//!   (`--hash sha2-256:<hex>,blake2b-256:<hex>`); a bare `<hex>` takes the lone
//!   `--hash-alg` (default `sha2-256`)
//! - `--file <path>`           hash the file contents and anchor the digest(s)
//!   (`--hash-alg` is repeatable, co-hashing the file under each); add
//!   `--store` to also upload the plaintext and bind its `ar://` URI
//! - `--uri <ar://|ipfs://>`   attach content-discovery mirrors to every
//!   `--hash` / `--file` item, independent of `--store` (repeatable)
//! - `--merkle <leaves-file>`  anchor a Merkle commitment. The file is either
//!   the canonical leaves-list artifact `merkle build` emits
//!   (`cardano-poe-merkle-leaves-v1` CBOR, raw bytes or hex text — its
//!   advisory `leaf_alg` travels into the uploaded list) or a plain text
//!   file with one 64-hex leaf per line; the root + leaves-list (Arweave)
//!   are anchored
//! - `--record <file|->`       publish a pre-built canonical-CBOR record
//!   byte-for-byte (hex text or raw bytes; validated locally first). This
//!   closes the air-gap loop: `sign prepare` → external signer →
//!   `sign assemble` → `submit --record`.
//!
//! Storage uploads (`--store`, the `--merkle` leaves list) are size-gated: a
//! blob at or under the resumable threshold rides the single-shot upload; a
//! larger one uploads in chunks. `--chunk-bytes` tunes the chunk size; the
//! server's per-chunk ceiling clamps it down when tighter. A `--store` file is
//! hashed as a stream and uploaded from its path, so its size never has to fit
//! in memory.
//!
//! The order of a publish (outputs, permission, quote, price checks, upload,
//! publish, wait, outcome) is that of [`crate::commands::payment`]; this
//! module builds the record and says what the outcome looks like.
//!
//! Pricing: the gateway requires the published record's canonical length to
//! be at or under the quoted `record_bytes`. For `--hash` / `--file` /
//! `--record` the record is final before the quote, which prices its exact
//! length. For `--store` and `--merkle` the `ar://` address exists only after
//! the upload, so the quote prices an exact-width upper bound of the record
//! and the exact number of stored bytes.
//!
//! Signer architecture: the SDK never holds identity keys. The optional `--seed`
//! is the 32-byte master identity seed; the record-signing Ed25519 key is derived
//! from it (the same key `identity --seed` prints). Omit it to publish unsigned.
//!
//! Gateway-agnostic: the address and the optional API key come from the
//! shared gateway options; the key is an opaque bearer, never inspected.
//!
//! `--wait submitted|confirmed` (opt-in) follows the record after the publish;
//! `--timeout` bounds it. A wait that does not reach its target still prints
//! the outcome and exits `3`: the publish continues on the gateway.
//! Publishing the same record bytes again is safe: the gateway recognises
//! them and charges nothing.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use cardanowall::client::{MerkleLeaf, Signer};
use cardanowall::estimate::{ItemShape, MerkleShape, RecordShape};
use cardanowall::merkle::{
    decode_leaves_list, encode_leaves_list, merkle_root, DecodedLeavesList, MerkleLeavesListError,
    MERKLE_ALG_ID,
};
use cardanowall::poe_standard::{
    validate_poe_record, ItemEntry, MerkleCommit, PoeRecord, ValidateResult, ValidatorOptions,
};
use cardanowall::seed_derive::SeedSigner;
use cardanowall::verifier::{verify_record_signatures, CardanoNetwork, SigFailureReason};
use clap::Args;
use serde::Serialize;

use crate::commands::payment::{
    outcome_line, record_file_location, Content, Order, PaymentArgs, PlainRecord, Published,
    Report, Terms, DEFAULT_WAIT_SECONDS,
};
use crate::commands::publish_common::{
    arweave_uri_placeholder, encode_record_with_signer, parse_cohash_spec, parse_supersedes,
    resolve_content_hash_algs, resolve_optional_signer, validate_content_uris, ContentHashAlg,
    WaitTargetArg,
};
use crate::errln;
use crate::output::Foreign;
use crate::secret::{SecretArgs, SecretEnv, SecretKind, SystemSecretEnv};
use crate::service_gateway::{self, GatewayOptions};
use crate::util::files::{dual_hash_file, read_bounded, SMALL_INPUT_BYTES};
use crate::util::{bytes_to_hex, format_usd_micros, hex_to_bytes, is_all_hex, stdin, CliError};

/// Arguments for `cardanowall submit`.
/// `seed` (the raw argv identity seed) is secret material, so `Debug` is
/// hand-written to redact it: no `{:?}`, log, or panic-backtrace path can ever
/// surface it. The gateway options redact their API key themselves.
#[derive(Args)]
pub struct SubmitArgs {
    /// precomputed digest spec (repeatable: each --hash publishes one items[]).
    /// A spec is a comma-separated list of `alg:digest` pairs co-hashing one
    /// item (e.g. `sha2-256:<hex>,blake2b-256:<hex>`); a bare `<hex>` takes the
    /// lone --hash-alg (default sha2-256).
    #[arg(long, value_name = "SPEC", num_args = 1..)]
    pub hash: Vec<String>,
    /// path to a file whose contents will be hashed and anchored.
    #[arg(long)]
    pub file: Option<String>,
    /// content-discovery URI to attach to every item: an already-pinned
    /// `ar://` / `ipfs://` mirror (repeatable). Independent of --store, which
    /// uploads the plaintext and binds its own `ar://`.
    #[arg(long = "uri", value_name = "AR-OR-IPFS-URI")]
    pub uri: Vec<String>,
    /// with --file: also upload the PLAINTEXT content to storage and bind the
    /// returned ar:// URI into the record (a public attachment).
    #[arg(long)]
    pub store: bool,
    /// leaves to commit under one Merkle root: the canonical leaves-list
    /// artifact from `merkle build` (CBOR, raw bytes or hex text; carries the
    /// advisory leaf_alg), or a plain text file with one 64-hex sha2-256 leaf
    /// per line.
    #[arg(long)]
    pub merkle: Option<String>,
    /// pre-built canonical-CBOR record to publish byte-for-byte (a file path,
    /// or '-' for stdin; hex text or raw bytes). Validated locally before any
    /// network call; never re-encoded or re-signed.
    #[arg(long, value_name = "FILE|-")]
    pub record: Option<String>,
    /// content-hash algorithm (repeatable: co-hash a --file item under each,
    /// e.g. --hash-alg sha2-256 --hash-alg blake2b-256; also the default alg
    /// for a bare --hash digest). --merkle accepts sha2-256 only. Default
    /// sha2-256.
    #[arg(long = "hash-alg", value_name = "ALG")]
    pub hash_alg: Vec<String>,
    /// mark this record as superseding an earlier one: the 64-hex Cardano
    /// transaction hash of the record being replaced (--hash / --file / --merkle
    /// modes; a --record carries its own supersedes inside its bytes).
    #[arg(long = "supersedes", value_name = "TX64")]
    pub supersedes: Option<String>,
    /// what the publish may cost, and whether it is asked about.
    #[command(flatten)]
    pub payment: PaymentArgs,
    /// 32-byte master identity seed: 64-digit hex or the checksummed
    /// L309-SEED-1... form. Omit to publish unsigned. INSECURE on argv (shell
    /// history / ps / CI logs); prefer --seed-file / --seed-stdin /
    /// CARDANOWALL_SEED.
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
    /// chunk size in bytes for a large storage upload (--store, --merkle). A
    /// blob over the resumable threshold uploads in chunks; one at or under it
    /// rides the single-shot path. The server's per-chunk ceiling clamps this
    /// down when it is tighter. Omit for the default.
    #[arg(long = "chunk-bytes")]
    pub chunk_bytes: Option<u64>,
    /// after publishing, follow the record's lifecycle stream until it reaches
    /// this state (omit to return immediately after gateway acceptance).
    #[arg(long = "wait", value_enum)]
    pub wait: Option<WaitTargetArg>,
    /// --wait deadline in seconds (default: 600; needs --wait). On expiry
    /// the outcome is still printed and the process exits 3 (pending): the
    /// publish continues on the gateway.
    #[arg(long = "timeout", value_name = "SECONDS")]
    pub timeout: Option<u64>,
    /// emit a machine-readable JSON summary on stdout.
    #[arg(long)]
    pub json: bool,
}

impl std::fmt::Debug for SubmitArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubmitArgs")
            .field("hash", &self.hash)
            .field("file", &self.file)
            .field("uri", &self.uri)
            .field("store", &self.store)
            .field("merkle", &self.merkle)
            .field("record", &self.record)
            .field("hash_alg", &self.hash_alg)
            .field("supersedes", &self.supersedes)
            .field("payment", &self.payment)
            .field("seed", &self.seed.as_ref().map(|_| "[redacted]"))
            .field("seed_file", &self.seed_file)
            .field("seed_stdin", &self.seed_stdin)
            .field("gateway", &self.gateway)
            .field("chunk_bytes", &self.chunk_bytes)
            .field("wait", &self.wait)
            .field("timeout", &self.timeout)
            .field("json", &self.json)
            .finish()
    }
}

/// The outcome on stdout (`--json`). Without `--wait` it has no `wait_*`
/// fields.
#[derive(Debug, Serialize)]
struct SubmitOutcome<'a> {
    mode: &'static str,
    id: &'a str,
    tx_hash: Option<&'a str>,
    status: &'a str,
    /// The exact canonical-CBOR record bytes that were published, hex-encoded:
    /// a verifier compares them against the on-chain metadata byte for byte.
    record_hex: String,
    /// How many items the record that was sent has. Absent for a record
    /// without items.
    #[serde(skip_serializing_if = "Option::is_none")]
    items_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    root: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    leaf_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ar_uri: Option<&'a str>,
    /// Whether the gateway answered with a record it already had (no new
    /// charge).
    replayed: bool,
    /// What the publish cost: what storage was charged plus what the publish
    /// charged. Absent on a replayed run.
    #[serde(skip_serializing_if = "Option::is_none")]
    price_usd_micros: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    balance_after_usd_micros: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wait_target: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wait_reached: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wait_error: Option<&'a str>,
}

/// What `submit` knows about its record besides what the gateway said.
struct SubmitReport {
    mode: Mode,
    /// The Merkle root and leaf count, for a `--merkle` publish.
    merkle: Option<(String, u64)>,
}

impl Report for SubmitReport {
    fn receipt(&self, _published: &Published) -> Option<(PathBuf, String)> {
        None
    }

    fn json(&self, published: &Published) -> String {
        let wait = published.wait.as_ref();
        outcome_line(&SubmitOutcome {
            mode: self.mode.as_str(),
            id: &published.id,
            tx_hash: published.tx_hash.as_deref(),
            status: &published.status,
            record_hex: bytes_to_hex(&published.record_bytes),
            items_count: published.items_count,
            root: self.merkle.as_ref().map(|(root, _)| root.as_str()),
            leaf_count: self.merkle.as_ref().map(|(_, count)| *count),
            ar_uri: published.uris.first().map(String::as_str),
            replayed: published.replayed,
            price_usd_micros: published.price_usd_micros.as_deref(),
            balance_after_usd_micros: published.balance_after_usd_micros.as_deref(),
            wait_target: wait.map(|wait| wait.target),
            wait_reached: wait.map(|wait| wait.reached),
            wait_error: wait.and_then(|wait| wait.error.as_deref()),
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
        let _ = writeln!(text, "  status:      {}", Foreign::from(&published.status));
        let _ = writeln!(
            text,
            "  tx_hash:     {}",
            Foreign::new(published.tx_hash.as_deref().unwrap_or("<pending>"))
        );
        if let Some((root, leaf_count)) = &self.merkle {
            let _ = writeln!(text, "  root:        {root}");
            let _ = writeln!(text, "  leaf_count:  {leaf_count}");
        } else if let Some(items) = published.items_count {
            let _ = writeln!(text, "  items_count: {items}");
        }
        if let Some(uri) = published.uris.first() {
            let _ = writeln!(text, "  ar_uri:      {}", Foreign::from(uri));
        }
        if let Some(price) = &published.price_usd_micros {
            let _ = writeln!(
                text,
                "  price:       {}",
                Foreign::new(format_usd_micros(price))
            );
        }
        if let Some(balance) = &published.balance_after_usd_micros {
            let _ = writeln!(
                text,
                "  balance:     {}",
                Foreign::new(format_usd_micros(balance))
            );
        }
        if published.replayed {
            text.push_str("  replayed:    true (the gateway had this record; no new charge)\n");
        }
        text
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Hash,
    File,
    Merkle,
    Record,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Mode::Hash => "hash",
            Mode::File => "file",
            Mode::Merkle => "merkle",
            Mode::Record => "record",
        }
    }
}

impl SubmitArgs {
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
        (self.record.as_deref() == Some("-"))
            .then(|| "--record -".to_string())
            .into_iter()
            .chain(self.seed_secret_args().stdin_reader(SecretKind::Seed))
            .chain(self.gateway.stdin_reader())
            .collect()
    }
}

/// Build the optional seed signer via the shared secret layer.
fn resolve_signer(args: &SubmitArgs, env: &dyn SecretEnv) -> Result<Option<SeedSigner>, CliError> {
    resolve_optional_signer(&args.seed_secret_args(), "submit", env)
}

/// Refuse an option that changes nothing about this run, before a file, a
/// key or the gateway is touched: whoever gave it expects something of it.
fn refuse_options_without_effect(args: &SubmitArgs, mode: Mode) -> Result<(), CliError> {
    if mode == Mode::Record && !args.hash_alg.is_empty() {
        return Err(CliError::input(
            "submit: --hash-alg has no effect with --record: the record is published byte \
             for byte and carries its own digests",
        ));
    }
    // Whoever gives a seed expects a signature, and this mode cannot add one.
    if mode == Mode::Record && (args.seed.is_some() || args.seed_file.is_some() || args.seed_stdin)
    {
        return Err(CliError::input(
            "submit: --record publishes the pre-built bytes verbatim and never signs; remove \
             the seed flags (sign the record before assembling it, e.g. with `sign record` or \
             the prepare/assemble flow)",
        ));
    }
    let stores = mode == Mode::Merkle || (mode == Mode::File && args.store);
    if args.chunk_bytes.is_some() && !stores {
        return Err(CliError::input(
            "submit: --chunk-bytes has no effect here: it sizes the chunks of a storage \
             upload, and only --file with --store and --merkle upload anything",
        ));
    }
    if args.timeout.is_some() && args.wait.is_none() {
        return Err(CliError::input(
            "submit: --timeout has no effect without --wait: it bounds the wait, and \
             without one the command returns once the gateway has taken the record",
        ));
    }
    Ok(())
}

fn choose_mode(args: &SubmitArgs) -> Result<Mode, CliError> {
    let mut modes = Vec::new();
    if !args.hash.is_empty() {
        modes.push(Mode::Hash);
    }
    if args.file.is_some() {
        modes.push(Mode::File);
    }
    if args.merkle.is_some() {
        modes.push(Mode::Merkle);
    }
    if args.record.is_some() {
        modes.push(Mode::Record);
    }
    match modes.len() {
        0 => Err(CliError::input(
            "submit: exactly one of --hash / --file / --merkle / --record is required",
        )),
        1 => Ok(modes[0]),
        _ => Err(CliError::input(format!(
            "submit: --hash / --file / --merkle / --record are mutually exclusive (got: {})",
            modes
                .iter()
                .map(|m| m.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

/// Load the `--merkle` leaves input: the leaf set plus the advisory
/// `leaf_alg` to carry into the uploaded leaves-list.
///
/// Two on-disk shapes are accepted:
///
/// - the canonical leaves-list artifact `merkle build` emits
///   (`cardano-poe-merkle-leaves-v1` CBOR) — as raw bytes, or as the hex text
///   the build outcome prints. Its `leaf_alg`, when present, travels into the
///   published leaves-list unchanged;
/// - a plain text file with one 64-hex leaf per line, which carries no
///   `leaf_alg` claim.
fn load_merkle_leaves(path: &str) -> Result<(Vec<MerkleLeaf>, Option<String>), CliError> {
    let shown = Foreign::from(path);
    let raw = std::fs::read(path).map_err(|e| {
        CliError::unreadable(format_args!("submit: cannot read --merkle {shown}"), &e)
    })?;
    let artifact_error = |e: MerkleLeavesListError| {
        CliError::input(format!(
            "submit: --merkle {shown} is not a valid leaves-list artifact: {}",
            Foreign::display(&e)
        ))
    };
    let Ok(text) = std::str::from_utf8(&raw) else {
        // Not text at all: only the raw-CBOR artifact shape can apply.
        let decoded = decode_leaves_list(&raw).map_err(artifact_error)?;
        return Ok(leaves_input_from_artifact(decoded));
    };
    let trimmed = text.trim();
    // A single hex blob that cannot be one 64-hex leaf line is the artifact in
    // its hex-text form (the shape the `merkle build` outcome prints).
    if !trimmed.is_empty() && trimmed.len() != 64 && is_all_hex(trimmed) {
        let bytes = hex_to_bytes(trimmed)
            .map_err(|e| CliError::input(format!("submit: --merkle {shown}: {e}")))?;
        let decoded = decode_leaves_list(&bytes).map_err(artifact_error)?;
        return Ok(leaves_input_from_artifact(decoded));
    }
    let leaves = parse_leaves_file(text, path)?;
    Ok((leaves.into_iter().map(MerkleLeaf::Hex).collect(), None))
}

/// Lower a decoded leaves-list artifact to the publish input's leaf shape.
fn leaves_input_from_artifact(decoded: DecodedLeavesList) -> (Vec<MerkleLeaf>, Option<String>) {
    (
        decoded
            .leaves
            .into_iter()
            .map(|leaf| MerkleLeaf::Bytes(leaf.to_vec()))
            .collect(),
        decoded.leaf_alg,
    )
}

fn parse_leaves_file(text: &str, path: &str) -> Result<Vec<String>, CliError> {
    let path = Foreign::from(path);
    let mut leaves = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CliError::input(format!(
                "submit: --merkle {path}: line {} is not a 64-hex sha2-256 leaf: \"{}\"",
                i + 1,
                Foreign::from(t)
            )));
        }
        leaves.push(t.to_lowercase());
    }
    if leaves.is_empty() {
        return Err(CliError::input(format!(
            "submit: --merkle {path} contains no leaves"
        )));
    }
    Ok(leaves)
}

/// Load `--record` bytes: a file path or `-` for stdin; hex TEXT is decoded,
/// anything else is treated as raw CBOR (the `sign --in` convention).
fn load_record_bytes(source: &str) -> Result<Vec<u8>, CliError> {
    let raw = if source == "-" {
        stdin::read_bytes(SMALL_INPUT_BYTES)?
    } else {
        read_bounded(Path::new(source), SMALL_INPUT_BYTES).map_err(|e| {
            CliError::unreadable(
                format_args!("submit: cannot read --record {}", Foreign::from(source)),
                &e,
            )
        })?
    };
    let as_text = String::from_utf8_lossy(&raw);
    let trimmed = as_text.trim();
    if is_all_hex(trimmed) {
        hex_to_bytes(trimmed).map_err(|e| CliError::input(format!("submit: --record {e}")))
    } else {
        Ok(raw)
    }
}

/// One content item's co-hash set: `[(alg-id, digest)]`.
type ItemHashes = Vec<(String, Vec<u8>)>;

/// Parse the repeatable `--hash` specs into one hashes set per item (each
/// `--hash` value publishes one `items[]`). The per-value co-hash grammar is
/// shared with `sign --hash`.
fn parse_hash_items(
    values: &[String],
    default_algs: &[ContentHashAlg],
) -> Result<Vec<ItemHashes>, CliError> {
    values
        .iter()
        .map(|value| parse_cohash_spec(value, default_algs, "submit"))
        .collect()
}

/// Run the `submit` command.
///
/// # Errors
///
/// Returns [`CliError`] with the mapped exit code.
pub fn run(args: SubmitArgs) -> Result<(), CliError> {
    let mode = choose_mode(&args)?;
    if args.store && mode != Mode::File {
        return Err(CliError::input(
            "submit: --store applies only to --file (it uploads that file's plaintext)",
        ));
    }
    refuse_options_without_effect(&args, mode)?;
    // Content-discovery mirrors attach to content items only; --merkle carries
    // its leaves-list URI and --record is verbatim.
    if !args.uri.is_empty() && matches!(mode, Mode::Merkle | Mode::Record) {
        return Err(CliError::input(
            "submit: --uri attaches content mirrors to --hash / --file items; it does not apply \
             to --merkle or --record",
        ));
    }
    validate_content_uris(&args.uri, "submit")?;
    let hash_algs = resolve_content_hash_algs(&args.hash_alg, "submit")?;
    let supersedes = match (mode, args.supersedes.as_deref()) {
        (_, None) => None,
        (Mode::Record, Some(_)) => {
            return Err(CliError::input(
                "submit: --supersedes cannot be combined with --record — the pre-built record \
                 is published byte-for-byte and already carries (or omits) its own supersedes",
            ));
        }
        (_, Some(value)) => Some(parse_supersedes(value, "submit")?),
    };
    let gateway = service_gateway::resolve(&args.gateway, "submit", &SystemSecretEnv)?;
    // A --record publishes byte-for-byte and never signs, so the seed is
    // resolved only for the modes that use it: a stale CARDANOWALL_SEED in the
    // environment must not fail an otherwise valid --record publish, and
    // `--record -` must keep stdin to itself.
    let signer = if mode == Mode::Record {
        None
    } else {
        resolve_signer(&args, &SystemSecretEnv)?
    };
    let signer_ref: Option<&dyn Signer> = signer.as_ref().map(|s| s as &dyn Signer);
    let supersedes = supersedes.as_deref();
    // The explicit content-discovery mirrors attached to every content item.
    let item_uris = (!args.uri.is_empty()).then(|| args.uri.clone());

    let mut report = SubmitReport { mode, merkle: None };
    let plan = match mode {
        Mode::Hash => {
            let items_hashes = parse_hash_items(&args.hash, &hash_algs)?;
            PlainRecord::Final(items_record(
                items_hashes,
                item_uris,
                signer_ref,
                supersedes,
            )?)
        }
        Mode::File => {
            let path = args.file.as_ref().unwrap();
            let digests = dual_hash_file(Path::new(path)).map_err(|e| {
                CliError::unreadable(
                    format_args!("submit: cannot read --file {}", Foreign::from(path)),
                    &e,
                )
            })?;
            let hashes: ItemHashes = hash_algs
                .iter()
                .map(|alg| (alg.as_str().to_string(), digests.digest(*alg).to_vec()))
                .collect();
            if args.store {
                // The record's URIs are the explicit mirrors, known now, and
                // the address of the upload, known after it. The estimate
                // takes every mirror at its exact width and the upload at the
                // fixed Arweave width, so it is an exact upper bound.
                let mut shape_uris = args.uri.clone();
                shape_uris.push(arweave_uri_placeholder());
                let shape = RecordShape {
                    items: vec![ItemShape {
                        hash_algs: hashes.iter().map(|(alg, _)| alg.clone()).collect(),
                        uris: shape_uris,
                        enc: None,
                    }],
                    signed: signer_ref.is_some(),
                    supersedes: supersedes.is_some(),
                    merkle: None,
                };
                let mirrors = args.uri.clone();
                PlainRecord::Storing {
                    record_bytes_at_most: shape.estimate_record_bytes(),
                    content: Content::File {
                        path: PathBuf::from(path),
                        sha256: digests.sha2_256,
                        bytes: digests.bytes,
                    },
                    chunk_bytes: args.chunk_bytes,
                    build: Box::new(move |stored_uri| {
                        // The explicit mirrors precede the stored copy.
                        let mut uris = mirrors;
                        uris.push(stored_uri.to_string());
                        items_record(vec![hashes], Some(uris), signer_ref, supersedes)
                    }),
                }
            } else {
                PlainRecord::Final(items_record(
                    vec![hashes],
                    item_uris,
                    signer_ref,
                    supersedes,
                )?)
            }
        }
        Mode::Record => {
            let record_bytes = load_record_bytes(args.record.as_deref().unwrap())?;
            // A record no verifier would accept must never consume a quote.
            // The structural validator comes first: it refuses private key
            // material and a signature entry of the wrong shape, with its
            // own codes. The signatures themselves come after it.
            match validate_poe_record(&record_bytes, &ValidatorOptions::default()) {
                ValidateResult::Fail { issues } => {
                    let codes: Vec<&str> = issues.iter().map(|i| i.code.code()).collect();
                    return Err(CliError::input(format!(
                        "submit: --record is not a valid Label 309 record: {}",
                        codes.join(", ")
                    )));
                }
                ValidateResult::Ok { record, .. } => check_record_signatures(&record)?,
            }
            PlainRecord::Final(record_bytes)
        }
        Mode::Merkle => {
            let path = args.merkle.as_ref().unwrap();
            let (leaves, leaf_alg) = load_merkle_leaves(path)?;
            // The Merkle registry is rfc9162-sha256 only, so the leaves must be
            // sha2-256; a --hash-alg naming anything else is refused.
            if hash_algs != [ContentHashAlg::Sha2_256] {
                return Err(CliError::input(
                    "submit: --merkle currently supports only sha2-256 leaves".to_string(),
                ));
            }
            let leaves = merkle_leaf_digests(&leaves)?;
            let root = merkle_root(&leaves).map_err(|e| CliError::input(format!("submit: {e}")))?;
            let leaf_count = leaves.len() as u64;
            let leaves_list = encode_leaves_list(&leaves, &root, leaf_alg.as_deref())
                .map_err(|e| CliError::input(format!("submit: {e}")))?;
            report.merkle = Some((bytes_to_hex(&root), leaf_count));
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
                chunk_bytes: args.chunk_bytes,
                build: Box::new(move |stored_uri| {
                    let record = PoeRecord {
                        v: 1,
                        merkle: Some(vec![MerkleCommit {
                            alg: MERKLE_ALG_ID.to_string(),
                            root: root.to_vec(),
                            leaf_count,
                            uris: Some(vec![stored_uri.to_string()]),
                        }]),
                        supersedes: supersedes.map(<[u8]>::to_vec),
                        ..PoeRecord::default()
                    };
                    encode_record_with_signer(&record, signer_ref, "submit")
                }),
            }
        }
    };

    let order = Order::open(
        &gateway,
        Terms {
            command: "submit",
            payment: &args.payment,
            kept_max_usd_micros: None,
            wait: args.wait,
            timeout_seconds: args.timeout.unwrap_or(DEFAULT_WAIT_SECONDS),
            json: args.json,
        },
        // The record file is the only file this command writes, and it
        // never replaces one, so no file the command reads is in its way.
        &[record_file_location()],
        &[],
    )?;
    order.publish_plain(plan, &mut report)
}

/// Hold the signatures of a record the caller prepared against the signature
/// step of the verifier: an entry no verifier accepts is refused, one in an
/// algorithm this step does not check is sent on with a note.
///
/// A wallet signature names an address of one network, and the gateway
/// decides which network the transaction is on, so every entry is held
/// against both. An entry that holds on neither is refused, and so is a
/// record whose entries hold on different networks only: a verifier holds
/// all of them against the one network of the transaction, so no
/// transaction would make that record valid.
fn check_record_signatures(record: &PoeRecord) -> Result<(), CliError> {
    let on = |network| verify_record_signatures(record, network);
    let (mainnet, preprod) = (on(CardanoNetwork::Mainnet), on(CardanoNetwork::Preprod));
    let entries = || mainnet.iter().zip(&preprod);
    // The first entry that holds on the one network and not on the other.
    let only_on = |mainnet_only: bool| {
        entries()
            .find(|(here, there)| {
                if mainnet_only {
                    here.reason.is_none() && there.reason.is_some()
                } else {
                    here.reason.is_some() && there.reason.is_none()
                }
            })
            .map(|(here, _)| here.index)
    };

    for (here, there) in entries() {
        if let (Some(reason), Some(_)) = (here.reason, there.reason) {
            if reason != SigFailureReason::SignatureUnsupported {
                return Err(CliError::input(format!(
                    "submit: --record: sigs[{}] is not a signature a verifier accepts: {}",
                    here.index,
                    reason.as_str()
                )));
            }
        }
    }
    if let (Some(on_mainnet), Some(on_preprod)) = (only_on(true), only_on(false)) {
        return Err(CliError::input(format!(
            "submit: --record: sigs[{on_mainnet}] is bound to an address of mainnet and \
             sigs[{on_preprod}] to an address of preprod. A verifier holds every signature \
             against the network of the transaction, so this record would be valid on neither."
        )));
    }

    for (here, there) in entries() {
        let bound_to = |network: &str| {
            errln!(
                "note: submit: sigs[{}] is bound to an address of {network}; verifiers accept \
                 it in a transaction of {network} only",
                here.index
            );
        };
        match (here.reason, there.reason) {
            (None, None) => {}
            (None, Some(_)) => bound_to("mainnet"),
            (Some(_), None) => bound_to("preprod"),
            (Some(_), Some(_)) => errln!(
                "note: submit: sigs[{}] uses a signature algorithm this tool does not check; \
                 the record is sent as it is",
                here.index
            ),
        }
    }
    Ok(())
}

/// Build, and sign, a record of content items: one `items[i]` per hashes set,
/// each carrying the same content-discovery mirrors.
fn items_record(
    items_hashes: Vec<ItemHashes>,
    uris: Option<Vec<String>>,
    signer: Option<&dyn Signer>,
    supersedes: Option<&[u8]>,
) -> Result<Vec<u8>, CliError> {
    let items: Vec<ItemEntry> = items_hashes
        .into_iter()
        .map(|hashes| ItemEntry {
            hashes,
            uris: uris.clone(),
            enc: None,
        })
        .collect();
    let record = PoeRecord {
        v: 1,
        items: Some(items),
        supersedes: supersedes.map(<[u8]>::to_vec),
        ..PoeRecord::default()
    };
    encode_record_with_signer(&record, signer, "submit")
}

/// The 32-byte digests of the leaves a `--merkle` file names.
fn merkle_leaf_digests(leaves: &[MerkleLeaf]) -> Result<Vec<[u8; 32]>, CliError> {
    leaves
        .iter()
        .map(|leaf| {
            let bytes = match leaf {
                MerkleLeaf::Bytes(bytes) => bytes.clone(),
                MerkleLeaf::Hex(hex) => hex_to_bytes(hex)
                    .map_err(|e| CliError::input(format!("submit: --merkle leaf {e}")))?,
            };
            <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
                CliError::input("submit: every --merkle leaf must be a 32-byte digest")
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::test_support::FakeSecretEnv;
    use cardanowall::hash::{blake2b256, sha256};

    fn base_args() -> SubmitArgs {
        SubmitArgs {
            hash: vec![],
            file: None,
            uri: vec![],
            store: false,
            merkle: None,
            record: None,
            hash_alg: vec![],
            supersedes: None,
            payment: PaymentArgs::default(),
            seed: None,
            seed_file: None,
            seed_stdin: false,
            gateway: GatewayOptions::default(),
            chunk_bytes: None,
            wait: None,
            timeout: None,
            json: false,
        }
    }

    #[test]
    fn requires_exactly_one_mode() {
        let mut args = base_args();
        assert_eq!(choose_mode(&args).unwrap_err().code, 4);
        args.hash = vec!["aa".repeat(32)];
        args.file = Some("/x".to_string());
        assert_eq!(choose_mode(&args).unwrap_err().code, 4);
        // --record joins the mutual-exclusion set.
        let mut record_and_hash = base_args();
        record_and_hash.record = Some("-".to_string());
        record_and_hash.hash = vec!["aa".repeat(32)];
        assert_eq!(choose_mode(&record_and_hash).unwrap_err().code, 4);
    }

    #[test]
    fn rejects_malformed_seed() {
        let mut args = base_args();
        args.seed = Some("dead".to_string());
        let env = FakeSecretEnv::default();
        assert_eq!(resolve_signer(&args, &env).unwrap_err().code, 4);
    }

    #[test]
    fn no_seed_is_unsigned() {
        let args = base_args();
        let env = FakeSecretEnv::default();
        assert!(resolve_signer(&args, &env).unwrap().is_none());
    }

    #[test]
    fn parses_leaves_file() {
        let text = format!("# header\n{}\n\n{}\n", "ab".repeat(32), "cd".repeat(32));
        let leaves = parse_leaves_file(&text, "f").unwrap();
        assert_eq!(leaves.len(), 2);
    }

    #[test]
    fn rejects_bad_leaf() {
        assert_eq!(parse_leaves_file("zzz\n", "f").unwrap_err().code, 4);
    }

    /// The canonical leaves-list artifact for two fixed leaves, with the
    /// advisory `leaf_alg` set — what `merkle build --leaf-alg` emits.
    fn leaves_artifact() -> (Vec<[u8; 32]>, Vec<u8>) {
        use cardanowall::merkle::{encode_leaves_list, merkle_root};
        let leaves: Vec<[u8; 32]> = (0u8..2).map(|i| sha256(&[i])).collect();
        let root = merkle_root(&leaves).unwrap();
        let cbor = encode_leaves_list(&leaves, &root, Some("sha2-256")).unwrap();
        (leaves, cbor)
    }

    fn write_merkle_input(dir: &tempfile::TempDir, name: &str, bytes: &[u8]) -> String {
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        path.to_string_lossy().into_owned()
    }

    /// The raw digest a loaded leaf resolves to, whichever variant carries it.
    fn leaf_digests(leaves: &[MerkleLeaf]) -> Vec<Vec<u8>> {
        leaves
            .iter()
            .map(|leaf| match leaf {
                MerkleLeaf::Bytes(bytes) => bytes.clone(),
                MerkleLeaf::Hex(hex) => hex_to_bytes(hex).unwrap(),
            })
            .collect()
    }

    #[test]
    fn merkle_input_accepts_the_artifact_as_raw_bytes_and_as_hex_text() {
        let dir = tempfile::tempdir().unwrap();
        let (leaves, cbor) = leaves_artifact();
        let expected: Vec<Vec<u8>> = leaves.iter().map(|l| l.to_vec()).collect();

        let raw_path = write_merkle_input(&dir, "leaves.cbor", &cbor);
        let (loaded, leaf_alg) = load_merkle_leaves(&raw_path).unwrap();
        assert_eq!(leaf_digests(&loaded), expected);
        assert_eq!(leaf_alg.as_deref(), Some("sha2-256"));

        let hex_path = write_merkle_input(&dir, "leaves.hex", bytes_to_hex(&cbor).as_bytes());
        let (loaded, leaf_alg) = load_merkle_leaves(&hex_path).unwrap();
        assert_eq!(leaf_digests(&loaded), expected);
        assert_eq!(leaf_alg.as_deref(), Some("sha2-256"));
    }

    #[test]
    fn merkle_input_falls_back_to_leaf_lines_with_no_leaf_alg_claim() {
        let dir = tempfile::tempdir().unwrap();
        let lines = format!("{}\n{}\n", "ab".repeat(32), "cd".repeat(32));
        let path = write_merkle_input(&dir, "leaves.txt", lines.as_bytes());
        let (loaded, leaf_alg) = load_merkle_leaves(&path).unwrap();
        assert_eq!(leaf_digests(&loaded), vec![vec![0xab; 32], vec![0xcd; 32]],);
        assert_eq!(leaf_alg, None);

        // A lone 64-hex line is one leaf, never mistaken for an artifact blob.
        let single =
            write_merkle_input(&dir, "one.txt", format!("{}\n", "ef".repeat(32)).as_bytes());
        let (loaded, leaf_alg) = load_merkle_leaves(&single).unwrap();
        assert_eq!(leaf_digests(&loaded), vec![vec![0xef; 32]]);
        assert_eq!(leaf_alg, None);
    }

    #[test]
    fn merkle_input_rejects_a_corrupt_artifact_as_input_error() {
        let dir = tempfile::tempdir().unwrap();
        let (_, mut cbor) = leaves_artifact();
        // Flip a byte inside the root so the codec's root check fails.
        let index = cbor.len() / 2;
        cbor[index] ^= 0xff;
        let path = write_merkle_input(&dir, "corrupt.cbor", &cbor);
        let err = load_merkle_leaves(&path).unwrap_err();
        assert_eq!(err.code, 4);
        assert!(
            err.message.contains("leaves-list artifact"),
            "{}",
            err.message
        );
    }

    #[test]
    fn hash_alg_digests_match_the_sdk_primitives() {
        // The digest computed for --file must be exactly the SDK primitive for
        // the selected algorithm — this is the anchored claim.
        let content = b"submit file content";
        assert_eq!(ContentHashAlg::Sha2_256.digest(content), sha256(content));
        assert_eq!(
            ContentHashAlg::Blake2b256.digest(content),
            blake2b256(content)
        );
    }

    #[test]
    fn parse_hash_items_supports_bare_pairs_and_co_hash_specs() {
        let sha = "ab".repeat(32);
        let blake = "cd".repeat(32);
        // A bare digest takes the lone default alg.
        let items =
            parse_hash_items(std::slice::from_ref(&sha), &[ContentHashAlg::Sha2_256]).unwrap();
        assert_eq!(items, vec![vec![("sha2-256".to_string(), vec![0xab; 32])]]);
        // A bare digest under a single non-default alg.
        let items =
            parse_hash_items(std::slice::from_ref(&sha), &[ContentHashAlg::Blake2b256]).unwrap();
        assert_eq!(
            items,
            vec![vec![("blake2b-256".to_string(), vec![0xab; 32])]]
        );
        // One --hash co-hashing two algorithms → one item, two entries.
        let spec = format!("sha2-256:{sha},blake2b-256:{blake}");
        let items = parse_hash_items(&[spec], &[ContentHashAlg::Sha2_256]).unwrap();
        assert_eq!(
            items,
            vec![vec![
                ("sha2-256".to_string(), vec![0xab; 32]),
                ("blake2b-256".to_string(), vec![0xcd; 32]),
            ]]
        );
        // Two --hash values → two items.
        let items =
            parse_hash_items(&[sha.clone(), blake.clone()], &[ContentHashAlg::Sha2_256]).unwrap();
        assert_eq!(items.len(), 2);
    }

    #[test]
    fn parse_hash_items_rejects_ambiguous_bare_and_repeated_and_bad_shapes() {
        let sha = "ab".repeat(32);
        // A bare digest with several default algs is ambiguous.
        assert_eq!(
            parse_hash_items(
                std::slice::from_ref(&sha),
                &[ContentHashAlg::Sha2_256, ContentHashAlg::Blake2b256]
            )
            .unwrap_err()
            .code,
            4
        );
        // An unknown algorithm token.
        assert_eq!(
            parse_hash_items(&[format!("md5:{sha}")], &[ContentHashAlg::Sha2_256])
                .unwrap_err()
                .code,
            4
        );
        // Repeating an algorithm inside one item.
        assert_eq!(
            parse_hash_items(
                &[format!("sha2-256:{sha},sha2-256:{sha}")],
                &[ContentHashAlg::Sha2_256]
            )
            .unwrap_err()
            .code,
            4
        );
        // A wrong-length digest.
        assert_eq!(
            parse_hash_items(&["abcd".to_string()], &[ContentHashAlg::Sha2_256])
                .unwrap_err()
                .code,
            4
        );
    }

    #[test]
    fn submit_args_debug_redacts_seed_and_api_key() {
        let mut args = base_args();
        args.seed = Some("ab".repeat(32));
        args.gateway.api_key = Some("super-secret-bearer".to_string());
        args.gateway.base_url = Some("https://gw.example/api/v1".to_string());
        let rendered = format!("{args:?}");
        assert!(!rendered.contains(&"ab".repeat(32)));
        assert!(!rendered.contains("super-secret-bearer"));
        assert!(rendered.contains("[redacted]"));
        // Non-secret fields stay visible for debugging.
        assert!(rendered.contains("https://gw.example/api/v1"));
    }
}
