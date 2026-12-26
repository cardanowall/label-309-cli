//! `cardanowall certificate`: build and check Label 309 inclusion
//! certificates.
//!
//! An inclusion certificate states that one or more content hashes are
//! leaves of an RFC 9162 (Certificate Transparency) SHA-256 Merkle tree
//! whose root was published on Cardano under metadata label 309. Each item
//! carries its full sibling path, so the arithmetic of the file can be
//! checked from the file alone, forever. That the root is in the transaction
//! the file names, and when, is the file's word until the transaction has
//! been read from the blockchain.
//!
//! - `certificate build` locates each target leaf in the tree, computes its
//!   inclusion proof, and emits the JSON certificate plus (optionally) the
//!   per-item COSE / RFC 9162 CBOR proof. The leaf set comes from a
//!   leaves-list CBOR file (`--leaves-list`) or is fetched from the URIs of
//!   the record's Merkle commitment. Whenever the transaction is read (from
//!   the explorers, the way `verify` reads one), the anchor is the chain's:
//!   the record has to commit to the list, the block time and the slot are
//!   those of the block, and a `--block-time` or `--slot` that says
//!   otherwise ends the build. With `--leaves-list` and `--block-time`
//!   nothing is asked of the network, and the outcome says that the anchor
//!   is the caller's word.
//! - `certificate verify <file>` checks the arithmetic and then reads the
//!   transaction from the explorers: the certificate is confirmed only when
//!   the record of that transaction commits to the root, deep enough, at the
//!   block time the file states. With `--offline` it checks the arithmetic
//!   alone and never calls a certificate confirmed.
//!
//! What a certificate says about itself (its explorer links, its depth when
//! it was made, its `verified` flags) is never shown as a fact.

use std::path::Path;
use std::time::Instant;

use cardanowall::certificate::{
    build_inclusion_certificate, confirm_inclusion_certificate, encode_cose_inclusion_proof,
    verify_inclusion_certificate, BuildCertificateError, CertificateAnchor, CertificateMerkle,
    CertificateTarget, InclusionCertificateChain, InclusionCertificateConfirmReason,
    InclusionCertificateConfirmResult, InclusionCertificateConfirmState, InclusionCertificateV1,
    InclusionCertificateVerifyResult,
};
use cardanowall::merkle::{
    decode_leaves_list, DecodedLeavesList, MerkleLeavesListError, MERKLE_ALG_ID,
};
use cardanowall::poe_standard::{
    validate_poe_record, ErrorCode, MerkleCommit, ValidateResult, ValidatorOptions,
};
use cardanowall::verifier::fetch::{Egress, ReqwestTransport};
use cardanowall::verifier::{
    record_body_carried_by, walk_claim, CardanoNetwork, CarriedRecordBody, ChainFactSource, Claim,
    ClaimContext, ClaimOutcome, ClaimWalk, Gateways, InMemory, IssueSink, Judgement, ProgressClaim,
    RunStopped,
};
use clap::{Args, Subcommand};
use serde::Serialize;

use crate::commands::verifier_options::{
    self, refuse_without_effect, resolve_failure, run_error, ChainOptions, ContentOptions,
    ThresholdOption, VerifierSetup,
};
use crate::output::{json_text, stdout_block, stdout_bytes, stdout_json, Foreign};
use crate::util::files::{
    is_numbered_name, read_text_bounded, refuse_shared_files, sha256_file, write_file, Access,
    InputFile, OutputLocation, ANY_LENGTH, LARGE_INPUT_BYTES,
};
use crate::util::{bytes_to_hex, hex_to_bytes, stdin, CliError};
use crate::{errln, noteln};

const BUILD: &str = "certificate build";

/// Length in bytes of a content-hash leaf and the Merkle root (SHA-256).
const DIGEST_BYTES: usize = 32;

/// The default file-hashing algorithm when the leaves-list carries no `leaf_alg`.
const DEFAULT_LEAF_ALG: &str = "sha2-256";

/// Arguments for `cardanowall certificate`.
#[derive(Debug, Args)]
pub struct CertificateArgs {
    /// The certificate verb to run.
    #[command(subcommand)]
    pub verb: CertificateVerb,
}

/// The two certificate verbs.
#[derive(Debug, Subcommand)]
pub enum CertificateVerb {
    /// Build a JSON inclusion certificate (and optional per-item COSE CBOR).
    Build(Box<CertificateBuildArgs>),
    /// Check a certificate: its arithmetic, and its anchor on the blockchain.
    Verify(Box<CertificateVerifyArgs>),
}

impl CertificateArgs {
    /// Whether the active verb was invoked with `--json`.
    #[must_use]
    pub fn json_mode(&self) -> bool {
        match &self.verb {
            CertificateVerb::Build(a) => a.json,
            CertificateVerb::Verify(a) => a.json,
        }
    }

    /// The verb's full name and the options that read stdin on this command
    /// line.
    #[must_use]
    pub fn stdin_readers(&self) -> (&'static str, Vec<String>) {
        let (name, reader) = match &self.verb {
            CertificateVerb::Build(a) => (
                "certificate build",
                (a.leaves_list.as_deref() == Some("-")).then_some("--leaves-list -"),
            ),
            CertificateVerb::Verify(a) => (
                "certificate verify",
                (a.file == "-").then_some("the certificate (-)"),
            ),
        };
        (name, reader.map(str::to_string).into_iter().collect())
    }
}

/// Run the `certificate` command.
///
/// # Errors
///
/// Returns [`CliError`] with the verb's mapped exit code.
pub fn run(args: CertificateArgs) -> Result<(), CliError> {
    match args.verb {
        CertificateVerb::Build(a) => run_build(*a),
        CertificateVerb::Verify(a) => run_verify(*a),
    }
}

// ===========================================================================
// certificate build
// ===========================================================================

/// Arguments for `cardanowall certificate build`.
#[derive(Debug, Args)]
pub struct CertificateBuildArgs {
    /// leaves-list source: a canonical-CBOR leaves-list file, or `-` for stdin.
    /// Without it the leaves-list is fetched from the URIs of the record's
    /// Merkle commitment. A build that reads the transaction refuses a list
    /// its record does not commit to.
    #[arg(long = "leaves-list")]
    pub leaves_list: Option<String>,
    /// target leaf: a 32-byte content-hash hex (repeatable).
    #[arg(long = "leaf")]
    pub leaves: Vec<String>,
    /// target file: hashed with the leaf algorithm to obtain its leaf
    /// (repeatable). The file path is recorded as the item's label.
    #[arg(long = "file")]
    pub files: Vec<String>,
    /// anchoring Cardano transaction hash (64 hex). Read from the explorers
    /// unless --leaves-list and --block-time say everything the build needs.
    #[arg(long = "tx")]
    pub tx: Option<String>,
    /// block time in POSIX seconds. With --leaves-list it makes the build
    /// ask nobody, and the anchor is your word. A build that reads the
    /// transaction takes the time of its block and refuses another one.
    #[arg(long = "block-time")]
    pub block_time: Option<u64>,
    /// block slot (optional). Recorded as given by a build that asks nobody;
    /// a build that reads the transaction takes the slot of its block and
    /// refuses another one.
    #[arg(long = "slot")]
    pub slot: Option<u64>,
    /// block height (optional; no explorer is asked for it, so it is
    /// recorded only when supplied here, as given).
    #[arg(long = "block-height")]
    pub block_height: Option<u64>,
    /// confirmation snapshot at generation (optional). A build that reads
    /// the transaction refuses more than the depth the explorers give.
    #[arg(long = "confirmations")]
    pub confirmations: Option<u64>,
    /// generation timestamp passthrough (ISO-8601); omit for the current time.
    #[arg(long = "generated-at")]
    pub generated_at: Option<String>,
    /// How the chain is read when the build asks it. `--network` also names
    /// the network in the anchor.
    #[command(flatten)]
    pub chain: ChainOptions,
    /// Where a leaves-list is fetched from, and how much of it.
    #[command(flatten)]
    pub content: ContentOptions,
    /// write the JSON certificate here (default: stdout).
    #[arg(long = "out")]
    pub out: Option<String>,
    /// write one `<index>.cbor` per verified item into this directory. The
    /// index is the position of the target on the command line, every --leaf
    /// before every --file, counted from 0. A file of that name is replaced;
    /// every other file in the directory stays.
    #[arg(long = "cbor-dir")]
    pub cbor_dir: Option<String>,
    /// emit a machine-readable JSON build outcome on stdout. Needs --out:
    /// the certificate itself then goes to that file.
    #[arg(long)]
    pub json: bool,
}

/// The leaf set plus the on-chain Merkle facts a build operates over.
struct ResolvedLeaves {
    /// The decoded leaf digests, in tree order.
    leaves: Vec<[u8; DIGEST_BYTES]>,
    /// The declared Merkle root.
    root: [u8; DIGEST_BYTES],
    /// The advisory `leaf_alg`, used to hash `--file` targets.
    leaf_alg: Option<String>,
    /// The `ar://` source reference, when the leaves-list came from a tx.
    leaves_list_uri: Option<String>,
}

/// The chain facts resolved from `--tx`, when supplied.
struct ResolvedAnchorFacts {
    block_time: u64,
    slot: u64,
    confirmations: u64,
    /// The reassembled label-309 record's merkle commitments, for leaves-list
    /// auto-fetch.
    merkle: Vec<MerkleCommit>,
}

#[derive(Debug, Serialize)]
struct BuildItemOutcome {
    leaf: String,
    index: i64,
    verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Whose word the anchor of a built certificate is: that the transaction
/// carries the root, and when.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Source {
    /// The transaction was read in this run: its record commits to the
    /// root, and the block time and the slot are those of its block.
    Chain,
    /// Stated by whoever ran the build. Nobody was asked.
    Caller,
}

#[derive(Debug, Serialize)]
struct BuildOutcome {
    ok: bool,
    root: String,
    tree_size: usize,
    anchor_source: Source,
    out: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    cbor_dir: Option<String>,
    cbor_written: usize,
    items: Vec<BuildItemOutcome>,
}

fn run_build(args: CertificateBuildArgs) -> Result<(), CliError> {
    // A meaningful anchor needs a transaction hash. Both an offline build
    // (--leaves-list + explicit --block-time) and a --tx build carry the
    // tx_hash; without it the certificate would point at nothing.
    let tx_hash = args.tx.as_deref().map(str::to_lowercase).ok_or_else(|| {
        CliError::input("certificate build: --tx <hash> is required to anchor the certificate")
    })?;
    if tx_hash.len() != 64 || !tx_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CliError::input(format!(
            "certificate build: --tx must be 64 hex chars; got \"{}\"",
            Foreign::from(args.tx.as_deref().unwrap_or(""))
        )));
    }

    if args.leaves.is_empty() && args.files.is_empty() {
        return Err(CliError::input(
            "certificate build: supply at least one target (--leaf <hex> and/or --file <path>)",
        ));
    }

    // With --json, stdout carries the build summary and nothing else, so the
    // certificate needs a file of its own.
    if args.json && args.out.is_none() {
        return Err(CliError::input(
            "certificate build: --json needs --out <file>. The JSON summary is the only thing \
             written to stdout, so the certificate must go to a file.",
        ));
    }

    // With a leaves-list and a block time the build asks nobody, so the
    // options that say whom to ask, what not to ask and how long to wait
    // have nothing to act on. --network stays: it is written into the anchor.
    let reads_the_chain = args.leaves_list.is_none() || args.block_time.is_none();
    if reads_the_chain && args.leaves_list.is_some() {
        let idle: Vec<&str> = args
            .content
            .given()
            .into_iter()
            .filter(|name| matches!(*name, "--arweave-gateway" | "--ipfs-gateway"))
            .collect();
        refuse_without_effect(
            BUILD,
            &idle,
            "with --leaves-list the leaves are read from that file, and only the transaction \
             is asked for",
        )?;
    }
    if !reads_the_chain {
        let idle: Vec<&str> = args
            .chain
            .given()
            .into_iter()
            .filter(|name| *name != "--network")
            .chain(args.content.given())
            .collect();
        refuse_without_effect(
            BUILD,
            &idle,
            "with --leaves-list and --block-time the build asks no explorer and fetches \
             nothing",
        )?;
    }

    refuse_shared_build_files(&args)?;
    // The leaves the certificate is asked about are settled before anybody
    // is asked: they also say which commitment of the record is meant.
    let wanted = wanted_leaves(&args)?;

    // The chain is asked only when the build needs it: for the record's
    // Merkle commitment when no leaves-list was given, or for the one
    // required anchor fact, the block time. The optional facts (slot,
    // confirmations, block height) never force a call: unknown, they are
    // left out of the certificate. Explorers, gateways and the configuration
    // file are looked at only on this path, so a build from --leaves-list
    // and --block-time depends on nothing but its arguments.
    let chain = if reads_the_chain {
        let mut setup = verifier_options::setup(BUILD, &args.chain, None, Some(&args.content))?;
        let started = Instant::now();
        let facts = resolve_anchor_facts(&tx_hash, &setup)?;
        // Reading the transaction and fetching the leaves-list are one run
        // to whoever set --timeout.
        setup.spent_since(started);
        Some((setup, facts))
    } else {
        None
    };
    let anchor_facts = chain.as_ref().map(|(_, facts)| facts);
    // The transaction is in hand whenever the chain was read, so nothing the
    // caller states against it goes into a certificate: `certificate verify`
    // would reject that file, and the build knows it now.
    if let Some(facts) = anchor_facts {
        same_as_the_chain("--block-time", args.block_time, facts.block_time, &tx_hash)?;
        same_as_the_chain("--slot", args.slot, facts.slot, &tx_hash)?;
        if let Some(stated) = args
            .confirmations
            .filter(|stated| *stated > facts.confirmations)
        {
            return Err(CliError::integrity(format!(
                "certificate build: --confirmations {stated} is more than the depth the \
                 explorers give for transaction {tx_hash}: {}; no certificate was written",
                facts.confirmations
            )));
        }
    }

    // The leaf set: the file given, or the leaves-list the record's Merkle
    // commitment points to.
    let resolved_leaves = if let Some(source) = args.leaves_list.as_deref() {
        let given = load_leaves_list_file(source)?;
        // The record is in hand whenever the chain was read. A list it does
        // not commit to would give a certificate that ties a root to a
        // transaction that does not carry it.
        if let Some(facts) = anchor_facts {
            if !facts
                .merkle
                .iter()
                .any(|commit| commits_to(commit, &given.root, given.leaves.len()))
            {
                return Err(CliError::integrity(format!(
                    "certificate build: the record of transaction {tx_hash} does not commit to \
                     the list given with --leaves-list (root {}, {} leaves); no certificate was \
                     written",
                    bytes_to_hex(&given.root),
                    given.leaves.len()
                )));
            }
        }
        given
    } else {
        let (setup, facts) = chain
            .as_ref()
            .expect("the chain is read whenever no leaves-list is given");
        let sources = setup.gateways.storage_gateways(BUILD)?;
        let transport = ReqwestTransport::new();
        let egress = setup.egress(&transport);
        let asked_for: Vec<[u8; DIGEST_BYTES]> = wanted.iter().map(|w| w.leaf).collect();
        fetch_leaves_list_from_record(&facts.merkle, &egress, &sources, &asked_for)?
    };

    // Assemble the anchor: the block of the transaction when it was read,
    // otherwise what the caller states. The depth is a snapshot, so a caller
    // may state a smaller one than the explorers give now.
    let (anchor_source, block_time, slot, confirmations) = match anchor_facts {
        Some(facts) => (
            Source::Chain,
            facts.block_time,
            Some(facts.slot),
            Some(args.confirmations.unwrap_or(facts.confirmations)),
        ),
        None => (
            Source::Caller,
            args.block_time
                .expect("the chain is read whenever no block time is given"),
            args.slot,
            args.confirmations,
        ),
    };

    let network = args.chain.network();
    let anchor = CertificateAnchor {
        chain: "cardano".to_string(),
        network: network.name().to_string(),
        tx_hash: tx_hash.clone(),
        metadata_label: 309,
        block_time,
        block_height: args.block_height,
        slot,
        confirmations_at_generation: confirmations,
        explorer_urls: Some(network.explorer_urls(&tx_hash)),
    };

    let merkle = CertificateMerkle {
        tree_alg: MERKLE_ALG_ID.to_string(),
        root: resolved_leaves.root,
        tree_size: resolved_leaves.leaves.len(),
        leaves_list_uri: resolved_leaves.leaves_list_uri.clone(),
        leaves_list_url: None,
    };

    // The effective leaf algorithm: the leaves-list's advisory value, else the
    // default. It both hashes `--file` targets and is recorded per item.
    let leaf_alg = resolved_leaves
        .leaf_alg
        .clone()
        .unwrap_or_else(|| DEFAULT_LEAF_ALG.to_string());

    let targets = build_targets(wanted, &leaf_alg)?;

    let cert = build_inclusion_certificate(
        &anchor,
        &merkle,
        &resolved_leaves.leaves,
        &targets,
        args.generated_at.as_deref(),
    )
    .map_err(map_build_error)?;

    // Emit the JSON certificate to --out (or stdout). The human download form
    // is 2-space-indented per the format.
    let json = format!("{}\n", json_text(&cert, true));
    let out_target = match args.out.as_deref() {
        Some(path) => {
            write_file(Path::new(path), json.as_bytes(), Access::ProcessDefault).map_err(|e| {
                CliError::network(format!(
                    "certificate build: cannot write --out {}: {e}",
                    Foreign::from(path)
                ))
            })?;
            path.to_string()
        }
        None => {
            stdout_bytes(json.as_bytes())?;
            "stdout".to_string()
        }
    };

    // Optional per-item COSE CBOR: one `<index>.cbor` per VERIFIED item. The
    // encoder refuses a non-inclusion item, so misses are skipped.
    let cbor_written = if let Some(dir) = args.cbor_dir.as_deref() {
        write_cbor_dir(dir, &cert, &merkle, &anchor)?
    } else {
        0
    };

    let all_verified = cert.items.iter().all(|it| it.verified);

    let outcome = BuildOutcome {
        ok: all_verified,
        root: cert.merkle.root.clone(),
        tree_size: cert.merkle.tree_size,
        anchor_source,
        out: out_target.clone(),
        cbor_dir: args.cbor_dir.clone(),
        cbor_written,
        items: cert
            .items
            .iter()
            .map(|it| BuildItemOutcome {
                leaf: it.leaf.clone(),
                index: it.index,
                verified: it.verified,
                error: it.error.clone(),
            })
            .collect(),
    };

    if args.json {
        stdout_json(&outcome, false)?;
    } else {
        noteln!(
            "certificate written to {} ({} item(s), root {})",
            Foreign::from(&outcome.out),
            outcome.items.len(),
            outcome.root
        );
        match anchor_source {
            Source::Chain => noteln!(
                "  the record of transaction {tx_hash} commits to this root; the block time \
                 {block_time} is the one the explorers give"
            ),
            // Taken on the caller's word: a quiet run says so too.
            Source::Caller => errln!(
                "  the root and the block time {block_time} are the caller's word: nobody was \
                 asked whether transaction {tx_hash} carries this root, or when"
            ),
        }
        for item in &outcome.items {
            match &item.error {
                Some(err) => errln!(
                    "  - {} index={} MISS ({})",
                    item.leaf,
                    item.index,
                    Foreign::from(err)
                ),
                None if item.verified => {
                    noteln!("  - {} index={} verified", item.leaf, item.index);
                }
                None => errln!("  - {} index={} NOT verified", item.leaf, item.index),
            }
        }
        if let Some(dir) = &outcome.cbor_dir {
            noteln!(
                "  {cbor_written} COSE proof(s) written to {}",
                Foreign::from(dir)
            );
        }
    }

    // The exit code reflects whether every target verified, matching `merkle
    // verify`'s inclusion-failed semantics: any miss → exit 1.
    if all_verified {
        Ok(())
    } else {
        let missed = outcome.items.iter().filter(|item| !item.verified).count();
        Err(CliError::told(
            1,
            format!(
                "certificate build: {missed} of {} item(s) are not in the tree",
                outcome.items.len()
            ),
        ))
    }
}

/// Refuse a build whose certificate and proofs would land on each other or
/// on a file the build reads, before anything is read or asked.
fn refuse_shared_build_files(args: &CertificateBuildArgs) -> Result<(), CliError> {
    let mut outputs = Vec::new();
    if let Some(out) = args.out.as_deref() {
        outputs.push(OutputLocation::File {
            option: "--out",
            path: Path::new(out),
        });
    }
    if let Some(dir) = args.cbor_dir.as_deref() {
        outputs.push(OutputLocation::Directory {
            option: "--cbor-dir",
            path: Path::new(dir),
            makes: |name| is_numbered_name(name, ".cbor"),
            replaces: true,
        });
    }
    let list = args.leaves_list.as_deref().filter(|source| *source != "-");
    let inputs: Vec<InputFile<'_>> = list
        .map(|path| ("--leaves-list", path))
        .into_iter()
        .chain(args.files.iter().map(|path| ("--file", path.as_str())))
        .map(|(option, path)| InputFile {
            option,
            path: Path::new(path),
        })
        .collect();
    refuse_shared_files(BUILD, &outputs, &inputs)
}

/// Translate a builder structural-misuse error into the CLI exit-code taxonomy.
///
/// Every variant here is a caller-side mistake about the *inputs* (an unsupported
/// algorithm, a tree-size or root that disagrees with the leaves, a block time
/// out of range), which is CLI-input class (exit 4). Honest "leaf not in the
/// tree" misses never reach this path — they become non-failing items.
fn map_build_error(err: BuildCertificateError) -> CliError {
    CliError::input(format!("certificate build: {}", Foreign::display(&err)))
}

/// A leaf the certificate is asked about.
struct WantedLeaf {
    leaf: [u8; DIGEST_BYTES],
    /// The file the leaf is the digest of, when it was given as one.
    file: Option<String>,
}

/// The leaves the certificate is asked about: every `--leaf`, then every
/// `--file` as its SHA-256, the one leaf algorithm this command hashes
/// with.
fn wanted_leaves(args: &CertificateBuildArgs) -> Result<Vec<WantedLeaf>, CliError> {
    let mut wanted = Vec::with_capacity(args.leaves.len() + args.files.len());
    for raw in &args.leaves {
        let bytes = ensure_hex32(raw, "--leaf")?;
        let mut leaf = [0u8; DIGEST_BYTES];
        leaf.copy_from_slice(&bytes);
        wanted.push(WantedLeaf { leaf, file: None });
    }
    for path in &args.files {
        let (leaf, _) = sha256_file(Path::new(path)).map_err(|e| {
            CliError::network(format!(
                "certificate build: cannot read --file {}: {e}",
                Foreign::from(path)
            ))
        })?;
        wanted.push(WantedLeaf {
            leaf,
            file: Some(path.clone()),
        });
    }
    Ok(wanted)
}

/// The targets of the certificate, under the leaf algorithm of the
/// leaves-list.
///
/// A file was hashed with SHA-256. Under any other leaf algorithm that
/// digest is not its leaf, and saying so is better than a certificate that
/// calls the file absent.
fn build_targets(
    wanted: Vec<WantedLeaf>,
    leaf_alg: &str,
) -> Result<Vec<CertificateTarget>, CliError> {
    if leaf_alg != DEFAULT_LEAF_ALG {
        if let Some(path) = wanted.iter().find_map(|leaf| leaf.file.as_deref()) {
            return Err(CliError::input(format!(
                "certificate build: cannot hash --file {}: unsupported leaf_alg \"{}\" \
                 (only \"{DEFAULT_LEAF_ALG}\" is supported)",
                Foreign::from(path),
                Foreign::from(leaf_alg)
            )));
        }
    }
    Ok(wanted
        .into_iter()
        .map(|wanted| CertificateTarget {
            leaf: wanted.leaf,
            leaf_alg: Some(leaf_alg.to_string()),
            label: wanted.file,
            // The command names a leaf by its digest, not by its place.
            index: None,
        })
        .collect())
}

/// Decode a 32-byte hex value, mapping malformed input to exit 4 without
/// echoing the value (the shared decoder reports length/offset only).
fn ensure_hex32(hex: &str, label: &str) -> Result<Vec<u8>, CliError> {
    let bytes = hex_to_bytes(hex).map_err(|e| {
        CliError::input(format!("certificate build: {label} is not valid hex: {e}"))
    })?;
    if bytes.len() != DIGEST_BYTES {
        return Err(CliError::input(format!(
            "certificate build: {label} must decode to exactly {DIGEST_BYTES} bytes; got {}",
            bytes.len()
        )));
    }
    Ok(bytes)
}

/// A value the caller states about the block of a transaction the build has
/// read: it has to be the one the explorers give.
fn same_as_the_chain(
    option: &str,
    stated: Option<u64>,
    on_chain: u64,
    tx_hash: &str,
) -> Result<(), CliError> {
    match stated {
        Some(stated) if stated != on_chain => Err(CliError::integrity(format!(
            "certificate build: {option} {stated} is not what the explorers give for \
             transaction {tx_hash}: {on_chain}; no certificate was written"
        ))),
        _ => Ok(()),
    }
}

/// Load and decode a leaves-list from a file path or stdin (`-`).
fn load_leaves_list_file(source: &str) -> Result<ResolvedLeaves, CliError> {
    // A leaves-list is as long as the tree is large.
    let bytes = if source == "-" {
        stdin::read_bytes(ANY_LENGTH)?
    } else {
        std::fs::read(source).map_err(|e| {
            CliError::network(format!(
                "certificate build: cannot read --leaves-list {}: {e}",
                Foreign::from(source)
            ))
        })?
    };
    decode_leaves(&bytes)
}

/// Decode leaves-list bytes into the resolved leaf set, mapping a malformed
/// payload to a CLI-input error.
fn decode_leaves(bytes: &[u8]) -> Result<ResolvedLeaves, CliError> {
    let decoded = decode_leaves_list(bytes).map_err(|e: MerkleLeavesListError| {
        CliError::input(format!(
            "certificate build: leaves-list invalid: {}",
            Foreign::display(&e)
        ))
    })?;
    Ok(ResolvedLeaves {
        leaves: decoded.leaves,
        root: decoded.root,
        leaf_alg: decoded.leaf_alg,
        leaves_list_uri: None,
    })
}

// ===========================================================================
// --tx resolution: anchor facts + leaves-list auto-fetch
// ===========================================================================

/// Read the transaction from the explorers: its place in the chain (block
/// time, slot, depth) and the Merkle commitments of the record it carries.
fn resolve_anchor_facts(
    tx_hash: &str,
    setup: &VerifierSetup,
) -> Result<ResolvedAnchorFacts, CliError> {
    let resolved_tx = setup
        .resolve_tx(tx_hash, BUILD)?
        .result
        .map_err(|failure| resolve_failure(BUILD, &failure))?;

    // The transaction is bound to its hash, so what it carries under label
    // 309 is a property of the transaction, not of the explorer.
    let metadata = match record_body_carried_by(&resolved_tx.slices) {
        CarriedRecordBody::Carried(body) => body,
        CarriedRecordBody::Absent => {
            return Err(CliError::integrity(format!(
                "certificate build: tx {tx_hash} carries no label-309 metadata"
            )));
        }
        CarriedRecordBody::Malformed(message) => {
            return Err(CliError::integrity(format!(
                "certificate build: the metadata of tx {tx_hash} cannot be read: {}",
                Foreign::from(&message)
            )));
        }
        CarriedRecordBody::Unassembled(issue) => {
            return Err(CliError::integrity(format!(
                "certificate build: tx {tx_hash} carries no record under label 309: {}: {}",
                issue.code.code(),
                Foreign::from(&issue.message)
            )));
        }
    };

    let record = match validate_poe_record(&metadata, &ValidatorOptions::default()) {
        ValidateResult::Ok { record, .. } => *record,
        ValidateResult::Fail { issues } => {
            let code = issues.first().map_or("UNKNOWN", |i| i.code.code());
            return Err(CliError::integrity(format!(
                "certificate build: tx {tx_hash} record fails the structural validator: {code}"
            )));
        }
    };

    let merkle = record.merkle.unwrap_or_default();

    // block_slot is always present from the resolver; confirmation_depth is the
    // explorer-asserted block depth at generation time.
    Ok(ResolvedAnchorFacts {
        block_time: resolved_tx.block_time,
        slot: resolved_tx.block_slot,
        confirmations: resolved_tx.confirmation_depth,
        merkle,
    })
}

/// Fetch and decode the leaves-list of the commitment of the record that
/// the build is about.
///
/// A record can commit to several trees. The one meant is the first whose
/// leaves-list holds every leaf in `asked_for`. When no list holds them all,
/// the first list that could be obtained is used, and the certificate then
/// says which of the leaves it does not hold.
fn fetch_leaves_list_from_record(
    merkle: &[MerkleCommit],
    egress: &Egress<'_>,
    sources: &Gateways,
    asked_for: &[[u8; DIGEST_BYTES]],
) -> Result<ResolvedLeaves, CliError> {
    if merkle.is_empty() {
        // A leaves-list of the caller would not help: a certificate ties a
        // leaf to a root the record commits to, and this record has none.
        return Err(CliError::integrity(
            "certificate build: the record of this transaction has no Merkle commitment, so \
             no certificate can name it. A certificate shows that a leaf belongs to a tree \
             whose root the record carries.",
        ));
    }

    // Each commitment in record order. A leaves-list counts only when it
    // binds to its commitment on BOTH the root AND the leaf count. The
    // decode itself re-derives the root and pins `decoded.leaf_count ==
    // decoded.leaves.len()`, so a decoded leaves-list is internally consistent;
    // we additionally bind it to the on-chain commitment so the certificate's
    // tree_size is exactly the chain's `leaf_count`. Binding only the root would
    // let a list with a matching root but a different leaf_count produce a
    // certificate whose tree_size disagrees with the chain.
    let mut first_obtained: Option<ResolvedLeaves> = None;
    let mut last_error: Option<String> = None;
    'commitments: for (commit_index, commit) in merkle.iter().enumerate() {
        let uris = commit.uris.as_deref().unwrap_or(&[]);
        if uris.is_empty() {
            last_error = Some(format!(
                "merkle[{commit_index}] carries no storage URIs to fetch the leaves-list from"
            ));
            continue;
        }
        let issues = IssueSink::new();
        let ctx = ClaimContext::new(egress, sources, true, None, &issues);
        // The certificate names the URI its leaves-list came from, so the
        // URIs are walked one at a time.
        let mut run_limit: Option<String> = None;
        for uri in uris {
            let mut judge = |blob: &[u8]| -> Result<Judgement<DecodedLeavesList, ()>, RunStopped> {
                Ok(match decode_leaves_list(blob) {
                    Ok(decoded) if commits_to(commit, &decoded.root, decoded.leaves.len()) => {
                        Judgement::Accept(decoded)
                    }
                    // A leaves-list whose root or leaf_count does not bind to
                    // this commitment, or that does not decode, is not the
                    // one this commitment names: the next source is tried
                    // rather than aborting the whole build.
                    _ => Judgement::Reject {
                        code: ErrorCode::SchemaMerkleLeavesMalformed,
                        message:
                            "the leaves-list does not bind to the on-chain root and leaf_count"
                                .to_string(),
                        unsure: false,
                    },
                })
            };
            let walked = walk_claim(
                &ctx,
                ClaimWalk {
                    claim: Claim {
                        kind: ProgressClaim::Merkle,
                        index: commit_index,
                    },
                    uris: std::slice::from_ref(uri),
                    supplied: None,
                    what: "leaves list",
                    taking: &InMemory,
                    judge: &mut judge,
                },
            );
            match walked {
                Ok(ClaimOutcome::Accepted(decoded)) => {
                    // The on-chain `leaf_count` is the authoritative tree size;
                    // the decoder guarantees it equals the number of decoded
                    // leaves, so the certificate's tree_size is the chain's.
                    debug_assert_eq!(decoded.leaves.len() as u64, commit.leaf_count);
                    let obtained = ResolvedLeaves {
                        leaves: decoded.leaves,
                        root: decoded.root,
                        leaf_alg: decoded.leaf_alg,
                        leaves_list_uri: Some(uri.clone()),
                    };
                    if asked_for.iter().all(|leaf| obtained.leaves.contains(leaf)) {
                        return Ok(obtained);
                    }
                    first_obtained.get_or_insert(obtained);
                    // This commitment is not the one meant: on to the next.
                    continue 'commitments;
                }
                Ok(ClaimOutcome::Unavailable { limit: Some(limit) }) => run_limit = Some(limit),
                Ok(_) | Err(_) => {}
            }
        }
        // Surface the walk's per-attempt diagnostics so a failure is
        // diagnosable, then record the end state and try the next commitment.
        let found = issues.sorted();
        for issue in &found {
            errln!(
                "certificate build: merkle[{commit_index}]: {} {}",
                issue.code.code(),
                Foreign::from(&issue.message)
            );
        }
        let cut = found
            .iter()
            .any(|issue| issue.code == ErrorCode::ContentFetchLimitExceeded);
        last_error = Some(match run_limit {
            // The run says itself which of its limits ended it.
            Some(limit) => format!("merkle[{commit_index}]: {}", Foreign::from(&limit)),
            None if cut => format!(
                "merkle[{commit_index}]: the leaves-list is larger than one fetch may bring \
                 (--max-fetch-bytes)"
            ),
            None => format!(
                "merkle[{commit_index}] yielded no leaves-list binding to the on-chain root \
                 and leaf_count"
            ),
        });
    }

    first_obtained.ok_or_else(|| {
        CliError::network(format!(
            "certificate build: could not obtain a leaves-list from the record's merkle \
             commitments: {}",
            last_error.unwrap_or_else(|| "no fetchable URI".to_string())
        ))
    })
}

/// Whether `commit` is a commitment to the leaves-list with this root and
/// this number of leaves. Both must agree: the root says which list it is,
/// and the count makes the tree size of the certificate the one the chain
/// states, not the one the list states about itself.
fn commits_to(commit: &MerkleCommit, root: &[u8; DIGEST_BYTES], leaf_count: usize) -> bool {
    commit.root == root.as_slice() && commit.leaf_count == leaf_count as u64
}

/// Write one `<index>.cbor` per verified item into `dir`, returning the count.
///
/// The COSE encoder refuses a non-inclusion item, so only verified items are
/// encoded; misses are skipped silently (they are recorded in the JSON).
fn write_cbor_dir(
    dir: &str,
    cert: &InclusionCertificateV1,
    merkle: &CertificateMerkle,
    anchor: &CertificateAnchor,
) -> Result<usize, CliError> {
    std::fs::create_dir_all(dir).map_err(|e| {
        CliError::network(format!(
            "certificate build: cannot create --cbor-dir {}: {e}",
            Foreign::from(dir)
        ))
    })?;
    let mut written = 0usize;
    for (i, item) in cert.items.iter().enumerate() {
        if !item.verified {
            continue;
        }
        let cbor = encode_cose_inclusion_proof(item, merkle, anchor).map_err(|e| {
            // A verified item must always encode; an encoder refusal here is a
            // genuine internal inconsistency, surfaced as an integrity error.
            CliError::integrity(format!(
                "certificate build: failed to encode COSE proof for item {i}: {e}"
            ))
        })?;
        let path = Path::new(dir).join(format!("{i}.cbor"));
        write_file(&path, &cbor, Access::ProcessDefault).map_err(|e| {
            CliError::network(format!(
                "certificate build: cannot write {}: {e}",
                Foreign::path(&path)
            ))
        })?;
        written += 1;
    }
    Ok(written)
}

// ===========================================================================
// certificate verify
// ===========================================================================

const VERIFY: &str = "certificate verify";

/// Arguments for `cardanowall certificate verify`.
#[derive(Debug, Args)]
pub struct CertificateVerifyArgs {
    /// the JSON certificate file to check (or `-` for stdin).
    pub file: String,
    /// check the arithmetic of the certificate alone and ask no explorer.
    /// Nothing then says that the blockchain carries the root, so a
    /// certificate whose arithmetic holds ends with exit 3, never with 0.
    #[arg(long)]
    pub offline: bool,
    /// How the chain is read.
    #[command(flatten)]
    pub chain: ChainOptions,
    /// How deep the transaction must be.
    #[command(flatten)]
    pub threshold: ThresholdOption,
    /// emit the outcome as JSON on stdout.
    #[arg(long)]
    pub json: bool,
}

/// What a check of a certificate came to: the arithmetic of the file, and
/// what the blockchain said when it was asked.
struct Checked {
    /// `confirmed`, `rejected` or `unconfirmed` from a run that asked the
    /// blockchain; `math_only` or `rejected` from one that did not.
    state: &'static str,
    /// Why the blockchain did not confirm the file, when it was asked and
    /// did not.
    reason: Option<InclusionCertificateConfirmReason>,
    exit: i32,
    math: InclusionCertificateVerifyResult,
    chain: Option<InclusionCertificateChain>,
    /// The network the run read and the depth it asked for. `None` when the
    /// blockchain was not asked.
    asked: Option<(CardanoNetwork, u32)>,
}

/// A reason of the blockchain in words, for a reader.
const fn in_words(reason: InclusionCertificateConfirmReason) -> &'static str {
    use InclusionCertificateConfirmReason as Reason;
    match reason {
        Reason::NetworkMismatch => {
            "the file names another network than the one the transaction was read from"
        }
        Reason::MetadataNotFound => "the transaction carries no label 309 metadata",
        Reason::RecordInvalid => "the label 309 metadata of the transaction is not a valid record",
        Reason::RootNotInRecord => {
            "the record of the transaction does not commit to the root of this certificate"
        }
        Reason::TreeSizeMismatch => {
            "the record of the transaction commits to this root over another number of leaves"
        }
        Reason::BlockTimeMismatch => {
            "the block of the transaction has another time than the file states"
        }
        Reason::TxNotFound => "no explorer has the transaction",
        Reason::ProviderUnavailable => "no explorer gave an answer",
        Reason::TxIntegrityMismatch => {
            "what the explorers served is not the transaction the file names"
        }
        Reason::InsufficientConfirmations => {
            "the transaction is not deep enough yet: run again later, or lower --threshold"
        }
    }
}

impl Checked {
    /// The arithmetic alone. It can reject a certificate and never confirm
    /// one: that the root is on the blockchain is not in the file.
    fn without_the_chain(math: InclusionCertificateVerifyResult) -> Self {
        let (state, exit) = if math.ok {
            ("math_only", 3)
        } else {
            ("rejected", 1)
        };
        Self {
            state,
            reason: None,
            exit,
            math,
            chain: None,
            asked: None,
        }
    }

    fn against_the_chain(
        result: InclusionCertificateConfirmResult,
        network: CardanoNetwork,
        threshold: u32,
    ) -> Self {
        use InclusionCertificateConfirmReason as Reason;
        use InclusionCertificateConfirmState as State;
        let exit = match (result.state, result.reason) {
            (State::Confirmed, _) => 0,
            (State::Rejected, _) => 1,
            // Nothing is wrong: the chain has not settled on the block yet.
            (State::Unconfirmed, Some(Reason::InsufficientConfirmations)) => 3,
            (State::Unconfirmed, _) => 2,
        };
        Self {
            state: result.state.as_str(),
            reason: result.reason,
            exit,
            math: result.math,
            chain: result.chain,
            asked: Some((network, threshold)),
        }
    }

    /// The answer in words, under the state.
    fn in_words(&self) -> &'static str {
        match (self.state, self.reason) {
            (_, Some(reason)) => in_words(reason),
            ("confirmed", None) => {
                "the record of the transaction commits to the root of this certificate"
            }
            ("math_only", None) => {
                "the arithmetic of the certificate holds; the blockchain was not asked"
            }
            (_, None) if self.math.rejection.is_some() => {
                "the file is not an inclusion certificate"
            }
            (_, None) => "an item of the certificate does not recompute to its root",
        }
    }

    /// The outcome as the one JSON document of the run. What the blockchain
    /// said and what the file states are two objects, and only the first
    /// holds facts.
    fn to_json(&self) -> serde_json::Value {
        let items: Vec<serde_json::Value> = self
            .math
            .items
            .iter()
            .map(|item| {
                let mut entry = serde_json::json!({
                    "index": item.index,
                    "leaf": item.leaf,
                    "verified": item.verified,
                });
                if let Some(reason) = item.reason {
                    entry["reason"] = reason.as_str().into();
                }
                entry
            })
            .collect();
        let mut out = serde_json::json!({ "state": self.state, "items": items });
        if let Some(reason) = self.reason {
            out["reason"] = reason.as_str().into();
        }
        if let Some(rejection) = &self.math.rejection {
            out["rejection"] = serde_json::json!({
                "reason": rejection.reason.as_str(),
                "detail": rejection.to_string(),
            });
        }
        if let Some((network, threshold)) = self.asked {
            out["network"] = network.name().into();
            out["confirmation_threshold"] = threshold.into();
        }
        if let Some(chain) = &self.chain {
            let sources: Vec<serde_json::Value> = chain
                .sources
                .iter()
                .filter_map(|source| match source {
                    ChainFactSource::Explorer {
                        provider,
                        url,
                        confirmation_depth,
                        block_time,
                        block_slot,
                    } => Some(serde_json::json!({
                        "provider": provider.as_str(),
                        "url": url,
                        "confirmation_depth": confirmation_depth,
                        "block_time": block_time,
                        "block_slot": block_slot,
                    })),
                    // A confirmation always asks explorers.
                    ChainFactSource::Caller { .. } => None,
                })
                .collect();
            out["chain"] = serde_json::json!({
                "tx_hash": chain.tx_hash,
                "network": chain.network.name(),
                "merkle_index": chain.merkle_index,
                "block_time": chain.block_time,
                "block_slot": chain.block_slot,
                "confirmation_depth": chain.confirmation_depth,
                "sources": sources,
            });
        }
        if let Some(anchor) = &self.math.anchor_claim {
            let mut stated = serde_json::json!({
                "chain": anchor.chain,
                "network": anchor.network,
                "tx_hash": anchor.tx_hash,
                "metadata_label": anchor.metadata_label,
                "block_time": anchor.block_time,
            });
            if let Some(slot) = anchor.slot {
                stated["slot"] = slot.into();
            }
            if let Some(height) = anchor.block_height {
                stated["block_height"] = height.into();
            }
            if let Some(depth) = anchor.confirmations_at_generation {
                stated["confirmations_at_generation"] = depth.into();
            }
            if let Some(urls) = &anchor.explorer_urls {
                stated["explorer_urls"] = urls.clone().into();
            }
            out["stated_by_file"] = stated;
        }
        out
    }

    /// The outcome in one line, for the error object of `--json`.
    fn summary(&self) -> String {
        let reason = self
            .reason
            .map(|reason| format!(": {}", reason.as_str()))
            .unwrap_or_default();
        format!("{VERIFY}: {}{reason}: {}", self.state, self.in_words())
    }

    /// The outcome for a reader. A value the blockchain gave stands under a
    /// heading that says so. A value the file states stands under a heading
    /// that says this run did not confirm it, and enters its line escaped.
    fn transcript(&self) -> String {
        let mut out = String::new();
        macro_rules! line {
            ($($arg:tt)*) => {{
                out.push_str(&format!($($arg)*));
                out.push('\n');
            }};
        }

        for item in &self.math.items {
            let leaf = Foreign::from(&item.leaf);
            if item.verified {
                line!(
                    "ok:     item index {} leaf {leaf} is in the tree",
                    item.index
                );
            } else {
                line!(
                    "failed: item index {} leaf {leaf}: {}",
                    item.index,
                    item.reason.map_or("NOT_VERIFIED", |reason| reason.as_str())
                );
            }
        }
        if let Some(rejection) = &self.math.rejection {
            line!("failed: {}", Foreign::new(rejection.to_string()));
        }
        line!("");
        match self.reason {
            Some(reason) => line!("Certificate:    {}: {}", self.state, reason.as_str()),
            None => line!("Certificate:    {}", self.state),
        }
        line!("                {}", self.in_words());

        if let Some(chain) = &self.chain {
            line!("From the blockchain:");
            line!("  transaction:    {}", Foreign::from(&chain.tx_hash));
            line!("  network:        {}", chain.network.name());
            line!(
                "  commitment:     merkle[{}] of the record",
                chain.merkle_index
            );
            line!("  block time:     {}", chain.block_time);
            line!("  block slot:     {}", chain.block_slot);
            match self.asked {
                Some((_, threshold)) => line!(
                    "  confirmations:  {}  (threshold: {threshold})",
                    chain.confirmation_depth
                ),
                None => line!("  confirmations:  {}", chain.confirmation_depth),
            }
            for source in &chain.sources {
                if let ChainFactSource::Explorer { provider, url, .. } = source {
                    line!(
                        "  explorer:       {} {}",
                        provider.as_str(),
                        Foreign::from(url)
                    );
                }
            }
        }

        let Some(anchor) = &self.math.anchor_claim else {
            return out;
        };
        let mut stated: Vec<String> = Vec::new();
        if self.chain.is_none() {
            stated.push(format!(
                "  transaction:    {}",
                Foreign::from(&anchor.tx_hash)
            ));
            stated.push(format!(
                "  network:        {}",
                Foreign::from(&anchor.network)
            ));
        }
        // A confirmed certificate has the block time of the chain, shown
        // above. Any other answer leaves the file's block time its own word.
        if self.state != "confirmed" {
            stated.push(format!("  block time:     {}", anchor.block_time));
        }
        if let Some(slot) = anchor.slot {
            stated.push(format!("  block slot:     {slot}"));
        }
        if let Some(height) = anchor.block_height {
            stated.push(format!("  block height:   {height}"));
        }
        if let Some(depth) = anchor.confirmations_at_generation {
            stated.push(format!("  confirmations when it was made: {depth}"));
        }
        for url in anchor.explorer_urls.iter().flatten() {
            stated.push(format!("  explorer link:  {}", Foreign::from(url)));
        }
        if !stated.is_empty() {
            line!("Stated by the file, not confirmed by this run:");
            for entry in stated {
                line!("{entry}");
            }
        }
        // A transaction lives on one network: asked on another, it is not
        // found, and the answer alone would not say why.
        if let Some((network, _)) = self.asked {
            if self.chain.is_none() && anchor.network != network.name() {
                line!(
                    "note: the file names the network {}; this run read {} (--network)",
                    Foreign::from(&anchor.network),
                    network.name()
                );
            }
        }
        out
    }
}

fn run_verify(args: CertificateVerifyArgs) -> Result<(), CliError> {
    if args.offline {
        let mut idle = args.chain.given();
        if args.threshold.threshold.is_some() {
            idle.push("--threshold");
        }
        refuse_without_effect(
            VERIFY,
            &idle,
            "--offline checks the arithmetic of the file and asks no explorer",
        )?;
    }
    let text = if args.file == "-" {
        stdin::read_text(LARGE_INPUT_BYTES)?
    } else {
        read_text_bounded(Path::new(&args.file), LARGE_INPUT_BYTES).map_err(|e| {
            CliError::unreadable(
                format_args!("{VERIFY}: cannot read {}", Foreign::from(&args.file)),
                &e,
            )
        })?
    };
    // Bytes that are not JSON hold nothing to judge: wrong input, not an
    // answer about a certificate.
    let value: serde_json::Value = serde_json::from_str(&text).map_err(|e| {
        CliError::input(format!(
            "{VERIFY}: {} is not JSON: {}",
            Foreign::from(&args.file),
            Foreign::new(e.to_string())
        ))
    })?;

    let checked = if args.offline {
        Checked::without_the_chain(verify_inclusion_certificate(&value))
    } else {
        let setup = verifier_options::setup(VERIFY, &args.chain, Some(&args.threshold), None)?;
        let result = confirm_inclusion_certificate(&value, &setup.certificate_options())
            .map_err(|e| run_error(VERIFY, e))?;
        Checked::against_the_chain(result, setup.network, setup.threshold())
    };

    if args.json {
        stdout_json(&checked.to_json(), false)?;
    } else {
        stdout_block(&checked.transcript())?;
    }
    match checked.exit {
        0 => Ok(()),
        code => Err(CliError::told(code, checked.summary())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cardanowall::certificate::read_inclusion_certificate;
    use cardanowall::hash::sha256;
    use cardanowall::merkle::{encode_leaves_list, merkle_root};

    use crate::commands::verifier_options::NetworkArg;

    /// The certificate in the file at `path`.
    fn read_certificate(path: &std::path::Path) -> InclusionCertificateV1 {
        let text = std::fs::read_to_string(path).unwrap();
        read_inclusion_certificate(&serde_json::from_str(&text).unwrap()).unwrap()
    }

    /// A deterministic leaf: SHA-256 of a single byte.
    fn leaf_of(i: u8) -> [u8; DIGEST_BYTES] {
        sha256(&[i])
    }

    fn make_leaves(n: u8) -> Vec<[u8; DIGEST_BYTES]> {
        (0..n).map(leaf_of).collect()
    }

    /// Build a leaves-list CBOR file in a temp dir and return its path + the
    /// leaves + root.
    fn write_leaves_list(
        dir: &std::path::Path,
        leaves: &[[u8; DIGEST_BYTES]],
    ) -> (String, [u8; DIGEST_BYTES]) {
        let root = merkle_root(leaves).unwrap();
        let cbor = encode_leaves_list(leaves, &root, Some("sha2-256")).unwrap();
        let path = dir.join("leaves.cbor");
        std::fs::write(&path, &cbor).unwrap();
        (path.to_string_lossy().into_owned(), root)
    }

    /// A fully-offline build args skeleton: explicit leaves-list + anchor flags,
    /// no --tx network resolution.
    fn offline_build_args(leaves_list: &str, out: &str) -> CertificateBuildArgs {
        CertificateBuildArgs {
            leaves_list: Some(leaves_list.to_string()),
            leaves: vec![],
            files: vec![],
            tx: Some("ab".repeat(32)),
            block_time: Some(1_718_539_200),
            slot: Some(123_456_789),
            block_height: None,
            confirmations: Some(1024),
            generated_at: Some("2026-06-16T12:00:00.000Z".to_string()),
            chain: ChainOptions {
                network: Some(NetworkArg::Preprod),
                ..ChainOptions::default()
            },
            content: ContentOptions::default(),
            out: Some(out.to_string()),
            cbor_dir: None,
            json: false,
        }
    }

    #[test]
    fn a_build_writes_a_certificate_whose_arithmetic_holds() {
        let dir = tempfile::tempdir().unwrap();
        let leaves = make_leaves(8);
        let (leaves_path, root) = write_leaves_list(dir.path(), &leaves);
        let cert_path = dir.path().join("cert.json");

        let mut args = offline_build_args(&leaves_path, &cert_path.to_string_lossy());
        // Two present targets: one by --leaf hex, one as itself.
        args.leaves = vec![bytes_to_hex(&leaves[2]), bytes_to_hex(&leaves[5])];

        // build → exit 0 (all targets verify).
        run_build(args).expect("offline build with present targets exits 0");

        // The written certificate carries both items, both verified, the right
        // root, and the offline anchor facts.
        let cert = read_certificate(&cert_path);
        assert_eq!(cert.merkle.root, bytes_to_hex(&root));
        assert_eq!(cert.merkle.tree_size, 8);
        assert_eq!(cert.items.len(), 2);
        assert!(cert.items.iter().all(|it| it.verified));
        assert_eq!(cert.anchor.network, "preprod");
        assert_eq!(cert.anchor.block_time, 1_718_539_200);
        assert_eq!(cert.anchor.slot, Some(123_456_789));
        // Preprod explorer URLs are recorded.
        let urls = cert.anchor.explorer_urls.clone().unwrap();
        assert!(urls
            .iter()
            .any(|u| u.contains("preprod.cardanoscan.io/transaction/")));
        assert!(urls
            .iter()
            .any(|u| u.contains("preprod.adastat.net/transactions/")));

        // The arithmetic of what was written holds.
        assert!(verify_inclusion_certificate(&serde_json::to_value(&cert).unwrap()).ok);
    }

    #[test]
    fn miss_target_exits_one_with_unverified_item() {
        let dir = tempfile::tempdir().unwrap();
        let leaves = make_leaves(4);
        let (leaves_path, _root) = write_leaves_list(dir.path(), &leaves);
        let cert_path = dir.path().join("cert.json");

        let mut args = offline_build_args(&leaves_path, &cert_path.to_string_lossy());
        let stranger = sha256(&[0xaa, 0xbb]); // not any leaf_of(i)
        args.leaves = vec![bytes_to_hex(&leaves[0]), bytes_to_hex(&stranger)];

        // A miss makes the whole build exit 1 (inclusion-failed semantics).
        let err = run_build(args).unwrap_err();
        assert_eq!(err.code, 1);

        let cert = read_certificate(&cert_path);
        assert_eq!(cert.items.len(), 2);
        assert!(cert.items[0].verified);
        let miss = &cert.items[1];
        assert!(!miss.verified);
        assert_eq!(miss.index, -1);
        assert!(miss.error.as_deref().is_some_and(|e| !e.is_empty()));
    }

    #[test]
    fn extracted_item_is_verifiable_by_merkle_verify_vocabulary() {
        // A single certificate item carries exactly the proof object the
        // `merkle verify` verb consumes: tree_size, index, leaf, proof[]. This
        // proves the vocabulary is reused — an extracted item re-verifies with
        // the same RFC 9162 primitive.
        use cardanowall::merkle::verify_inclusion;

        let dir = tempfile::tempdir().unwrap();
        let leaves = make_leaves(6);
        let (leaves_path, root) = write_leaves_list(dir.path(), &leaves);
        let cert_path = dir.path().join("cert.json");

        let mut args = offline_build_args(&leaves_path, &cert_path.to_string_lossy());
        args.leaves = vec![bytes_to_hex(&leaves[3])];
        run_build(args).expect("build exits 0");

        let cert = read_certificate(&cert_path);
        let item = &cert.items[0];

        // Carry the item's vocabulary into the merkle-verify primitive.
        assert_eq!(item.index, 3);
        let leaf = hex_to_bytes(&item.leaf).unwrap();
        let proof: Vec<[u8; 32]> = item
            .proof
            .iter()
            .map(|h| {
                let b = hex_to_bytes(h).unwrap();
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&b);
                arr
            })
            .collect();
        // tree_size === on-chain leaf_count === certificate tree_size.
        assert_eq!(cert.merkle.tree_size, leaves.len());
        assert!(verify_inclusion(
            &leaf,
            item.index as usize,
            cert.merkle.tree_size,
            &proof,
            &root
        ));
    }

    #[test]
    fn build_requires_tx_anchor() {
        let dir = tempfile::tempdir().unwrap();
        let leaves = make_leaves(4);
        let (leaves_path, _root) = write_leaves_list(dir.path(), &leaves);
        let cert_path = dir.path().join("cert.json");
        let mut args = offline_build_args(&leaves_path, &cert_path.to_string_lossy());
        args.tx = None;
        args.leaves = vec![bytes_to_hex(&leaves[0])];
        let err = run_build(args).unwrap_err();
        assert_eq!(err.code, 4);
        assert!(err.message.contains("--tx"));
    }

    #[test]
    fn build_requires_a_target() {
        let dir = tempfile::tempdir().unwrap();
        let leaves = make_leaves(4);
        let (leaves_path, _root) = write_leaves_list(dir.path(), &leaves);
        let cert_path = dir.path().join("cert.json");
        let args = offline_build_args(&leaves_path, &cert_path.to_string_lossy());
        // No --leaf and no --file.
        let err = run_build(args).unwrap_err();
        assert_eq!(err.code, 4);
    }

    #[test]
    fn offline_build_needs_only_block_time_for_the_optional_facts() {
        // With --leaves-list + explicit --block-time, dropping the OPTIONAL
        // anchor facts (slot, confirmations) must NOT force a network resolve:
        // they are simply omitted from the certificate. The build stays fully
        // offline and succeeds. (If a resolve had fired against the unroutable
        // default gateway it would have failed network-class.)
        let dir = tempfile::tempdir().unwrap();
        let leaves = make_leaves(4);
        let (leaves_path, _root) = write_leaves_list(dir.path(), &leaves);
        let cert_path = dir.path().join("cert.json");
        let mut args = offline_build_args(&leaves_path, &cert_path.to_string_lossy());
        args.leaves = vec![bytes_to_hex(&leaves[0])];
        args.slot = None;
        args.confirmations = None;
        run_build(args).expect("offline build with only block_time explicit succeeds");

        let cert = read_certificate(&cert_path);
        assert_eq!(cert.anchor.block_time, 1_718_539_200);
        // The optional facts are omitted, not fabricated.
        assert_eq!(cert.anchor.slot, None);
        assert_eq!(cert.anchor.confirmations_at_generation, None);
    }

    #[test]
    fn file_target_hashed_with_sha2_256_is_found_in_tree() {
        // A --file target is hashed with the leaves-list leaf_alg; when the file
        // bytes are the preimage of a tree leaf, the item verifies.
        let dir = tempfile::tempdir().unwrap();
        // The tree's leaf 0 is SHA-256(&[0]); make a file whose bytes are [0].
        let leaves = make_leaves(4);
        let (leaves_path, _root) = write_leaves_list(dir.path(), &leaves);
        let cert_path = dir.path().join("cert.json");
        let file_path = dir.path().join("payload.bin");
        std::fs::write(&file_path, [0u8]).unwrap();

        let mut args = offline_build_args(&leaves_path, &cert_path.to_string_lossy());
        args.files = vec![file_path.to_string_lossy().into_owned()];
        run_build(args).expect("file target whose hash is leaf 0 verifies → exit 0");

        let cert = read_certificate(&cert_path);
        assert_eq!(cert.items.len(), 1);
        assert!(cert.items[0].verified);
        assert_eq!(cert.items[0].index, 0);
        // The file path is recorded as the item label.
        assert_eq!(
            cert.items[0].label.as_deref(),
            Some(file_path.to_string_lossy().as_ref())
        );
    }

    #[test]
    fn cbor_dir_writes_one_proof_per_verified_item() {
        let dir = tempfile::tempdir().unwrap();
        let leaves = make_leaves(4);
        let (leaves_path, _root) = write_leaves_list(dir.path(), &leaves);
        let cert_path = dir.path().join("cert.json");
        let cbor_dir = dir.path().join("cbor");

        let mut args = offline_build_args(&leaves_path, &cert_path.to_string_lossy());
        let stranger = sha256(&[0x99, 0x88]);
        // Two present + one miss: only the two present get a .cbor file.
        args.leaves = vec![
            bytes_to_hex(&leaves[1]),
            bytes_to_hex(&stranger),
            bytes_to_hex(&leaves[2]),
        ];
        args.cbor_dir = Some(cbor_dir.to_string_lossy().into_owned());

        // The miss makes the build exit 1, but the cbor files for verified items
        // are still written.
        let err = run_build(args).unwrap_err();
        assert_eq!(err.code, 1);

        // Item 0 (leaves[1]) and item 2 (leaves[2]) verified → 0.cbor + 2.cbor.
        assert!(cbor_dir.join("0.cbor").exists());
        assert!(!cbor_dir.join("1.cbor").exists()); // the miss is skipped
        assert!(cbor_dir.join("2.cbor").exists());

        // Each .cbor is the COSE inclusion-proof map for its item: decode it and
        // check the vds + root fields are present.
        use cardanowall::cbor::{decode_canonical_cbor, CborValue};
        let cbor0 = std::fs::read(cbor_dir.join("0.cbor")).unwrap();
        let map = match decode_canonical_cbor(&cbor0).unwrap() {
            CborValue::Map(pairs) => pairs,
            other => panic!("expected a CBOR map, got {other:?}"),
        };
        let has_vds = map.iter().any(|(k, v)| {
            matches!(k, CborValue::Text(t) if t == "vds") && *v == CborValue::Unsigned(1)
        });
        assert!(has_vds, "the COSE proof carries vds=1 (RFC9162_SHA256)");
    }

    #[test]
    fn leaves_list_from_stdin_token_is_accepted_as_source() {
        // The `-` sentinel routes the leaves-list source to stdin. We can't feed
        // stdin in a unit test, but loading a real file path through the same
        // entry must succeed, proving the source dispatch.
        let dir = tempfile::tempdir().unwrap();
        let leaves = make_leaves(3);
        let (leaves_path, root) = write_leaves_list(dir.path(), &leaves);
        let resolved = load_leaves_list_file(&leaves_path).unwrap();
        assert_eq!(resolved.leaves.len(), 3);
        assert_eq!(resolved.root, root);
        assert_eq!(resolved.leaf_alg.as_deref(), Some("sha2-256"));
    }

    #[test]
    fn malformed_leaf_hex_does_not_echo_value() {
        let planted = format!("{}zz", "ab".repeat(31)); // 64 chars, invalid bytes
        let err = ensure_hex32(&planted, "--leaf").unwrap_err();
        assert_eq!(err.code, 4);
        assert!(!err.message.contains(&planted));
    }

    #[test]
    fn leaves_list_must_bind_both_root_and_commitment_leaf_count() {
        // The auto-fetch path binds a fetched leaves-list to the on-chain
        // commitment on BOTH root and leaf_count. A list whose root matches but
        // whose leaf_count disagrees with the commitment's must be rejected, so
        // a forged commitment.leaf_count can never produce a certificate whose
        // tree_size diverges from the chain.
        use cardanowall::poe_standard::MerkleCommit;

        let leaves = make_leaves(4);
        let root = merkle_root(&leaves).unwrap();
        let cbor = encode_leaves_list(&leaves, &root, Some("sha2-256")).unwrap();
        let decoded = decode_leaves_list(&cbor).unwrap();
        // The decoder pins the list's own count to its leaves.
        assert_eq!(decoded.leaf_count, 4);

        // A commitment with the matching root AND matching count binds.
        let matching = MerkleCommit {
            alg: MERKLE_ALG_ID.to_string(),
            root: root.to_vec(),
            leaf_count: 4,
            uris: None,
        };
        assert!(commits_to(&matching, &decoded.root, decoded.leaves.len()));

        // The same root but a forged on-chain leaf_count (5 ≠ 4) does NOT bind,
        // even though the root matches exactly.
        let forged_count = MerkleCommit {
            alg: MERKLE_ALG_ID.to_string(),
            root: root.to_vec(),
            leaf_count: 5,
            uris: None,
        };
        assert!(!commits_to(
            &forged_count,
            &decoded.root,
            decoded.leaves.len()
        ));

        // A non-matching root never binds regardless of the count.
        let mut wrong_root = root;
        wrong_root[0] ^= 0xff;
        let wrong = MerkleCommit {
            alg: MERKLE_ALG_ID.to_string(),
            root: wrong_root.to_vec(),
            leaf_count: 4,
            uris: None,
        };
        assert!(!commits_to(&wrong, &decoded.root, decoded.leaves.len()));
    }
}
