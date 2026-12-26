//! `cardanowall seal` — publish a sealed PoE: encrypt one or more files
//! either to a shared recipient set or to a shared passphrase, and anchor the
//! proof on Cardano. The plaintext NEVER leaves the machine — only its hash
//! goes on-chain and only the ciphertext goes to storage; whoever can unwrap
//! the content key (a recipient's private key, or the passphrase) discovers
//! and decrypts it with the `inbox` commands, the web Inbox, or any Label 309
//! tool.
//!
//! ## Items
//!
//! `--file` is repeatable: each file becomes one item of a single record —
//! one anchor, one debit, every item sealed under the same key material. The
//! flow is two-phase inside: every item is encrypted up front (pure,
//! offline), then one online pass quotes, uploads each ciphertext, and
//! publishes.
//!
//! ## The resume file
//!
//! Storage is paid for as each ciphertext arrives, so the sealed content and
//! every finished upload are on disk before the next thing is spent: in the
//! resume file ([`crate::commands::seal_resume`]), which is written once the
//! price is agreed and removed after the outcome is out. A run that fails or
//! is killed leaves it behind, and `seal --resume <file>` goes on from it,
//! for a recipient seal and a passphrase seal alike: nothing is sealed
//! again, no stored item is stored again, and the record is the same record.
//! An error after the file exists names it, the command that continues, and
//! the uploads that are stored.
//!
//! ## Recipients, or a passphrase
//!
//! `--to` takes age-style recipient strings, auto-detected by prefix:
//! `age1…` is a classical X25519 recipient, `age1pqc…` is a hybrid X-Wing
//! (ML-KEM-768 + X25519) recipient. All slots of one envelope MUST share one
//! KEM — the standard forbids mixing (a classical slot bolted onto a hybrid
//! envelope would let an X25519 break recover the content key and unseal the
//! content for every recipient, silently defeating the post-quantum
//! protection) — so mixing the two prefixes in one `seal` is refused, never
//! silently downgraded. `--to-self` adds the sender's own decryption slot,
//! derived from the seed, under the same KEM as the other recipients (hybrid
//! when sealing only to yourself, matching the product default).
//!
//! `--passphrase` (or `--passphrase-file` / `--passphrase-stdin` / the
//! `CARDANOWALL_PASSPHRASE` env var) seals to a shared passphrase instead:
//! anyone who knows it can open the record, with no recipient keys involved
//! at all. A record is sealed to recipients OR to a passphrase, never both —
//! combining `--to`/`--to-self` with a passphrase source is refused before
//! any file is read.
//!
//! Capacity is bounded by the on-chain record budget: roughly 144 classical
//! or 11 hybrid recipient slots fit a one-item record under the reference
//! gateway's record cap, and every additional item spends its own share of
//! the same budget; an over-capacity shape is refused before any quote or
//! upload. A passphrase-sealed record carries no recipient slots, so this
//! budget never binds on the passphrase path.
//!
//! ## Authorship and supersession
//!
//! Encryption and authorship are independent: `--sign` (an explicit opt-in)
//! additionally signs the record with the seed's Ed25519 identity key, making
//! the anchor addressable (`GET /records?signer=…`). Omitting it publishes
//! the sealed record unsigned. `--supersedes <tx64>` marks the record as
//! superseding an earlier transaction. Both flags work identically under
//! either sealing mode.
//!
//! Running `seal` on the same files again (without `--resume`) anchors a NEW
//! record and debits again: the encryption is
//! randomized (fresh content key, nonce, ephemeral keys, and — under a
//! passphrase — a fresh Argon2id salt), so the record bytes can never
//! deduplicate. This is by design — a sealed record must not leak that it
//! carries the same content as an earlier one.
//!
//! The order of a publish (outputs, permission, quote, price checks, uploads,
//! publish, wait, outcome) is that of [`crate::commands::payment`]. A wait
//! that does not reach its target still writes the receipt and prints the
//! outcome.

use std::cell::OnceCell;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};

use cardanowall::client::{
    passphrase_seal_prepare, passphrase_sealed_record, seal_prepare, AnyPreparedSeal, FileToStore,
    PassphraseKdfParams, PassphraseSealPrepareInput, PreparedPassphraseSeal, PreparedSeal,
    PublishHelperError, QuotePreparedSealInput, QuoteResponse, SealPrepareInput, SealPrepareItem,
    SealedKemChoice, SealedUploadSession, Signer, SubmitSealedError, SubmitSealedInput,
    SupportedHashAlg, UploadReceipt, UploadSessionCallback, UploadedCallback,
    UploadedCallbackError,
};
use cardanowall::estimate::{EncShape, ItemShape, RecordShape, MAX_RECORD_BYTES};
use cardanowall::poe_standard::EncryptionEnvelope;
use cardanowall::recipient::{parse_age_recipient, RecipientKem};
use cardanowall::sealed_poe::{normalize_passphrase, SealedKem};
use cardanowall::seed_derive::{
    derive_mlkem768x25519_keypair, derive_x25519_keypair, signer_from_seed, SeedSigner,
};
use clap::Args;
use serde::Serialize;
use zeroize::{Zeroize, Zeroizing};

use crate::commands::payment::{
    outcome_line, receipt_text, Approved, Order, PaymentArgs, Published, Report, SealedRecord,
    Terms, DEFAULT_WAIT_SECONDS, SAME_ACCOUNT_NOTE,
};
use crate::commands::publish_common::{
    arweave_uri_placeholder, parse_supersedes, resolve_content_hash_algs, ContentHashAlg,
    ItemHashesMap, WaitTargetArg,
};
use crate::commands::seal_resume::{self, ResumeContents, ResumeFile, ResumeHeader};
use crate::output::Foreign;
use crate::secret::{
    resolve_secret_bytes, resolve_secret_passphrase, SecretArgs, SecretEnv, SecretKind,
    SystemSecretEnv,
};
use crate::service_gateway::{self, GatewayOptions, ServiceGateway};
use crate::util::files::{dual_hash_file, inputs_named_by, InputFile, OutputLocation};
use crate::util::{bytes_to_hex, format_usd_micros, shell_word, CliError};
use crate::{errln, noteln};

/// The seal receipt format literal.
const RECEIPT_FORMAT: &str = "label-309-seal-receipt-v1";

/// The `kem` value a passphrase seal reports. Not a real KEM identifier — a
/// passphrase seal has no KEM slots at all — but a stable, self-describing
/// value that lets a reader of the receipt or `--json` outcome tell the two
/// sealing modes apart without a separate field.
const PASSPHRASE_KEM_DISPLAY: &str = "passphrase";

/// The Argon2id producer floors the Label 309 wire pins for a passphrase seal
/// (memory in KiB, iterations, parallelism). A conformant validator rejects a
/// record below any of them, so the CLI refuses below-floor overrides up front
/// rather than sealing a record no verifier will accept. The values are the
/// registry floors; they also serve as the producer defaults.
const ARGON2_MIN_M_KIB: u64 = 65_536;
const ARGON2_MIN_T: u64 = 3;
const ARGON2_MIN_P: u64 = 1;

/// Arguments for `cardanowall seal`.
///
/// `seed` (the raw argv identity seed), `passphrase` (the raw argv
/// passphrase-seal secret), and `api_key` (the bearer token) are secret
/// material, so `Debug` is hand-written to redact all three. The seed and
/// the passphrase are wiped from memory when the arguments go.
#[derive(Args)]
pub struct SealArgs {
    /// a plaintext file to seal (repeatable: each file becomes one item of a
    /// single record, sealed to the same recipients). Hashed (the on-chain
    /// claim) AND encrypted (the stored ciphertext); never uploaded in the
    /// clear.
    #[arg(long, value_name = "PATH", required_unless_present = "resume")]
    pub file: Vec<String>,
    /// recipient (repeatable): an `age1…` X25519 or `age1pqc…` X-Wing
    /// recipient string. All recipients of one seal must share one KEM.
    #[arg(long = "to", value_name = "AGE-RECIPIENT", num_args = 1..)]
    pub to: Vec<String>,
    /// also seal to yourself: adds your own decryption slot, derived from the
    /// seed, under the same KEM as the other recipients (hybrid when sealing
    /// only to yourself).
    #[arg(long = "to-self")]
    pub to_self: bool,
    /// seal to a shared passphrase instead of a recipient set: anyone who
    /// knows it can open the record. Mutually exclusive with --to/--to-self.
    /// INSECURE on argv (shell history / ps / CI logs); prefer
    /// --passphrase-file / --passphrase-stdin / CARDANOWALL_PASSPHRASE.
    #[arg(long)]
    pub passphrase: Option<Zeroizing<String>>,
    /// read the passphrase from a file (used as it is; whitespace around it
    /// does not count, as the standard normalizes it away).
    #[arg(long = "passphrase-file")]
    pub passphrase_file: Option<String>,
    /// read the passphrase from stdin (also `--passphrase -`).
    #[arg(long = "passphrase-stdin")]
    pub passphrase_stdin: bool,
    /// passphrase-seal Argon2id memory cost in KiB (only with a passphrase
    /// seal; default 65536, the registry floor). A higher value hardens the
    /// KDF at more work per open; below the floor is refused.
    #[arg(long = "passphrase-m", value_name = "KIB")]
    pub passphrase_m: Option<u32>,
    /// passphrase-seal Argon2id iteration count (only with a passphrase seal;
    /// default 3, the registry floor). Below the floor is refused.
    #[arg(long = "passphrase-t", value_name = "ITERS")]
    pub passphrase_t: Option<u32>,
    /// passphrase-seal Argon2id parallelism (only with a passphrase seal;
    /// default 4, floor 1). Below the floor is refused.
    #[arg(long = "passphrase-p", value_name = "LANES")]
    pub passphrase_p: Option<u32>,
    /// content-hash algorithm for the sealed item(s) (repeatable: co-hash each
    /// item under every one, e.g. --hash-alg sha2-256 --hash-alg blake2b-256).
    /// The digests are the on-chain claim and are bound into the sealed
    /// envelope. Default sha2-256.
    #[arg(long = "hash-alg", value_name = "ALG")]
    pub hash_alg: Vec<String>,
    /// mark this sealed record as superseding an earlier one: the 64-hex
    /// Cardano transaction hash of the record being replaced.
    #[arg(long = "supersedes", value_name = "TX64")]
    pub supersedes: Option<String>,
    /// additionally sign the record with the seed's Ed25519 identity key
    /// (authorship is independent of encryption; default unsigned).
    #[arg(long)]
    pub sign: bool,
    /// 32-byte master identity seed: 64-digit hex or L309-SEED-1... . Required
    /// for --to-self and --sign. INSECURE on argv; prefer --seed-file /
    /// --seed-stdin / CARDANOWALL_SEED.
    #[arg(long)]
    pub seed: Option<Zeroizing<String>>,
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
    /// the process exits 3 (pending) — the publish continues on the gateway.
    #[arg(long = "timeout", default_value_t = DEFAULT_WAIT_SECONDS, value_name = "SECONDS")]
    pub timeout: u64,
    /// what the publish may cost, and whether it is asked about.
    #[command(flatten)]
    pub payment: PaymentArgs,
    /// write a versioned JSON receipt here (never any key material).
    #[arg(long = "receipt-out", value_name = "PATH")]
    pub receipt_out: Option<String>,
    /// chunk size in bytes for a resumable ciphertext upload. A ciphertext
    /// over the resumable threshold uploads in chunks so an interrupted
    /// transfer resumes instead of restarting; the server's per-chunk ceiling
    /// clamps this down when tighter. Omit for the default.
    #[arg(long = "chunk-bytes")]
    pub chunk_bytes: Option<u64>,
    /// emit a machine-readable JSON summary on stdout.
    #[arg(long)]
    pub json: bool,
    /// go on with a seal that failed or was stopped: read the resume file it
    /// left, ask for the price again, store what is not stored yet, and
    /// publish. Nothing is sealed again and no stored upload is paid for
    /// again. Works for a recipient seal and a passphrase seal, and needs no
    /// passphrase. Takes none of the input flags (--file/--to/--to-self/
    /// --passphrase.../--hash-alg/--supersedes/--sign); a signed record needs
    /// the seed of its signer again. Continue only a file of your own.
    #[arg(long = "resume", value_name = "PATH")]
    pub resume: Option<String>,
    /// where the resume file of this run is written (default: a name derived
    /// from the sealed content, in the current directory). It is written
    /// before the first upload and removed once the record is published; a
    /// file that exists is never replaced.
    #[arg(long = "resume-state", value_name = "PATH")]
    pub resume_state: Option<String>,
    /// continue WITHOUT comparing the sealed content with your input files.
    /// Only with --resume, and only when the files are not there any more
    /// (a later CI stage). Without the comparison nothing shows that the
    /// record is about your files, so use it only on a resume file that
    /// never left your hands.
    #[arg(long = "skip-plaintext-recheck", requires = "resume")]
    pub skip_plaintext_recheck: bool,
}

impl std::fmt::Debug for SealArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealArgs")
            .field("file", &self.file)
            .field("to", &self.to)
            .field("to_self", &self.to_self)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[redacted]"),
            )
            .field("passphrase_file", &self.passphrase_file)
            .field("passphrase_stdin", &self.passphrase_stdin)
            .field("passphrase_m", &self.passphrase_m)
            .field("passphrase_t", &self.passphrase_t)
            .field("passphrase_p", &self.passphrase_p)
            .field("hash_alg", &self.hash_alg)
            .field("supersedes", &self.supersedes)
            .field("sign", &self.sign)
            .field("seed", &self.seed.as_ref().map(|_| "[redacted]"))
            .field("seed_file", &self.seed_file)
            .field("seed_stdin", &self.seed_stdin)
            .field("gateway", &self.gateway)
            .field("wait", &self.wait)
            .field("timeout", &self.timeout)
            .field("payment", &self.payment)
            .field("receipt_out", &self.receipt_out)
            .field("chunk_bytes", &self.chunk_bytes)
            .field("json", &self.json)
            .field("resume", &self.resume)
            .field("resume_state", &self.resume_state)
            .field("skip_plaintext_recheck", &self.skip_plaintext_recheck)
            .finish()
    }
}

/// The options of one secret as the resolver takes them. That type holds a
/// value given on the command line as a plain string, so the copy made for it
/// is wiped here when it goes.
struct Wiped(SecretArgs);

impl Drop for Wiped {
    fn drop(&mut self) {
        self.0.value.zeroize();
    }
}

impl std::ops::Deref for Wiped {
    type Target = SecretArgs;

    fn deref(&self) -> &SecretArgs {
        &self.0
    }
}

impl SealArgs {
    fn seed_secret_args(&self) -> Wiped {
        Wiped(SecretArgs {
            value: self.seed.as_deref().cloned(),
            file: self.seed_file.clone(),
            stdin: self.seed_stdin,
        })
    }

    fn passphrase_secret_args(&self) -> Wiped {
        Wiped(SecretArgs {
            value: self.passphrase.as_deref().cloned(),
            file: self.passphrase_file.clone(),
            stdin: self.passphrase_stdin,
        })
    }

    /// The options that read stdin on this command line.
    #[must_use]
    pub fn stdin_readers(&self) -> Vec<String> {
        self.seed_secret_args()
            .stdin_reader(SecretKind::Seed)
            .into_iter()
            .chain(
                self.passphrase_secret_args()
                    .stdin_reader(SecretKind::Passphrase),
            )
            .chain(self.gateway.stdin_reader())
            .collect()
    }
}

/// Which of the two mutually exclusive ways this invocation seals the
/// record. `--sign` and `--supersedes` are orthogonal to both and behave
/// identically either way.
enum SealMode {
    /// Sealed to a recipient set: one KEM slot per recipient.
    Recipients,
    /// Sealed to a shared passphrase: the content key is derived from it
    /// through Argon2id, and the record carries no recipient slots at all.
    Passphrase(Zeroizing<String>),
}

/// `Zeroizing<String>` deliberately has no `Debug` impl (it exists so a
/// secret never accidentally prints), so this hand-written impl redacts the
/// passphrase the same way [`SealArgs`]'s does.
impl std::fmt::Debug for SealMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SealMode::Recipients => f.write_str("Recipients"),
            SealMode::Passphrase(_) => f.write_str("Passphrase([redacted])"),
        }
    }
}

/// Resolve which sealing mode this invocation uses.
///
/// A record is sealed to recipients (`--to`/`--to-self`) OR to a passphrase,
/// never both, so a passphrase source present alongside a recipient is
/// refused here, before any file is read or any network call made.
///
/// # Errors
///
/// Returns [`CliError`] (exit `4`) on a passphrase-source resolution failure
/// (conflicting sources, a missing required source), on a passphrase the
/// standard does not accept, or on both a passphrase and a recipient being
/// present.
fn select_seal_mode(args: &SealArgs, env: &dyn SecretEnv) -> Result<SealMode, CliError> {
    let passphrase = resolve_secret_passphrase(&args.passphrase_secret_args(), false, "seal", env)?;
    let recipients_present = !args.to.is_empty() || args.to_self;
    match (passphrase, recipients_present) {
        (Some(_), true) => Err(CliError::input(
            "seal: a record is sealed to recipients (--to/--to-self) OR to a passphrase \
             (--passphrase), not both",
        )),
        (Some(passphrase), false) => {
            // Whether a passphrase can be used is known from the passphrase
            // alone: one that is too long, empty once normalized, or not
            // normalizable is the wrong input, said before a file is read.
            // Sealing normalizes it again; this result is only wiped.
            normalize_passphrase(&passphrase)
                .map(Zeroizing::new)
                .map_err(|e| {
                    CliError::input(format!(
                        "seal: the passphrase cannot be used: {}: {}",
                        e.code(),
                        e.message
                    ))
                })?;
            Ok(SealMode::Passphrase(passphrase))
        }
        (None, _) => Ok(SealMode::Recipients),
    }
}

/// Resolve the effective passphrase Argon2id cost parameters from the flags.
///
/// The three `--passphrase-*` overrides apply only to a passphrase seal; any of
/// them set for a recipient seal is a usage error. Each unset flag keeps its
/// producer default (the registry floor for `m`/`t`, RFC 9106's recommended
/// `p = 4`). An effective value below the wire floor is refused before sealing.
///
/// # Errors
///
/// Returns [`CliError`] (exit `4`) when an override is set without a passphrase
/// mode, or when the effective parameters fall below the registry floor.
fn resolve_passphrase_kdf_params(
    args: &SealArgs,
    mode: &SealMode,
) -> Result<PassphraseKdfParams, CliError> {
    let overridden =
        args.passphrase_m.is_some() || args.passphrase_t.is_some() || args.passphrase_p.is_some();
    if overridden && !matches!(mode, SealMode::Passphrase(_)) {
        return Err(CliError::input(
            "seal: --passphrase-m/--passphrase-t/--passphrase-p apply only to a passphrase seal \
             (--passphrase); a recipient seal has no passphrase KDF",
        ));
    }
    let defaults = PassphraseKdfParams::default();
    let params = PassphraseKdfParams {
        m: args.passphrase_m.map_or(defaults.m, u64::from),
        t: args.passphrase_t.map_or(defaults.t, u64::from),
        p: args.passphrase_p.map_or(defaults.p, u64::from),
    };
    if params.m < ARGON2_MIN_M_KIB || params.t < ARGON2_MIN_T || params.p < ARGON2_MIN_P {
        return Err(CliError::input(format!(
            "seal: passphrase Argon2id parameters are below the registry floor \
             (need m>={ARGON2_MIN_M_KIB} KiB, t>={ARGON2_MIN_T}, p>={ARGON2_MIN_P}; \
             got m={}, t={}, p={})",
            params.m, params.t, params.p
        )));
    }
    Ok(params)
}

/// The resolved recipient set: one KEM, deduplicated raw public keys.
#[derive(Debug)]
struct RecipientSet {
    kem: SealedKemChoice,
    /// Raw public keys (32 B x25519 / 1216 B X-Wing), deduplicated.
    keys: Vec<Vec<u8>>,
    /// Whether a self slot was included.
    to_self: bool,
}

/// The on-wire KEM identifier a receipt / outcome reports for a [`SealedKemChoice`].
fn kem_choice_id(kem: SealedKemChoice) -> &'static str {
    match kem {
        SealedKemChoice::X25519 => "x25519",
        SealedKemChoice::Mlkem768X25519 => "mlkem768x25519",
    }
}

/// The KEM of an envelope as the record-size estimate names it.
fn sealed_kem(kem: SealedKemChoice) -> SealedKem {
    match kem {
        SealedKemChoice::X25519 => SealedKem::X25519,
        SealedKemChoice::Mlkem768X25519 => SealedKem::Mlkem768X25519,
    }
}

/// Parse and resolve the recipient set: `--to` strings (KEM by prefix, mixing
/// refused per the standard's MUST NOT) plus the optional self slot, all
/// deduplicated by raw public key.
fn resolve_recipients(args: &SealArgs, seed: Option<&[u8; 32]>) -> Result<RecipientSet, CliError> {
    let mut kems: Vec<RecipientKem> = Vec::new();
    let mut keys: Vec<Vec<u8>> = Vec::new();
    for (index, to) in args.to.iter().enumerate() {
        let parsed = parse_age_recipient(to)
            .map_err(|e| CliError::input(format!("seal: --to #{}: {e}", index + 1)))?;
        kems.push(parsed.kem);
        keys.push(parsed.public_key);
    }
    if kems.windows(2).any(|pair| pair[0] != pair[1]) {
        return Err(CliError::input(
            "seal: recipients mix classical (age1…) and hybrid (age1pqc…) keys — the standard \
             forbids mixed-KEM slots in one envelope, and a classical slot on a hybrid envelope \
             would silently void the post-quantum protection for every recipient. Seal to one \
             kind at a time (each identity has both address forms).",
        ));
    }

    // The envelope KEM: whatever the recipients use, hybrid by default when
    // sealing only to yourself (the product's post-quantum-safe default).
    let kem = match kems.first() {
        Some(RecipientKem::X25519) => SealedKemChoice::X25519,
        Some(RecipientKem::MlKem768X25519) | None => SealedKemChoice::Mlkem768X25519,
    };

    if args.to_self {
        let seed = seed.ok_or_else(|| {
            CliError::input("seal: --to-self needs the seed to derive your decryption key")
        })?;
        let self_key = match kem {
            SealedKemChoice::X25519 => derive_x25519_keypair(seed)
                .map_err(|e| CliError::input(format!("seal: --to-self: {e}")))?
                .public_key
                .to_vec(),
            SealedKemChoice::Mlkem768X25519 => derive_mlkem768x25519_keypair(seed)
                .map_err(|e| CliError::input(format!("seal: --to-self: {e}")))?
                .public_key
                .to_vec(),
        };
        keys.push(self_key);
    }

    // Dedupe by raw key: the same recipient named twice (or --to-self plus
    // your own pasted address) must not receive two slots.
    let mut seen = std::collections::BTreeSet::new();
    keys.retain(|key| seen.insert(key.clone()));

    if keys.is_empty() {
        return Err(CliError::input(
            "seal: at least one recipient is required — pass --to <age-recipient> and/or --to-self",
        ));
    }
    Ok(RecipientSet {
        kem,
        keys,
        to_self: args.to_self,
    })
}

/// The identifiers of the hash algorithms, as a record and the resume file
/// name them.
fn hash_alg_ids(hash_algs: &[ContentHashAlg]) -> Vec<String> {
    hash_algs
        .iter()
        .map(|alg| alg.as_str().to_string())
        .collect()
}

/// The estimated length of a record whose items are all sealed the same way
/// and hashed under the same algorithms.
fn estimated_record_bytes(
    hash_algs: &[String],
    item_count: usize,
    enc: EncShape,
    signed: bool,
    supersedes: bool,
) -> u64 {
    let item = ItemShape {
        hash_algs: hash_algs.to_vec(),
        uris: vec![arweave_uri_placeholder()],
        enc: Some(enc),
    };
    RecordShape {
        items: vec![item; item_count],
        signed,
        supersedes,
        merkle: None,
    }
    .estimate_record_bytes()
}

/// The pre-quote capacity gate: the record's estimated canonical size — one
/// item per file, each carrying a full slot set for the recipient list and one
/// `hashes` entry per co-hash algorithm — must fit the on-chain budget, or the
/// shape can never publish.
fn enforce_capacity(
    recipients: &RecipientSet,
    hash_algs: &[ContentHashAlg],
    item_count: usize,
    signed: bool,
    supersedes: bool,
) -> Result<u64, CliError> {
    let estimate = estimated_record_bytes(
        &hash_alg_ids(hash_algs),
        item_count,
        EncShape::Kem {
            kem: sealed_kem(recipients.kem),
            recipient_count: recipients.keys.len() as u64,
        },
        signed,
        supersedes,
    );
    if estimate > MAX_RECORD_BYTES {
        return Err(CliError::input(format!(
            "seal: {item_count} item(s) × {} recipient(s) do not fit one record (estimated \
             {estimate} bytes, budget {MAX_RECORD_BYTES}) — roughly 144 classical (age1…) or \
             11 hybrid (age1pqc…) recipient slots fit a one-item record, and every extra item \
             spends its own share; split the files or the recipient set across records",
            recipients.keys.len()
        )));
    }
    Ok(estimate)
}

// ---------------------------------------------------------------------------
// Receipt + outcome
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct SealReceiptQuote {
    quote_id: String,
    /// The total locked price in USD micro-cents, as a decimal string.
    amount: String,
    currency: String,
    expires_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    usd_micros: Option<String>,
}

/// Which key material protects the record. For a passphrase seal there is no
/// recipient set at all: `recipient_count` reads `0`, `kem` reads
/// [`PASSPHRASE_KEM_DISPLAY`] (not a real KEM identifier — a reader
/// distinguishes the two modes by this value), and `to_self` reads `false`.
#[derive(Debug, Clone, Copy, Serialize)]
struct SealReceiptSealed {
    recipient_count: u64,
    kem: &'static str,
    to_self: bool,
}

#[derive(Debug, Serialize)]
struct SealReceiptItem {
    /// The item's digests as the spec's alg→digest map (one entry per co-hash
    /// algorithm), the on-chain claim the ciphertext is bound to.
    hashes: ItemHashesMap,
    /// Legacy convenience field, present ONLY when the item carries a sha2-256
    /// digest (older receipt consumers read it). It never carries a non-sha2
    /// digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    sha2_256: Option<String>,
    ar_uri: String,
    ciphertext_bytes: u64,
}

/// The Argon2id cost parameters a passphrase-sealed record was built under,
/// echoed so a later reader can reproduce or audit the work factor. Present
/// only for a passphrase seal.
#[derive(Debug, Clone, Copy, Serialize)]
struct SealReceiptKdf {
    m: u64,
    t: u64,
    p: u64,
}

#[derive(Debug, Serialize)]
struct SealReceiptWait {
    target: &'static str,
    reached: bool,
    timed_out: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    block_height: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    block_time: Option<String>,
    num_confirmations: u64,
}

/// The versioned seal receipt (`label-309-seal-receipt-v1`). NEVER carries
/// key material, recipients' addresses, or the plaintext — only the public
/// facts of the anchor (the signer public key is, by definition, public).
/// `items` holds one entry per sealed file, in input order; `record_hex` is
/// the exact canonical-CBOR record that was published, for byte-for-byte
/// comparison against the on-chain metadata.
#[derive(Debug, Serialize)]
struct SealReceipt {
    format: &'static str,
    sealed: SealReceiptSealed,
    items: Vec<SealReceiptItem>,
    record_hex: String,
    signed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    signer_ed25519: Option<String>,
    poe_id: String,
    tx_hash: Option<String>,
    status: String,
    gateway_base_url: String,
    /// The passphrase-seal Argon2id parameters, present only for a passphrase
    /// seal (a recipient seal has no passphrase KDF).
    #[serde(skip_serializing_if = "Option::is_none")]
    passphrase_kdf: Option<SealReceiptKdf>,
    /// The quote the publish consumed. Absent when the gateway answered with
    /// a record it already had: this run's quote was not consumed then.
    #[serde(skip_serializing_if = "Option::is_none")]
    quote: Option<SealReceiptQuote>,
    /// Whether the gateway answered with a record it already had. That is
    /// what a continued run sees when the first publish request got through
    /// and only its answer was lost.
    replayed: bool,
    wait: SealReceiptWait,
}

/// One sealed file in the stdout summary, in input order. Unlike the
/// portable receipt this names the local path, so scripts can map results
/// back to their inputs.
#[derive(Debug, Serialize)]
struct SealOutcomeItem<'a> {
    file: &'a str,
    /// The item's digests as the spec's alg→digest map (one entry per co-hash
    /// algorithm).
    hashes: ItemHashesMap,
    /// Legacy convenience field — the sha2-256 digest, present ONLY when the
    /// item carries a sha2-256 entry. It never carries a non-sha2 digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    sha2_256: Option<String>,
    ar_uri: &'a str,
}

/// The machine-readable stdout summary (`--json`).
#[derive(Debug, Serialize)]
struct SealOutcome<'a> {
    id: &'a str,
    tx_hash: Option<&'a str>,
    status: &'a str,
    items: Vec<SealOutcomeItem<'a>>,
    recipient_count: u64,
    kem: &'static str,
    signed: bool,
    /// What the publish cost: what storage was charged plus what the publish
    /// charged. Absent on a replayed run.
    #[serde(skip_serializing_if = "Option::is_none")]
    price_usd_micros: Option<&'a str>,
    /// Absent only when the gateway answered with a record that had failed
    /// before: that answer names no balance.
    #[serde(skip_serializing_if = "Option::is_none")]
    balance_after_usd_micros: Option<&'a str>,
    replayed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt_path: Option<&'a str>,
    wait_target: &'static str,
    wait_reached: bool,
    /// Why the record could not be followed, when that ended the wait.
    #[serde(skip_serializing_if = "Option::is_none")]
    wait_error: Option<&'a str>,
}

/// What the checks, the report and the errors read of one sealed item,
/// whichever kind of seal holds it.
struct SealedItem {
    /// The SHA-256 of the ciphertext, in hex: the identity of the item.
    id: String,
    /// The digests of the file, in the order the algorithms were named: the
    /// claim the record makes.
    hashes: Vec<(String, Vec<u8>)>,
    /// The length of the ciphertext.
    ciphertext_bytes: u64,
}

/// The items of a sealed publish, in file order.
fn sealed_items(prepared: &AnyPreparedSeal, hash_algs: &[String]) -> Vec<SealedItem> {
    let item = |id: &str, hashes: &BTreeMap<String, Vec<u8>>, ciphertext: &[u8]| SealedItem {
        id: id.to_string(),
        hashes: hash_algs
            .iter()
            .filter_map(|alg| Some((alg.clone(), hashes.get(alg)?.clone())))
            .collect(),
        ciphertext_bytes: ciphertext.len() as u64,
    };
    match prepared {
        AnyPreparedSeal::Recipient(prepared) => prepared
            .items()
            .iter()
            .map(|sealed| item(sealed.item_id(), sealed.hashes(), sealed.ciphertext()))
            .collect(),
        AnyPreparedSeal::Passphrase(prepared) => prepared
            .items()
            .iter()
            .map(|sealed| item(sealed.item_id(), sealed.hashes(), sealed.ciphertext()))
            .collect(),
    }
}

/// How many recipients a recipient seal has. Every item carries one slot per
/// recipient.
fn recipient_count(prepared: &PreparedSeal) -> u64 {
    prepared
        .items()
        .first()
        .map_or(0, |item| item.envelope().slots.len() as u64)
}

/// Which key material protects the sealed content.
fn sealed_to(prepared: &AnyPreparedSeal, to_self: bool) -> SealReceiptSealed {
    match prepared {
        AnyPreparedSeal::Recipient(prepared) => SealReceiptSealed {
            recipient_count: recipient_count(prepared),
            kem: kem_choice_id(prepared.kem()),
            to_self,
        },
        AnyPreparedSeal::Passphrase(_) => SealReceiptSealed {
            recipient_count: 0,
            kem: PASSPHRASE_KEM_DISPLAY,
            to_self: false,
        },
    }
}

/// The Argon2id work factors of a passphrase seal, read off the envelope its
/// record carries, so that a continued run reports what the first run
/// sealed with.
fn passphrase_kdf(prepared: &PreparedPassphraseSeal) -> Option<SealReceiptKdf> {
    let uris = vec![arweave_uri_placeholder(); prepared.items().len()];
    let record = passphrase_sealed_record(prepared, &uris, None).ok()?;
    let Some(EncryptionEnvelope::Scheme1(envelope)) = record.items?.into_iter().next()?.enc else {
        return None;
    };
    let params = envelope.passphrase?.params;
    let named = |name: &str| {
        params
            .iter()
            .find(|(param, _)| param == name)
            .map(|(_, value)| *value)
    };
    Some(SealReceiptKdf {
        m: named("m")?,
        t: named("t")?,
        p: named("p")?,
    })
}

/// The estimated length of the record a sealed publish gives.
fn record_bytes_at_most(prepared: &AnyPreparedSeal, header: &ResumeHeader) -> u64 {
    let (enc, item_count) = match prepared {
        AnyPreparedSeal::Recipient(prepared) => (
            EncShape::Kem {
                kem: sealed_kem(prepared.kem()),
                recipient_count: recipient_count(prepared),
            },
            prepared.items().len(),
        ),
        AnyPreparedSeal::Passphrase(prepared) => (EncShape::Passphrase, prepared.items().len()),
    };
    estimated_record_bytes(
        &header.hash_algs,
        item_count,
        enc,
        header.signer_ed25519.is_some(),
        header.supersedes.is_some(),
    )
}

/// What `seal` knows about its record besides what the gateway said, whether
/// the record came from a new run or a continued one.
struct SealReport<'a> {
    args: &'a SealArgs,
    /// The sealed-to summary (recipient count / KEM / self slot).
    sealed: SealReceiptSealed,
    /// The input file names, in item order.
    files: &'a [String],
    /// The sealed items, in the same order.
    items: &'a [SealedItem],
    /// The signer's public key hex when the record is signed.
    signer_pubkey_hex: Option<&'a str>,
    /// The passphrase Argon2id parameters, only for a passphrase seal.
    passphrase_kdf: Option<SealReceiptKdf>,
    gateway_base_url: &'a str,
    /// The resume file of the run.
    resume: &'a Resume<'a>,
}

impl SealReport<'_> {
    /// The quote the run paid: none when the gateway answered with a record
    /// it already had.
    fn consumed_quote<'p>(&self, published: &'p Published) -> Option<&'p QuoteResponse> {
        published.quote.as_ref().filter(|_| !published.replayed)
    }

    fn wait_reached(published: &Published) -> bool {
        published.wait.as_ref().is_some_and(|wait| wait.reached)
    }
}

impl Report for SealReport<'_> {
    fn receipt(&self, published: &Published) -> Option<(PathBuf, String)> {
        let path = self.args.receipt_out.as_ref()?;
        let wait = published.wait.as_ref();
        let items: Vec<SealReceiptItem> = self
            .items
            .iter()
            .zip(&published.uris)
            .map(|(item, uri)| {
                let hashes = ItemHashesMap::from_item_hashes(&item.hashes);
                SealReceiptItem {
                    sha2_256: hashes.sha2_256(),
                    hashes,
                    ar_uri: uri.clone(),
                    ciphertext_bytes: item.ciphertext_bytes,
                }
            })
            .collect();
        let receipt = SealReceipt {
            format: RECEIPT_FORMAT,
            sealed: self.sealed,
            items,
            record_hex: bytes_to_hex(&published.record_bytes),
            signed: self.signer_pubkey_hex.is_some(),
            signer_ed25519: self.signer_pubkey_hex.map(str::to_string),
            poe_id: published.id.clone(),
            tx_hash: published.tx_hash.clone(),
            status: published.status.clone(),
            gateway_base_url: self.gateway_base_url.to_string(),
            passphrase_kdf: self.passphrase_kdf,
            quote: self
                .consumed_quote(published)
                .map(|quote| SealReceiptQuote {
                    quote_id: quote.quote_id.clone(),
                    amount: quote.amount.clone(),
                    currency: quote.currency.clone(),
                    expires_at: quote.expires_at.clone(),
                    usd_micros: quote.usd_micros.clone(),
                }),
            replayed: published.replayed,
            wait: SealReceiptWait {
                target: self.args.wait.as_str(),
                reached: Self::wait_reached(published),
                timed_out: wait.is_some_and(|wait| wait.timed_out),
                block_height: wait.and_then(|wait| wait.block_height),
                block_time: wait.and_then(|wait| wait.block_time.clone()),
                num_confirmations: wait.map_or(0, |wait| wait.num_confirmations),
            },
        };
        Some((PathBuf::from(path), receipt_text(&receipt)))
    }

    fn before_spending(&mut self) -> Result<(), CliError> {
        self.resume.begin()
    }

    fn finished(&mut self, published: &Published, written: bool) {
        self.resume.finished(published, written);
    }

    fn json(&self, published: &Published) -> String {
        outcome_line(&SealOutcome {
            id: &published.id,
            tx_hash: published.tx_hash.as_deref(),
            status: &published.status,
            items: self
                .files
                .iter()
                .zip(self.items)
                .zip(&published.uris)
                .map(|((file, item), uri)| {
                    let hashes = ItemHashesMap::from_item_hashes(&item.hashes);
                    SealOutcomeItem {
                        file,
                        sha2_256: hashes.sha2_256(),
                        hashes,
                        ar_uri: uri,
                    }
                })
                .collect(),
            recipient_count: self.sealed.recipient_count,
            kem: self.sealed.kem,
            signed: self.signer_pubkey_hex.is_some(),
            price_usd_micros: published.price_usd_micros.as_deref(),
            balance_after_usd_micros: published.balance_after_usd_micros.as_deref(),
            replayed: published.replayed,
            receipt_path: self.args.receipt_out.as_deref(),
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
        let _ = writeln!(text, "  status:      {}", Foreign::from(&published.status));
        let _ = writeln!(
            text,
            "  tx_hash:     {}",
            Foreign::new(published.tx_hash.as_deref().unwrap_or("<pending>"))
        );
        let total = self.files.len();
        for (index, ((file, item), uri)) in self
            .files
            .iter()
            .zip(self.items)
            .zip(&published.uris)
            .enumerate()
        {
            let _ = writeln!(
                text,
                "  item {}/{total}:    {}",
                index + 1,
                Foreign::from(file)
            );
            for (alg, hex) in ItemHashesMap::from_item_hashes(&item.hashes).entries() {
                let _ = writeln!(text, "    {alg}: {hex}");
            }
            let _ = writeln!(text, "    ar_uri:    {}", Foreign::from(uri));
        }
        if self.sealed.kem == PASSPHRASE_KEM_DISPLAY {
            text.push_str("  sealed to:   passphrase\n");
        } else {
            let _ = writeln!(
                text,
                "  sealed to:   {} recipient(s), {}",
                self.sealed.recipient_count, self.sealed.kem
            );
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
        if let Some(path) = &self.args.receipt_out {
            let _ = writeln!(text, "  receipt:     {}", Foreign::from(path));
        }
        text
    }
}

/// The ciphertext uploads that are stored when a submit fails, as the error
/// lists them. Storage is paid when the bytes arrive and a failure does not
/// refund it, so each one (file, storage URI, byte count, ciphertext hash)
/// reaches the user instead of vanishing with the error.
fn completed_uploads_note(
    uploads: &[UploadReceipt],
    files: &[String],
    items: &[SealedItem],
) -> String {
    if uploads.is_empty() {
        return String::new();
    }
    let mut note = format!(
        "\nseal: {} ciphertext upload(s) had already completed (paid storage) before the \
         failure:",
        uploads.len()
    );
    for receipt in uploads {
        let file = items
            .iter()
            .position(|item| item.id == receipt.item_id)
            .and_then(|index| files.get(index))
            .map_or("<item>", String::as_str);
        let _ = write!(
            note,
            "\n  {}: {} ({} bytes, ciphertext sha2-256 {})",
            Foreign::new(file),
            Foreign::from(&receipt.uri),
            receipt.bytes,
            Foreign::from(&receipt.item_id)
        );
    }
    note
}

// ---------------------------------------------------------------------------
// The resume file of a run
// ---------------------------------------------------------------------------

/// The resume file of this run. A new run has none until the price is
/// agreed; a continued run holds the one it was given from the start.
struct Resume<'a> {
    path: PathBuf,
    file: OnceCell<ResumeFile>,
    /// What the first line of a new file says.
    header: &'a ResumeHeader,
    /// The sealed content, which is the second line.
    prepared: &'a AnyPreparedSeal,
    /// The gateway of the run, for the command that continues.
    gateway: &'a ServiceGateway,
}

impl Resume<'_> {
    /// Write the file of a new run. From here on the run can be continued,
    /// whatever stops it.
    fn begin(&self) -> Result<(), CliError> {
        if self.file.get().is_none() {
            let file = ResumeFile::create(&self.path, self.header, self.prepared)?;
            // Nothing else creates the file, so the cell is empty.
            let _ = self.file.set(file);
        }
        Ok(())
    }

    /// The file, once the run has one.
    fn on_record(&self) -> io::Result<&ResumeFile> {
        self.file
            .get()
            .ok_or_else(|| io::Error::other("the resume file was not written"))
    }

    /// Put a finished upload on record, before the next thing is spent.
    fn uploaded(&self, receipt: &UploadReceipt) -> io::Result<()> {
        self.on_record()?.uploaded(receipt)
    }

    /// Put the session of an upload in chunks on record, before the first
    /// chunk is sent.
    fn upload_session(&self, session: &SealedUploadSession) -> io::Result<()> {
        self.on_record()?.upload_session(session)
    }

    /// The error of a submit that did not get the record published. The
    /// file holds every upload that is stored and the session of one that
    /// was under way. A session that is not on record yet is added here.
    fn refused(
        &self,
        gateway: &ServiceGateway,
        error: SubmitSealedError,
        unanswered: bool,
        items: &[SealedItem],
    ) -> CliError {
        let SubmitSealedError {
            uploads,
            upload_session,
            source,
            ..
        } = error;
        let mut failure = match source {
            PublishHelperError::UploadedCallback(cause) => CliError::network(format!(
                "seal: an upload is stored, but the resume file {} could not be written: {}. \
                 Nothing more was uploaded and nothing was published. That upload is not on \
                 record, so a run that continues sends it again",
                Foreign::path(&self.path),
                Foreign::display(&cause)
            )),
            other => gateway.error(other),
        };
        if unanswered {
            failure.message.push_str(
                ". It is not known whether the gateway took the record. The command below \
                 sends the same record again, and a gateway that has it answers with it and \
                 charges nothing more",
            );
        }
        if let Some(session) = &upload_session {
            if let Err(e) = self.upload_session(session) {
                let _ = write!(
                    failure.message,
                    ". Upload session {} could not be noted in the resume file ({e}), so a run \
                     that continues starts that upload again",
                    Foreign::from(&session.session_id)
                );
            }
        }
        failure
            .message
            .push_str(&completed_uploads_note(&uploads, &self.header.files, items));
        failure.message.push_str(&self.how_to_continue());
        failure
    }

    /// The command that goes on from the file, with the gateway of this run.
    fn continue_command(&self) -> String {
        format!(
            "cardanowall seal --resume {}{}",
            shell_word(&self.path.to_string_lossy()),
            self.gateway.selection_words()
        )
    }

    /// What an error says about the file and how to go on from it.
    fn how_to_continue(&self) -> String {
        let seed = if self.header.signer_ed25519.is_some() {
            "\nseal: the record is signed, so that run needs the seed again."
        } else {
            ""
        };
        format!(
            "\nseal: this publish is kept in {}. Go on with it, without sealing again and \
             without paying again for an upload that is stored:\n  {}\nseal: \
             {SAME_ACCOUNT_NOTE}{seed}",
            Foreign::path(&self.path),
            self.continue_command()
        )
    }

    /// The run is over. The file has done its work once the record is
    /// published and its outcome and receipt are out. A record that failed
    /// for good keeps it: it is the only place that says what was sealed and
    /// stored. So does an outcome that could not be written: continuing asks
    /// the gateway again, which answers with the same record.
    fn finished(&self, published: &Published, written: bool) {
        let Some(file) = self.file.get() else {
            return;
        };
        if published.failed() {
            errln!(
                "seal: the resume file {} is kept: it holds what was sealed and stored for \
                 this record.",
                Foreign::path(file.path())
            );
        } else if !written {
            errln!(
                "seal: the resume file {} is kept, because the outcome or the receipt could \
                 not be written. This asks the gateway again, which answers with the same \
                 record and charges nothing more:\n  {}\nseal: {SAME_ACCOUNT_NOTE}",
                Foreign::path(file.path()),
                self.continue_command()
            );
        } else if let Err(e) = file.remove() {
            // Not a note a quiet run may drop: the file holds what was sealed.
            errln!(
                "seal: note: the record is published, but the resume file {} could not be \
                 removed: {e}. It is of no further use.",
                Foreign::path(file.path())
            );
        }
    }
}

// ---------------------------------------------------------------------------
// The command
// ---------------------------------------------------------------------------

/// Reject the input flags that do not belong on a `--resume`. A continued run
/// publishes content that is sealed already, so nothing that shapes the
/// content applies; the seed (for a signed record), the gateway and the
/// output flags do.
///
/// # Errors
///
/// Returns [`CliError`] (exit `4`) naming every offending flag.
fn reject_resume_input_flags(args: &SealArgs) -> Result<(), CliError> {
    let offenders = [
        ("--file", !args.file.is_empty()),
        ("--to", !args.to.is_empty()),
        ("--to-self", args.to_self),
        ("--passphrase", args.passphrase.is_some()),
        ("--passphrase-file", args.passphrase_file.is_some()),
        ("--passphrase-stdin", args.passphrase_stdin),
        ("--passphrase-m", args.passphrase_m.is_some()),
        ("--passphrase-t", args.passphrase_t.is_some()),
        ("--passphrase-p", args.passphrase_p.is_some()),
        ("--hash-alg", !args.hash_alg.is_empty()),
        ("--supersedes", args.supersedes.is_some()),
        ("--sign", args.sign),
        ("--resume-state", args.resume_state.is_some()),
    ];
    let present: Vec<&str> = offenders
        .iter()
        .filter(|(_, set)| *set)
        .map(|(name, _)| *name)
        .collect();
    if present.is_empty() {
        return Ok(());
    }
    Err(CliError::input(format!(
        "seal --resume: a continued run publishes content that is sealed already, so it takes \
         none of the input flags: remove {}. The seed (for a signed record), the gateway, \
         --wait, --timeout, --max-usd, --quote, --yes, --chunk-bytes, --receipt-out, \
         --skip-plaintext-recheck and --json are allowed.",
        present.join(", ")
    )))
}

/// Run the `seal` command: seal the files and publish, or, with `--resume`,
/// go on with a publish that an earlier run started.
///
/// # Errors
///
/// Returns [`CliError`] with the mapped exit code (see the module docs).
pub fn run(args: SealArgs) -> Result<(), CliError> {
    let run = match args.resume.as_deref() {
        Some(path) => continued_run(&args, Path::new(path))?,
        None => new_run(&args)?,
    };
    publish(&args, run)
}

/// A sealed publish that is ready for the order: sealed just now, or read
/// from the resume file of an earlier run.
struct SealedRun {
    gateway: ServiceGateway,
    prepared: AnyPreparedSeal,
    signer: Option<SeedSigner>,
    /// What the run was asked for, as the resume file keeps it.
    header: ResumeHeader,
    /// Where the resume file is, or will be.
    resume_path: PathBuf,
    /// What an earlier run left, when this run continues one.
    continued: Option<Continued>,
}

/// What a continued run takes over from its resume file.
struct Continued {
    file: ResumeFile,
    uploads: Vec<UploadReceipt>,
    upload_session: Option<SealedUploadSession>,
}

/// The seed of this run as its 32 bytes, when one is given.
fn read_seed(args: &SealArgs) -> Result<Option<Zeroizing<[u8; 32]>>, CliError> {
    let bytes = resolve_secret_bytes(
        SecretKind::Seed,
        &args.seed_secret_args(),
        false,
        "seal",
        &SystemSecretEnv,
    )?;
    bytes
        .map(|bytes| {
            if bytes.len() != 32 {
                return Err(CliError::input("seal: the seed must be exactly 32 bytes"));
            }
            // Filled in place, so the seed never passes through a temporary
            // that is not wiped.
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(&bytes);
            Ok(seed)
        })
        .transpose()
}

/// Read the files to seal. The SDK seals all items of a record in one call,
/// so all of them are in memory until that call returns.
fn read_files(paths: &[String]) -> Result<Vec<Vec<u8>>, CliError> {
    paths
        .iter()
        .map(|path| {
            std::fs::read(path).map_err(|e| {
                CliError::unreadable(
                    format_args!("seal: cannot read --file {}", Foreign::from(path)),
                    &e,
                )
            })
        })
        .collect()
}

/// Seal the files of a new run. Nothing is sent anywhere yet.
///
/// # Errors
///
/// Returns [`CliError`] with the mapped exit code (see the module docs).
fn new_run(args: &SealArgs) -> Result<SealedRun, CliError> {
    // Everything that can be wrong with the arguments is found before a
    // secret or a file is read.
    let hash_algs = resolve_content_hash_algs(&args.hash_alg, "seal")?;
    let sdk_hash_algs: Vec<SupportedHashAlg> = hash_algs.iter().map(|alg| alg.to_sdk()).collect();

    let supersedes: Option<String> = args
        .supersedes
        .as_deref()
        .map(|value| parse_supersedes(value, "seal"))
        .transpose()?
        .map(|bytes| bytes_to_hex(&bytes));
    let mode = select_seal_mode(args, &SystemSecretEnv)?;
    let kdf_params = resolve_passphrase_kdf_params(args, &mode)?;

    // The seed is one secret with two independent uses: the self decryption
    // slot (--to-self) and the record signature (--sign).
    let seed = read_seed(args)?;
    if args.sign && seed.is_none() {
        return Err(CliError::input(
            "seal: --sign needs the seed that owns the signing identity",
        ));
    }
    let signer: Option<SeedSigner> = if args.sign {
        Some(
            signer_from_seed(seed.as_deref().expect("checked above"))
                .map_err(|e| CliError::input(format!("seal: --seed {e}")))?,
        )
    } else {
        None
    };

    let gateway = service_gateway::resolve(&args.gateway, "seal", &SystemSecretEnv)?;
    // A resume file that is there belongs to a publish that is not finished.
    // Found now, it costs no sealing; the file is created exclusively later.
    if let Some(taken) = args
        .resume_state
        .as_deref()
        .map(Path::new)
        .filter(|path| path.exists())
    {
        return Err(seal_resume::exists_already(taken));
    }

    // The two modes differ only in which key material protects the content.
    // Sealing is local, and the plaintext is dropped as soon as it is sealed.
    let (prepared, to_self) = match &mode {
        SealMode::Recipients => {
            let recipients = resolve_recipients(args, seed.as_deref())?;
            enforce_capacity(
                &recipients,
                &hash_algs,
                args.file.len(),
                args.sign,
                supersedes.is_some(),
            )?;
            let contents = read_files(&args.file)?;
            let input = SealPrepareInput::new(
                contents.iter().map(|c| SealPrepareItem::new(c)).collect(),
                recipients.keys,
            )
            .with_kem(recipients.kem)
            .with_hash_algs(sdk_hash_algs);
            let prepared =
                seal_prepare(&input).map_err(|e| gateway.error(PublishHelperError::from(e)))?;
            (AnyPreparedSeal::Recipient(prepared), recipients.to_self)
        }
        SealMode::Passphrase(passphrase) => {
            // The capacity gate is shaped by recipient slots, and a passphrase
            // envelope carries none; the gateway enforces the record cap
            // regardless, so there is nothing to refuse here.
            let contents = read_files(&args.file)?;
            let mut input = PassphraseSealPrepareInput::new(
                contents.iter().map(|c| SealPrepareItem::new(c)).collect(),
                passphrase.as_str(),
            )
            .with_hash_algs(sdk_hash_algs)
            .with_params(kdf_params);
            let prepared = passphrase_seal_prepare(&input);
            // The SDK takes the passphrase as a plain string: wipe that copy.
            input.passphrase.zeroize();
            let prepared = prepared.map_err(|e| gateway.error(PublishHelperError::from(e)))?;
            (AnyPreparedSeal::Passphrase(prepared), false)
        }
    };

    let resume_path = args.resume_state.as_deref().map_or_else(
        || seal_resume::default_resume_path(&prepared),
        PathBuf::from,
    );
    Ok(SealedRun {
        header: ResumeHeader {
            files: args.file.clone(),
            supersedes,
            signer_ed25519: signer
                .as_ref()
                .map(|signer| bytes_to_hex(&signer.signer_pubkey())),
            to_self,
            gateway_base_url: gateway.base_url().to_string(),
            // The order reads the limit; it is filled in once the order is
            // open.
            max_usd_micros: None,
            hash_algs: hash_alg_ids(&hash_algs),
        },
        gateway,
        prepared,
        signer,
        resume_path,
        continued: None,
    })
}

/// Hold the sealed content against the user's own files: every file must
/// still have the digests the record will claim for it. This is what keeps
/// a resume file from publishing a record about other content under this
/// account, and it runs before any request and before anything is signed.
///
/// It shows that the record names the user's files. It cannot show that the
/// ciphertext is the encryption of those files: opening it takes a key of a
/// recipient, or the passphrase, and neither is here. That is the reason a
/// resume file is to be continued by the one who made it.
///
/// A file that cannot be read is a refusal, never a silent pass, unless
/// `skip` (`--skip-plaintext-recheck`) waives the check.
///
/// # Errors
///
/// Returns [`CliError`] (exit `4`) when a file cannot be read, is hashed
/// under an algorithm this program does not know, or has other digests.
fn check_files(items: &[SealedItem], files: &[String], skip: bool) -> Result<(), CliError> {
    if skip {
        return Ok(());
    }
    for (item, path) in items.iter().zip(files) {
        let digests = dual_hash_file(Path::new(path)).map_err(|e| {
            CliError::input(format!(
                "seal --resume: cannot compare the sealed content with {}: {e}. If the files \
                 are not here any more, --skip-plaintext-recheck goes on without the \
                 comparison; then nothing shows that the record is about your files.",
                Foreign::from(path)
            ))
        })?;
        for (alg_id, expected) in &item.hashes {
            let alg = ContentHashAlg::parse(alg_id).ok_or_else(|| {
                CliError::input(format!(
                    "seal --resume: {} is sealed under the hash algorithm {}, which this \
                     program does not know",
                    Foreign::from(path),
                    Foreign::from(alg_id)
                ))
            })?;
            if digests.digest(alg).as_slice() != expected.as_slice() {
                return Err(CliError::input(format!(
                    "seal --resume: {} no longer matches the sealed content (its {alg_id} hash \
                     differs): this resume file is not about your files as they are now. \
                     Refusing to publish a record for content you did not seal.",
                    Foreign::from(path)
                )));
            }
        }
    }
    Ok(())
}

/// Say what a continued run is about to do, on stderr, before any request
/// and before the price is asked about: the parts of the resume file that
/// the comparison with the user's files cannot vouch for (the gateway, the
/// supersedes link, the signer) are then seen instead of trusted.
///
/// That is what the summary is for, so a quiet run prints those lines too,
/// the line that says the files were not compared, and the upload that is
/// continued: the file names its session, and what the gateway stored of it
/// is taken over. What is stored already, and the list of items, is progress
/// and is left out.
fn print_resume_summary(
    args: &SealArgs,
    gateway: &ServiceGateway,
    header: &ResumeHeader,
    prepared: &AnyPreparedSeal,
    items: &[SealedItem],
    continued: &Continued,
) {
    let short = |digest: &[u8]| {
        let hex = bytes_to_hex(digest);
        format!("{}…", &hex[..hex.len().min(16)])
    };
    errln!("seal --resume: going on with this sealed publish:");
    errln!("  gateway:     {}", gateway.base_url());
    let sealed = sealed_to(prepared, header.to_self);
    if sealed.kem == PASSPHRASE_KEM_DISPLAY {
        errln!("  sealed to:   a passphrase");
    } else {
        errln!(
            "  sealed to:   {} recipient(s), {}{}",
            sealed.recipient_count,
            sealed.kem,
            if sealed.to_self {
                ", you among them"
            } else {
                ""
            }
        );
    }
    errln!(
        "  supersedes:  {}",
        Foreign::new(header.supersedes.as_deref().unwrap_or("none"))
    );
    match &header.signer_ed25519 {
        Some(pubkey) => errln!("  signed:      yes (signer {})", Foreign::from(pubkey)),
        None => errln!("  signed:      no"),
    }
    if let Some(limit) = header
        .max_usd_micros
        .filter(|_| args.payment.max_usd.is_none())
    {
        errln!(
            "  limit:       {} (given to the first run; --max-usd names another)",
            format_usd_micros(&limit.to_string())
        );
    }
    if args.skip_plaintext_recheck {
        errln!("  files:       NOT compared with the sealed content (--skip-plaintext-recheck)");
    }
    let unfinished = |item: &SealedItem| {
        continued
            .upload_session
            .as_ref()
            .filter(|session| session.item_id == item.id)
    };
    if let Some((session, path)) = items
        .iter()
        .zip(&header.files)
        .find_map(|(item, path)| Some((unfinished(item)?, path)))
    {
        errln!(
            "  unfinished:  the upload of {}, continued in session {}",
            Foreign::from(path),
            Foreign::from(&session.session_id)
        );
    }
    let stored = |item: &SealedItem| {
        continued
            .uploads
            .iter()
            .find(|receipt| receipt.item_id == item.id)
    };
    noteln!(
        "  stored:      {} of {} item(s)",
        items.iter().filter(|item| stored(item).is_some()).count(),
        items.len()
    );
    noteln!("  items:");
    for (index, (item, path)) in items.iter().zip(&header.files).enumerate() {
        let digests: Vec<String> = item
            .hashes
            .iter()
            .map(|(alg, digest)| format!("{alg} {}", short(digest)))
            .collect();
        let state = match stored(item) {
            Some(receipt) => format!("stored at {}", Foreign::from(&receipt.uri)),
            None if unfinished(item).is_some() => "upload unfinished, it is continued".to_string(),
            None => "not stored yet".to_string(),
        };
        noteln!(
            "    {}. {}  {}  {state}",
            index + 1,
            Foreign::from(path),
            digests.join("  ")
        );
    }
}

/// Read the resume file of an earlier run and make sure this run may go on
/// with it. Nothing is sent anywhere yet.
///
/// # Errors
///
/// Returns [`CliError`] with the mapped exit code (see the module docs).
fn continued_run(args: &SealArgs, resume_path: &Path) -> Result<SealedRun, CliError> {
    reject_resume_input_flags(args)?;
    let (file, contents) = ResumeFile::open(resume_path)?;
    let ResumeContents {
        header,
        prepared,
        uploads,
        upload_session,
    } = contents;
    let items = sealed_items(&prepared, &header.hash_algs);
    check_files(&items, &header.files, args.skip_plaintext_recheck)?;

    // A continued publish keeps its signer. The seed is never written
    // anywhere, so it is given again, and it must own the key the first run
    // signed with: the record would be another one otherwise.
    let signer = match &header.signer_ed25519 {
        None => None,
        Some(expected) => {
            let seed = read_seed(args)?.ok_or_else(|| {
                CliError::input(
                    "seal --resume: the record of this publish is signed, so the seed of its \
                     signer is needed again: pass --seed-file or --seed-stdin, or set \
                     CARDANOWALL_SEED. A seed is never written to the resume file.",
                )
            })?;
            let signer = signer_from_seed(seed.as_slice())
                .map_err(|e| CliError::input(format!("seal --resume: --seed {e}")))?;
            if bytes_to_hex(&signer.signer_pubkey()) != *expected {
                return Err(CliError::input(format!(
                    "seal --resume: this publish was started with the signer {}, and the seed \
                     of this run owns another key. A continued publish keeps its signer.",
                    Foreign::from(expected)
                )));
            }
            Some(signer)
        }
    };

    // The gateway comes from the options, the environment or the profile,
    // as in any run. The address in the file only has to be that one.
    let gateway = service_gateway::resolve(&args.gateway, "seal", &SystemSecretEnv)?;
    seal_resume::check_gateway_target(gateway.address(), &header)?;

    let continued = Continued {
        file,
        uploads,
        upload_session,
    };
    print_resume_summary(args, &gateway, &header, &prepared, &items, &continued);
    Ok(SealedRun {
        gateway,
        prepared,
        signer,
        header,
        resume_path: resume_path.to_path_buf(),
        continued: Some(continued),
    })
}

/// The price request for a sealed record of either kind.
fn quote_input<'a, P>(
    prepared: &'a P,
    signer: Option<&'a dyn Signer>,
    supersedes: Option<&str>,
) -> QuotePreparedSealInput<'a, P> {
    let mut input = QuotePreparedSealInput::new(prepared);
    input.signer = signer;
    input.supersedes = supersedes.map(str::to_string);
    input
}

/// What a submit is given besides the sealed content.
struct SubmitParts<'a> {
    signer: Option<&'a dyn Signer>,
    supersedes: Option<&'a str>,
    chunk_bytes: Option<u64>,
    /// The price that was agreed to.
    approved: &'a Approved,
    /// What an earlier run stored.
    uploaded: Vec<UploadReceipt>,
    /// The upload an earlier run left unfinished.
    upload_session: Option<SealedUploadSession>,
    /// Puts the session of an upload in chunks on record.
    on_upload_session: &'a UploadSessionCallback<'a>,
    /// Puts each finished upload on record.
    on_uploaded: &'a UploadedCallback<'a>,
}

/// The submit of a sealed record of either kind.
fn submit_input<'a, P>(prepared: &'a P, parts: SubmitParts<'a>) -> SubmitSealedInput<'a, P> {
    let mut input = SubmitSealedInput::new(prepared);
    input.signer = parts.signer;
    input.max_usd_micros = Some(parts.approved.limit_usd_micros());
    input.quote = Some(parts.approved.quote());
    input.supersedes = parts.supersedes.map(str::to_string);
    input.chunk_bytes = parts.chunk_bytes;
    input.uploaded = parts.uploaded;
    input.upload_session = parts.upload_session;
    input.on_upload_session = Some(parts.on_upload_session);
    input.on_uploaded = Some(parts.on_uploaded);
    input
}

/// Steps 2 to 8 of the order for a sealed publish, new or continued, to
/// recipients or to a passphrase.
fn publish(args: &SealArgs, run: SealedRun) -> Result<(), CliError> {
    let SealedRun {
        gateway,
        prepared,
        signer,
        mut header,
        resume_path,
        continued,
    } = run;
    let gateway = &gateway;
    let prepared = &prepared;
    let signer = signer.as_ref().map(|signer| signer as &dyn Signer);

    let order = {
        // A new run proves that its resume file can be written. A continued
        // run holds its file open already.
        let mut outputs = Vec::new();
        if continued.is_none() {
            outputs.push(OutputLocation::File {
                option: "the resume file (--resume-state)",
                path: &resume_path,
            });
        }
        if let Some(path) = args.receipt_out.as_deref() {
            outputs.push(OutputLocation::File {
                option: "--receipt-out",
                path: Path::new(path),
            });
        }
        // No output may be a file that was sealed, one that holds a secret,
        // or the resume file a continued run holds: the receipt would
        // replace it.
        let mut inputs: Vec<InputFile<'_>> = header
            .files
            .iter()
            .map(|file| InputFile {
                option: "the sealed file",
                path: Path::new(file),
            })
            .collect();
        inputs.extend(inputs_named_by([
            ("--seed-file", &args.seed_file),
            ("--passphrase-file", &args.passphrase_file),
            ("--api-key-file", &args.gateway.api_key_file),
        ]));
        if continued.is_some() {
            inputs.push(InputFile {
                option: "--resume",
                path: &resume_path,
            });
        }
        Order::open(
            gateway,
            Terms {
                command: "seal",
                payment: &args.payment,
                kept_max_usd_micros: header.max_usd_micros,
                wait: Some(args.wait),
                timeout_seconds: args.timeout,
                json: args.json,
            },
            &outputs,
            &inputs,
        )?
    };
    // A run that continues this one is held to the same limit.
    header.max_usd_micros = order.max_usd_micros();
    let header = &header;

    let items = sealed_items(prepared, &header.hash_algs);
    let (file, uploaded, upload_session) = match continued {
        Some(continued) => (
            OnceCell::from(continued.file),
            continued.uploads,
            continued.upload_session,
        ),
        None => (OnceCell::new(), Vec::new(), None),
    };
    let resume = Resume {
        path: resume_path,
        file,
        header,
        prepared,
        gateway,
    };
    let mut report = SealReport {
        args,
        sealed: sealed_to(prepared, header.to_self),
        files: &header.files,
        items: &items,
        signer_pubkey_hex: header.signer_ed25519.as_deref(),
        passphrase_kdf: prepared.as_passphrase().and_then(passphrase_kdf),
        gateway_base_url: gateway.base_url(),
        resume: &resume,
    };
    let supersedes = header.supersedes.as_deref();
    let files = items
        .iter()
        .map(|item| FileToStore {
            bytes: item.ciphertext_bytes,
            charged_usd_micros: uploaded
                .iter()
                .find(|receipt| receipt.item_id == item.id)
                .and_then(|receipt| receipt.charged_usd_micros),
        })
        .collect();
    let record = SealedRecord {
        record_bytes_at_most: record_bytes_at_most(prepared, header),
        files,
        quote: Box::new(|| match prepared {
            AnyPreparedSeal::Recipient(prepared) => gateway
                .poe()
                .quote_prepared_seal(&quote_input(prepared, signer, supersedes)),
            AnyPreparedSeal::Passphrase(prepared) => gateway
                .poe()
                .quote_prepared_passphrase_seal(&quote_input(prepared, signer, supersedes)),
        }),
        submit: Box::new(|approved| {
            // The SDK sends the first chunk only after this returned: a run
            // that is killed in the middle of a long upload leaves behind
            // what a later run needs to go on with it.
            let record_session = |session: &SealedUploadSession| {
                resume
                    .upload_session(session)
                    .map_err(UploadedCallbackError::from)
            };
            // The SDK starts the next upload, or the publish, only after
            // this returned: an upload that is paid for is on disk first.
            let record_upload = |receipt: &UploadReceipt| {
                resume
                    .uploaded(receipt)
                    .map_err(UploadedCallbackError::from)
            };
            let parts = SubmitParts {
                signer,
                supersedes,
                chunk_bytes: args.chunk_bytes,
                approved,
                uploaded,
                upload_session,
                on_upload_session: &record_session,
                on_uploaded: &record_upload,
            };
            match prepared {
                AnyPreparedSeal::Recipient(prepared) => {
                    gateway.poe().submit_sealed(&submit_input(prepared, parts))
                }
                AnyPreparedSeal::Passphrase(prepared) => gateway
                    .poe()
                    .submit_passphrase_sealed(&submit_input(prepared, parts)),
            }
        }),
        refused: Box::new(|error, unanswered| resume.refused(gateway, error, unanswered, &items)),
    };
    order.publish_sealed(record, &mut report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_args() -> SealArgs {
        SealArgs {
            file: vec!["/nonexistent".to_string()],
            to: vec![],
            to_self: false,
            passphrase: None,
            passphrase_file: None,
            passphrase_stdin: false,
            passphrase_m: None,
            passphrase_t: None,
            passphrase_p: None,
            hash_alg: vec![],
            supersedes: None,
            sign: false,
            seed: None,
            seed_file: None,
            seed_stdin: false,
            gateway: GatewayOptions::default(),
            wait: WaitTargetArg::Confirmed,
            timeout: 600,
            payment: PaymentArgs::default(),
            receipt_out: None,
            chunk_bytes: None,
            json: false,
            resume: None,
            resume_state: None,
            skip_plaintext_recheck: false,
        }
    }

    /// Encode a raw public key as its age recipient string.
    fn age_recipient(kem: RecipientKem, key: &[u8]) -> String {
        let hrp = match kem {
            RecipientKem::X25519 => "age",
            RecipientKem::MlKem768X25519 => "age1pqc",
        };
        cardanowall::recipient::bech32_encode_no_limit(hrp, key).unwrap()
    }

    fn x25519_recipient(seed_byte: u8) -> String {
        let key = derive_x25519_keypair(&[seed_byte; 32]).unwrap().public_key;
        age_recipient(RecipientKem::X25519, &key)
    }

    fn xwing_recipient(seed_byte: u8) -> String {
        let key = derive_mlkem768x25519_keypair(&[seed_byte; 32])
            .unwrap()
            .public_key;
        age_recipient(RecipientKem::MlKem768X25519, &key)
    }

    #[test]
    fn mixed_kem_recipients_are_refused_not_downgraded() {
        let mut args = base_args();
        args.to = vec![x25519_recipient(1), xwing_recipient(2)];
        let err = resolve_recipients(&args, None).unwrap_err();
        assert_eq!(err.code, 4);
        assert!(err.message.contains("forbids mixed-KEM"), "{}", err.message);
    }

    #[test]
    fn kem_follows_the_recipients_and_defaults_to_hybrid_for_self_only() {
        let mut classical = base_args();
        classical.to = vec![x25519_recipient(1), x25519_recipient(2)];
        let set = resolve_recipients(&classical, None).unwrap();
        assert_eq!(set.kem, SealedKemChoice::X25519);
        assert_eq!(set.keys.len(), 2);

        let mut hybrid = base_args();
        hybrid.to = vec![xwing_recipient(3)];
        assert_eq!(
            resolve_recipients(&hybrid, None).unwrap().kem,
            SealedKemChoice::Mlkem768X25519
        );

        // Self-only sealing takes the product's post-quantum-safe default and
        // derives the X-Wing key from the seed.
        let seed = [7u8; 32];
        let mut self_only = base_args();
        self_only.to_self = true;
        let set = resolve_recipients(&self_only, Some(&seed)).unwrap();
        assert_eq!(set.kem, SealedKemChoice::Mlkem768X25519);
        assert_eq!(
            set.keys,
            vec![derive_mlkem768x25519_keypair(&seed)
                .unwrap()
                .public_key
                .to_vec()]
        );
    }

    #[test]
    fn to_self_matches_the_recipients_kem_and_dedupes() {
        let seed = [7u8; 32];
        // Classical recipients → the self slot is the seed's x25519 key.
        let mut args = base_args();
        args.to = vec![x25519_recipient(1)];
        args.to_self = true;
        let set = resolve_recipients(&args, Some(&seed)).unwrap();
        assert_eq!(set.kem, SealedKemChoice::X25519);
        assert_eq!(set.keys.len(), 2);
        assert_eq!(
            set.keys[1],
            derive_x25519_keypair(&seed).unwrap().public_key.to_vec()
        );

        // Pasting your own address alongside --to-self yields ONE slot.
        let self_addr = age_recipient(
            RecipientKem::X25519,
            &derive_x25519_keypair(&seed).unwrap().public_key,
        );
        let mut folded = base_args();
        folded.to = vec![self_addr];
        folded.to_self = true;
        assert_eq!(
            resolve_recipients(&folded, Some(&seed)).unwrap().keys.len(),
            1
        );

        // --to-self without a seed is an input error.
        let mut no_seed = base_args();
        no_seed.to_self = true;
        assert_eq!(resolve_recipients(&no_seed, None).unwrap_err().code, 4);
    }

    #[test]
    fn empty_recipient_set_is_refused() {
        let args = base_args();
        assert_eq!(resolve_recipients(&args, None).unwrap_err().code, 4);
    }

    #[test]
    fn capacity_gate_refuses_oversized_hybrid_sets_before_any_network() {
        // 11 hybrid recipients fit a one-item record (even signed); 12 exceed
        // the budget.
        let sha2 = [ContentHashAlg::Sha2_256];
        let fits = RecipientSet {
            kem: SealedKemChoice::Mlkem768X25519,
            keys: vec![vec![0u8; 1216]; 11],
            to_self: false,
        };
        enforce_capacity(&fits, &sha2, 1, true, false).unwrap();
        let too_many = RecipientSet {
            kem: SealedKemChoice::Mlkem768X25519,
            keys: vec![vec![0u8; 1216]; 12],
            to_self: false,
        };
        let err = enforce_capacity(&too_many, &sha2, 1, false, false).unwrap_err();
        assert_eq!(err.code, 4);
        assert!(err.message.contains("recipient"), "{}", err.message);
        // Classical capacity is far higher: 144 fit even signed.
        let classical = RecipientSet {
            kem: SealedKemChoice::X25519,
            keys: vec![vec![0u8; 32]; 144],
            to_self: false,
        };
        enforce_capacity(&classical, &sha2, 1, true, false).unwrap();
        let classical_over = RecipientSet {
            kem: SealedKemChoice::X25519,
            keys: vec![vec![0u8; 32]; 160],
            to_self: false,
        };
        assert_eq!(
            enforce_capacity(&classical_over, &sha2, 1, true, false)
                .unwrap_err()
                .code,
            4
        );
    }

    #[test]
    fn capacity_gate_charges_every_item_a_full_slot_set() {
        // Each item repeats the whole recipient slot set, so the budget is
        // spent per item × per recipient: 2 items × 5 hybrid slots fit, while
        // 4 items × 3 hybrid slots (12 in total) do not.
        let sha2 = [ContentHashAlg::Sha2_256];
        let five = RecipientSet {
            kem: SealedKemChoice::Mlkem768X25519,
            keys: vec![vec![0u8; 1216]; 5],
            to_self: false,
        };
        enforce_capacity(&five, &sha2, 2, true, false).unwrap();
        let three = RecipientSet {
            kem: SealedKemChoice::Mlkem768X25519,
            keys: vec![vec![0u8; 1216]; 3],
            to_self: false,
        };
        let err = enforce_capacity(&three, &sha2, 4, false, false).unwrap_err();
        assert_eq!(err.code, 4);
        assert!(err.message.contains("item"), "{}", err.message);
    }

    /// Resolve the `--hash-alg` argv the way `run` does, then map it to the SDK
    /// enum the prepare builders take — the exact path a co-hashed seal walks.
    fn sdk_algs(values: &[&str]) -> Vec<SupportedHashAlg> {
        let owned: Vec<String> = values.iter().map(|s| (*s).to_string()).collect();
        resolve_content_hash_algs(&owned, "seal")
            .unwrap()
            .iter()
            .map(|alg| alg.to_sdk())
            .collect()
    }

    #[test]
    fn recipient_seal_co_hashes_every_item_under_each_hash_alg() {
        let content = b"sealed co-hash content";
        let recipient = derive_x25519_keypair(&[1u8; 32])
            .unwrap()
            .public_key
            .to_vec();
        let input = SealPrepareInput::new(vec![SealPrepareItem::new(content)], vec![recipient])
            .with_kem(SealedKemChoice::X25519)
            .with_hash_algs(sdk_algs(&["sha2-256", "blake2b-256"]));
        let prepared = seal_prepare(&input).unwrap();

        // The prepared item carries the full multi-entry hashes map bound into
        // the envelope, each digest the SDK primitive over the plaintext.
        let hashes = prepared.items()[0].hashes();
        assert_eq!(hashes.len(), 2);
        assert_eq!(
            hashes.get("sha2-256").map(Vec::as_slice),
            Some(cardanowall::hash::sha256(content).as_slice())
        );
        assert_eq!(
            hashes.get("blake2b-256").map(Vec::as_slice),
            Some(cardanowall::hash::blake2b256(content).as_slice())
        );
    }

    #[test]
    fn passphrase_seal_co_hashes_every_item_under_each_hash_alg() {
        let content = b"passphrase co-hash content";
        let input = PassphraseSealPrepareInput::new(
            vec![SealPrepareItem::new(content)],
            "correct horse battery staple".to_string(),
        )
        .with_hash_algs(sdk_algs(&["blake2b-256", "sha2-256"]));
        let prepared = passphrase_seal_prepare(&input).unwrap();

        let hashes = prepared.items()[0].hashes();
        assert_eq!(hashes.len(), 2);
        assert_eq!(
            hashes.get("sha2-256").map(Vec::as_slice),
            Some(cardanowall::hash::sha256(content).as_slice())
        );
        assert_eq!(
            hashes.get("blake2b-256").map(Vec::as_slice),
            Some(cardanowall::hash::blake2b256(content).as_slice())
        );
    }

    #[test]
    fn default_seal_stays_byte_identical_to_the_pre_co_hash_builder() {
        // No --hash-alg resolves to the lone sha2-256, so the CLI wiring must
        // leave a default seal's hashes map exactly the one-entry claim a seal
        // published before co-hashing already anchors.
        let content = b"default sealed content";
        let recipient = derive_x25519_keypair(&[2u8; 32])
            .unwrap()
            .public_key
            .to_vec();

        let wired =
            SealPrepareInput::new(vec![SealPrepareItem::new(content)], vec![recipient.clone()])
                .with_kem(SealedKemChoice::X25519)
                .with_hash_algs(sdk_algs(&[]));
        let wired_hashes = seal_prepare(&wired).unwrap().items()[0].hashes().clone();

        // The untouched builder, exactly as the command wrote it before the
        // flag existed. The envelope is randomized so the two ciphertexts
        // differ, but the deterministic hashes map must not.
        let default_builder =
            SealPrepareInput::new(vec![SealPrepareItem::new(content)], vec![recipient])
                .with_kem(SealedKemChoice::X25519);
        let default_hashes = seal_prepare(&default_builder).unwrap().items()[0]
            .hashes()
            .clone();

        assert_eq!(wired_hashes, default_hashes);
        assert_eq!(wired_hashes.len(), 1);
        assert_eq!(
            wired_hashes.get("sha2-256").map(Vec::as_slice),
            Some(cardanowall::hash::sha256(content).as_slice())
        );
    }

    #[test]
    fn capacity_estimate_grows_with_each_co_hash_alg() {
        // A second co-hash entry widens every item, so the estimate the quote
        // is sized from must rise with the algorithm list — a co-hashed seal
        // that priced on a single hash would under-quote.
        let set = RecipientSet {
            kem: SealedKemChoice::X25519,
            keys: vec![vec![0u8; 32]; 2],
            to_self: false,
        };
        let single = enforce_capacity(&set, &[ContentHashAlg::Sha2_256], 1, false, false).unwrap();
        let dual = enforce_capacity(
            &set,
            &[ContentHashAlg::Sha2_256, ContentHashAlg::Blake2b256],
            1,
            false,
            false,
        )
        .unwrap();
        assert!(
            dual > single,
            "co-hash estimate {dual} must exceed single-hash {single}"
        );
    }

    #[test]
    fn capacity_estimate_accounts_for_supersedes() {
        // A supersedes link widens the record, so the estimate must include it —
        // a boundary-sized supersede that priced without the link would pass the
        // local gate then fail at quote/publish.
        let set = RecipientSet {
            kem: SealedKemChoice::X25519,
            keys: vec![vec![0u8; 32]; 2],
            to_self: false,
        };
        let plain = enforce_capacity(&set, &[ContentHashAlg::Sha2_256], 1, false, false).unwrap();
        let superseding =
            enforce_capacity(&set, &[ContentHashAlg::Sha2_256], 1, false, true).unwrap();
        assert!(
            superseding > plain,
            "supersede estimate {superseding} must exceed non-supersede {plain}"
        );
    }

    #[test]
    fn unknown_hash_alg_is_rejected_like_submit() {
        // The flag shares submit's resolver, so an unregistered algorithm is
        // the same exit-4 input error, prefixed for this command.
        let err = resolve_content_hash_algs(&["md5".to_string()], "seal").unwrap_err();
        assert_eq!(err.code, 4);
        assert!(err.message.starts_with("seal:"), "{}", err.message);
        assert!(err.message.contains("sha2-256"), "{}", err.message);
    }

    #[test]
    fn passphrase_kdf_params_resolve_default_custom_and_reject_below_floor() {
        // A --passphrase-* override on a recipient seal is a usage error; with
        // no override a recipient seal resolves the (unused) default.
        let recipients = SealMode::Recipients;
        assert_eq!(
            resolve_passphrase_kdf_params(&base_args(), &recipients).unwrap(),
            PassphraseKdfParams::default()
        );
        let mut override_on_recipients = base_args();
        override_on_recipients.passphrase_m = Some(131_072);
        assert_eq!(
            resolve_passphrase_kdf_params(&override_on_recipients, &recipients)
                .unwrap_err()
                .code,
            4
        );

        // A passphrase seal defaults to the producer default unchanged, and
        // custom overrides pass through per field.
        let passphrase = SealMode::Passphrase(Zeroizing::new("pw".to_string()));
        assert_eq!(
            resolve_passphrase_kdf_params(&base_args(), &passphrase).unwrap(),
            PassphraseKdfParams::default()
        );
        let mut custom = base_args();
        custom.passphrase_m = Some(131_072);
        custom.passphrase_t = Some(5);
        custom.passphrase_p = Some(2);
        assert_eq!(
            resolve_passphrase_kdf_params(&custom, &passphrase).unwrap(),
            PassphraseKdfParams {
                m: 131_072,
                t: 5,
                p: 2
            }
        );

        // Each parameter below its registry floor is refused.
        for (m, t, p) in [(1024u32, 3u32, 4u32), (65_536, 2, 4), (65_536, 3, 0)] {
            let mut below = base_args();
            below.passphrase_m = Some(m);
            below.passphrase_t = Some(t);
            below.passphrase_p = Some(p);
            let err = resolve_passphrase_kdf_params(&below, &passphrase).unwrap_err();
            assert_eq!(err.code, 4, "m={m} t={t} p={p}");
            assert!(err.message.contains("floor"), "{}", err.message);
        }
    }

    #[test]
    fn passphrase_seal_binds_custom_kdf_params_into_the_record() {
        use cardanowall::client::passphrase_sealed_record;
        use cardanowall::poe_standard::EncryptionEnvelope;

        // Custom cost parameters (memory held at the floor to keep the KDF
        // cheap; t and p differ from the defaults) must land in the assembled
        // record's on-chain `passphrase.params` block, byte for byte.
        let custom = PassphraseKdfParams {
            m: 65_536,
            t: 4,
            p: 2,
        };
        let prepared = passphrase_seal_prepare(
            &PassphraseSealPrepareInput::new(
                vec![SealPrepareItem::new(b"kdf params content")],
                "correct horse battery staple".to_string(),
            )
            .with_params(custom),
        )
        .unwrap();
        let uri = format!("ar://{}", "A".repeat(43));
        let record = passphrase_sealed_record(&prepared, std::slice::from_ref(&uri), None).unwrap();
        let items = record.items.expect("record carries items");
        let EncryptionEnvelope::Scheme1(enc) = items[0].enc.as_ref().expect("item is sealed")
        else {
            panic!("expected a scheme-1 envelope");
        };
        let params = &enc.passphrase.as_ref().expect("passphrase block").params;
        assert_eq!(
            params,
            &vec![
                ("m".to_string(), 65_536u64),
                ("t".to_string(), 4u64),
                ("p".to_string(), 2u64),
            ]
        );
    }

    #[test]
    fn seal_args_debug_redacts_seed_and_api_key() {
        let mut args = base_args();
        args.seed = Some(Zeroizing::new("ab".repeat(32)));
        args.gateway.api_key = Some("super-secret-bearer".to_string());
        args.passphrase = Some(Zeroizing::new("correct horse battery staple".to_string()));
        let rendered = format!("{args:?}");
        assert!(!rendered.contains(&"ab".repeat(32)));
        assert!(!rendered.contains("super-secret-bearer"));
        assert!(!rendered.contains("correct horse battery staple"));
        assert!(rendered.contains("[redacted]"));
        // The non-secret passphrase source fields still print.
        assert!(rendered.contains("passphrase_stdin"));
    }

    #[test]
    fn passphrase_and_recipients_are_mutually_exclusive() {
        use crate::secret::test_support::FakeSecretEnv;

        // --passphrase alongside --to.
        let mut via_to = base_args();
        via_to.passphrase = Some(Zeroizing::new("correct horse battery staple".to_string()));
        via_to.to = vec![x25519_recipient(1)];
        let err = select_seal_mode(&via_to, &FakeSecretEnv::default()).unwrap_err();
        assert_eq!(err.code, 4);
        assert!(err.message.contains("not both"), "{}", err.message);

        // --passphrase alongside --to-self.
        let mut via_to_self = base_args();
        via_to_self.passphrase = Some(Zeroizing::new("correct horse battery staple".to_string()));
        via_to_self.to_self = true;
        assert_eq!(
            select_seal_mode(&via_to_self, &FakeSecretEnv::default())
                .unwrap_err()
                .code,
            4
        );

        // An env-sourced passphrase conflicts exactly the same as an argv one.
        let mut via_env = base_args();
        via_env.to = vec![x25519_recipient(1)];
        let env = FakeSecretEnv {
            vars: std::collections::HashMap::from([(
                "CARDANOWALL_PASSPHRASE".to_string(),
                "correct horse battery staple".to_string(),
            )]),
            ..FakeSecretEnv::default()
        };
        assert_eq!(select_seal_mode(&via_env, &env).unwrap_err().code, 4);
    }

    #[test]
    fn passphrase_alone_selects_passphrase_mode() {
        use crate::secret::test_support::FakeSecretEnv;

        let mut args = base_args();
        args.passphrase = Some(Zeroizing::new("correct horse battery staple".to_string()));
        match select_seal_mode(&args, &FakeSecretEnv::default()).unwrap() {
            SealMode::Passphrase(passphrase) => {
                assert_eq!(&*passphrase, "correct horse battery staple");
            }
            SealMode::Recipients => panic!("expected passphrase mode"),
        }
    }

    #[test]
    fn no_passphrase_source_selects_recipient_mode() {
        use crate::secret::test_support::FakeSecretEnv;

        let args = base_args();
        match select_seal_mode(&args, &FakeSecretEnv::default()).unwrap() {
            SealMode::Recipients => {}
            SealMode::Passphrase(_) => panic!("expected recipient mode"),
        }
    }
}
