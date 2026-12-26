//! `inbox decrypt`: verify the record of a transaction as a recipient and
//! write the content of the items the credentials open.
//!
//! The command is a shell over the SDK's verifier. The transaction comes from
//! the chain through explorers, the verifier checks the record with the
//! credentials as its keyring, and each plaintext it hands over (only after
//! the plaintext matched every digest the item commits to) is written out at
//! once. What the run found is the verifier's report; this module adds where
//! each item's content went.
//!
//! Two questions are answered before any content is fetched, from the
//! record alone. Which items the credentials could open: stdout takes the
//! content of exactly one item, and an item named with `--item` must be one
//! the credentials fit. And whether a signature of the record is wrong: then
//! no content is written at all, because the record claims an author it
//! cannot show. An item that fails on its own (its content cannot be fetched
//! or is not what the record names) does not hold back the others: each is
//! written once its own digests held.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::Path;
use std::time::Instant;

use cardanowall::poe_standard::{
    validate_poe_record, EncryptionEnvelope, ErrorCode, ItemEntry, PathSegment, PoeRecord,
    Severity, ValidateResult, ValidatorOptions, ValidatorRole,
};
use cardanowall::sealed_poe::{
    ecies_sealed_poe_trial_decrypt, RecipientKeyBundle, RecipientSecretKeys, TrialDecryptResult,
};
use cardanowall::verifier::{
    record_body_carried_by, verify_record_signatures, verify_report_to_dict, verify_resolved,
    CallbackError, CardanoNetwork, CarriedRecordBody, Decryption, Profile, SigFailureReason,
    SignatureCheck, Verdict, VerifierIssue, VerifyReport, VerifyResolvedInput,
};
use clap::Args;
use serde::Serialize;
use zeroize::{Zeroize, Zeroizing};

use super::item_hashes_map;
use crate::commands::verifier_options::{
    self, answer_in_one_line, checked_tx_hash, exit_of, pretty_needs_json, resolve_failure, worse,
    ChainOptions, CiphertextOption, ContentOptions, PassphraseOptions, ThresholdOption,
};
use crate::inbox::identity::ResolvedIdentity;
use crate::inbox::{envelope_from_item, IdentitySource};
use crate::output::{stdout_bytes, stdout_json, Foreign};
use crate::secret::{resolve_secret_passphrase, SystemSecretEnv};
use crate::util::files::{self, Access};
use crate::util::CliError;
use crate::{errln, noteln};

const CMD: &str = "inbox decrypt";

const PASSPHRASE_OPENED_NOTHING: &str =
    "inbox decrypt: the passphrase opened no item of this record";

/// The most bytes one fetch may bring when `--max-fetch-bytes` is not given.
/// A ciphertext is held in memory whole while it is opened, so this is also
/// about the memory one item may take.
const MAX_FETCH_BYTES_DEFAULT: u64 = 1 << 30;

/// Arguments for `cardanowall inbox decrypt`. Every flattened group that
/// carries secret material redacts it in its own `Debug`.
#[derive(Debug, Args)]
pub struct InboxDecryptArgs {
    /// 64-hex Cardano transaction hash.
    pub tx_hash: String,
    /// write the content of this item only (its index in the record). The
    /// whole record is still verified.
    #[arg(long, value_name = "INDEX")]
    pub item: Option<usize>,
    /// write the content to this path. Without --item, and for a record of
    /// more than one item, it is a prefix: each item goes to
    /// `<out>.item-<N>.bin`. An existing file is never replaced. Without
    /// --out the content of exactly one item goes to stdout; a terminal gets
    /// it only when it is plain text.
    #[arg(long, value_name = "PATH")]
    pub out: Option<String>,
    /// how the chain is read.
    #[command(flatten)]
    pub chain: ChainOptions,
    /// the confirmation depth the transaction needs.
    #[command(flatten)]
    pub threshold: ThresholdOption,
    /// where content is fetched from, and how much of it.
    #[command(flatten)]
    pub content: ContentOptions,
    /// ciphertext read from files instead of the items' URIs.
    #[command(flatten)]
    pub ciphertext: CiphertextOption,
    /// The identity source (seed or recipient secret key; raw / file / stdin / env).
    #[command(flatten)]
    pub identity: IdentitySource,
    /// a passphrase, for items sealed to one.
    #[command(flatten)]
    pub passphrase: PassphraseOptions,
    /// emit machine-readable JSON (needs --out).
    #[arg(long)]
    pub json: bool,
    /// pretty-print JSON output.
    #[arg(long)]
    pub pretty: bool,
}

const STATUS_DECRYPTED: &str = "decrypted";
const STATUS_SKIPPED: &str = "skipped";
const STATUS_FAILED: &str = "failed";

/// What became of one item: whether its content was written and where, or
/// why not. `reason` is a code of the error registry where the verifier gave
/// one.
#[derive(Debug, Serialize)]
struct ItemOutcome {
    item_idx: usize,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    bytes_written_to: Option<String>,
    byte_count: Option<usize>,
}

/// The credentials of the run, wiped when it is over.
struct Credentials {
    bundle: Option<RecipientKeyBundle>,
    passphrase: Option<Zeroizing<String>>,
}

impl Drop for Credentials {
    fn drop(&mut self) {
        if let Some(bundle) = &mut self.bundle {
            bundle.x25519_private_keys.zeroize();
            bundle.mlkem768x25519_secret_seeds.zeroize();
        }
    }
}

impl Credentials {
    /// The keyring the verifier tries against every sealed item. A raw
    /// secret key stands for both key kinds with the same bytes, and goes in
    /// once.
    fn keyring(&self) -> Vec<Decryption> {
        let mut keys: Vec<&Vec<u8>> = Vec::new();
        if let Some(bundle) = &self.bundle {
            for key in bundle
                .x25519_private_keys
                .iter()
                .chain(&bundle.mlkem768x25519_secret_seeds)
            {
                if !keys.contains(&key) {
                    keys.push(key);
                }
            }
        }
        let mut keyring: Vec<Decryption> = keys
            .into_iter()
            .map(|key| Decryption::Recipient {
                recipient_secret_key: key.clone(),
            })
            .collect();
        if let Some(passphrase) = &self.passphrase {
            keyring.push(Decryption::Passphrase {
                passphrase: passphrase.to_string(),
            });
        }
        keyring
    }
}

/// How the key of an item is protected, as far as this command can use it.
enum KeyPath {
    Slots,
    Passphrase,
    /// Not sealed, or sealed in a way no credential of this command opens.
    None,
}

fn key_path(item: &ItemEntry) -> KeyPath {
    match item.enc.as_ref() {
        Some(EncryptionEnvelope::Scheme1(enc)) if enc.slots.is_some() => KeyPath::Slots,
        Some(EncryptionEnvelope::Scheme1(enc)) if enc.passphrase.is_some() => KeyPath::Passphrase,
        _ => KeyPath::None,
    }
}

/// Whether a slot of `item` accepts a key of the bundle, judged from the
/// record alone. An envelope the trial cannot read counts as one it accepts:
/// the verifier then says what is wrong with it.
fn a_slot_accepts(item: &ItemEntry, bundle: &RecipientKeyBundle) -> bool {
    let Some(envelope) = envelope_from_item(item) else {
        return true;
    };
    !matches!(
        ecies_sealed_poe_trial_decrypt(
            &envelope,
            &item_hashes_map(item),
            RecipientSecretKeys::Bundle(bundle),
            None,
        ),
        Ok(TrialDecryptResult::NoMatch)
    )
}

/// Whether the credentials could open `item`. Nothing is fetched: a slot
/// either accepts a key or does not, and which passphrase item a passphrase
/// opens is not known before its ciphertext is, so each of them counts.
fn could_open(item: &ItemEntry, credentials: &Credentials) -> bool {
    match key_path(item) {
        KeyPath::Slots => credentials
            .bundle
            .as_ref()
            .is_some_and(|bundle| a_slot_accepts(item, bundle)),
        KeyPath::Passphrase => credentials.passphrase.is_some(),
        KeyPath::None => false,
    }
}

/// What the record alone says about the request: which items the
/// credentials could open, and which of them the run was asked for.
struct Request {
    /// Per item: whether the credentials could open it.
    openable: Vec<bool>,
    /// Per item: whether it is sealed in a way a key or a passphrase opens.
    sealed: Vec<bool>,
    only: Option<usize>,
}

impl Request {
    fn of(items: &[ItemEntry], only: Option<usize>, credentials: &Credentials) -> Self {
        Self {
            openable: items
                .iter()
                .map(|item| could_open(item, credentials))
                .collect(),
            sealed: items
                .iter()
                .map(|item| !matches!(key_path(item), KeyPath::None))
                .collect(),
            only,
        }
    }

    /// Whether the content of the item at `index` is written when it opens.
    fn wants(&self, index: usize) -> bool {
        match self.only {
            Some(only) => only == index,
            None => self.openable.get(index).copied().unwrap_or(false),
        }
    }

    /// Whether a finding about the item at `index` is a finding about this
    /// run. A sealed item the credentials do not fit belongs to somebody
    /// else, and with `--item` the run is about that item alone.
    fn concerns(&self, index: usize) -> bool {
        match self.only {
            Some(only) => only == index,
            None => {
                self.openable.get(index).copied().unwrap_or(true)
                    || !self.sealed.get(index).copied().unwrap_or(true)
            }
        }
    }

    /// Settle what the options ask for before anything is fetched: the item
    /// `--item` names exists and the credentials fit it, and stdout is asked
    /// to take one item at most.
    fn check(
        &self,
        items: &[ItemEntry],
        to_stdout: bool,
        credentials: &Credentials,
    ) -> Result<(), CliError> {
        let Some(index) = self.only else {
            let openable = self.openable.iter().filter(|open| **open).count();
            if to_stdout && openable > 1 {
                return Err(CliError::input(format!(
                    "{CMD}: {openable} items of this record can be opened, and stdout takes \
                     exactly one. Pass --out <prefix> to write each to its own file, or --item \
                     <N> to pick one."
                )));
            }
            return Ok(());
        };
        let Some(item) = items.get(index) else {
            return Err(CliError::input(format!(
                "{CMD}: --item {index} is out of range: the record has {} item(s)",
                items.len()
            )));
        };
        match key_path(item) {
            KeyPath::None => Err(CliError::input(format!(
                "{CMD}: item {index} is not sealed in a way a key or a passphrase opens: there \
                 is nothing to decrypt"
            ))),
            KeyPath::Slots if credentials.bundle.is_none() => Err(CliError::input(format!(
                "{CMD}: item {index} is sealed to recipient keys: supply --seed or --secret-key"
            ))),
            KeyPath::Passphrase if credentials.passphrase.is_none() => {
                Err(CliError::input(format!(
                    "{CMD}: item {index} is sealed to a passphrase: supply --passphrase-file, \
                     --passphrase-stdin or CARDANOWALL_PASSPHRASE"
                )))
            }
            KeyPath::Slots if !self.openable[index] => Err(CliError::new(
                exit_of(ErrorCode::WrongRecipientKey),
                format!(
                    "{CMD}: {}: no slot of item {index} accepts your key, so nothing was fetched",
                    ErrorCode::WrongRecipientKey.code()
                ),
            )),
            KeyPath::Slots | KeyPath::Passphrase => Ok(()),
        }
    }
}

/// Where the content of the items goes.
struct Destination<'a> {
    out: Option<&'a str>,
    /// `--out` is a prefix: the run may write more than one item.
    prefix: bool,
}

impl Destination<'_> {
    fn path_of(&self, index: usize) -> Option<String> {
        self.out.map(|out| {
            if self.prefix {
                format!("{out}.item-{index}.bin")
            } else {
                out.to_string()
            }
        })
    }
}

fn file_exists_error(path: &str) -> CliError {
    CliError::input(format!(
        "{CMD}: refusing to overwrite existing file {}; remove it or choose a different --out",
        Foreign::from(path)
    ))
}

/// One item's content, written.
struct Written {
    to: String,
    bytes: usize,
}

/// Takes each plaintext the verifier hands over and writes it at once, so
/// that no item waits in memory for the others. A write that fails is kept
/// for the outcome and does not end the run: the other items are still
/// checked and written.
struct Sink<'a> {
    request: &'a Request,
    destination: Destination<'a>,
    stdout_is_terminal: bool,
    /// A signature of the record that is wrong. Such a record claims an
    /// author it cannot show, so nothing it carries is handed out.
    wrong_signature: Option<&'a SignatureCheck>,
    written: RefCell<BTreeMap<usize, Written>>,
    /// The items that opened and whose content was held back.
    withheld: RefCell<Vec<usize>>,
    failed: RefCell<BTreeMap<usize, CliError>>,
}

impl Sink<'_> {
    fn take(&self, index: usize, plaintext: &[u8]) {
        if !self.request.wants(index) {
            return;
        }
        if self.wrong_signature.is_some() {
            self.withheld.borrow_mut().push(index);
            return;
        }
        let stored = match self.destination.path_of(index) {
            Some(path) => write_new(&path, plaintext).map(|()| path),
            None => self.print(index, plaintext).map(|()| "stdout".to_string()),
        };
        match stored {
            Ok(to) => {
                self.written.borrow_mut().insert(
                    index,
                    Written {
                        to,
                        bytes: plaintext.len(),
                    },
                );
            }
            Err(error) => {
                self.failed.borrow_mut().insert(index, error);
            }
        }
    }

    fn print(&self, index: usize, plaintext: &[u8]) -> Result<(), CliError> {
        if !self.written.borrow().is_empty() {
            return Err(CliError::input(format!(
                "{CMD}: item {index} opened as well, and stdout takes exactly one item. Use \
                 --out <prefix> or --item <N>."
            )));
        }
        // Raw bytes on a terminal can reprogram it. A pipe or a file gets the
        // content as it is; a terminal gets it only when it is text.
        if self.stdout_is_terminal && !is_terminal_safe_text(plaintext) {
            return Err(CliError::input(format!(
                "{CMD}: item {index} is not plain text ({} bytes), so it is not printed to the \
                 terminal. Use --out <file> to save it.",
                plaintext.len()
            )));
        }
        stdout_bytes(plaintext)
    }
}

/// Write decrypted content to a new file only its owner can read. Content
/// never replaces a file that is already there.
fn write_new(path: &str, bytes: &[u8]) -> Result<(), CliError> {
    match files::write_new_file(Path::new(path), bytes, Access::OwnerOnly) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(file_exists_error(path)),
        Err(e) => Err(CliError::network(format!(
            "{CMD}: cannot write {}: {e}",
            Foreign::from(path)
        ))),
    }
}

/// Whether `bytes` can be shown on a terminal as they are: valid UTF-8 with
/// no control character other than a line feed, a tab, or a carriage return
/// that is part of a CRLF line ending, no explicit direction control
/// (embedding, override, isolate), which makes a terminal show the text in
/// another order than it has, and no tag character, which no terminal draws.
/// Joiners and direction marks stay: ordinary text in many scripts needs
/// them, and they reorder nothing on their own.
fn is_terminal_safe_text(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let allowed = match c {
            '\n' | '\t' => true,
            '\r' => chars.peek() == Some(&'\n'),
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{e0000}'..='\u{e007f}' => false,
            other => !other.is_control(),
        };
        if !allowed {
            return false;
        }
    }
    true
}

/// The first signature of `record` that is wrong on `network`. One in an
/// algorithm the verifier does not check is not: it says nothing either way,
/// and the verifier reports it as a note.
fn wrong_signature(record: &PoeRecord, network: CardanoNetwork) -> Option<SignatureCheck> {
    verify_record_signatures(record, network)
        .into_iter()
        .find(|check| {
            !matches!(
                check.reason,
                None | Some(SigFailureReason::SignatureUnsupported)
            )
        })
}

/// The item an issue is about, when it is about one.
fn item_of(issue: &VerifierIssue) -> Option<usize> {
    match issue.path.as_slice() {
        [PathSegment::Key(items), PathSegment::Index(index), ..] if items == "items" => {
            Some(*index)
        }
        _ => None,
    }
}

fn path_text(issue: &VerifierIssue) -> String {
    if issue.path.is_empty() {
        return "the record".to_string();
    }
    issue
        .path
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

/// What a run found out about who signed the record.
enum Authorship<'a> {
    /// The record carries no signature.
    Unsigned,
    /// The record carries signatures and the run checked each of them.
    Checked(&'a [SignatureCheck]),
    /// The run ended before it looked at the signatures.
    NotChecked,
}

impl<'a> Authorship<'a> {
    /// The verifier lists its signature checks only for a record that
    /// carries signatures, so a report without the list says "unsigned" only
    /// together with a record that has none.
    fn of(report: &'a VerifyReport) -> Self {
        match (&report.record_signatures, &report.record) {
            (Some(checks), _) => Self::Checked(checks),
            (None, Some(record)) if record.sigs.as_ref().is_none_or(Vec::is_empty) => {
                Self::Unsigned
            }
            (None, _) => Self::NotChecked,
        }
    }

    /// The word for it in the JSON outcome; the checks themselves are in the
    /// report.
    fn as_str(&self) -> &'static str {
        match self {
            Self::Unsigned => "unsigned",
            Self::Checked(_) => "checked",
            Self::NotChecked => "not_checked",
        }
    }

    /// Say it to a recipient who has just opened the record. It goes to
    /// stderr: stdout may carry the content.
    ///
    /// A quiet run is silent about authorship in one case only: every
    /// signature of the record was checked and holds. A record nobody
    /// signed, signatures that were not checked, and a signature that did
    /// not hold or could not be judged are said whatever the option, so
    /// that silence never stands for more than one of them.
    fn render(&self) {
        let checks = match self {
            Self::Unsigned => {
                errln!("authorship: the record is unsigned");
                return;
            }
            Self::NotChecked => {
                errln!("authorship: the signatures of the record were not checked");
                return;
            }
            Self::Checked(checks) => checks,
        };
        let mut lines = vec![format!("authorship: {} record signature(s)", checks.len())];
        for check in *checks {
            let mut line = format!("  [{}] {}", check.index, check.verdict_str());
            if let Some(signer_type) = check.signer_type {
                line.push_str(&format!(", {}", signer_type.as_str()));
            }
            if let Some(signer) = &check.signer_pub {
                line.push_str(&format!(", signer {}", Foreign::from(signer)));
            }
            if let Some(reason) = check.reason {
                line.push_str(&format!(": {}", reason.as_str()));
            }
            lines.push(line);
        }
        let all_hold = checks.iter().all(|check| check.reason.is_none());
        for line in lines {
            if all_hold {
                noteln!("{line}");
            } else {
                errln!("{line}");
            }
        }
    }
}

/// Run `inbox decrypt`.
pub(super) fn run(args: InboxDecryptArgs) -> Result<(), CliError> {
    let tx_hash = checked_tx_hash(&args.tx_hash, CMD)?;
    pretty_needs_json(CMD, args.pretty, args.json)?;
    // The JSON document and the content cannot share stdout.
    if args.json && args.out.is_none() {
        return Err(CliError::input(format!(
            "{CMD}: --json requires --out, so that the content goes to a file and stdout \
             carries the JSON alone; pass --out <path> (a prefix for a record of several items)"
        )));
    }

    let identity = if args.identity.any_present(&SystemSecretEnv) {
        Some(args.identity.resolve(CMD, &SystemSecretEnv)?)
    } else {
        None
    };
    let credentials = Credentials {
        bundle: identity
            .as_ref()
            .map(ResolvedIdentity::recipient_key_bundle),
        passphrase: resolve_secret_passphrase(
            &args.passphrase.secret_args(),
            false,
            CMD,
            &SystemSecretEnv,
        )?,
    };
    if credentials.bundle.is_none() && credentials.passphrase.is_none() {
        return Err(CliError::input(format!(
            "{CMD}: supply a recipient identity (--seed / --secret-key) or a passphrase \
             (--passphrase-file / --passphrase-stdin) to open the record"
        )));
    }

    let mut setup =
        verifier_options::setup(CMD, &args.chain, Some(&args.threshold), Some(&args.content))?;
    if setup.limits.max_fetch_bytes.is_none() {
        setup.limits.max_fetch_bytes = Some(MAX_FETCH_BYTES_DEFAULT);
    }
    let supplied = args.ciphertext.read(CMD)?;

    // The transaction is read once: its record answers what the options ask
    // for before any content is fetched, and the verifier then works on the
    // same bytes.
    let started = Instant::now();
    let resolution = setup.resolve_tx(&tx_hash, CMD)?;
    let resolved = resolution
        .result
        .map_err(|failure| resolve_failure(CMD, &failure))?;

    // A transaction without a readable record goes to the verifier as it
    // is: the verifier says what is wrong with it.
    let record_body = match record_body_carried_by(&resolved.slices) {
        CarriedRecordBody::Carried(body) => body,
        _ => Vec::new(),
    };
    let record = match validate_poe_record(
        &record_body,
        &ValidatorOptions {
            role: ValidatorRole::RecipientOrStrict,
            ..ValidatorOptions::default()
        },
    ) {
        ValidateResult::Ok { record, .. } => Some(record),
        ValidateResult::Fail { .. } => None,
    };
    let items: &[ItemEntry] = record
        .as_ref()
        .and_then(|record| record.items.as_deref())
        .unwrap_or_default();
    let request = Request::of(items, args.item, &credentials);
    let destination = Destination {
        out: args.out.as_deref(),
        prefix: args.item.is_none() && items.len() > 1,
    };
    // A sound record answers what the options ask for, also when it has no
    // items: `--item` then names none of them.
    if record.is_some() {
        request.check(items, args.out.is_none(), &credentials)?;
        for index in (0..items.len()).filter(|index| request.wants(*index)) {
            if let Some(path) = destination.path_of(index) {
                if Path::new(&path).exists() {
                    return Err(file_exists_error(&path));
                }
            }
        }
    }
    // The signatures are judged before any content is: the verifier checks
    // them too, but it hands each plaintext over as it opens.
    let wrong_signature = record
        .as_ref()
        .and_then(|record| wrong_signature(record, setup.network));

    let sink = Sink {
        request: &request,
        destination,
        stdout_is_terminal: std::io::stdout().is_terminal(),
        wrong_signature: wrong_signature.as_ref(),
        written: RefCell::new(BTreeMap::new()),
        withheld: RefCell::new(Vec::new()),
        failed: RefCell::new(BTreeMap::new()),
    };
    let on_plaintext = |index: usize, plaintext: &[u8]| -> Result<(), CallbackError> {
        sink.take(index, plaintext);
        Ok(())
    };

    setup.spent_since(started);
    let mut input = VerifyResolvedInput::new(
        tx_hash.clone(),
        record_body,
        resolved.confirmation_depth,
        resolved.block_time,
    );
    input.block_slot = Some(resolved.block_slot);
    input.tx_cbor = Some(resolved.tx_cbor);
    input.profile = Profile::RecipientSealed;
    setup.apply_to_resolved(&mut input);
    input.decryption = Some(credentials.keyring());
    input.ciphertext_bytes = supplied;
    input.on_plaintext = Some(&on_plaintext);
    let mut report = verify_resolved(&input).map_err(|e| verifier_options::run_error(CMD, e))?;
    // The chain facts are what the explorers said, not this command's word,
    // and the requests to them belong to the run.
    report.chain_fact_sources = Some(resolved.sources);
    let mut audit_trail = resolution.audit_trail;
    audit_trail.append(&mut report.audit_trail);
    report.audit_trail = audit_trail;

    let written = sink.written.into_inner();
    let failed = sink.failed.into_inner();
    let withheld = Withheld {
        items: sink.withheld.into_inner(),
        signature: wrong_signature.as_ref(),
    };
    let outcomes = item_outcomes(&report, &request, &written, &failed, &withheld);
    let mut exit = exit_of_report(&report, &request);
    for error in failed.values() {
        exit = worse(exit, error.code);
    }
    // Content that was held back is a negative answer about the record,
    // whatever else the run found.
    if !withheld.items.is_empty() {
        exit = worse(exit, 1);
    }
    // A passphrase that opened nothing was wrong for every item it could
    // have opened, or met altered data: the run cannot tell which.
    let nothing_opened_with_passphrase =
        exit == 0 && written.is_empty() && credentials.passphrase.is_some();
    if nothing_opened_with_passphrase {
        exit = 2;
    }

    explain(&report, &request, &outcomes, &failed, &withheld);
    if nothing_opened_with_passphrase {
        errln!("{PASSPHRASE_OPENED_NOTHING}");
    } else if exit == 0 && written.is_empty() {
        errln!(
            "{CMD}: 0 of {} item(s) at {tx_hash} are sealed to your key",
            report.items.len()
        );
    }
    let authorship = Authorship::of(&report);
    if args.json {
        let value = serde_json::json!({
            "tx_hash": tx_hash,
            "items": outcomes,
            "authorship": authorship.as_str(),
            "report": verify_report_to_dict(&report),
        });
        stdout_json(&value, args.pretty)?;
    } else if !written.is_empty() {
        // Whoever reads content they could open is told who vouches for it,
        // also when nobody does.
        authorship.render();
    }

    if exit == 0 {
        Ok(())
    } else {
        let summary = match failed.into_values().next() {
            Some(error) => error.message,
            None if nothing_opened_with_passphrase => PASSPHRASE_OPENED_NOTHING.to_string(),
            None => answer_in_one_line(CMD, report.verdict.as_str(), &report),
        };
        Err(CliError::told(exit, summary))
    }
}

/// The exit status the report allows: its verdict, read for what this run
/// was asked. A run that could not establish something about an item that
/// does not concern it is no failure of this run; a wrong record always is.
fn exit_of_report(report: &VerifyReport, request: &Request) -> i32 {
    match report.verdict {
        Verdict::Valid => 0,
        Verdict::Pending => 3,
        Verdict::Failed => 1,
        Verdict::Unverifiable => {
            let held_against_the_run = report.issues.iter().any(|issue| {
                issue.severity == Severity::Error
                    && item_of(issue).is_none_or(|index| request.concerns(index))
            });
            if held_against_the_run {
                2
            } else {
                0
            }
        }
    }
}

/// The content the run held back, and the signature it was held back for.
struct Withheld<'a> {
    /// The items that opened and were not written.
    items: Vec<usize>,
    signature: Option<&'a SignatureCheck>,
}

impl Withheld<'_> {
    /// The code of the wrong signature, when the content of the item at
    /// `index` was held back for it.
    fn reason_for(&self, index: usize) -> Option<&'static str> {
        let reason = self.signature?.reason?;
        self.items.contains(&index).then(|| reason.as_str())
    }
}

/// What became of each item the run was asked for.
fn item_outcomes(
    report: &VerifyReport,
    request: &Request,
    written: &BTreeMap<usize, Written>,
    failed: &BTreeMap<usize, CliError>,
    withheld: &Withheld<'_>,
) -> Vec<ItemOutcome> {
    if report.verdict == Verdict::Pending {
        return Vec::new();
    }
    report
        .items
        .iter()
        .enumerate()
        .filter(|(index, _)| request.only.is_none() || request.only == Some(*index))
        .map(|(index, entry)| {
            let outcome = |status, reason: &str| ItemOutcome {
                item_idx: index,
                status,
                reason: Some(reason.to_string()),
                bytes_written_to: None,
                byte_count: None,
            };
            if let Some(stored) = written.get(&index) {
                return ItemOutcome {
                    item_idx: index,
                    status: STATUS_DECRYPTED,
                    reason: None,
                    bytes_written_to: Some(stored.to.clone()),
                    byte_count: Some(stored.bytes),
                };
            }
            if failed.contains_key(&index) {
                return outcome(STATUS_FAILED, "OUTPUT_NOT_WRITTEN");
            }
            if let Some(code) = withheld.reason_for(index) {
                return outcome(STATUS_FAILED, code);
            }
            let code = entry.decryption.as_ref().and_then(|d| d.code);
            match (entry.decryption.is_some(), request.concerns(index), code) {
                (false, _, _) => outcome(STATUS_SKIPPED, "NO_SEALED_ENVELOPE"),
                (true, false, _) => outcome(STATUS_SKIPPED, "NOT_ADDRESSED"),
                (true, true, Some(code)) => outcome(STATUS_FAILED, code.code()),
                (true, true, None) => outcome(STATUS_SKIPPED, "NOT_ATTEMPTED"),
            }
        })
        .collect()
}

/// Say on stderr what the run found: the issues that concern it, then one
/// line per item.
fn explain(
    report: &VerifyReport,
    request: &Request,
    outcomes: &[ItemOutcome],
    failed: &BTreeMap<usize, CliError>,
    withheld: &Withheld<'_>,
) {
    if report.verdict == Verdict::Pending {
        let depth = report
            .confirmation_depth
            .map_or_else(|| "an unknown number of".to_string(), |d| d.to_string());
        errln!(
            "{CMD}: the transaction has {depth} confirmation(s) and the threshold is {}: \
             nothing was decrypted yet. Run again later, or lower --threshold.",
            report.confirmation_threshold
        );
        return;
    }
    // A record that failed is wrong whoever asks, and the exit code says so:
    // every error of it is said, also one about an item of somebody else.
    let record_failed = report.verdict == Verdict::Failed;
    for issue in &report.issues {
        let about_another_item = item_of(issue).is_some_and(|index| !request.concerns(index));
        let said = match issue.severity {
            Severity::Info => false,
            Severity::Error if record_failed => true,
            _ => !about_another_item,
        };
        if !said {
            continue;
        }
        errln!(
            "{CMD}: {} at {}: {}",
            issue.code.code(),
            Foreign::new(path_text(issue)),
            Foreign::from(&issue.message)
        );
    }
    for outcome in outcomes {
        let index = outcome.item_idx;
        match (outcome.status, &outcome.bytes_written_to) {
            (STATUS_DECRYPTED, Some(to)) => noteln!(
                "{CMD}: item {index}: decrypted, {} bytes written to {}",
                outcome.byte_count.unwrap_or(0),
                Foreign::from(to)
            ),
            (STATUS_SKIPPED, _) => {
                let why = match outcome.reason.as_deref() {
                    Some("NOT_ADDRESSED") => "your credentials do not fit it",
                    Some("NO_SEALED_ENVELOPE") => "it is not sealed",
                    _ => "it was not looked at",
                };
                errln!("{CMD}: item {index}: skipped, {why}");
            }
            _ => match (failed.get(&index), withheld.reason_for(index)) {
                (Some(error), _) => errln!("{}", error.message),
                (None, Some(code)) => errln!(
                    "{CMD}: item {index}: not written: sigs[{}] of the record is wrong \
                     ({code}), and a record with a wrong signature hands out no content",
                    withheld.signature.map_or(0, |check| check.index)
                ),
                (None, None) => errln!(
                    "{CMD}: item {index}: not decrypted: {}",
                    outcome.reason.as_deref().unwrap_or("unknown")
                ),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_terminal_safe_text;

    /// What a terminal is given as it is: text, with line breaks and tabs.
    /// Nothing that moves the cursor, and nothing that makes the terminal
    /// show the text in another order or hides a part of it.
    #[test]
    fn a_terminal_gets_text_and_nothing_that_rearranges_or_hides_it() {
        for shown in [
            "plain text\nwith a tab\tand a line\r\n",
            // Joiners and marks belong to ordinary text in many scripts.
            "\u{0646}\u{200d}\u{0647} zero\u{200c}width \u{200e}marks\u{200f}",
            "caf\u{0065}\u{0301} \u{1f469}\u{200d}\u{1f4bb}",
        ] {
            assert!(is_terminal_safe_text(shown.as_bytes()), "{shown:?}");
        }
        for withheld in [
            "an escape \u{1b}[2J",
            "a lone return\rover the line",
            // Explicit direction controls: embeddings, overrides, isolates.
            "\u{202a}",
            "\u{202b}",
            "\u{202c}",
            "\u{202d}",
            "txt.\u{202e}exe",
            "\u{2066}",
            "\u{2067}",
            "\u{2068}",
            "\u{2069}",
            // The tag block: text no terminal draws.
            "seen\u{e0001}\u{e0041}\u{e007f}",
        ] {
            assert!(!is_terminal_safe_text(withheld.as_bytes()), "{withheld:?}");
        }
        assert!(!is_terminal_safe_text(&[0xff, 0xfe]));
    }
}
