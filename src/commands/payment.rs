//! The one order in which `submit`, `attest` and `seal` spend money.
//!
//! 1. The command does everything local: arguments, inputs, hashing, record
//!    building, signing.
//! 2. [`Order::open`] proves that every output location can be written, and
//! 3. with `--wait`, that the API key may read records, which the wait needs.
//! 4. The quote, which is held against `--max-usd`,
//! 5. printed, ending the run, when `--quote` was given, and
//! 6. asked about at a terminal when neither `--yes` nor `--max-usd` was
//!    given.
//! 7. Uploads, then the publish request.
//! 8. The outcome: a first receipt, the wait, the files of the command, the
//!    final receipt, and the outcome on stdout exactly once.
//!
//! Steps 4 to 8 are [`Order::publish_plain`] and [`Order::publish_sealed`]; a
//! command hands them what differs. Nothing is spent before step 7, and after
//! the gateway answered the publish request no command code runs that could
//! end the run early. The answer goes straight into `settle`, which returns
//! no `Result`: every step in it that can fail adds to the `Ending` and the
//! next step runs. A command takes part only through its [`Report`], whose
//! methods read the [`Published`] record and return texts.
//!
//! ## The record file
//!
//! The exact bytes of a record are written to
//! `<first 16 hex of their SHA-256>.l309-record.cbor` in the current
//! directory before the publish request is sent, and removed once the outcome
//! of the publish is out: printed, with the receipt and the files of the
//! command written. Until then the file is what a stopped run is repeated
//! from. A publish may have been accepted and charged, and the same bytes are
//! what the gateway recognises without charging again, for the account that
//! sent them. So a run that is killed while it waits leaves the file, and so
//! does one whose outcome could not be written.
//!
//! A refusal of the request removes what this run wrote and nothing else: it
//! says nothing about the request of an earlier run, which may have been
//! taken, so a file that such a run left stays. A file of that name which
//! holds other bytes is somebody else's and is never replaced: the run ends
//! before the publish request and names it.
//!
//! Writing the bytes first costs one small file per publish and is the only
//! choice that survives the process being killed. Bytes kept in memory would
//! be gone exactly when they are needed. A sealed record is assembled and
//! sent by one call of the
//! SDK, which leaves no moment to write its bytes in between. `seal` keeps
//! what gives the same bytes again instead: its resume file holds the sealed
//! content and each storage address, and those give one record, every time.

use std::fmt::Write as _;
use std::io::{ErrorKind, IsTerminal};
use std::path::{Path, PathBuf};
use std::time::Duration;

use cardanowall::client::{
    price_after_storing, price_while_storing, ClientError, FileToStore, PoeEventsError,
    PoeEventsOptions, PoeStatusSnapshot, PoeWaitError, PoeWaitInput, PublishHelperError,
    PublishInput, PublishResponse, QuoteInput, QuoteResponse, ResumableSource,
    ResumableUploadErrorKind, ResumableUploadInput, SealedSubmission, StoredForPublish,
    StoringForPublish, SubmitSealedError, DEFAULT_EVENTS_BACKOFF,
};
use cardanowall::estimate::MAX_RECORD_BYTES;
use cardanowall::hash::sha256;
use cardanowall::poe_standard::{validate_poe_record, ValidateResult, ValidatorOptions};
use cardanowall::verifier::fetch::OutboundError;
use clap::Args;
use serde::Serialize;

use crate::commands::publish_common::WaitTargetArg;
use crate::config::system_config_path;
use crate::errln;
use crate::output::stream::{json_text, stdout_delivered, stdout_delivered_text};
use crate::output::{stdout_block, stdout_json, Foreign};
use crate::service_gateway::{price_above_limit, ServiceGateway};
use crate::util::files::{
    prove_outputs_writable, read_bounded, write_file, write_new_file, Access, InputFile,
    OutputLocation,
};
use crate::util::rfc3339::rfc3339_to_epoch_seconds;
use crate::util::{
    bytes_to_hex, format_usd_micros, parse_usd_to_micros, shell_word, stdin, CliError,
};

/// The options that decide what a publish may cost and whether it is asked
/// about, the same on every command that spends money.
#[derive(Debug, Clone, Default, Args)]
pub struct PaymentArgs {
    /// The most this publish may cost, in US dollars (e.g. `1.50`). A higher
    /// price is refused with exit 1. The quote is held against it before
    /// anything is stored, and the publish once more after the content is
    /// stored: storage is charged when the bytes arrive, at the price of that
    /// moment, so the quote is a forecast of that part.
    #[arg(long = "max-usd")]
    pub max_usd: Option<String>,

    /// Print the price of this publish and stop. Nothing is uploaded,
    /// published or written.
    #[arg(long)]
    pub quote: bool,

    /// Publish without the question a terminal is asked. A script is never
    /// asked.
    #[arg(long, short = 'y')]
    pub yes: bool,
}

/// What a command hands the order before the first request.
#[derive(Debug, Clone, Copy)]
pub struct Terms<'a> {
    /// The command, for error texts.
    pub command: &'static str,
    /// The price options.
    pub payment: &'a PaymentArgs,
    /// The limit of the run this one continues, when that run had one. It
    /// holds unless `--max-usd` names another. Unlike `--max-usd` it is no
    /// yes to the price: it was given to that run, not to this one.
    pub kept_max_usd_micros: Option<u64>,
    /// The state to wait for after the publish, when one was asked for.
    pub wait: Option<WaitTargetArg>,
    /// The time limit of the wait, in seconds.
    pub timeout_seconds: u64,
    /// Whether the outcome is printed as JSON.
    pub json: bool,
}

/// Where the bytes of a record are kept until the gateway answered: the
/// current directory. A command that may leave a record file lists it among
/// its output locations.
#[must_use]
pub fn record_file_location() -> OutputLocation<'static> {
    OutputLocation::Directory {
        option: "the record file, kept in the current directory until the outcome is out",
        path: Path::new("."),
        makes: is_record_file_name,
        // A file of that name with other content ends the run instead.
        replaces: false,
    }
}

/// Whether a file name, in lower case, is one a record file can have: 16
/// hex characters and the extension.
fn is_record_file_name(name: &str) -> bool {
    name.strip_suffix(RECORD_FILE_EXTENSION)
        .and_then(|rest| rest.strip_suffix('.'))
        .is_some_and(|stem| stem.len() == 16 && stem.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The file extension of a kept record.
const RECORD_FILE_EXTENSION: &str = "l309-record.cbor";

/// The well-formed id of a record that cannot exist. The permission to follow
/// a record is asked for it, so the answer is about the key and never about a
/// record of somebody.
const NO_SUCH_RECORD: &str = "poe_00000000000000000000000000";

/// How long the gateway has to say whether the key may follow a record.
const PERMISSION_CHECK_TIMEOUT: Duration = Duration::from_secs(20);

/// How long a wait for a record lasts when `--timeout` names no other time.
pub const DEFAULT_WAIT_SECONDS: u64 = 600;

/// A publish that is allowed to start: its output locations are writable and
/// its key may follow the record.
#[derive(Debug)]
pub struct Order<'g> {
    gateway: &'g ServiceGateway,
    command: &'static str,
    limit: Option<Limit>,
    quote_only: bool,
    yes: bool,
    wait: Option<WaitTargetArg>,
    timeout_seconds: u64,
    json: bool,
}

/// What a publish comes to in total, before it is agreed to.
struct Price {
    /// What was charged already, plus what is still to come.
    usd_micros: u64,
    /// What the run this one continues was charged for storage.
    charged_usd_micros: u64,
}

impl Price {
    /// The price for a person. What was spent already is named, so that
    /// agreeing to the rest is a decision about the rest.
    fn text(&self) -> String {
        let total = format_usd_micros(&self.usd_micros.to_string());
        if self.charged_usd_micros == 0 {
            return total;
        }
        format!(
            "{total} in total, {} of it charged already",
            format_usd_micros(&self.charged_usd_micros.to_string())
        )
    }
}

/// The most a run may spend, and who said so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Limit {
    /// `--max-usd` on this command line: a yes to any price up to it.
    Given(u64),
    /// The limit of the run this one continues.
    Kept(u64),
}

impl Limit {
    fn usd_micros(self) -> u64 {
        match self {
            Limit::Given(micros) | Limit::Kept(micros) => micros,
        }
    }
}

/// A price the user agreed to: the quote that was shown and the most the run
/// may spend. That is `--max-usd`, or else the price that was shown, so a
/// quote that has to be replaced by a dearer one is refused.
#[derive(Debug, Clone)]
pub struct Approved {
    quote: QuoteResponse,
    limit_usd_micros: u64,
}

impl Approved {
    /// The quote that was shown.
    #[must_use]
    pub fn quote(&self) -> &QuoteResponse {
        &self.quote
    }

    /// The most the run may spend, in USD micro-cents.
    #[must_use]
    pub fn limit_usd_micros(&self) -> u64 {
        self.limit_usd_micros
    }
}

/// Content that was stored for a record before its publish.
#[derive(Debug, Clone)]
pub struct Stored {
    /// Where it is stored.
    pub uri: String,
    /// What the gateway charged for it, where it said.
    pub charged_usd_micros: Option<u64>,
}

/// A finished record, ready for the publish request.
#[derive(Debug)]
struct RecordPublish {
    /// The exact bytes to publish.
    record: Vec<u8>,
    /// The shape the quote was asked for, for a new quote when the shown one
    /// ran out while content was stored.
    quote_input: QuoteInput,
    /// Content stored for this record, when there is any.
    stored: Option<Stored>,
}

/// Content the gateway stores before the record that points at it is built.
#[derive(Debug)]
pub enum Content {
    /// Bytes held in memory, such as a Merkle leaves list.
    Bytes(Vec<u8>),
    /// A file, sent from its path so that its size never has to fit in
    /// memory. `sha256` and `bytes` are what was read when it was hashed.
    File {
        /// The file.
        path: PathBuf,
        /// The SHA-256 of the bytes that were hashed.
        sha256: [u8; 32],
        /// How many bytes were hashed.
        bytes: u64,
    },
}

/// Builds, and signs, a record once the address of its stored content is
/// known.
pub type BuildRecord<'a> = Box<dyn FnOnce(&str) -> Result<Vec<u8>, CliError> + 'a>;

/// Asks the gateway for the price of a sealed record.
pub type QuoteSealed<'a> = Box<dyn FnOnce() -> Result<QuoteResponse, PublishHelperError> + 'a>;

/// Stores what is not stored yet of a sealed record and sends the publish
/// request, holding the price to what was agreed.
pub type SubmitSealed<'a> =
    Box<dyn FnOnce(&Approved) -> Result<SealedSubmission, Box<SubmitSealedError>> + 'a>;

/// Turns a sealed submit that did not get the record published into the
/// error of the command, keeping what a later run needs. The flag says that
/// the publish request was sent and no answer came, so that it is not known
/// whether the gateway took the record.
pub type RefuseSealed<'a> = Box<dyn FnOnce(SubmitSealedError, bool) -> CliError + 'a>;

/// A record that is not sealed, as a command hands it to
/// [`Order::publish_plain`].
pub enum PlainRecord<'a> {
    /// The record bytes are final, so the quote prices their exact length.
    Final(Vec<u8>),
    /// Content is stored first and its address goes into the record. The
    /// address exists only after the upload, so the quote prices an upper
    /// bound of the record length.
    Storing {
        /// An upper bound of the length of the record.
        record_bytes_at_most: u64,
        /// What is stored.
        content: Content,
        /// The chunk size for a large upload, when the user chose one.
        chunk_bytes: Option<u64>,
        /// Builds, and signs, the record once the address is known.
        build: BuildRecord<'a>,
    },
}

/// A sealed record, as a command hands it to [`Order::publish_sealed`]. The
/// SDK stores the ciphertexts and sends the publish request in one call, so
/// the command hands over the calls and the order decides when they run.
pub struct SealedRecord<'a> {
    /// The length of the record, or an upper bound of it.
    pub record_bytes_at_most: u64,
    /// Every ciphertext, with what a run this one continues was charged for
    /// it.
    pub files: Vec<FileToStore>,
    /// Asks the gateway for the price.
    pub quote: QuoteSealed<'a>,
    /// Stores the ciphertexts and sends the publish request.
    pub submit: SubmitSealed<'a>,
    /// Makes the error of a submit that did not get the record published.
    pub refused: RefuseSealed<'a>,
}

/// The storage backend content is uploaded to.
const STORAGE_TARGET_ARWEAVE: &str = "arweave";

/// How a wait ended, as the receipt and the outcome report it.
#[derive(Debug, Clone)]
pub struct WaitReport {
    /// The state that was waited for.
    pub target: &'static str,
    /// Whether the record reached it.
    pub reached: bool,
    /// Whether the time limit ended the wait.
    pub timed_out: bool,
    /// Why the record could not be followed, when that ended the wait.
    pub error: Option<String>,
    /// The block of the transaction, once known.
    pub block_height: Option<u64>,
    /// The time of that block, once known.
    pub block_time: Option<String>,
    /// The confirmations seen last.
    pub num_confirmations: u64,
}

/// A record the gateway answered for, and what became of it since. This is
/// all a command's [`Report`] gets to read.
#[derive(Debug, Clone)]
pub struct Published {
    /// The gateway's id of the record.
    pub id: String,
    /// The transaction, once there is one.
    pub tx_hash: Option<String>,
    /// The status seen last.
    pub status: String,
    /// Whether the gateway answered with a record it already had, without a
    /// new charge.
    pub replayed: bool,
    /// The account balance after the publish, when the answer named it.
    pub balance_after_usd_micros: Option<String>,
    /// The number of items in the record that was sent. `None` for a record
    /// without items, such as a Merkle commitment.
    pub items_count: Option<u64>,
    /// The exact record bytes that were published.
    pub record_bytes: Vec<u8>,
    /// The quote the publish consumed. `None` when the gateway answered with
    /// a record that had failed before, which consumes nothing.
    pub quote: Option<QuoteResponse>,
    /// What the publish cost, in USD micro-cents: what storage was charged
    /// plus what the publish itself charged, which is the network and service
    /// parts of the quote it consumed. Where the gateway names no charge for
    /// stored content, the storage part of the quote stands in. `None` when
    /// the gateway answered with a record it already had: that charges
    /// nothing.
    pub price_usd_micros: Option<String>,
    /// Where the content of the record is stored, in item order.
    pub uris: Vec<String>,
    /// The wait, when one was asked for.
    pub wait: Option<WaitReport>,
}

/// What a command adds to the outcome of its publish. No method can end the
/// run: each returns what it has to say.
pub trait Report {
    /// The receipt file and its text for the state so far, when the command
    /// writes a receipt. Called twice: with what the publish answer said, and
    /// again when the wait is over.
    fn receipt(&self, published: &Published) -> Option<(PathBuf, String)>;

    /// Write the files that do not depend on the gateway (the manifest),
    /// once the price is agreed and before anything is spent.
    ///
    /// # Errors
    ///
    /// Returns the reason a file could not be written. Nothing is spent.
    fn before_spending(&mut self) -> Result<(), CliError> {
        Ok(())
    }

    /// Write the files that exist only once the wait is over (certificates).
    ///
    /// # Errors
    ///
    /// Returns the reason a file could not be written. The outcome is still
    /// printed and the run ends with exit `2`.
    fn files(&mut self, published: &Published) -> Result<(), CliError> {
        let _ = published;
        Ok(())
    }

    /// What the user is told when a file of this run could not be written
    /// and the record file is kept: which files sending the record again does
    /// not write, and what does. `None` when it writes everything the run
    /// would have.
    fn not_written_by_a_resend(&self) -> Option<String> {
        None
    }

    /// Called last: put away what the command kept in case the publish had
    /// not been answered. `written` says whether the outcome and every file
    /// of the command are out; what a later run could produce them from
    /// again is not put away before that.
    fn finished(&mut self, published: &Published, written: bool) {
        let _ = (published, written);
    }

    /// The outcome as one line of JSON.
    fn json(&self, published: &Published) -> String;

    /// The outcome as text for a person, ending with a line break.
    fn text(&self, published: &Published) -> String;
}

/// The price of a quote as `--quote` prints it in JSON.
#[derive(Debug, Serialize)]
struct QuoteOnly<'a> {
    /// What the publish comes to in total, and what `--max-usd` is held
    /// against.
    price_usd_micros: String,
    /// How much of it the run this one continues was charged for storage.
    #[serde(skip_serializing_if = "Option::is_none")]
    charged_usd_micros: Option<String>,
    quote: QuoteOnlyPrice<'a>,
    record_bytes: u64,
}

#[derive(Debug, Serialize)]
struct QuoteOnlyPrice<'a> {
    amount_usd_micros: &'a str,
    currency: &'a str,
    expires_at: &'a str,
    breakdown: Option<QuoteOnlyBreakdown<'a>>,
}

#[derive(Debug, Serialize)]
struct QuoteOnlyBreakdown<'a> {
    network_usd_micros: &'a str,
    storage_usd_micros: &'a str,
    service_usd_micros: &'a str,
}

/// A run of decimal digits as a number, the only form a price has.
fn decimal_micros(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// A quote that expires within this many seconds is replaced instead of raced
/// against the gateway's own check.
const QUOTE_EXPIRY_SKEW_SECONDS: i64 = 30;

/// Whether a quote is still comfortably inside its time limit at `now`. An
/// expiry that cannot be read counts as live: a new quote would carry the
/// same kind, and the gateway decides when the quote is consumed.
fn quote_is_fresh_at(quote: &QuoteResponse, now: i64) -> bool {
    match rfc3339_to_epoch_seconds(&quote.expires_at) {
        Ok(expires) => now + QUOTE_EXPIRY_SKEW_SECONDS < expires,
        Err(_) => true,
    }
}

fn quote_is_fresh(quote: &QuoteResponse) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    quote_is_fresh_at(quote, now)
}

/// Whether the question is asked: only of a person at a terminal who gave
/// this run neither a limit nor a yes. A limit kept from the run that is
/// continued was given to that run, so it is no answer here.
fn asks(
    stdin_is_terminal: bool,
    stderr_is_terminal: bool,
    yes: bool,
    limit: Option<Limit>,
) -> bool {
    stdin_is_terminal && stderr_is_terminal && !yes && !matches!(limit, Some(Limit::Given(_)))
}

/// Whether a line typed at the question means yes.
fn means_yes(answer: &str) -> bool {
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// Whether a failed publish request shows that the gateway did not take the
/// record: the request never left, or an answer came back that says no.
///
/// Only these failures show it. Every other one leaves it open, because the
/// request went out and nothing that says yes or no was read: a connection
/// that broke, a time limit on either side, an answer of the gateway's own
/// failure, one that cannot be read or is too large to read, and a redirect,
/// which is never followed and says where to look, not what became of the
/// record.
fn shows_not_taken(error: &ClientError) -> bool {
    match error {
        // 408 and 499 say that the request was not finished in time, by the
        // gateway or by whatever stands in front of it.
        ClientError::Http(http) => {
            let status = http.http_status();
            (400..=499).contains(&status) && !matches!(status, 408 | 499)
        }
        ClientError::Outbound(outbound) => matches!(
            outbound,
            // Refused before anything was sent.
            OutboundError::DenyHost { .. }
                | OutboundError::UnsupportedProtocol { .. }
                | OutboundError::Configuration { .. }
        ),
        // The gateway has these bytes, and their record failed for good.
        ClientError::PoeFailed(_) => true,
        ClientError::Malformed(_) => false,
    }
}

/// The failure of a publish request that leaves open whether the gateway took
/// the record. It ends the run with the one exit code for what could not be
/// found out, whatever the same failure means on a request that spends
/// nothing: a script that reads "refused" would give up on a record that may
/// be published and paid for.
fn unanswered(failure: CliError) -> CliError {
    CliError::network(failure.message)
}

/// What every hint that sends a record again says about the API key.
pub const SAME_ACCOUNT_NOTE: &str =
    "Use an API key of the account that sent it first: a gateway recognises a record per \
     account, and another account pays for it again.";

/// The record bytes on disk, from before their publish request until the
/// outcome of the publish is out.
#[derive(Debug)]
struct KeptRecord {
    path: PathBuf,
    /// Whether the file was there already: an earlier run sent the same bytes
    /// and did not get to its end.
    left_by_earlier_run: bool,
}

impl KeptRecord {
    /// The file name for these record bytes.
    fn file_name(record: &[u8]) -> String {
        let digest = bytes_to_hex(&sha256(record));
        format!("{}.{RECORD_FILE_EXTENSION}", &digest[..16])
    }

    /// Put the record on disk. A file of its name that holds the same bytes
    /// is what an earlier run left. One that holds anything else is not this
    /// program's to replace.
    fn write(command: &str, record: &[u8]) -> Result<Self, CliError> {
        let path = PathBuf::from(Self::file_name(record));
        let cannot_keep = |e: &std::io::Error| {
            CliError::network(format!(
                "{command}: cannot keep the record in {}: {e}. Nothing was published.",
                Foreign::path(&path)
            ))
        };
        let left_by_earlier_run = match write_new_file(&path, record, Access::ProcessDefault) {
            Ok(()) => false,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                // No record is longer than a transaction can carry, so no
                // more than that is read of a file that is there.
                match read_bounded(&path, MAX_RECORD_BYTES) {
                    Ok(kept) if kept == record => true,
                    Ok(_) => return Err(Self::name_taken(command, &path)),
                    Err(e) if e.kind() == ErrorKind::FileTooLarge => {
                        return Err(Self::name_taken(command, &path));
                    }
                    Err(e) => return Err(cannot_keep(&e)),
                }
            }
            Err(e) => return Err(cannot_keep(&e)),
        };
        Ok(Self {
            path,
            left_by_earlier_run,
        })
    }

    /// The refusal of a publish whose record file name belongs to a file with
    /// other content.
    fn name_taken(command: &str, path: &Path) -> CliError {
        CliError::input(format!(
            "{command}: the record is kept in {} until its outcome is out, and a file of that \
             name is there with other content. It is not replaced: move it out of the way. \
             Nothing was published.",
            Foreign::path(path)
        ))
    }

    /// The gateway refused this request. What this run wrote is of no use,
    /// but a file from an earlier run may be the only copy of a record that
    /// was taken and charged then, so it stays.
    fn refused(self) {
        if !self.left_by_earlier_run {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    /// The run is over. The file has done its work once the outcome is out;
    /// an outcome that could not be written is produced again from it.
    fn finished(
        self,
        order: &Order<'_>,
        published: &Published,
        report: &dyn Report,
        written: bool,
    ) {
        if written {
            let _ = std::fs::remove_file(&self.path);
            return;
        }
        let again = if published.failed() {
            "The record failed for good, so sending it again is a new publish, which is charged"
        } else {
            "Sending it again asks the gateway, which answers with the same record and charges \
             nothing more"
        };
        let mut hint = format!(
            "{}: the record file {} is kept, because the outcome, the receipt or a file of \
             this run could not be written. {again}:\n  {}\n{SAME_ACCOUNT_NOTE}",
            order.command,
            Foreign::path(&self.path),
            order.resend_command(&self.path)
        );
        if let Some(missing) = report.not_written_by_a_resend() {
            hint.push('\n');
            hint.push_str(&missing);
        }
        errln!("{hint}");
    }
}

/// Whether `path` is a record file this program wrote: its name is the one
/// `KeptRecord` gives to its own content, and that content is a record.
/// A file that merely carries the extension is somebody else's file.
#[must_use]
pub fn is_kept_record(path: &Path) -> bool {
    let named_as_one = path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(is_record_file_name);
    if !named_as_one || !path.is_file() {
        return false;
    }
    // No record is longer than a transaction can carry, so no more than that
    // is read.
    read_bounded(path, MAX_RECORD_BYTES).is_ok_and(|bytes| {
        path.file_name()
            .is_some_and(|name| name == KeptRecord::file_name(&bytes).as_str())
            && matches!(
                validate_poe_record(&bytes, &ValidatorOptions::default()),
                ValidateResult::Ok { .. }
            )
    })
}

/// Close an upload session that no later run can continue: left alone it
/// would count against the open sessions of the account until it expires.
/// Returns what the error says about it; the failure that left the session
/// stays the error of the command either way.
fn close_upload_session(gateway: &ServiceGateway, session_id: &str) -> String {
    let closed = gateway.poe().abandon_upload_session(session_id).is_ok();
    session_note(session_id, closed)
}

fn session_note(session_id: &str, closed: bool) -> String {
    format!(
        ". Upload session {} {}",
        Foreign::from(session_id),
        if closed {
            "was closed; a new run starts the upload again"
        } else {
            "could not be closed and stays open on the gateway until it expires"
        }
    )
}

/// The sentence an error carries once content is stored: the bytes are paid
/// for and stay where they are.
fn stored_note(stored: Option<&Stored>) -> String {
    stored.map_or_else(String::new, |stored| {
        format!(
            " The content is stored at {} and stays there.",
            Foreign::from(&stored.uri)
        )
    })
}

/// The exit codes an outcome can end with, most serious first: a record that
/// failed for good, output that could not be written, a wait that did not
/// reach its target.
const ENDING_ORDER: [i32; 3] = [1, 2, 3];

/// What went wrong after the gateway answered. Collected instead of returned,
/// so that the outcome is printed whatever happens.
#[derive(Debug, Default)]
struct Ending {
    failures: Vec<CliError>,
}

impl Ending {
    fn add(&mut self, failure: CliError) {
        self.failures.push(failure);
    }

    /// The error the run ends with: the most serious failure first, every
    /// other one after it.
    fn into_result(mut self) -> Result<(), CliError> {
        let rank = |failure: &CliError| {
            ENDING_ORDER
                .iter()
                .position(|code| *code == failure.code)
                .unwrap_or(ENDING_ORDER.len())
        };
        self.failures.sort_by_key(rank);
        let mut failures = self.failures.into_iter();
        let Some(mut first) = failures.next() else {
            return Ok(());
        };
        for other in failures {
            first.message.push('\n');
            first.message.push_str(&other.message);
        }
        Err(first)
    }
}

impl<'g> Order<'g> {
    /// Steps 2 and 3: prove the output locations writable and apart from
    /// each other and from the `inputs`, the files the run reads, and, with
    /// `--wait`, that the key may follow a record. With `--quote` none of it
    /// runs: nothing is written and nothing is waited for.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] exit `4` for a malformed `--max-usd` or timeout,
    /// for outputs that share a file and for a key without the permission
    /// the wait needs, exit `2` for an output location that cannot be
    /// written, and what the failure maps to when the permission check
    /// itself fails.
    pub fn open(
        gateway: &'g ServiceGateway,
        terms: Terms<'_>,
        outputs: &[OutputLocation<'_>],
        inputs: &[InputFile<'_>],
    ) -> Result<Self, CliError> {
        let command = terms.command;
        let given = terms
            .payment
            .max_usd
            .as_deref()
            .map(|text| {
                let micros = parse_usd_to_micros(text)
                    .map_err(|e| CliError::input(format!("{command}: --max-usd: {e}")))?;
                u64::try_from(micros)
                    .map_err(|_| CliError::input(format!("{command}: --max-usd is out of range")))
            })
            .transpose()?;
        let limit = given
            .map(Limit::Given)
            .or(terms.kept_max_usd_micros.map(Limit::Kept));
        if terms.wait.is_some() && terms.timeout_seconds == 0 {
            return Err(CliError::input(format!(
                "{command}: --timeout must be positive"
            )));
        }
        let order = Self {
            gateway,
            command,
            limit,
            quote_only: terms.payment.quote,
            yes: terms.payment.yes,
            wait: terms.wait,
            timeout_seconds: terms.timeout_seconds,
            json: terms.json,
        };
        if order.quote_only {
            return Ok(order);
        }
        // The gateway may have been resolved from the configuration file, and
        // no run may write over it.
        let config = system_config_path().ok();
        let inputs: Vec<InputFile<'_>> = inputs
            .iter()
            .copied()
            .chain(config.as_deref().map(|path| InputFile {
                option: "the configuration file",
                path,
            }))
            .collect();
        prove_outputs_writable(command, outputs, &inputs)?;
        if order.wait.is_some() {
            order.check_wait_permission()?;
        }
        Ok(order)
    }

    /// The most this run may spend, when it has a limit: what a run that
    /// continues this one is held to as well.
    #[must_use]
    pub fn max_usd_micros(&self) -> Option<u64> {
        self.limit.map(Limit::usd_micros)
    }

    /// Whether `--quote` was given: the command asks for the price and
    /// nothing else happens.
    #[must_use]
    pub fn quote_only(&self) -> bool {
        self.quote_only
    }

    /// The wait follows the record through its event stream. A key that may
    /// only create records would publish, pay, and then fail to follow, so
    /// that is found out first, on the route the wait itself uses: a list of
    /// records is public data that such a key may read as well. The stream is
    /// opened for the id of a record that cannot exist, and its first answer
    /// decides ([`may_follow`]).
    fn check_wait_permission(&self) -> Result<(), CliError> {
        let options = PoeEventsOptions {
            timeout: Some(PERMISSION_CHECK_TIMEOUT),
            ..PoeEventsOptions::default()
        };
        let first = self
            .gateway
            .poe()
            .events(NO_SUCH_RECORD, options)
            .and_then(|mut stream| stream.next_event().map(drop));
        may_follow(self.command, self.gateway, first)
    }

    /// The command that sends the record kept in `file` again, to the gateway
    /// of this run.
    fn resend_command(&self, file: &Path) -> String {
        format!(
            "cardanowall submit --record {}{}",
            shell_word(&file.to_string_lossy()),
            self.gateway.selection_words()
        )
    }

    /// What an error says when a publish request got no answer and the record
    /// bytes are in `file`.
    fn unanswered_note(&self, file: &Path) -> String {
        format!(
            ". It is not known whether the gateway took the record. Its exact bytes are kept \
             in {}; send them again with:\n  {}\n{SAME_ACCOUNT_NOTE}",
            Foreign::path(file),
            self.resend_command(file)
        )
    }

    /// The price of a quote in USD micro-cents. Every quote is read here
    /// before it is shown, agreed to or consumed: the limit of a run, the
    /// question and the outcome all speak of US dollars, so a quote in
    /// another currency, or one without a readable amount, has no price this
    /// program can hold to.
    fn price_of(&self, quote: &QuoteResponse) -> Result<u64, CliError> {
        let command = self.command;
        if quote.currency != "USD" {
            return Err(CliError::integrity(format!(
                "{command}: the gateway quotes in {}, and a publish is paid for in USD only; \
                 refusing to publish",
                Foreign::from(&quote.currency)
            )));
        }
        decimal_micros(&quote.amount).ok_or_else(|| {
            CliError::integrity(format!(
                "{command}: the quoted amount \"{}\" is not a number of USD micro-cents; \
                 refusing to publish",
                Foreign::from(&quote.amount)
            ))
        })
    }

    /// What the publish of `files` comes to under `quote`. For a publish that
    /// starts now this is the price of the quote. One that is continued has
    /// spent something already: that counts as it was charged, and the quote
    /// stands for the files that are still to be stored.
    fn price_with(&self, quote: &QuoteResponse, files: &[FileToStore]) -> Result<Price, CliError> {
        self.price_of(quote)?;
        let charged = files.iter().filter_map(|file| file.charged_usd_micros);
        let price = price_while_storing(&StoringForPublish { quote, files })
            .map_err(|e| self.gateway.error(PublishHelperError::Validation(e)))?;
        Ok(Price {
            usd_micros: u64::try_from(price).unwrap_or(u64::MAX),
            charged_usd_micros: charged.fold(0, u64::saturating_add),
        })
    }

    /// Steps 4 to 6 for the quote of this publish: hold its price against
    /// `--max-usd`, print it and end with `--quote`, ask at a terminal.
    /// `record_bytes` is the record length the quote was asked for, and
    /// `files` is what the publish stores.
    ///
    /// Returns `None` when `--quote` printed the price: the command is done.
    /// Exit `1` for a price above `--max-usd` or a quote without a price in
    /// USD, exit `4` when the question was not answered with yes, and exit
    /// `2` when the price cannot be printed.
    fn approve(
        &self,
        quote: QuoteResponse,
        record_bytes: u64,
        files: &[FileToStore],
    ) -> Result<Option<Approved>, CliError> {
        let command = self.command;
        let price = self.price_with(&quote, files)?;
        if let Some(limit) = self
            .limit
            .filter(|limit| price.usd_micros > limit.usd_micros())
        {
            let named = match limit {
                Limit::Given(_) => "--max-usd",
                Limit::Kept(_) => {
                    "the limit of the run this one continues (--max-usd names another),"
                }
            };
            return Err(CliError::integrity(format!(
                "{command}: quoted price {} exceeds {named} {}; refusing to publish",
                price.text(),
                format_usd_micros(&limit.usd_micros().to_string())
            )));
        }
        if self.quote_only {
            self.print_quote(&price, &quote, record_bytes)?;
            return Ok(None);
        }
        let stderr_is_terminal = std::io::stderr().is_terminal();
        if asks(
            stdin::is_terminal(),
            stderr_is_terminal,
            self.yes,
            self.limit,
        ) {
            crate::output::stream::stderr_bytes(
                format!("Publish for {}? [y/N] ", price.text()).as_bytes(),
            );
            let mut answer = String::new();
            let read = std::io::stdin().read_line(&mut answer);
            if read.is_err() || !means_yes(&answer) {
                return Err(CliError::input(format!(
                    "{command}: not confirmed; nothing was published or paid for"
                )));
            }
        }
        Ok(Some(Approved {
            quote,
            limit_usd_micros: self.limit.map_or(price.usd_micros, Limit::usd_micros),
        }))
    }

    fn print_quote(
        &self,
        price: &Price,
        quote: &QuoteResponse,
        record_bytes: u64,
    ) -> Result<(), CliError> {
        let charged = Some(price.charged_usd_micros).filter(|charged| *charged > 0);
        if self.json {
            return stdout_json(
                &QuoteOnly {
                    price_usd_micros: price.usd_micros.to_string(),
                    charged_usd_micros: charged.map(|charged| charged.to_string()),
                    quote: QuoteOnlyPrice {
                        amount_usd_micros: &quote.amount,
                        currency: &quote.currency,
                        expires_at: &quote.expires_at,
                        breakdown: quote.breakdown.as_ref().map(|parts| QuoteOnlyBreakdown {
                            network_usd_micros: &parts.network_usd_micros,
                            storage_usd_micros: &parts.storage_usd_micros,
                            service_usd_micros: &parts.service_usd_micros,
                        }),
                    },
                    record_bytes,
                },
                false,
            );
        }
        let mut text = format!(
            "price:        {} {}\n",
            format_usd_micros(&price.usd_micros.to_string()),
            Foreign::from(&quote.currency)
        );
        if let Some(charged) = charged {
            let _ = writeln!(
                text,
                "  charged:    {} (storage, by the run this one continues)",
                format_usd_micros(&charged.to_string())
            );
            text.push_str("quoted for the whole publish:\n");
        }
        if let Some(parts) = &quote.breakdown {
            for (name, value) in [
                ("network", &parts.network_usd_micros),
                ("storage", &parts.storage_usd_micros),
                ("service", &parts.service_usd_micros),
            ] {
                let _ = writeln!(
                    text,
                    "  {name}:    {}",
                    Foreign::new(format_usd_micros(value))
                );
            }
        }
        let _ = writeln!(text, "valid until:  {}", Foreign::from(&quote.expires_at));
        let _ = writeln!(text, "record bytes: {record_bytes}");
        text.push_str("Nothing was uploaded, published or written.\n");
        stdout_block(&text)
    }

    /// The quote the publish consumes: the one that was shown while it is
    /// live, a new one for the same shape when storing content outlived it.
    /// Either way the publish is held to the limit first. Storage was charged
    /// when the bytes arrived, so the price is that charge plus what the
    /// publish itself charges, not the total of the quote. It is returned
    /// with the quote: it is what the publish costs.
    fn quote_to_consume(
        &self,
        approved: &Approved,
        input: &QuoteInput,
        stored: Option<&Stored>,
    ) -> Result<(QuoteResponse, u128), CliError> {
        let to_consume = if quote_is_fresh(&approved.quote) {
            approved.quote.clone()
        } else {
            let replacement = self
                .gateway
                .poe()
                .quote(input)
                .map_err(|e| self.gateway.error(e))?;
            self.price_of(&replacement)?;
            replacement
        };
        let charges: Vec<Option<u64>> = stored
            .iter()
            .map(|stored| stored.charged_usd_micros)
            .collect();
        let price = price_after_storing(&StoredForPublish {
            uploaded_under: &approved.quote,
            to_consume: &to_consume,
            charges: &charges,
        })
        .map_err(|e| self.gateway.error(PublishHelperError::Validation(e)))?;
        if price > u128::from(approved.limit_usd_micros) {
            return Err(CliError::integrity(format!(
                "{}: {}",
                self.command,
                price_above_limit(&price.to_string(), approved.limit_usd_micros)
            )));
        }
        Ok((to_consume, price))
    }

    /// Steps 4 to 8 for a record that is not sealed: the quote, the price
    /// checks, the upload of its content when it has any, the publish
    /// request, and the outcome.
    ///
    /// # Errors
    ///
    /// Before the gateway answered the publish request: what the failure maps
    /// to, with the address of content that is already stored. When no answer
    /// came, exit `2` naming the file the record is kept in. After the
    /// answer: the most serious thing that went wrong, with the outcome
    /// already printed.
    pub fn publish_plain(
        self,
        plan: PlainRecord<'_>,
        report: &mut dyn Report,
    ) -> Result<(), CliError> {
        let (record_bytes, file_sizes) = match &plan {
            PlainRecord::Final(record) => (record.len() as u64, Vec::new()),
            PlainRecord::Storing {
                record_bytes_at_most,
                content,
                ..
            } => (*record_bytes_at_most, vec![content.len()]),
        };
        let quote_input = QuoteInput {
            record_bytes,
            recipient_count: 0,
            file_sizes,
        };
        let quote = self
            .gateway
            .poe()
            .quote(&quote_input)
            .map_err(|e| self.gateway.error(e))?;
        let files: Vec<FileToStore> = quote_input
            .file_sizes
            .iter()
            .map(|bytes| FileToStore {
                bytes: *bytes,
                charged_usd_micros: None,
            })
            .collect();
        let Some(approved) = self.approve(quote, record_bytes, &files)? else {
            return Ok(());
        };
        report.before_spending()?;
        let publish = match plan {
            PlainRecord::Final(record) => RecordPublish {
                record,
                quote_input,
                stored: None,
            },
            PlainRecord::Storing {
                content,
                chunk_bytes,
                build,
                ..
            } => {
                let stored = self.store(content, chunk_bytes)?;
                let record = build(&stored.uri).map_err(|mut error| {
                    error.message.push_str(&stored_note(Some(&stored)));
                    error
                })?;
                RecordPublish {
                    record,
                    quote_input,
                    stored: Some(stored),
                }
            }
        };
        self.publish_record(&approved, publish, report)
    }

    /// Store the content of a record. The upload is given the digest that was
    /// taken, and ends with an error when the gateway answers for any other
    /// bytes, so a record is signed only for the bytes that were hashed.
    fn store(&self, content: Content, chunk_bytes: Option<u64>) -> Result<Stored, CliError> {
        let command = self.command;
        let named = match &content {
            Content::Bytes(_) => "the content".to_string(),
            Content::File { path, .. } => Foreign::path(path).to_string(),
        };
        let (source, digest) = match content {
            Content::Bytes(bytes) => {
                let digest = sha256(&bytes);
                (ResumableSource::Bytes(bytes), digest)
            }
            // The upload reads the path again. It hashes what it is about to
            // send, and sends nothing when the file is no longer that content.
            Content::File { path, sha256, .. } => (ResumableSource::Path(path), sha256),
        };
        let uploaded = self.gateway.poe().upload_resumable(&ResumableUploadInput {
            target: STORAGE_TARGET_ARWEAVE.to_string(),
            source,
            content_type: Some("application/octet-stream".to_string()),
            chunk_bytes,
            expected_sha256: Some(bytes_to_hex(&digest)),
            ..ResumableUploadInput::default()
        });
        let stored = match uploaded {
            Ok(stored) => stored,
            Err(error) if matches!(error.kind, ResumableUploadErrorKind::SourceMismatch(_)) => {
                return Err(CliError::network(format!(
                    "{command}: {named} changed while the command ran: it is no longer the \
                     content that was hashed. Nothing was stored."
                )));
            }
            Err(error) => {
                // This command has no way to continue an upload, so a session
                // that is still open is closed. Whether that works or not,
                // the upload's own failure is what the command ends with.
                let open_session = error.resumable_session().map(str::to_string);
                let left_by_sdk = error
                    .session_id
                    .clone()
                    .filter(|_| error.abandon_error.is_some());
                let mut failure = self.gateway.error(error);
                if let Some(id) = open_session {
                    failure
                        .message
                        .push_str(&close_upload_session(self.gateway, &id));
                } else if let Some(id) = left_by_sdk {
                    failure.message.push_str(&session_note(&id, false));
                }
                return Err(failure);
            }
        };
        Ok(Stored {
            uri: stored.uri,
            charged_usd_micros: stored.charged_usd_micros,
        })
    }

    /// Step 7 for a finished record, and everything after it: send the
    /// publish request, then wait, write the receipt and print the outcome.
    fn publish_record(
        self,
        approved: &Approved,
        publish: RecordPublish,
        report: &mut dyn Report,
    ) -> Result<(), CliError> {
        let RecordPublish {
            record,
            quote_input,
            stored,
        } = publish;
        let with_stored = |mut error: CliError| {
            error.message.push_str(&stored_note(stored.as_ref()));
            error
        };
        let (quote, price) = self
            .quote_to_consume(approved, &quote_input, stored.as_ref())
            .map_err(with_stored)?;
        let kept = KeptRecord::write(self.command, &record).map_err(with_stored)?;
        let answered = self.gateway.poe().publish(&PublishInput {
            record: record.clone(),
            quote_id: quote.quote_id.clone(),
            idempotency_key: None,
        });
        let uris: Vec<String> = stored.iter().map(|stored| stored.uri.clone()).collect();
        let published = match answered {
            Ok(response) => Published::answered(response, record, quote, Some(price), uris),
            Err(ClientError::PoeFailed(snapshot)) => {
                Published::failed_before(*snapshot, record, uris)
            }
            Err(error) if shows_not_taken(&error) => {
                kept.refused();
                return Err(with_stored(self.gateway.error(error)));
            }
            Err(error) => {
                let mut failure = unanswered(self.gateway.error(error));
                failure.message.push_str(&self.unanswered_note(&kept.path));
                return Err(with_stored(failure));
            }
        };
        settle(&self, published, Some(kept), report).into_result()
    }

    /// Steps 4 to 8 for a sealed record: the quote, the price checks, the
    /// uploads and the publish request, and the outcome.
    ///
    /// # Errors
    ///
    /// Before the gateway answered the publish request: what the failure maps
    /// to, or what `refused` makes of a failed submit. After the answer: the
    /// most serious thing that went wrong, with the outcome already printed.
    pub fn publish_sealed(
        self,
        sealed: SealedRecord<'_>,
        report: &mut dyn Report,
    ) -> Result<(), CliError> {
        let SealedRecord {
            record_bytes_at_most,
            files,
            quote,
            submit,
            refused,
        } = sealed;
        let quote = quote().map_err(|e| self.gateway.error(e))?;
        let Some(approved) = self.approve(quote, record_bytes_at_most, &files)? else {
            return Ok(());
        };
        report.before_spending()?;
        let published = match submit(&approved) {
            Ok(submission) => {
                // What the publish costs, as the SDK held it against the
                // limit before it sent the request: what storage was charged,
                // by this run and by the one it continues, plus what the
                // publish charges.
                let charges: Vec<Option<u64>> = submission
                    .uploads
                    .iter()
                    .map(|upload| upload.charged_usd_micros)
                    .collect();
                let price = price_after_storing(&StoredForPublish {
                    uploaded_under: &approved.quote,
                    to_consume: &submission.quote,
                    charges: &charges,
                })
                .ok();
                Published::answered(
                    submission.response,
                    submission.record_bytes,
                    submission.quote,
                    price,
                    submission.uris,
                )
            }
            Err(error) => match *error {
                // The gateway answered: it has this record, and the record
                // failed for good.
                SubmitSealedError {
                    source: PublishHelperError::Http(ClientError::PoeFailed(snapshot)),
                    record_bytes: Some(record_bytes),
                    uploads,
                    ..
                } => Published::failed_before(
                    *snapshot,
                    record_bytes,
                    uploads.into_iter().map(|upload| upload.uri).collect(),
                ),
                other => {
                    // The record bytes exist only once the publish request
                    // was sent, and then anything but a clear no leaves it
                    // open whether the gateway took them.
                    let said_no = matches!(
                        &other.source,
                        PublishHelperError::Http(e) if shows_not_taken(e)
                    );
                    let open = other.record_bytes.is_some() && !said_no;
                    let failure = refused(other, open);
                    return Err(if open { unanswered(failure) } else { failure });
                }
            },
        };
        settle(&self, published, None, report).into_result()
    }
}

impl Content {
    /// How many bytes are stored.
    fn len(&self) -> u64 {
        match self {
            Content::Bytes(bytes) => bytes.len() as u64,
            Content::File { bytes, .. } => *bytes,
        }
    }
}

impl Published {
    fn answered(
        response: PublishResponse,
        record_bytes: Vec<u8>,
        quote: QuoteResponse,
        price_usd_micros: Option<u128>,
        uris: Vec<String>,
    ) -> Self {
        Self {
            id: response.id,
            tx_hash: response.tx_hash,
            status: response.status.normalized().as_str().to_string(),
            replayed: response.dedup_hit,
            balance_after_usd_micros: Some(response.balance_after_usd_micros)
                .filter(|balance| !balance.is_empty()),
            items_count: items_in(&record_bytes),
            record_bytes,
            quote: Some(quote),
            price_usd_micros: price_usd_micros
                .filter(|_| !response.dedup_hit)
                .map(|price| price.to_string()),
            uris,
            wait: None,
        }
    }

    /// The gateway answered the publish request with a record that failed
    /// for good: it has seen these bytes before, and nothing new was
    /// submitted or charged.
    fn failed_before(
        snapshot: PoeStatusSnapshot,
        record_bytes: Vec<u8>,
        uris: Vec<String>,
    ) -> Self {
        Self {
            id: snapshot.id,
            tx_hash: snapshot.tx_hash,
            status: FAILED.to_string(),
            replayed: true,
            balance_after_usd_micros: None,
            items_count: items_in(&record_bytes),
            record_bytes,
            quote: None,
            price_usd_micros: None,
            uris,
            wait: None,
        }
    }

    /// Take the status and the transaction from what the wait saw last.
    fn follow(&mut self, snapshot: &PoeStatusSnapshot) {
        if let Some(status) = &snapshot.status {
            self.status = status.clone().normalized().as_str().to_string();
        }
        if snapshot.tx_hash.is_some() {
            self.tx_hash.clone_from(&snapshot.tx_hash);
        }
        if let Some(wait) = &mut self.wait {
            wait.block_height = snapshot.block_height;
            wait.block_time.clone_from(&snapshot.block_time);
            wait.num_confirmations = snapshot.num_confirmations;
        }
    }

    /// Whether the record failed for good and will never reach the chain.
    #[must_use]
    pub fn failed(&self) -> bool {
        self.status == FAILED
    }

    /// The word the outcome for a person starts with. A record that failed
    /// for good is not announced as `ok`.
    #[must_use]
    pub fn heading(&self) -> &'static str {
        if self.failed() {
            "failed"
        } else {
            "ok"
        }
    }

    /// The record and its transaction in a few words, for an error text.
    fn named(&self) -> String {
        match &self.tx_hash {
            Some(tx) => format!(
                "record {}, transaction {}",
                Foreign::from(&self.id),
                Foreign::from(tx)
            ),
            None => format!("record {}, no transaction yet", Foreign::from(&self.id)),
        }
    }
}

/// What the first answer of the event stream of a record that cannot exist
/// says about the key. A refusal of the key ends the run. Any other refusal
/// is about the record, so the key may read, and an event says the same. No
/// answer in time, and a request that could not be made, end the run as
/// well: nothing is paid for while it is not known that the record can be
/// followed.
fn may_follow(
    command: &str,
    gateway: &ServiceGateway,
    first: Result<(), PoeEventsError>,
) -> Result<(), CliError> {
    match first {
        Ok(()) => Ok(()),
        Err(PoeEventsError::Http(http)) if matches!(http.http_status(), 401 | 403) => {
            Err(CliError::input(format!(
                "{command}: --wait follows the record after the publish, which needs the \
                 poe:read permission besides poe:create: {}. Nothing was published.",
                gateway.failure_text(PoeEventsError::Http(http))
            )))
        }
        Err(PoeEventsError::Http(http)) if (400..=499).contains(&http.http_status()) => Ok(()),
        Err(PoeEventsError::TimedOut) => Err(CliError::network(format!(
            "{command}: --wait follows the record after the publish, and the gateway at {} did \
             not say within {} s whether this key may do that. Nothing was published.",
            gateway.address(),
            PERMISSION_CHECK_TIMEOUT.as_secs()
        ))),
        Err(other) => {
            let mut failure = gateway.error(other);
            failure.message.push_str(". Nothing was published.");
            Err(failure)
        }
    }
}

/// The status of a record that will never reach the chain.
const FAILED: &str = "failed";

/// How many items a record has, read from the bytes that were sent. `None`
/// for a record without items.
fn items_in(record: &[u8]) -> Option<u64> {
    match validate_poe_record(record, &ValidatorOptions::default()) {
        ValidateResult::Ok { record, .. } => record.items.as_ref().map(|items| items.len() as u64),
        ValidateResult::Fail { .. } => None,
    }
}

/// Write the receipt for the state so far.
fn write_receipt(
    order: &Order<'_>,
    report: &dyn Report,
    published: &Published,
) -> Result<(), CliError> {
    let Some((path, text)) = report.receipt(published) else {
        return Ok(());
    };
    write_file(&path, text.as_bytes(), Access::ProcessDefault).map_err(|e| {
        CliError::network(format!(
            "{}: cannot write the receipt {}: {e}",
            order.command,
            Foreign::path(&path)
        ))
    })
}

/// Follow the record until its target, and note in `published` how that
/// ended. Returns what the run has to end with, if anything.
fn wait(order: &Order<'_>, target: WaitTargetArg, published: &mut Published) -> Option<CliError> {
    let command = order.command;
    published.wait = Some(WaitReport {
        target: target.as_str(),
        reached: false,
        timed_out: false,
        error: None,
        block_height: None,
        block_time: None,
        num_confirmations: 0,
    });
    let input = PoeWaitInput {
        target: target.to_sdk(),
        timeout: Duration::from_secs(order.timeout_seconds),
        backoff: DEFAULT_EVENTS_BACKOFF.to_vec(),
    };
    let ended = order.gateway.poe().wait(&published.id, &input);
    let timed_out = |published: &mut Published| {
        if let Some(wait) = &mut published.wait {
            wait.timed_out = true;
        }
        CliError::pending(format!(
            "{command}: timed out after {}s waiting for '{}'; the publish continues on the \
             gateway ({}, status {})",
            order.timeout_seconds,
            target.as_str(),
            published.named(),
            Foreign::from(&published.status)
        ))
    };
    match ended {
        Ok(snapshot) => {
            published.follow(&snapshot);
            if let Some(wait) = &mut published.wait {
                wait.reached = true;
            }
            None
        }
        Err(PoeWaitError::TimedOut { last_snapshot, .. }) => {
            if let Some(snapshot) = last_snapshot {
                published.follow(&snapshot);
            }
            Some(timed_out(published))
        }
        Err(PoeWaitError::Events(PoeEventsError::TimedOut)) => Some(timed_out(published)),
        Err(PoeWaitError::Failed(snapshot)) => {
            published.follow(&snapshot);
            published.status = FAILED.to_string();
            Some(order.gateway.error(PoeWaitError::Failed(snapshot)))
        }
        Err(other) => {
            let reason = order.gateway.failure_text(other);
            let failure = CliError::pending(format!(
                "{command}: the record is published ({}), but its progress could not be \
                 followed: {reason}. The gateway keeps working on it.",
                published.named()
            ));
            if let Some(wait) = &mut published.wait {
                wait.error = Some(reason);
            }
            Some(failure)
        }
    }
}

/// Everything after the gateway answered the publish request. It returns no
/// `Result`, so no step can leave it before the outcome is printed: what goes
/// wrong is added to the [`Ending`] and the next step runs.
fn settle(
    order: &Order<'_>,
    mut published: Published,
    kept: Option<KeptRecord>,
    report: &mut dyn Report,
) -> Ending {
    let mut ending = Ending::default();

    if published.failed() {
        ending.add(CliError::integrity(format!(
            "{}: the gateway has this record already and it failed for good ({}). This \
             publish submitted nothing and was not charged; a new record needs other bytes.",
            order.command,
            published.named()
        )));
    } else if let Some(target) = order.wait {
        // The receipt exists before the wait starts: a wait can run for
        // minutes, and a run that is stopped in it still leaves the record on
        // file. A failure to write it is reported once, by the final write.
        let _ = write_receipt(order, report, &published);
        if let Some(failure) = wait(order, target, &mut published) {
            ending.add(failure);
        }
    }

    let mut written = true;
    if let Err(failure) = report.files(&published) {
        ending.add(failure);
        written = false;
    }
    if let Err(failure) = write_receipt(order, report, &published) {
        ending.add(failure);
        written = false;
    }

    let delivered = if order.json {
        let mut line = report.json(&published);
        line.push('\n');
        stdout_delivered(line.as_bytes())
    } else {
        stdout_delivered_text(&report.text(&published))
    };
    if !delivered {
        ending.add(CliError::network(format!(
            "{}: the outcome could not be written to standard output: {}, status {}",
            order.command,
            published.named(),
            Foreign::from(&published.status)
        )));
        written = false;
    }
    report.finished(&published, written);
    if let Some(kept) = kept {
        kept.finished(order, &published, report, written);
    }
    ending
}

/// One line of JSON for an outcome type, as [`Report::json`] returns it.
#[must_use]
pub fn outcome_line<T: Serialize>(outcome: &T) -> String {
    json_text(outcome, false)
}

/// The text of a receipt type, as [`Report::receipt`] returns it.
#[must_use]
pub fn receipt_text<T: Serialize>(receipt: &T) -> String {
    let mut text = json_text(receipt, true);
    text.push('\n');
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service_gateway::KeySource;
    use cardanowall::client::{parse_http_error, ParseHttpErrorArgs};

    /// The typed error of a gateway answer with this status.
    fn answered_with(status: u16) -> Box<cardanowall::client::Label309HttpError> {
        Box::new(parse_http_error(ParseHttpErrorArgs {
            http_status: status,
            body: None,
            request_id: None,
            retry_after_seconds: None,
        }))
    }

    #[test]
    fn only_a_clear_no_shows_that_the_record_was_not_taken() {
        let url = || "https://gw.example/api/v1/poe/publish".to_string();
        for status in [400, 401, 402, 403, 409, 422, 429] {
            assert!(
                shows_not_taken(&ClientError::Http(answered_with(status))),
                "HTTP {status}"
            );
        }
        for status in [301, 307, 408, 499, 500, 502, 503, 504] {
            assert!(
                !shows_not_taken(&ClientError::Http(answered_with(status))),
                "HTTP {status}"
            );
        }
        for never_sent in [
            OutboundError::DenyHost {
                host: "gw.example".to_string(),
                url: url(),
            },
            OutboundError::UnsupportedProtocol {
                protocol: "ftp:".to_string(),
                url: url(),
            },
            OutboundError::Configuration {
                url: url(),
                message: "invalid header value".to_string(),
            },
        ] {
            assert!(shows_not_taken(&ClientError::Outbound(never_sent)));
        }
        // The request went out, and nothing that says yes or no was read.
        for open in [
            OutboundError::RedirectRefused {
                url: url(),
                message: "a redirect is not followed".to_string(),
            },
            OutboundError::BodyTooLarge {
                url: url(),
                limit_bytes: 64 * 1024 * 1024,
            },
            OutboundError::Transport {
                url: url(),
                message: "connection reset".to_string(),
            },
            OutboundError::Timeout {
                url: url(),
                timeout_ms: 30_000,
            },
            OutboundError::Idle {
                url: url(),
                timeout_ms: 30_000,
            },
            OutboundError::Cancelled,
        ] {
            let open = ClientError::Outbound(open);
            assert!(!shows_not_taken(&open), "{open}");
        }
        assert!(!shows_not_taken(&ClientError::Malformed(
            cardanowall::client::MalformedResponseError {
                http_status: 202,
                endpoint: "/poe/publish".to_string(),
            }
        )));
    }

    #[test]
    fn the_first_answer_of_the_event_stream_says_whether_the_key_may_follow() {
        let gateway = ServiceGateway::for_test("submit", KeySource::Variable);
        let judge = |first| may_follow("submit", &gateway, first);
        let refusal = |status| Err(PoeEventsError::Http(answered_with(status)));

        assert!(judge(Ok(())).is_ok());
        // A refusal that is about the record: the key was let through.
        for status in [400, 404, 409, 410] {
            assert!(judge(refusal(status)).is_ok(), "HTTP {status}");
        }
        for status in [401, 403] {
            let refused = judge(refusal(status)).unwrap_err();
            assert_eq!(refused.code, 4, "HTTP {status}");
            assert!(refused.message.contains("poe:read"), "{}", refused.message);
        }
        // No answer in time, and a request that failed on the way: it is not
        // known that the record can be followed, so nothing is paid for.
        let silent = judge(Err(PoeEventsError::TimedOut)).unwrap_err();
        let broken = judge(Err(PoeEventsError::Outbound(OutboundError::Transport {
            url: "https://gw.example/api/v1/poe/events/x".to_string(),
            message: "connection refused".to_string(),
        })))
        .unwrap_err();
        for failure in [silent, broken] {
            assert_eq!(failure.code, 2, "{}", failure.message);
            assert!(
                failure.message.ends_with("Nothing was published."),
                "{}",
                failure.message
            );
            assert!(!failure.message.contains(ServiceGateway::TEST_KEY));
        }
    }

    fn quote(expires_at: &str) -> QuoteResponse {
        serde_json::from_value(serde_json::json!({
            "quote_id": "q_1",
            "amount": "1500000",
            "currency": "USD",
            "expires_at": expires_at,
        }))
        .unwrap()
    }

    #[test]
    fn a_quote_is_replaced_shortly_before_it_expires() {
        // 2026-01-01T00:00:00Z.
        let expires = 1_767_225_600;
        let quote = quote("2026-01-01T00:00:00Z");
        assert!(quote_is_fresh_at(&quote, expires - 31));
        assert!(!quote_is_fresh_at(&quote, expires - 30));
        assert!(!quote_is_fresh_at(&quote, expires + 1));
    }

    #[test]
    fn a_quote_with_an_unreadable_expiry_is_left_to_the_gateway() {
        assert!(quote_is_fresh_at(&quote("soon"), i64::MAX - 60));
    }

    #[test]
    fn the_question_is_asked_only_of_a_person_who_set_no_limit() {
        assert!(asks(true, true, false, None));
        // A script is never asked.
        assert!(!asks(false, true, false, None));
        assert!(!asks(true, false, false, None));
        // A yes, or a limit named for this run, is the answer.
        assert!(!asks(true, true, true, None));
        assert!(!asks(true, true, false, Some(Limit::Given(1))));
        // The limit of the run that is continued is not.
        assert!(asks(true, true, false, Some(Limit::Kept(1))));
        assert!(!asks(true, true, true, Some(Limit::Kept(1))));
    }

    #[test]
    fn only_yes_means_yes() {
        for answer in ["y", "Y", "yes", " YES \n"] {
            assert!(means_yes(answer), "{answer:?}");
        }
        for answer in ["", "\n", "n", "no", "yep", "y es", "ok"] {
            assert!(!means_yes(answer), "{answer:?}");
        }
    }

    #[test]
    fn the_most_serious_failure_decides_the_exit_code_and_none_is_dropped() {
        let mut ending = Ending::default();
        ending.add(CliError::pending("the wait timed out"));
        ending.add(CliError::network("the receipt could not be written"));
        let error = ending.into_result().unwrap_err();
        assert_eq!(error.code, 2);
        assert_eq!(
            error.message,
            "the receipt could not be written\nthe wait timed out"
        );

        let mut ending = Ending::default();
        ending.add(CliError::network("the receipt could not be written"));
        ending.add(CliError::integrity("the record failed"));
        assert_eq!(ending.into_result().unwrap_err().code, 1);

        assert!(Ending::default().into_result().is_ok());
    }

    #[test]
    fn a_record_file_is_named_after_its_bytes() {
        let name = KeptRecord::file_name(b"record bytes");
        assert_eq!(
            name,
            format!(
                "{}.l309-record.cbor",
                &bytes_to_hex(&sha256(b"record bytes"))[..16]
            )
        );
    }
}
