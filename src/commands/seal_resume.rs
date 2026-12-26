//! The resume file of `seal`.
//!
//! A sealed publish stores each ciphertext before it publishes the record,
//! and storage is paid for when the bytes arrive. So that a run that stops at
//! any moment (a failure, a closed terminal, a killed job) loses none of
//! that, `seal` writes this file once the price is agreed and before the
//! first upload, adds a line as each upload ends, and removes it last, after
//! the outcome is out. `seal --resume <file>` goes on from it: nothing is
//! encrypted again, no stored item is stored again, and the record is the
//! same record, because the sealed content, the storage addresses, the
//! supersedes link and the signing key give the same bytes every time.
//!
//! ## Layout
//!
//! JSON Lines, readable by the owner only:
//!
//! 1. what the run was asked for: the file names, the supersedes link, the
//!    public key of the signer, the gateway, the price limit;
//! 2. the sealed content, as the SDK's canonical document, verbatim;
//! 3. one line per upload in chunks, written once the gateway has opened its
//!    session and before the first chunk is sent, and one line per finished
//!    upload.
//!
//! Lines 1 and 2 appear together or not at all. Every later line is appended
//! and synced before anything more is sent, and nothing ever rewrites the
//! file, however large line 2 is. A last line without its line break is what
//! a kill in the middle of an append leaves: it is ignored, and cut off when
//! the next line is added. A run that adds none, such as one that only asks
//! for the price, leaves the file byte for byte as it found it.
//!
//! [`ResumeFile`] is the only writer. It holds the file open and locked from
//! the moment it exists, so two runs can never continue the same publish. A
//! run that gets the lock only because the run before it has just finished
//! and removed the file holds a file without a name: it is told so and ends.
//!
//! ## What it holds, and what it is trusted for
//!
//! No secret: no seed, no passphrase, no API key. It does hold the file
//! names, the number of recipients, the address of the gateway and the whole
//! ciphertext.
//!
//! Nothing in it has authority. The gateway address never selects where the
//! key is sent: the gateway comes from the options, the environment or the
//! profile as in any run, and the address in the file must be that one
//! ([`check_gateway_target`]). The signer in the file never signs: the seed
//! of the run must own that key. The command compares the sealed content
//! with the user's own files before it publishes.

use std::cell::{Cell, RefCell};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use cardanowall::client::{
    AnyPreparedSeal, PreparedPassphraseSeal, PreparedSeal, SealedUploadSession, UploadReceipt,
    PREPARED_PASSPHRASE_SEAL_JSON_VERSION, PREPARED_SEAL_JSON_VERSION,
};
use serde::{Deserialize, Serialize};

use crate::output::Foreign;
use crate::util::files::{create_locked, names_open_file, Access, ANY_LENGTH};
use crate::util::{bytes_to_hex, hex_to_bytes, CliError, Endpoint};

/// The format tag of the first line.
const RESUME_FORMAT: &str = "label-309-seal-resume";
/// The version of the layout. A file of any other version is refused.
const RESUME_VERSION: u64 = 2;
/// What the name of a resume file ends with, after the fingerprint.
const RESUME_EXTENSION: &str = "l309-seal-resume.jsonl";
/// How many hex characters of the fingerprint of the sealed content the
/// default name starts with.
const NAME_FINGERPRINT_CHARS: usize = 16;

/// The most any line but the sealed content may hold. What this program
/// writes there stays far below it: the names of the files of one record, or
/// one upload.
const SHORT_LINE_BYTES: u64 = 16 * 1024 * 1024;

/// The first line: what the run was asked for. None of it can be read off
/// the sealed content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeHeader {
    /// The sealed files as they were named, in item order.
    pub files: Vec<String>,
    /// The transaction the record supersedes, as 64 hex characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes: Option<String>,
    /// The public key the record is signed with, in hex. A continued run
    /// needs the seed that owns it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_ed25519: Option<String>,
    /// Whether the sender is one of the recipients.
    pub to_self: bool,
    /// The gateway the content is stored on.
    pub gateway_base_url: String,
    /// The most the publish may cost, in USD micro-cents, when the run was
    /// given a limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_usd_micros: Option<u64>,
    /// The algorithms every file is hashed under.
    pub hash_algs: Vec<String>,
}

/// The first line as it is written: the tag and the version, then the header.
#[derive(Serialize)]
struct HeaderLine<'a> {
    format: &'static str,
    version: u64,
    #[serde(flatten)]
    header: &'a ResumeHeader,
}

/// What says whether a first line is one of this program and of this layout.
#[derive(Deserialize)]
struct Tag {
    format: Option<String>,
    version: Option<u64>,
}

/// A line after the sealed content.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ResumeLine {
    /// A ciphertext that is stored.
    Uploaded(UploadedLine),
    /// A chunked upload that a failure left unfinished on the gateway.
    UploadSession(UploadSessionLine),
}

#[derive(Debug, Serialize, Deserialize)]
struct UploadedLine {
    item_id: String,
    uri: String,
    /// The SHA-256 of the stored ciphertext, in hex.
    ciphertext_sha256: String,
    bytes: u64,
    /// What the gateway charged, where it said. A continued run counts it
    /// against the limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    charged_usd_micros: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
struct UploadSessionLine {
    item_id: String,
    session_id: String,
}

impl From<&UploadReceipt> for UploadedLine {
    fn from(receipt: &UploadReceipt) -> Self {
        Self {
            item_id: receipt.item_id.clone(),
            uri: receipt.uri.clone(),
            ciphertext_sha256: bytes_to_hex(&receipt.ciphertext_sha256),
            bytes: receipt.bytes,
            charged_usd_micros: receipt.charged_usd_micros,
        }
    }
}

impl UploadedLine {
    fn into_receipt(self) -> Result<UploadReceipt, String> {
        let ciphertext_sha256: [u8; 32] = hex_to_bytes(&self.ciphertext_sha256)
            .ok()
            .and_then(|digest| digest.try_into().ok())
            .ok_or("a ciphertext_sha256 that is not 32 bytes in hex")?;
        Ok(UploadReceipt {
            item_id: self.item_id,
            uri: self.uri,
            ciphertext_sha256,
            bytes: self.bytes,
            charged_usd_micros: self.charged_usd_micros,
        })
    }
}

/// Everything a resume file holds.
#[derive(Debug)]
pub struct ResumeContents {
    /// What the run was asked for.
    pub header: ResumeHeader,
    /// The sealed content.
    pub prepared: AnyPreparedSeal,
    /// The ciphertexts that are stored, in the order they were stored.
    pub uploads: Vec<UploadReceipt>,
    /// The upload a failure left unfinished, when its item is not stored
    /// since.
    pub upload_session: Option<SealedUploadSession>,
}

/// Why a file could not be read as a resume file.
enum Unusable {
    /// The file system failed.
    Io(io::Error),
    /// The file is not a resume file this version continues. The text
    /// completes "<file> …".
    Not(String),
}

impl From<io::Error> for Unusable {
    fn from(error: io::Error) -> Self {
        Unusable::Io(error)
    }
}

/// The lines of a file, with the length of what was read as whole lines.
struct Lines<R> {
    reader: R,
    /// The bytes read so far that belong to complete lines.
    complete_bytes: u64,
}

impl<R: BufRead> Lines<R> {
    /// The next line without its line break. `None` at the end of the file
    /// and at a last line without a line break, which a kill in the middle
    /// of an append leaves.
    ///
    /// A line of more than `limit` bytes is refused after that many were
    /// read: any file may be named as a resume file, and one without line
    /// breaks would otherwise be read into memory whole.
    fn next(&mut self, limit: u64) -> Result<Option<String>, Unusable> {
        let mut line = Vec::new();
        (&mut self.reader)
            .take(limit.saturating_add(1))
            .read_until(b'\n', &mut line)?;
        if line.pop_if(|last| *last == b'\n').is_none() {
            if line.len() as u64 > limit {
                return Err(Unusable::Not(
                    "holds a line that is longer than any that seal writes there".to_string(),
                ));
            }
            return Ok(None);
        }
        self.complete_bytes += line.len() as u64 + 1;
        String::from_utf8(line)
            .map(Some)
            .map_err(|_| Unusable::Not("holds a line that is not text".to_string()))
    }
}

/// Read the sealed content of the second line. The two kinds of seal have
/// documents of their own; a canonical document ends with its version, so
/// the end says which parser is asked. The parser checks everything else.
fn parse_prepared(json: &str) -> Result<AnyPreparedSeal, String> {
    let ends_as = |version: &str| json.ends_with(&format!("\"version\":\"{version}\"}}"));
    let parsed = if ends_as(PREPARED_SEAL_JSON_VERSION) {
        PreparedSeal::from_json(json).map(AnyPreparedSeal::Recipient)
    } else if ends_as(PREPARED_PASSPHRASE_SEAL_JSON_VERSION) {
        PreparedPassphraseSeal::from_json(json).map(AnyPreparedSeal::Passphrase)
    } else {
        return Err("holds no sealed content on its second line".to_string());
    };
    parsed.map_err(|e| {
        format!(
            "holds sealed content that cannot be used: {}",
            Foreign::display(&e)
        )
    })
}

/// The sealed content as the second line holds it.
fn prepared_json(prepared: &AnyPreparedSeal) -> String {
    match prepared {
        AnyPreparedSeal::Recipient(prepared) => prepared.to_json(),
        AnyPreparedSeal::Passphrase(prepared) => prepared.to_json(),
    }
}

/// The fingerprint of the sealed content, 64 hex characters.
fn prepared_fingerprint(prepared: &AnyPreparedSeal) -> &str {
    match prepared {
        AnyPreparedSeal::Recipient(prepared) => prepared.prepared_sha256(),
        AnyPreparedSeal::Passphrase(prepared) => prepared.prepared_sha256(),
    }
}

/// The hash algorithms of each sealed item, in item order.
fn item_hash_algs(prepared: &AnyPreparedSeal) -> Vec<Vec<&String>> {
    match prepared {
        AnyPreparedSeal::Recipient(prepared) => prepared
            .items()
            .iter()
            .map(|item| item.hashes().keys().collect())
            .collect(),
        AnyPreparedSeal::Passphrase(prepared) => prepared
            .items()
            .iter()
            .map(|item| item.hashes().keys().collect())
            .collect(),
    }
}

/// Read a whole resume file. Returns what it holds and how many of its bytes
/// are complete lines.
fn read_contents(file: &File) -> Result<(ResumeContents, u64), Unusable> {
    let not = |why: &str| Unusable::Not(why.to_string());
    let mut lines = Lines {
        reader: BufReader::new(file),
        complete_bytes: 0,
    };

    // The first line of an earlier layout is no object of its own, so such a
    // file ends here as well.
    let foreign = "is not a resume file that this version of seal continues. A file that an \
                   earlier version wrote cannot be continued: seal the files anew";
    let first = lines.next(SHORT_LINE_BYTES)?.ok_or_else(|| not(foreign))?;
    let tag: Tag = serde_json::from_str(&first).map_err(|_| not(foreign))?;
    if tag.format.as_deref() != Some(RESUME_FORMAT) {
        return Err(not(foreign));
    }
    if tag.version != Some(RESUME_VERSION) {
        return Err(Unusable::Not(format!(
            "has version {} of the resume file, and this program continues version \
             {RESUME_VERSION} only. Use the version of the program that wrote it, or seal the \
             files anew",
            tag.version
                .map_or_else(|| "?".to_string(), |version| version.to_string())
        )));
    }
    let header: ResumeHeader = serde_json::from_str(&first).map_err(|e| {
        Unusable::Not(format!(
            "has a first line that cannot be used: {}",
            Foreign::display(&e)
        ))
    })?;

    let prepared = {
        // The longest line by far: it is dropped as soon as it is parsed.
        let second = lines
            .next(ANY_LENGTH)?
            .ok_or_else(|| not("holds no sealed content on its second line"))?;
        parse_prepared(&second).map_err(Unusable::Not)?
    };
    let algs = item_hash_algs(&prepared);
    if header.files.len() != algs.len() {
        return Err(Unusable::Not(format!(
            "names {} file(s) for {} sealed item(s)",
            header.files.len(),
            algs.len()
        )));
    }
    let mut named: Vec<&String> = header.hash_algs.iter().collect();
    named.sort();
    if algs.iter().any(|of_item| *of_item != named) {
        return Err(not(
            "names other hash algorithms than its sealed content is bound to",
        ));
    }

    let mut uploads = Vec::new();
    let mut upload_session = None;
    let mut number = 2;
    while let Some(line) = lines.next(SHORT_LINE_BYTES)? {
        number += 1;
        let unusable = |why: &dyn std::fmt::Display| {
            Unusable::Not(format!(
                "has a line {number} that cannot be used: {}",
                Foreign::display(why)
            ))
        };
        match serde_json::from_str::<ResumeLine>(&line).map_err(|e| unusable(&e))? {
            ResumeLine::Uploaded(uploaded) => {
                uploads.push(uploaded.into_receipt().map_err(|e| unusable(&e))?);
            }
            ResumeLine::UploadSession(session) => {
                upload_session = Some(SealedUploadSession {
                    item_id: session.item_id,
                    session_id: session.session_id,
                });
            }
        }
    }
    // A session is of use until its item is stored.
    let upload_session = upload_session.filter(|session: &SealedUploadSession| {
        !uploads
            .iter()
            .any(|receipt: &UploadReceipt| receipt.item_id == session.item_id)
    });
    Ok((
        ResumeContents {
            header,
            prepared,
            uploads,
            upload_session,
        },
        lines.complete_bytes,
    ))
}

/// The resume file of one run: open, and locked for this process alone,
/// from the moment the file exists until the run ends.
#[derive(Debug)]
pub struct ResumeFile {
    path: PathBuf,
    file: File,
    /// Where the last complete line ends, while half a line that a kill
    /// left still follows it. The half line is cut off when the first line
    /// is added, so a run that adds none changes nothing.
    torn_after: Cell<Option<u64>>,
    /// The upload session the file names last, so that it is written once.
    session: RefCell<Option<SealedUploadSession>>,
    /// Set once an append failed. The file may then end in half a line, and
    /// a line written after it would be read as part of that one.
    broken: Cell<bool>,
}

impl ResumeFile {
    /// Create the file with its first two lines. It appears whole or not at
    /// all, and never in place of a file that is there.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] exit `4` when `path` exists, and exit `2` when
    /// the file cannot be written.
    pub fn create(
        path: &Path,
        header: &ResumeHeader,
        prepared: &AnyPreparedSeal,
    ) -> Result<Self, CliError> {
        let mut first = serde_json::to_string(&HeaderLine {
            format: RESUME_FORMAT,
            version: RESUME_VERSION,
            header,
        })
        .expect("the first line of a resume file serialises");
        first.push('\n');
        // The sealed content is written from the one copy the SDK returns.
        let sealed = prepared_json(prepared);
        let created = create_locked(
            path,
            &[first.as_bytes(), sealed.as_bytes(), b"\n"],
            Access::OwnerOnly,
        );
        drop(sealed);
        match created {
            Ok(file) => Ok(Self {
                path: path.to_path_buf(),
                file,
                torn_after: Cell::new(None),
                session: RefCell::new(None),
                broken: Cell::new(false),
            }),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => Err(exists_already(path)),
            Err(e) => Err(CliError::network(format!(
                "seal: cannot write the resume file {}: {e}. Nothing was uploaded.",
                Foreign::path(path)
            ))),
        }
    }

    /// Open the file an earlier run left, lock it and read it. Nothing in
    /// it is changed.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] exit `4` when another run holds the file or has
    /// just finished it, or when it is not a resume file this version
    /// continues, and exit `2` when the file system fails.
    pub fn open(path: &Path) -> Result<(Self, ResumeContents), CliError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| cannot("open", path, &e))?;
        Self::take_over(path, file)
    }

    /// Lock and read a resume file that was opened at `path`.
    fn take_over(path: &Path, file: File) -> Result<(Self, ResumeContents), CliError> {
        let failed = |what: &str, e: &io::Error| cannot(what, path, e);
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(CliError::input(format!(
                    "seal --resume: another run is working on {} right now. Two runs on one \
                     resume file would store and publish the same content twice; wait for the \
                     other run to end.",
                    Foreign::path(path)
                )));
            }
            Err(TryLockError::Error(e)) => return Err(failed("lock", &e)),
        }
        // The lock is on the file that was opened. A run that held it until
        // now and removed the file when its publish was done leaves this
        // run a file that no later run could find again.
        if !names_open_file(path, &file).map_err(|e| failed("examine", &e))? {
            return Err(CliError::input(format!(
                "seal --resume: another run finished the publish of {} while this one \
                 started, and removed the file. There is nothing left to continue; the \
                 outcome is in the output of that run.",
                Foreign::path(path)
            )));
        }
        let (contents, complete_bytes) =
            read_contents(&file).map_err(|unusable| match unusable {
                Unusable::Io(e) => failed("read", &e),
                Unusable::Not(why) => {
                    CliError::input(format!("seal --resume: {} {why}.", Foreign::path(path)))
                }
            })?;
        // The next line starts right after the last complete one.
        let torn = (|| {
            let torn = file.metadata()?.len() != complete_bytes;
            (&file).seek(SeekFrom::Start(complete_bytes))?;
            Ok(torn.then_some(complete_bytes))
        })()
        .map_err(|e: io::Error| failed("read", &e))?;
        let resume = Self {
            path: path.to_path_buf(),
            file,
            torn_after: Cell::new(torn),
            session: RefCell::new(contents.upload_session.clone()),
            broken: Cell::new(false),
        };
        Ok((resume, contents))
    }

    /// Where the file is.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Add a line and force it to disk.
    fn append(&self, line: &ResumeLine) -> io::Result<()> {
        if self.broken.get() {
            return Err(io::Error::other(
                "an earlier line could not be written, so nothing more is added",
            ));
        }
        let mut text = serde_json::to_string(line).expect("a resume line serialises");
        text.push('\n');
        let cut = match self.torn_after.take() {
            Some(complete_bytes) => self.file.set_len(complete_bytes),
            None => Ok(()),
        };
        let written = cut
            .and_then(|()| (&self.file).write_all(text.as_bytes()))
            .and_then(|()| self.file.sync_data());
        self.broken.set(written.is_err());
        written
    }

    /// Record a ciphertext that is stored. The line is on disk when this
    /// returns.
    ///
    /// # Errors
    ///
    /// Returns the I/O error of the write. Nothing more may be spent then.
    pub fn uploaded(&self, receipt: &UploadReceipt) -> io::Result<()> {
        self.append(&ResumeLine::Uploaded(receipt.into()))
    }

    /// Record the session a chunked upload has on the gateway, so that a
    /// later run goes on from the chunks it holds. The line is on disk when
    /// this returns. A session the file names already is not written again.
    ///
    /// # Errors
    ///
    /// Returns the I/O error of the write.
    pub fn upload_session(&self, session: &SealedUploadSession) -> io::Result<()> {
        if self.session.borrow().as_ref() == Some(session) {
            return Ok(());
        }
        self.append(&ResumeLine::UploadSession(UploadSessionLine {
            item_id: session.item_id.clone(),
            session_id: session.session_id.clone(),
        }))?;
        self.session.replace(Some(session.clone()));
        Ok(())
    }

    /// Remove the file: its publish is done.
    ///
    /// # Errors
    ///
    /// Returns the I/O error of the removal.
    pub fn remove(&self) -> io::Result<()> {
        std::fs::remove_file(&self.path)
    }
}

/// A step on the resume file that the file system refused.
fn cannot(what: &str, path: &Path, e: &io::Error) -> CliError {
    CliError::network(format!(
        "seal --resume: cannot {what} the resume file {}: {e}",
        Foreign::path(path)
    ))
}

/// The refusal of a new run whose resume file is there already.
#[must_use]
pub fn exists_already(path: &Path) -> CliError {
    CliError::input(format!(
        "seal: the resume file {path} exists already. Continue that publish with: cardanowall \
         seal --resume {path}, or name another file with --resume-state. Nothing was uploaded.",
        path = Foreign::path(path)
    ))
}

/// The name `seal` gives the resume file of this sealed content, in the
/// current directory. The fingerprint differs for every seal, so two runs
/// never share a name.
#[must_use]
pub fn default_resume_path(prepared: &AnyPreparedSeal) -> PathBuf {
    let fingerprint = prepared_fingerprint(prepared);
    PathBuf::from(format!(
        "{}.{RESUME_EXTENSION}",
        &fingerprint[..NAME_FINGERPRINT_CHARS.min(fingerprint.len())]
    ))
}

/// Whether `path` is a resume file this program wrote under the name it
/// chooses itself: the file can be continued, and its name is the one
/// [`default_resume_path`] gives to the sealed content inside. A file that
/// merely carries such a name, or only the format tag, is somebody else's
/// file.
#[must_use]
pub fn is_default_resume_file(path: &Path) -> bool {
    let Some(name) = path.file_name() else {
        return false;
    };
    let named_as_one = name
        .to_str()
        .is_some_and(|name| name.ends_with(&format!(".{RESUME_EXTENSION}")));
    named_as_one
        && File::open(path)
            .ok()
            .and_then(|file| read_contents(&file).ok())
            .is_some_and(|(contents, _)| {
                default_resume_path(&contents.prepared).as_os_str() == name
            })
}

/// The gateway address in the file selects nothing. The gateway of a
/// continued run comes from the options, the environment or the profile, as
/// in any run, and must be the one the content is stored on: its uploads are
/// on that gateway, and a file that names another address must not move the
/// key there. The two are compared as addresses, so another spelling of the
/// same one (a trailing slash, the host in capitals) is no mismatch.
///
/// The address in the file is shown only when it is one the program would
/// use as a gateway. Anything else in that place is not an address the run
/// was ever started on, and may hold whatever was put there.
///
/// # Errors
///
/// Returns [`CliError`] (exit `4`) when the two differ.
pub fn check_gateway_target(resolved: &Endpoint, header: &ResumeHeader) -> Result<(), CliError> {
    let started_on = match Endpoint::parse(&header.gateway_base_url) {
        Ok(started_on) if started_on == *resolved => return Ok(()),
        Ok(started_on) => format!("this publish was started on {started_on}"),
        Err(_) => "the resume file names no usable address for the gateway this publish was \
                   started on"
            .to_string(),
    };
    Err(CliError::input(format!(
        "seal --resume: {started_on}, and this run would go to {resolved}. Select the \
         gateway it was started on with --base-url or --gateway-profile."
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cardanowall::client::{
        passphrase_seal_prepare, seal_prepare, PassphraseSealPrepareInput, SealPrepareInput,
        SealPrepareItem, SealedKemChoice,
    };
    use cardanowall::hash::sha256;

    fn recipient_seal() -> AnyPreparedSeal {
        let input =
            SealPrepareInput::new(vec![SealPrepareItem::new(b"content")], vec![vec![7; 32]])
                .with_kem(SealedKemChoice::X25519);
        AnyPreparedSeal::Recipient(seal_prepare(&input).unwrap())
    }

    fn header() -> ResumeHeader {
        ResumeHeader {
            files: vec!["a.bin".to_string()],
            supersedes: None,
            signer_ed25519: None,
            to_self: false,
            gateway_base_url: "https://gateway.example/api/v1".to_string(),
            max_usd_micros: Some(2_000_000),
            hash_algs: vec!["sha2-256".to_string()],
        }
    }

    fn session(prepared: &AnyPreparedSeal, id: &str) -> SealedUploadSession {
        SealedUploadSession {
            item_id: prepared.as_recipient().unwrap().items()[0]
                .item_id()
                .to_string(),
            session_id: id.to_string(),
        }
    }

    /// The stub gateway of the binary tests has no chunked uploads, so what
    /// a session line is worth is checked here: the last one counts, and
    /// none counts once its item is stored.
    #[test]
    fn an_unfinished_upload_is_kept_until_its_item_is_stored() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.jsonl");
        let prepared = recipient_seal();

        let file = ResumeFile::create(&path, &header(), &prepared).unwrap();
        file.upload_session(&session(&prepared, "first")).unwrap();
        file.upload_session(&session(&prepared, "second")).unwrap();
        drop(file);
        let (file, contents) = ResumeFile::open(&path).unwrap();
        assert_eq!(contents.header, header());
        assert_eq!(contents.prepared, prepared);
        assert_eq!(contents.upload_session, Some(session(&prepared, "second")));

        let item = &prepared.as_recipient().unwrap().items()[0];
        let receipt = UploadReceipt {
            item_id: item.item_id().to_string(),
            uri: format!("ar://{}", "A".repeat(43)),
            ciphertext_sha256: sha256(item.ciphertext()),
            bytes: item.ciphertext().len() as u64,
            charged_usd_micros: Some(700),
        };
        file.uploaded(&receipt).unwrap();
        drop(file);
        let (_file, contents) = ResumeFile::open(&path).unwrap();
        assert_eq!(contents.uploads, vec![receipt]);
        assert_eq!(contents.upload_session, None);
    }

    #[test]
    fn a_passphrase_seal_is_read_back_as_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.jsonl");
        let input = PassphraseSealPrepareInput::new(
            vec![SealPrepareItem::new(b"content")],
            "a passphrase".to_string(),
        );
        let prepared = AnyPreparedSeal::Passphrase(passphrase_seal_prepare(&input).unwrap());
        drop(ResumeFile::create(&path, &header(), &prepared).unwrap());
        let (_file, contents) = ResumeFile::open(&path).unwrap();
        assert_eq!(contents.prepared, prepared);
    }

    #[test]
    fn a_line_is_read_up_to_its_limit_and_no_further() {
        let mut lines = Lines {
            reader: BufReader::new(&b"12345\n1234567\nrest"[..]),
            complete_bytes: 0,
        };
        assert!(matches!(lines.next(5), Ok(Some(line)) if line == "12345"));
        assert!(matches!(lines.next(5), Err(Unusable::Not(_))));

        let mut endless = Lines {
            reader: BufReader::new(io::repeat(b'x')),
            complete_bytes: 0,
        };
        assert!(matches!(endless.next(1024), Err(Unusable::Not(_))));

        let mut torn = Lines {
            reader: BufReader::new(&b"12"[..]),
            complete_bytes: 0,
        };
        assert!(matches!(torn.next(5), Ok(None)));
        assert_eq!(torn.complete_bytes, 0);
    }

    /// A run that only looks at the file, as `--quote` does, leaves it as it
    /// is, a torn last line included. The line is cut off when the first
    /// line is added.
    #[test]
    fn a_torn_last_line_is_cut_off_only_when_a_line_is_added() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.jsonl");
        let prepared = recipient_seal();
        drop(ResumeFile::create(&path, &header(), &prepared).unwrap());
        let mut torn = std::fs::read(&path).unwrap();
        let whole = torn.len();
        torn.extend_from_slice(br#"{"upload_session":{"item_id":""#);
        std::fs::write(&path, &torn).unwrap();

        let (file, contents) = ResumeFile::open(&path).unwrap();
        assert_eq!(contents.upload_session, None);
        drop(file);
        assert!(
            std::fs::read(&path).unwrap() == torn,
            "the file is as it was"
        );

        let (file, _) = ResumeFile::open(&path).unwrap();
        file.upload_session(&session(&prepared, "next")).unwrap();
        drop(file);
        assert!(std::fs::read(&path).unwrap()[..whole] == torn[..whole]);
        let (_file, contents) = ResumeFile::open(&path).unwrap();
        assert_eq!(contents.upload_session, Some(session(&prepared, "next")));
    }

    /// A run can open the file while another run still holds it, and get
    /// the lock only once that run has published and removed the file. What
    /// it holds then is no file a later run could find.
    #[cfg(unix)]
    #[test]
    fn a_file_that_another_run_finished_meanwhile_is_not_continued() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.jsonl");
        let prepared = recipient_seal();
        let open = || {
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap()
        };

        // The other run removed the file.
        drop(ResumeFile::create(&path, &header(), &prepared).unwrap());
        let opened = open();
        std::fs::remove_file(&path).unwrap();
        let gone = ResumeFile::take_over(&path, opened).unwrap_err();
        assert_eq!(gone.code, 4);
        assert!(
            gone.message.contains("another run finished"),
            "{}",
            gone.message
        );

        // A new run has put a file of its own under the name since.
        drop(ResumeFile::create(&path, &header(), &prepared).unwrap());
        let opened = open();
        std::fs::remove_file(&path).unwrap();
        drop(ResumeFile::create(&path, &header(), &prepared).unwrap());
        let replaced = ResumeFile::take_over(&path, opened).unwrap_err();
        assert_eq!(replaced.code, 4);

        // The file that is there is continued as ever.
        ResumeFile::take_over(&path, open()).unwrap();
    }

    #[test]
    fn a_new_file_never_replaces_one_that_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.jsonl");
        std::fs::write(&path, b"somebody else's file").unwrap();
        let refused = ResumeFile::create(&path, &header(), &recipient_seal()).unwrap_err();
        assert_eq!(refused.code, 4);
        assert_eq!(std::fs::read(&path).unwrap(), b"somebody else's file");
    }
}
