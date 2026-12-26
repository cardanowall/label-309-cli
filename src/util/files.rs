//! Writing files so that a failure leaves the least possible behind.
//!
//! Every file the CLI writes goes through this module.
//!
//! A file that may replace another ([`write_file`]) is written to a
//! temporary file with a random name in the target's own directory, synced
//! to disk, and only then moved over the target. A reader therefore sees
//! either the old file or the complete new one, and a failed write leaves
//! the old file as it was and no temporary file.
//!
//! A file that must not replace another ([`write_new_file`],
//! [`create_locked`]) is written the same way and then given its name by a
//! hard link, which fails when the name is taken. On a file system without
//! hard links it is created under its own name and filled in place instead.
//! It still never replaces a file, and a write that fails removes it again,
//! but a process that is killed in the middle leaves the part it wrote.
//!
//! [`Access::OwnerOnly`] is the mode `0600` on Unix. Elsewhere it changes
//! nothing: such a file is as readable as its directory lets it be.
//!
//! Files are also hashed here, as streams, so that the size of a file never
//! has to fit in memory ([`sha256_file`], [`dual_hash_file`]).
//!
//! Before a command spends money it can also prove that each place it will
//! write to later can be written, and that no two of them are one file
//! ([`prove_outputs_writable`]), so a missing directory, a read-only disk or
//! a receipt that would land on the manifest is found while nothing has been
//! paid for.

use std::collections::HashMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};

use zeroize::Zeroize;

use crate::output::Foreign;
use crate::util::{bytes_to_hex, CliError};

/// Who may read a file the CLI writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Owner only (`0600`) on Unix, and no different from
    /// [`Access::ProcessDefault`] elsewhere: configuration, resume state,
    /// inbox bookmarks and decrypted content.
    OwnerOnly,
    /// Whatever the process would give a new file (the umask decides):
    /// receipts, manifests and certificates.
    ProcessDefault,
}

/// How many random temporary names to try before giving up. A collision needs
/// a 64-bit match, so more than one attempt means something else is wrong.
const TEMP_NAME_ATTEMPTS: usize = 8;

/// The directory a path lives in (`.` for a bare file name).
fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Open a file for an exclusive create with the mode `access` asks for.
fn exclusive_create(path: &Path, access: Access) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // The mode is fixed when the file is created, so private contents are
        // never readable by others, not even for a moment.
        if access == Access::OwnerOnly {
            options.mode(0o600);
        }
    }
    #[cfg(not(unix))]
    let _ = access;
    options.open(path)
}

/// Create a new, empty temporary file with a random name inside `dir`.
fn create_temp_in(dir: &Path, access: Access) -> io::Result<(PathBuf, File)> {
    for _ in 0..TEMP_NAME_ATTEMPTS {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random)
            .map_err(|e| io::Error::other(format!("the OS entropy source failed: {e}")))?;
        let path = dir.join(format!(".cardanowall-{}.tmp", bytes_to_hex(&random)));
        match exclusive_create(&path, access) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        ErrorKind::AlreadyExists,
        "could not pick an unused temporary file name",
    ))
}

/// Write `contents` to `file` and force them to disk; on failure remove
/// `path`, so nothing half-written stays behind.
fn fill_or_remove(mut file: File, path: &Path, contents: &[u8]) -> io::Result<()> {
    let written = file.write_all(contents).and_then(|()| file.sync_all());
    drop(file);
    if written.is_err() {
        let _ = std::fs::remove_file(path);
    }
    written
}

/// Write `contents` to a synced temporary file next to `target`.
fn write_temp_beside(target: &Path, contents: &[u8], access: Access) -> io::Result<PathBuf> {
    let (temp, file) = create_temp_in(parent_dir(target), access)?;
    fill_or_remove(file, &temp, contents)?;
    Ok(temp)
}

/// Flush the directory entry of a finished rename. Best effort: not every
/// platform or file system lets a directory be synced.
fn sync_dir(dir: &Path) {
    if let Ok(handle) = File::open(dir) {
        let _ = handle.sync_all();
    }
}

/// Write `contents` to `path`, replacing a file that is already there.
///
/// # Errors
///
/// Returns the I/O error of the step that failed. The old file is untouched
/// and no temporary file remains.
pub fn write_file(path: &Path, contents: &[u8], access: Access) -> io::Result<()> {
    let temp = write_temp_beside(path, contents, access)?;
    if let Err(e) = std::fs::rename(&temp, path) {
        let _ = std::fs::remove_file(&temp);
        return Err(e);
    }
    sync_dir(parent_dir(path));
    Ok(())
}

/// Write `contents` to `path` only when nothing exists there yet.
///
/// # Errors
///
/// Returns [`ErrorKind::AlreadyExists`] when `path` exists (the existing file
/// is untouched), or the I/O error of the step that failed. No temporary file
/// remains either way.
pub fn write_new_file(path: &Path, contents: &[u8], access: Access) -> io::Result<()> {
    new_file(path, &[contents], access, Hold::Released).map(drop)
}

/// Create `path` with `parts`, one after another, as its whole contents, and
/// hand it back open, positioned at its end and locked for this process
/// alone. For state that this run goes on appending to and a later run
/// continues: the name appears only once the contents are on disk, it never
/// replaces a file, and the lock is taken before the name exists, so no
/// other run can get in between.
///
/// # Errors
///
/// Returns [`ErrorKind::AlreadyExists`] when `path` exists (the existing file
/// is untouched), or the I/O error of the step that failed. No temporary file
/// remains either way.
pub fn create_locked(path: &Path, parts: &[&[u8]], access: Access) -> io::Result<File> {
    new_file(path, parts, access, Hold::Locked)
}

/// Whether `path` names the very file that is open as `file`. A name can
/// come to mean another file, or none, between the moment a file is opened
/// and the moment its lock is taken.
///
/// Outside Unix there is no file identity to compare here, so a name that
/// is still there is taken for the open file.
///
/// # Errors
///
/// Returns the I/O error when either cannot be examined.
pub fn names_open_file(path: &Path, file: &File) -> io::Result<bool> {
    let named = match std::fs::metadata(path) {
        Ok(named) => named,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let open = file.metadata()?;
        Ok(named.dev() == open.dev() && named.ino() == open.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = (named, file);
        Ok(true)
    }
}

/// Whether a new file stays locked for the process that made it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hold {
    Locked,
    Released,
}

/// Take the lock of a file nobody else can have open yet.
fn lock_new(file: &File) -> io::Result<()> {
    file.try_lock().map_err(|e| match e {
        TryLockError::Error(e) => e,
        TryLockError::WouldBlock => io::Error::new(ErrorKind::WouldBlock, "the file is locked"),
    })
}

/// Lock (when asked), fill and sync a file that was just created at `path`;
/// on failure remove it, so nothing half-written stays behind.
fn fill_new(mut file: File, path: &Path, parts: &[&[u8]], hold: Hold) -> io::Result<File> {
    let filled = (|| {
        if hold == Hold::Locked {
            lock_new(&file)?;
        }
        for part in parts {
            file.write_all(part)?;
        }
        file.sync_all()
    })();
    match filled {
        Ok(()) => Ok(file),
        Err(e) => {
            drop(file);
            let _ = std::fs::remove_file(path);
            Err(e)
        }
    }
}

fn new_file(path: &Path, parts: &[&[u8]], access: Access, hold: Hold) -> io::Result<File> {
    let (temp, file) = create_temp_in(parent_dir(path), access)?;
    let file = fill_new(file, &temp, parts, hold)?;
    // A hard link fails when the name is taken, in one step, where a rename
    // would silently replace the file that is there.
    let linked = std::fs::hard_link(&temp, path);
    let _ = std::fs::remove_file(&temp);
    match linked {
        Ok(()) => {
            sync_dir(parent_dir(path));
            Ok(file)
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Err(e),
        // A file system without hard links: fall back to an exclusive create,
        // which still never replaces an existing file.
        Err(_) => {
            drop(file);
            let file = fill_new(exclusive_create(path, access)?, path, parts, hold)?;
            sync_dir(parent_dir(path));
            Ok(file)
        }
    }
}

/// The most a small local input may hold: a seed, a key, a passphrase, an API
/// key, a configuration, a record or a signing envelope. Each is far below
/// it, so a longer one is a mistake in the path.
pub const SMALL_INPUT_BYTES: u64 = 1024 * 1024;

/// The most a certificate or an inbox bookmark may hold.
pub const LARGE_INPUT_BYTES: u64 = 64 * 1024 * 1024;

/// For an input that is as long as it is: a leaves-list, or the digests a
/// tree is built from.
pub const ANY_LENGTH: u64 = u64::MAX;

/// Read everything `source` gives, up to `limit` bytes. The bound is on what
/// is read and not on a size reported beforehand, so a pipe, a device and a
/// file that grows are cut off like a file that is simply too long.
///
/// # Errors
///
/// Returns [`ErrorKind::FileTooLarge`] when the source holds more than
/// `limit` bytes, or the I/O error of the read.
pub fn read_at_most(source: impl Read, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    source
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::new(
            ErrorKind::FileTooLarge,
            format!("it holds more than {limit} bytes, the most that is read here"),
        ));
    }
    Ok(bytes)
}

/// Read a whole file that may hold at most `limit` bytes.
///
/// # Errors
///
/// As [`read_at_most`], and the I/O error when the file cannot be opened.
pub fn read_bounded(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    read_at_most(File::open(path)?, limit)
}

/// Read a whole text file that may hold at most `limit` bytes.
///
/// # Errors
///
/// As [`read_bounded`], and [`ErrorKind::InvalidData`] when the bytes are
/// not UTF-8.
pub fn read_text_bounded(path: &Path, limit: u64) -> io::Result<String> {
    text_of(read_bounded(path, limit)?)
}

/// The bytes of a local input as text.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidData`] when they are not UTF-8. The bytes may
/// be a secret, so they are wiped and not left to the allocator.
pub fn text_of(bytes: Vec<u8>) -> io::Result<String> {
    String::from_utf8(bytes).map_err(|not_text| {
        not_text.into_bytes().zeroize();
        io::Error::new(ErrorKind::InvalidData, "it is not valid UTF-8")
    })
}

/// Create `dir` and its missing parents, private to the owner (`0700`).
///
/// # Errors
///
/// Returns the I/O error when the directory cannot be created.
pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// The digests of a file under both content-hash algorithms of the registry,
/// and how many bytes were hashed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileDigests {
    /// The SHA-256 of the bytes.
    pub sha2_256: [u8; 32],
    /// The BLAKE2b-256 of the bytes.
    pub blake2b_256: [u8; 32],
    /// How many bytes were read.
    pub bytes: u64,
}

/// How much of a file is held in memory while it is hashed.
const HASH_CHUNK_BYTES: usize = 64 * 1024;

/// Hash a file as a stream under both content-hash algorithms. The digests
/// and the byte count come from one open file, so they describe the same
/// bytes even when the file is replaced meanwhile.
///
/// # Errors
///
/// Returns the I/O error when the file cannot be opened or read.
pub fn dual_hash_file(path: &Path) -> io::Result<FileDigests> {
    let mut file = File::open(path)?;
    let mut bytes: u64 = 0;
    let mut failure = None;
    let chunks = std::iter::from_fn(|| {
        let mut chunk = vec![0u8; HASH_CHUNK_BYTES];
        loop {
            match io::Read::read(&mut file, &mut chunk) {
                Ok(0) => return None,
                Ok(n) => {
                    chunk.truncate(n);
                    bytes += n as u64;
                    return Some(chunk);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => {
                    failure = Some(e);
                    return None;
                }
            }
        }
    });
    let digests = cardanowall::hash::dual_hash_stream(chunks);
    match failure {
        Some(e) => Err(e),
        None => Ok(FileDigests {
            sha2_256: digests.sha256,
            blake2b_256: digests.blake2b256,
            bytes,
        }),
    }
}

/// The SHA-256 of a file, hashed as a stream, and how many bytes were hashed.
///
/// # Errors
///
/// Returns the I/O error when the file cannot be opened or read.
pub fn sha256_file(path: &Path) -> io::Result<([u8; 32], u64)> {
    use sha2::{Digest, Sha256};
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut chunk = vec![0u8; HASH_CHUNK_BYTES];
    let mut bytes: u64 = 0;
    loop {
        match io::Read::read(&mut file, &mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&chunk[..n]);
                bytes += n as u64;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok((hasher.finalize().into(), bytes))
}

/// One place a command will write to after it has spent money.
#[derive(Debug, Clone, Copy)]
pub enum OutputLocation<'a> {
    /// A single file, such as a receipt or a manifest.
    File {
        /// The option that names it, for the error text (`--receipt-out`).
        option: &'a str,
        /// Where it will be written.
        path: &'a Path,
    },
    /// A directory the command fills with files whose names it makes up,
    /// such as certificates.
    Directory {
        /// The option that names it, for the error text.
        option: &'a str,
        /// The directory.
        path: &'a Path,
        /// Whether a file name, in lower case, is one the command may give
        /// to a file it writes there.
        makes: fn(&str) -> bool,
        /// Whether the command replaces a file of such a name that is there
        /// already. One that never does cannot harm a file the run reads.
        replaces: bool,
    },
}

/// A file a run reads, or holds open already, which none of its outputs may
/// be.
#[derive(Debug, Clone, Copy)]
pub struct InputFile<'a> {
    /// The option that names it, for the error text (`--file`).
    pub option: &'a str,
    /// Where it is.
    pub path: &'a Path,
}

/// The files that options name, as inputs of the run: every option that was
/// given.
pub fn inputs_named_by<'a>(
    options: impl IntoIterator<Item = (&'a str, &'a Option<String>)>,
) -> impl Iterator<Item = InputFile<'a>> {
    options.into_iter().filter_map(|(option, given)| {
        given.as_deref().map(|path| InputFile {
            option,
            path: Path::new(path),
        })
    })
}

/// Whether `name`, in lower case, is a position in its one spelling followed
/// by `suffix`: `7.cbor`, and neither `07.cbor` nor `+7.cbor`. These are the
/// names a command gives to the files it numbers.
#[must_use]
pub fn is_numbered_name(name: &str, suffix: &str) -> bool {
    name.strip_suffix(suffix).is_some_and(|stem| {
        stem.parse::<usize>()
            .is_ok_and(|position| position.to_string() == stem)
    })
}

/// A directory as one comparable path: links are resolved as far as the
/// path exists, a part that does not exist yet is kept as written, and a
/// step up (`..`) is taken from where the path has led so far, as the
/// system takes it.
fn resolved_dir(dir: &Path) -> PathBuf {
    let absolute = std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf());
    let mut resolved = PathBuf::new();
    // Below a part that does not exist there is nothing to resolve.
    let mut exists = true;
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
                exists = true;
            }
            part => {
                resolved.push(part);
                if exists {
                    match resolved.canonicalize() {
                        Ok(real) => resolved = real,
                        Err(_) => exists = false,
                    }
                }
            }
        }
    }
    resolved
}

/// The directories of the files a run names, each resolved once: a selection
/// can hold many files of one directory.
#[derive(Default)]
struct ResolvedDirs(HashMap<PathBuf, PathBuf>);

impl ResolvedDirs {
    fn of(&mut self, dir: &Path) -> PathBuf {
        if let Some(known) = self.0.get(dir) {
            return known.clone();
        }
        let resolved = resolved_dir(dir);
        self.0.insert(dir.to_path_buf(), resolved.clone());
        resolved
    }
}

/// Where a file is, in a form that two spellings of one place share: its
/// resolved directory and its name in lower case. The common file systems of
/// macOS and Windows ignore the case of a name, so two names that differ in
/// ASCII case only are taken for one file everywhere. That refuses a pair of
/// names a case-sensitive file system would keep apart, and never lets one
/// output replace another.
#[derive(PartialEq, Eq)]
struct Place {
    dir: PathBuf,
    name: String,
}

impl Place {
    fn of(path: &Path, dirs: &mut ResolvedDirs) -> Option<Self> {
        let name = path.file_name()?;
        Some(Self {
            dir: dirs.of(parent_dir(path)),
            name: name.to_string_lossy().to_ascii_lowercase(),
        })
    }

    /// Whether `dir`, a resolved directory, is this place or lies below it.
    fn holds(&self, dir: &Path) -> bool {
        dir.strip_prefix(&self.dir)
            .ok()
            .and_then(|below| below.components().next())
            .is_some_and(|step| {
                let step = step.as_os_str().to_string_lossy();
                step.eq_ignore_ascii_case(&self.name)
            })
    }
}

/// What tells a file that exists from every other one, however it is
/// spelled: through a link, or as one of two names of the same file.
#[derive(PartialEq, Eq)]
struct Identity {
    #[cfg(unix)]
    device_and_inode: (u64, u64),
    #[cfg(not(unix))]
    canonical: PathBuf,
}

impl Identity {
    /// `None` for a path that leads to nothing.
    fn of(path: &Path) -> Option<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = std::fs::metadata(path).ok()?;
            Some(Self {
                device_and_inode: (meta.dev(), meta.ino()),
            })
        }
        #[cfg(not(unix))]
        {
            Some(Self {
                canonical: path.canonicalize().ok()?,
            })
        }
    }
}

/// A file a command line names, with what it takes to compare it.
struct NamedFile<'a> {
    option: &'a str,
    path: &'a Path,
    place: Place,
    identity: Option<Identity>,
}

impl<'a> NamedFile<'a> {
    fn of(option: &'a str, path: &'a Path, dirs: &mut ResolvedDirs) -> Option<Self> {
        Some(Self {
            option,
            path,
            place: Place::of(path, dirs)?,
            identity: Identity::of(path),
        })
    }

    fn is(&self, other: &Self) -> bool {
        self.place == other.place || (self.identity.is_some() && self.identity == other.identity)
    }
}

/// Refuse a run in which two outputs are one file, an output is a file the
/// run reads, or an output has the place of a directory another output needs.
/// Each would lose something after the run was paid for: the later write
/// replaces the earlier one, the input is gone, or the file cannot be written
/// because a directory is there.
///
/// Nothing is created or changed. A path is compared by its resolved
/// directory and its name (`Place`), and two paths that exist are also the
/// same when they are one file.
///
/// # Errors
///
/// Returns [`CliError`] (exit `4`) naming the first two options that cannot
/// go together.
pub fn refuse_shared_files(
    command: &str,
    outputs: &[OutputLocation<'_>],
    inputs: &[InputFile<'_>],
) -> Result<(), CliError> {
    let mut dirs = ResolvedDirs::default();
    let written: Vec<NamedFile<'_>> = outputs
        .iter()
        .filter_map(|output| match *output {
            OutputLocation::File { option, path } => NamedFile::of(option, path, &mut dirs),
            OutputLocation::Directory { .. } => None,
        })
        .collect();
    let read: Vec<NamedFile<'_>> = inputs
        .iter()
        .filter_map(|input| NamedFile::of(input.option, input.path, &mut dirs))
        .collect();

    for (index, output) in written.iter().enumerate() {
        // Two files that are only read may well be the same one.
        let same = written[index + 1..]
            .iter()
            .chain(&read)
            .find(|other| output.is(other));
        if let Some(other) = same {
            return Err(CliError::input(format!(
                "{command}: {} {} and {} {} are the same file. Every file a run writes must \
                 be a file of its own, and none may be a file the run reads.",
                output.option,
                Foreign::path(output.path),
                other.option,
                Foreign::path(other.path)
            )));
        }
    }

    for needing in outputs {
        let (option, path, dir) = match *needing {
            OutputLocation::File { option, path } => (option, path, parent_dir(path)),
            OutputLocation::Directory { option, path, .. } => (option, path, path),
        };
        let dir = dirs.of(dir);
        if let Some(file) = written.iter().find(|file| file.place.holds(&dir)) {
            return Err(CliError::input(format!(
                "{command}: {} {} is a file this run writes, and {option} {} needs a \
                 directory of that name. Name another file or another directory.",
                file.option,
                Foreign::path(file.path),
                Foreign::path(path)
            )));
        }
    }

    for output in outputs {
        let OutputLocation::Directory {
            option,
            path,
            makes,
            replaces,
        } = *output
        else {
            continue;
        };
        let dir = dirs.of(path);
        // A file the run reads is in danger only where the run replaces.
        let taken = written
            .iter()
            .chain(read.iter().filter(|_| replaces))
            .find(|file| file.place.dir == dir && makes(&file.place.name));
        if let Some(file) = taken {
            return Err(CliError::input(format!(
                "{command}: {} {} carries a name that this run gives to a file it writes \
                 itself ({option}). Name another file or another directory.",
                file.option,
                Foreign::path(file.path)
            )));
        }
    }
    Ok(())
}

/// Prove that every output location can be written, before any request is
/// sent, and that no output is in the way of another one or of a file the
/// run reads ([`refuse_shared_files`]).
///
/// For each location the directory is created when it is missing, and a
/// temporary file is created in it and removed again. Nothing else is touched.
///
/// # Errors
///
/// Returns [`CliError`]: exit `4` for outputs that share a file, exit `2`
/// naming the first location that cannot be written.
pub fn prove_outputs_writable(
    command: &str,
    outputs: &[OutputLocation<'_>],
    inputs: &[InputFile<'_>],
) -> Result<(), CliError> {
    refuse_shared_files(command, outputs, inputs)?;
    for output in outputs {
        let (option, path, dir) = match *output {
            OutputLocation::File { option, path } => (option, path, parent_dir(path)),
            OutputLocation::Directory { option, path, .. } => (option, path, path),
        };
        let refuse = |what: &str, e: &io::Error| {
            CliError::network(format!(
                "{command}: {option} {} cannot be written: {what}: {e}. Nothing was sent to \
                 the gateway.",
                Foreign::path(path)
            ))
        };
        if matches!(output, OutputLocation::File { .. }) && path.is_dir() {
            return Err(refuse(
                "the path",
                &io::Error::new(ErrorKind::IsADirectory, "is a directory"),
            ));
        }
        std::fs::create_dir_all(dir).map_err(|e| refuse("cannot create the directory", &e))?;
        let (temp, file) = create_temp_in(dir, Access::OwnerOnly)
            .map_err(|e| refuse("cannot create a file in the directory", &e))?;
        drop(file);
        let _ = std::fs::remove_file(&temp);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_file_is_hashed_like_its_bytes_whatever_its_size() {
        let dir = tempfile::tempdir().unwrap();
        for size in [
            0,
            1,
            HASH_CHUNK_BYTES - 1,
            HASH_CHUNK_BYTES,
            3 * HASH_CHUNK_BYTES + 7,
        ] {
            let content: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let path = dir.path().join(format!("{size}.bin"));
            std::fs::write(&path, &content).unwrap();
            let digests = dual_hash_file(&path).unwrap();
            assert_eq!(digests.sha2_256, cardanowall::hash::sha256(&content));
            assert_eq!(digests.blake2b_256, cardanowall::hash::blake2b256(&content));
            assert_eq!(digests.bytes, size as u64);
            assert_eq!(sha256_file(&path).unwrap(), (digests.sha2_256, size as u64));
        }
        assert!(dual_hash_file(&dir.path().join("missing")).is_err());
        assert!(sha256_file(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn write_replaces_the_file_and_leaves_no_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("receipt.json");
        std::fs::write(&path, b"old").unwrap();
        write_file(&path, b"new contents", Access::ProcessDefault).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new contents");
        assert_eq!(entries(dir.path()), vec!["receipt.json"]);
    }

    #[test]
    fn a_failed_write_keeps_the_old_file_and_leaves_no_temporary_file() {
        // The target is a non-empty directory, so the final rename fails after
        // the temporary file was fully written.
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("taken");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("inside"), b"kept").unwrap();
        assert!(write_file(&target, b"new", Access::ProcessDefault).is_err());
        assert_eq!(std::fs::read(target.join("inside")).unwrap(), b"kept");
        assert_eq!(entries(dir.path()), vec!["taken"]);
    }

    #[test]
    fn write_new_never_replaces_an_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("plain.bin");
        write_new_file(&path, b"first", Access::OwnerOnly).unwrap();
        let err = write_new_file(&path, b"second", Access::OwnerOnly).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        assert_eq!(entries(dir.path()), vec!["plain.bin"]);
    }

    #[cfg(unix)]
    #[test]
    fn owner_only_files_are_0600_and_default_files_follow_the_process() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let private = dir.path().join("private");
        write_file(&private, b"x", Access::OwnerOnly).unwrap();
        let mode = std::fs::metadata(&private).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // A default file gets exactly what the process gives any new file.
        let reference = dir.path().join("reference");
        std::fs::write(&reference, b"x").unwrap();
        let shared = dir.path().join("shared");
        write_file(&shared, b"x", Access::ProcessDefault).unwrap();
        assert_eq!(
            std::fs::metadata(&shared).unwrap().permissions().mode() & 0o777,
            std::fs::metadata(&reference).unwrap().permissions().mode() & 0o777
        );
    }

    #[test]
    fn proving_creates_a_missing_directory_and_leaves_it_empty() {
        let dir = tempfile::tempdir().unwrap();
        let receipt = dir.path().join("out/nested/receipt.json");
        let certs = dir.path().join("certs");
        prove_outputs_writable(
            "attest",
            &[
                OutputLocation::File {
                    option: "--receipt-out",
                    path: &receipt,
                },
                OutputLocation::Directory {
                    option: "--certificates-dir",
                    path: &certs,
                    makes: |_| false,
                    replaces: true,
                },
            ],
            &[],
        )
        .unwrap();
        assert!(entries(&dir.path().join("out/nested")).is_empty());
        assert!(entries(&certs).is_empty());
    }

    #[test]
    fn proving_refuses_a_location_that_cannot_be_created() {
        let dir = tempfile::tempdir().unwrap();
        // A regular file where a directory is needed: nothing can be created
        // below it.
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"file").unwrap();
        let receipt = blocker.join("receipt.json");
        let err = prove_outputs_writable(
            "attest",
            &[OutputLocation::File {
                option: "--receipt-out",
                path: &receipt,
            }],
            &[],
        )
        .unwrap_err();
        assert_eq!(err.code, 2);
        assert_eq!(std::fs::read(&blocker).unwrap(), b"file");
    }

    #[test]
    fn proving_refuses_a_file_output_that_is_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let err = prove_outputs_writable(
            "seal",
            &[OutputLocation::File {
                option: "--receipt-out",
                path: dir.path(),
            }],
            &[],
        )
        .unwrap_err();
        assert_eq!(err.code, 2);
    }

    fn output<'a>(option: &'a str, path: &'a Path) -> OutputLocation<'a> {
        OutputLocation::File { option, path }
    }

    #[test]
    fn two_outputs_of_a_run_are_never_one_file() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        std::fs::create_dir(base.join("sub")).unwrap();
        let same_file = |first: &Path, second: &Path| {
            refuse_shared_files(
                "attest",
                &[
                    output("--receipt-out", first),
                    output("--manifest-out", second),
                ],
                &[],
            )
        };

        // The same place, spelled twice: as it is, through a directory
        // that exists and one that does not, in another case, and in a
        // directory that does not exist yet.
        for (first, second) in [
            ("out.json", "out.json"),
            ("out.json", "sub/../out.json"),
            ("out.json", "missing/../out.json"),
            ("out.json", "OUT.JSON"),
            ("new/deep/out.json", "new/deep/Out.json"),
            ("new/deep/out.json", "new/other/../deep/./out.json"),
        ] {
            let refused = same_file(&base.join(first), &base.join(second)).unwrap_err();
            assert_eq!(refused.code, 4, "{first} and {second}");
            assert!(
                refused.message.contains("--receipt-out"),
                "{}",
                refused.message
            );
            assert!(
                refused.message.contains("--manifest-out"),
                "{}",
                refused.message
            );
        }
        // Different names, and the same name in different directories.
        same_file(&base.join("a.json"), &base.join("b.json")).unwrap();
        same_file(&base.join("out.json"), &base.join("sub/out.json")).unwrap();
        assert!(
            entries(base).iter().all(|name| name == "sub"),
            "nothing is created"
        );
    }

    #[test]
    fn no_file_has_the_place_of_a_directory_the_run_needs() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        fn certificates(path: &Path) -> OutputLocation<'_> {
            OutputLocation::Directory {
                option: "--certificates-dir",
                path,
                makes: |_| false,
                replaces: true,
            }
        }
        // The receipt is the directory itself, a directory on the way to it,
        // or the directory of another file. None of them exists yet.
        for (receipt, needed) in [
            ("out", "out"),
            ("out", "Out/deep/certs"),
            ("new/out", "new/other/../OUT/certs"),
        ] {
            let (receipt, needed) = (base.join(receipt), base.join(needed));
            let refused = refuse_shared_files(
                "attest",
                &[output("--receipt-out", &receipt), certificates(&needed)],
                &[],
            )
            .unwrap_err();
            assert_eq!(refused.code, 4);
            assert!(
                refused.message.contains("--receipt-out"),
                "{}",
                refused.message
            );
            assert!(
                refused.message.contains("--certificates-dir"),
                "{}",
                refused.message
            );
        }
        let refused = refuse_shared_files(
            "attest",
            &[
                output("--receipt-out", &base.join("out/receipt.json")),
                output("--manifest-out", &base.join("out")),
            ],
            &[],
        )
        .unwrap_err();
        assert_eq!(refused.code, 4);
        // A file inside the directory, and one whose name merely starts like it.
        for receipt in ["out/receipt.json", "out.json"] {
            refuse_shared_files(
                "attest",
                &[
                    output("--receipt-out", &base.join(receipt)),
                    certificates(&base.join("out")),
                ],
                &[],
            )
            .unwrap();
        }
        assert!(entries(base).is_empty(), "nothing is created");
    }

    #[cfg(unix)]
    #[test]
    fn two_paths_that_reach_one_file_are_one_output() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("receipt.json");
        std::fs::write(&file, b"{}").unwrap();
        let other_name = dir.path().join("second-name.json");
        std::fs::hard_link(&file, &other_name).unwrap();
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        for alias in [&other_name, &link] {
            let refused = refuse_shared_files(
                "seal",
                &[
                    output("--receipt-out", &file),
                    output("--resume-state", alias),
                ],
                &[],
            )
            .unwrap_err();
            assert_eq!(refused.code, 4);
        }
    }

    #[test]
    fn no_output_is_a_file_the_run_reads() {
        let dir = tempfile::tempdir().unwrap();
        let content = dir.path().join("content.bin");
        let read = [InputFile {
            option: "--file",
            path: &content,
        }];
        let refused =
            refuse_shared_files("seal", &[output("--receipt-out", &content)], &read).unwrap_err();
        assert_eq!(refused.code, 4);
        assert!(refused.message.contains("--file"), "{}", refused.message);
        // The same file named twice as input harms nothing.
        refuse_shared_files("seal", &[], &[read[0], read[0]]).unwrap();
    }

    #[test]
    fn no_file_carries_a_name_the_run_makes_up_in_its_directory() {
        let dir = tempfile::tempdir().unwrap();
        let proofs = dir.path().join("proofs");
        let numbered: fn(&str) -> bool = |name| is_numbered_name(name, ".cbor");
        let made_up = |replaces| OutputLocation::Directory {
            option: "--cbor-dir",
            path: &proofs,
            makes: numbered,
            replaces,
        };
        let taken = proofs.join("12.CBOR");
        // Not a name the run makes up: it writes `12.cbor`, never `012.cbor`.
        let free = proofs.join("012.cbor");
        let read = |path| InputFile {
            option: "--leaves-list",
            path,
        };

        for replaces in [true, false] {
            let refused = refuse_shared_files(
                "certificate build",
                &[made_up(replaces), output("--out", &taken)],
                &[],
            )
            .unwrap_err();
            assert_eq!(refused.code, 4);
            assert!(refused.message.contains("--out"), "{}", refused.message);
            refuse_shared_files(
                "certificate build",
                &[made_up(replaces), output("--out", &free)],
                &[],
            )
            .unwrap();
        }
        // A file the run reads is in danger only where the run replaces.
        let refused = refuse_shared_files("certificate build", &[made_up(true)], &[read(&taken)])
            .unwrap_err();
        assert_eq!(refused.code, 4);
        refuse_shared_files("certificate build", &[made_up(false)], &[read(&taken)]).unwrap();
        refuse_shared_files("certificate build", &[made_up(true)], &[read(&free)]).unwrap();
    }

    #[test]
    fn a_source_is_read_up_to_its_limit_and_no_further() {
        assert_eq!(text_of(b"text".to_vec()).unwrap(), "text");
        assert_eq!(
            text_of(vec![0xff, 0xfe]).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(read_at_most(&b"12345"[..], 5).unwrap(), b"12345");
        assert_eq!(read_at_most(&b""[..], 0).unwrap(), b"");
        let too_long = read_at_most(&b"123456"[..], 5).unwrap_err();
        assert_eq!(too_long.kind(), ErrorKind::FileTooLarge);
        // A source without an end is given up on after the limit.
        let endless = read_at_most(io::repeat(0), 1024).unwrap_err();
        assert_eq!(endless.kind(), ErrorKind::FileTooLarge);
    }
}
