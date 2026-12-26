//! `cardanowall verify <tx-hash>` / `verify --record <path>`: the standalone
//! Label 309 verifier.
//!
//! A shell over the SDK's `verify_tx` and `verify_resolved`: it owns option
//! parsing, output formatting and the exit status. It trusts no publisher and
//! no issuer server.
//!
//! For a transaction the report's verdict decides the exit status. A record
//! that comes without its transaction (`--record`) is checked from the
//! structural step onward, and the answer is this command's own: a verdict
//! says what a transaction on the chain proves, and here the chain was not
//! asked.

use std::collections::BTreeMap;
use std::path::Path;

use cardanowall::verifier::{
    verify_report_to_dict, verify_resolved, verify_tx, Decryption, Profile, SigFailureReason,
    SignerType, Verdict, VerifyReport, VerifyResolvedInput, VerifyTxInput,
};
use clap::Args;
use zeroize::Zeroizing;

use crate::commands::verifier_options::{
    self, answer_in_one_line, checked_tx_hash, parse_indexed_bytes, pretty_needs_json,
    refuse_without_effect, run_error, ChainOptions, CiphertextOption, ContentOptions,
    PassphraseOptions, ThresholdOption, VerifierSetup,
};
use crate::output::{
    render_human_bare_record, render_human_report, stdout_json, BareRecordHead, Foreign,
};
use crate::secret::{
    enforce_single_secret_source, resolve_secret_passphrase, warn_secret_on_argv, SecretEnv,
    SecretKind, SecretSources, SystemSecretEnv,
};
use crate::util::files::{read_bounded, SMALL_INPUT_BYTES};
use crate::util::{hex_to_bytes, is_all_hex, CliError};

const CMD: &str = "verify";

/// Arguments for `cardanowall verify`.
///
/// `secret_key` carries raw recipient secret keys passed on argv, so `Debug`
/// is hand-written to redact them; the flattened groups that carry a
/// credential redact it in their own `Debug`.
#[derive(Args)]
pub struct VerifyArgs {
    /// 64-hex Cardano transaction hash to read from the chain and verify.
    /// Supply exactly one of this or --record.
    pub tx_hash: Option<String>,
    /// check a Label 309 record read from this path instead of a transaction:
    /// raw canonical CBOR, or its hex text. The chain is not asked, so the
    /// answer is never `valid`: a record without a finding is `record_only`
    /// and the exit code is 3, never 0, which stays for a record the
    /// blockchain confirms. A script that checks a record before publishing
    /// has to take 3 as the clean answer.
    #[arg(long = "record", value_name = "PATH")]
    pub record: Option<String>,
    /// with --record: the block time you claim for the record's transaction,
    /// in POSIX seconds. Repeated as your claim, not checked.
    #[arg(long = "block-time", value_name = "SECONDS")]
    pub block_time: Option<u64>,
    /// with --record: the slot you claim for the record's transaction.
    /// Repeated as your claim, not checked.
    #[arg(long = "slot")]
    pub slot: Option<u64>,
    /// with --record: the confirmation depth you claim (>= 1). A depth below
    /// --threshold answers `pending` and skips the later checks; without it
    /// no depth is assumed and every check runs.
    #[arg(long = "confirmations", value_name = "DEPTH")]
    pub confirmations: Option<u32>,
    /// core | signed | sealed | recipient-sealed (default: signed, or
    /// recipient-sealed when a key or a passphrase is given).
    #[arg(long)]
    pub profile: Option<String>,
    /// How the chain is read.
    #[command(flatten)]
    pub chain: ChainOptions,
    /// How deep the transaction must be.
    #[command(flatten)]
    pub threshold: ThresholdOption,
    /// Where content is fetched from, and how much of it.
    #[command(flatten)]
    pub content: ContentOptions,
    /// recipient secret key for sealed items, as bare hex (repeatable; tried
    /// against every sealed item). INSECURE on argv; prefer --secret-key-file
    /// / --secret-key-stdin / CARDANOWALL_RECIPIENT_KEY (comma/space-separated
    /// for several).
    #[arg(long = "secret-key")]
    pub secret_key: Vec<String>,
    /// read recipient secret key(s) from a file (one hex key per line).
    #[arg(long = "secret-key-file", value_name = "PATH")]
    pub secret_key_file: Option<String>,
    /// read recipient secret key(s) from stdin (one per line).
    #[arg(long = "secret-key-stdin")]
    pub secret_key_stdin: bool,
    /// A passphrase for passphrase-sealed items.
    #[command(flatten)]
    pub passphrase: PassphraseOptions,
    /// Ciphertext the caller already holds.
    #[command(flatten)]
    pub ciphertext: CiphertextOption,
    /// leaves-list of a Merkle commitment read from a file instead of the
    /// commitment's URIs, as `<merkle-index>=<path>` (repeatable).
    #[arg(long = "merkle-leaves", value_name = "INDEX=PATH")]
    pub merkle_leaves: Vec<String>,
    /// fetch no content (item URIs, sealed ciphertext, Merkle leaves-lists).
    /// The transaction is still read from the explorers.
    #[arg(long = "no-fetch")]
    pub no_fetch: bool,
    /// emit the report as JSON on stdout.
    #[arg(long)]
    pub json: bool,
    /// pretty-print JSON output (only with --json).
    #[arg(long)]
    pub pretty: bool,
}

impl VerifyArgs {
    /// The options that read stdin on this command line.
    #[must_use]
    pub fn stdin_readers(&self) -> Vec<String> {
        self.secret_key_stdin
            .then(|| "--secret-key-stdin".to_string())
            .into_iter()
            .chain(self.passphrase.stdin_reader())
            .collect()
    }
}

impl std::fmt::Debug for VerifyArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyArgs")
            .field("tx_hash", &self.tx_hash)
            .field("record", &self.record)
            .field("block_time", &self.block_time)
            .field("slot", &self.slot)
            .field("confirmations", &self.confirmations)
            .field("profile", &self.profile)
            .field("chain", &self.chain)
            .field("threshold", &self.threshold)
            .field("content", &self.content)
            // The recipient secret keys are secret material: report only how many
            // were supplied, never the bytes.
            .field(
                "secret_key",
                &format_args!("[{} redacted]", self.secret_key.len()),
            )
            .field("secret_key_file", &self.secret_key_file)
            .field("secret_key_stdin", &self.secret_key_stdin)
            .field("passphrase", &self.passphrase)
            .field("ciphertext", &self.ciphertext)
            .field("merkle_leaves", &self.merkle_leaves)
            .field("no_fetch", &self.no_fetch)
            .field("json", &self.json)
            .field("pretty", &self.pretty)
            .finish()
    }
}

const PROFILES: [(&str, Profile); 4] = [
    ("core", Profile::Core),
    ("signed", Profile::Signed),
    ("sealed", Profile::Sealed),
    ("recipient-sealed", Profile::RecipientSealed),
];

/// Gather the recipient-secret-key specs from a single source. Unlike the other
/// commands, `verify` accepts a *list* of keys per source (a repeated
/// `--secret-key` flag, one-per-line in a file/stdin, or a comma/space list in
/// `CARDANOWALL_RECIPIENT_KEY`) and tries every key against every sealed item.
///
/// The single-source rule still applies: providing the key list from more than
/// one source (e.g. a file plus the env var, or argv plus a file) is a hard CLI
/// input error, identical to every other secret-bearing command, so a stale
/// source can never silently shadow an explicit one. With a single source the
/// order is argv → file → stdin → env.
fn collect_secret_key_specs(
    args: &VerifyArgs,
    env: &dyn SecretEnv,
) -> Result<Vec<Zeroizing<String>>, CliError> {
    let kind = SecretKind::RecipientKey;
    enforce_single_secret_source(
        kind,
        SecretSources {
            file: args
                .secret_key_file
                .as_deref()
                .is_some_and(|p| !p.is_empty()),
            stdin: args.secret_key_stdin,
            argv: !args.secret_key.is_empty(),
            env: env.var(kind.env_var()).is_some(),
        },
        CMD,
    )?;

    // 1. explicit repeatable flags: the documented-insecure argv path; warn
    //    that the keys are exposed in shell history / `ps` / CI logs.
    if !args.secret_key.is_empty() {
        warn_secret_on_argv(kind, env);
        return Ok(args
            .secret_key
            .iter()
            .cloned()
            .map(Zeroizing::new)
            .collect());
    }
    // 2. file (one spec per line).
    if let Some(path) = args.secret_key_file.as_deref().filter(|p| !p.is_empty()) {
        let raw = Zeroizing::new(env.read_file(path)?);
        return Ok(split_secret_lines(&raw));
    }
    // 3. stdin.
    if args.secret_key_stdin {
        let raw = Zeroizing::new(env.read_stdin()?);
        return Ok(split_secret_lines(&raw));
    }
    // 4. env var (comma / whitespace separated).
    if let Some(value) = env.var(kind.env_var()).map(Zeroizing::new) {
        return Ok(split_secret_list(&value));
    }
    Ok(Vec::new())
}

/// Split file/stdin content into specs: one per non-empty, non-comment line.
fn split_secret_lines(raw: &str) -> Vec<Zeroizing<String>> {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| Zeroizing::new(l.to_string()))
        .collect()
}

/// Split an env value into specs on commas and/or whitespace.
fn split_secret_list(raw: &str) -> Vec<Zeroizing<String>> {
    raw.split([',', ' ', '\t', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| Zeroizing::new(s.to_string()))
        .collect()
}

/// Parse one `--secret-key` spec: the bare key hex. The keyring is global to
/// the run (every key is tried against every sealed item), so a spec carries
/// no item index.
fn parse_secret_key(raw: &str) -> Result<Zeroizing<Vec<u8>>, CliError> {
    if raw.contains(':') {
        // Report only the length: the value is a recipient secret key, so it must
        // never be echoed back into the terminal, shell history, or CI logs.
        return Err(CliError::input(format!(
            "verify: --secret-key expects bare hex (no scheme prefix); got a {}-char value \
             containing ':' (keys are tried against every sealed item, so there is no per-item index)",
            raw.chars().count()
        )));
    }
    hex_to_bytes(raw)
        .map(Zeroizing::new)
        .map_err(|e| CliError::input(format!("verify: --secret-key {e}")))
}

/// The profile of the run: the one named, else `recipient-sealed` when the
/// run holds something to decrypt with, else `signed`.
fn choose_profile(named: Option<&str>, have_credentials: bool) -> Result<Profile, CliError> {
    if let Some(name) = named {
        return PROFILES
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, p)| *p)
            .ok_or_else(|| {
                CliError::input(format!(
                    "verify: --profile must be one of {{core, signed, sealed, recipient-sealed}}; \
                     got \"{}\"",
                    Foreign::from(name)
                ))
            });
    }
    if have_credentials {
        return Ok(Profile::RecipientSealed);
    }
    Ok(Profile::Signed)
}

/// What the run checks, whichever way the record came.
struct Checks {
    profile: Profile,
    keyring: Option<Vec<Decryption>>,
    ciphertext_bytes: Option<BTreeMap<usize, Vec<u8>>>,
    merkle_leaves: Option<BTreeMap<usize, Vec<u8>>>,
    fetch_content: bool,
}

/// What the caller says about the transaction of a record that came without
/// it. Nothing checks these; they are repeated as claims.
#[derive(Debug, Clone, Copy, serde::Serialize)]
struct Claimed {
    #[serde(skip_serializing_if = "Option::is_none")]
    confirmations: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    block_time: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    slot: Option<u64>,
}

impl Claimed {
    fn of(args: &VerifyArgs) -> Self {
        Self {
            confirmations: args.confirmations,
            block_time: args.block_time,
            slot: args.slot,
        }
    }

    /// The option of the first claim that was made.
    fn first(&self) -> Option<&'static str> {
        if self.block_time.is_some() {
            Some("--block-time")
        } else if self.slot.is_some() {
            Some("--slot")
        } else if self.confirmations.is_some() {
            Some("--confirmations")
        } else {
            None
        }
    }
}

/// Run the `verify` command.
///
/// # Errors
///
/// Returns [`CliError`] (exit `4`) for wrong input; otherwise an error with
/// the exit status of the answer (`1` / `2` / `3`) and an empty message: the
/// answer has been printed already.
pub fn run(args: VerifyArgs) -> Result<(), CliError> {
    // What the command line alone settles comes first, before a file or the
    // environment is read. Exactly one source: a transaction to read from
    // the chain, or the bytes of a record.
    if args.tx_hash.is_some() == args.record.is_some() {
        return Err(CliError::input(if args.tx_hash.is_some() {
            "verify: pass either a <tx-hash> or --record <path>, not both"
        } else {
            "verify: supply a <tx-hash> to read from the chain, or --record <path> to check \
             the bytes of a record"
        }));
    }
    pretty_needs_json(CMD, args.pretty, args.json)?;
    let tx_hash = args
        .tx_hash
        .as_deref()
        .map(|raw| checked_tx_hash(raw, CMD))
        .transpose()?;
    let claimed = Claimed::of(&args);
    if tx_hash.is_some() {
        // An explorer says where a transaction is; a claim about it would
        // be ignored.
        if let Some(option) = claimed.first() {
            return Err(CliError::input(format!(
                "verify: {option} is a claim about a record given with --record; for a \
                 transaction the explorers say where it is"
            )));
        }
    } else {
        if args.chain.names_an_explorer() {
            return Err(CliError::input(
                "verify: --cardano-gateway, --blockfrost and --min-explorers say which \
                 explorers are asked, and --record asks none",
            ));
        }
        if args.threshold.threshold.is_some() && claimed.confirmations.is_none() {
            refuse_without_effect(
                CMD,
                &["--threshold"],
                "the depth of a record given with --record is known only from \
                 --confirmations, and without it no depth is checked",
            )?;
        }
        if claimed.confirmations == Some(0) {
            return Err(CliError::input(
                "verify: --confirmations must be >= 1 (a transaction in the tip block has \
                 depth 1)",
            ));
        }
    }

    let secret_keys = collect_secret_key_specs(&args, &SystemSecretEnv)?
        .iter()
        .map(|spec| parse_secret_key(spec.as_str()))
        .collect::<Result<Vec<_>, _>>()?;
    // A passphrase joins the same keyring as the recipient keys: the verifier
    // tries every credential that fits against every sealed item.
    let passphrase =
        resolve_secret_passphrase(&args.passphrase.secret_args(), false, CMD, &SystemSecretEnv)?;
    let profile = choose_profile(
        args.profile.as_deref(),
        !secret_keys.is_empty() || passphrase.is_some(),
    )?;
    let setup =
        verifier_options::setup(CMD, &args.chain, Some(&args.threshold), Some(&args.content))?;
    let checks = Checks {
        profile,
        keyring: build_keyring(&secret_keys, passphrase.as_deref().map(String::as_str)),
        ciphertext_bytes: args.ciphertext.read(CMD)?,
        merkle_leaves: parse_indexed_bytes(&args.merkle_leaves, "--merkle-leaves", CMD)?,
        fetch_content: !args.no_fetch,
    };

    if let Some(tx_hash) = tx_hash {
        let report = verify_transaction(tx_hash, &setup, &checks)?;
        if args.json {
            stdout_json(&verify_report_to_dict(&report), args.pretty)?;
        } else {
            render_human_report(&report)?;
        }
        return exit_code_for_report(&report);
    }
    let path = args.record.as_deref().unwrap_or_default();
    let report = verify_bare_record(load_record_bytes(path)?, claimed, &setup, &checks)?;
    answer_about_bare_record(&report, claimed, args.json, args.pretty)
}

/// Read the transaction from the chain and check its record.
fn verify_transaction(
    tx_hash: String,
    setup: &VerifierSetup,
    checks: &Checks,
) -> Result<VerifyReport, CliError> {
    let mut input = VerifyTxInput::new(tx_hash);
    setup.apply_to_tx(&mut input);
    input.profile = checks.profile;
    input.decryption = checks.keyring.clone();
    input.ciphertext_bytes = checks.ciphertext_bytes.clone();
    input.merkle_leaves = checks.merkle_leaves.clone();
    // `--no-fetch` is about content. The explorers and the storage gateways
    // stay as resolved: emptied chains would mean the verifier's defaults,
    // not "ask nobody".
    input.fetch_content = checks.fetch_content;
    verify_tx(&input).map_err(|e| run_error(CMD, e))
}

/// Check a record that came without its transaction, from the structural
/// step onward.
///
/// The verifier takes a record together with the hash, the depth and the
/// time of its transaction. A bare record has none of them, so stand-ins are
/// handed over here, in this one place, and every chain fact is taken out of
/// the report again before it leaves: what the caller claimed is shown from
/// [`Claimed`], and nothing else about a chain is shown at all.
fn verify_bare_record(
    record_body: Vec<u8>,
    claimed: Claimed,
    setup: &VerifierSetup,
    checks: &Checks,
) -> Result<VerifyReport, CliError> {
    // The hash takes part in nothing: no transaction bytes are bound to it.
    const NO_TRANSACTION: &str = "0000000000000000000000000000000000000000000000000000000000000000";
    // A claimed depth is held against the threshold. Without a claim the
    // least depth goes in with a threshold of zero, so that the depth stops
    // nothing and the structural, signature and content checks all run.
    let (depth, threshold) = match claimed.confirmations {
        Some(depth) => (u64::from(depth), setup.threshold()),
        None => (1, 0),
    };
    let mut input = VerifyResolvedInput::new(
        NO_TRANSACTION,
        record_body,
        depth,
        claimed.block_time.unwrap_or(0),
    );
    setup.apply_to_resolved(&mut input);
    input.confirmation_depth_threshold = Some(threshold);
    input.block_slot = claimed.slot;
    input.profile = checks.profile;
    input.decryption = checks.keyring.clone();
    input.ciphertext_bytes = checks.ciphertext_bytes.clone();
    input.merkle_leaves = checks.merkle_leaves.clone();
    input.fetch_content = checks.fetch_content;
    let mut report = verify_resolved(&input).map_err(|e| run_error(CMD, e))?;

    report.tx_hash = String::new();
    report.confirmation_depth = None;
    report.block_time = None;
    report.block_slot = None;
    report.chain_fact_sources = None;
    Ok(report)
}

/// Whether the network of the run decided something about a signature of
/// the record. Only a wallet signature is held against a network: its
/// address must be the stake address of its key there. That step is reached
/// once the signature itself holds, and its two outcomes are a signature
/// that is valid and one whose address does not fit.
fn judged_a_wallet_signature(report: &VerifyReport) -> bool {
    report.record_signatures.as_deref().is_some_and(|checks| {
        checks.iter().any(|check| {
            check.signer_type == Some(SignerType::WalletInlineKey)
                && matches!(
                    check.reason,
                    None | Some(SigFailureReason::WalletAddressMismatch)
                )
        })
    })
}

/// The answer about a bare record and its exit status. `valid` says that a
/// transaction on the chain carries a sound record, so a record that came
/// alone never gets it: without a finding it is well-formed, and that is all
/// that was looked at.
fn disposition_of(verdict: Verdict) -> (&'static str, i32) {
    match verdict {
        Verdict::Valid => ("record_only", 3),
        other => (other.as_str(), i32::from(other.exit_code())),
    }
}

/// Print the answer about a bare record: the report's findings under this
/// command's own disposition, with the caller's claims marked as claims.
fn answer_about_bare_record(
    report: &VerifyReport,
    claimed: Claimed,
    json: bool,
    pretty: bool,
) -> Result<(), CliError> {
    let (disposition, exit) = disposition_of(report.verdict);
    let signature_network = judged_a_wallet_signature(report).then_some(report.network);
    if json {
        let mut document = verify_report_to_dict(report);
        if let Some(fields) = document.as_object_mut() {
            // What a report says about a transaction is left out: there is
            // none, and so the record is on no network either.
            for key in [
                "verdict",
                "exitCode",
                "txHash",
                "network",
                "confirmationThreshold",
            ] {
                fields.remove(key);
            }
            fields.insert("disposition".into(), disposition.into());
            fields.insert("exitCode".into(), exit.into());
            if let Some(network) = signature_network {
                fields.insert("networkUsedForSignatures".into(), network.into());
            }
            if claimed.first().is_some() {
                fields.insert("claimed".into(), serde_json::json!(claimed));
            }
            if claimed.confirmations.is_some() {
                fields.insert(
                    "confirmationThreshold".into(),
                    report.confirmation_threshold.into(),
                );
            }
        }
        stdout_json(&document, pretty)?;
    } else {
        render_human_bare_record(
            report,
            &BareRecordHead {
                disposition,
                confirmations: claimed.confirmations,
                block_time: claimed.block_time,
                slot: claimed.slot,
                signature_network,
            },
        )?;
    }
    if exit == 0 {
        Ok(())
    } else {
        Err(CliError::told(
            exit,
            answer_in_one_line(CMD, disposition, report),
        ))
    }
}

/// The keyring of the run: recipient secret keys (for items sealed to keys)
/// and a passphrase (for items sealed to one). The verifier tries on each
/// item only the credentials that fit it. Nothing in gives `None`.
fn build_keyring(
    secret_keys: &[Zeroizing<Vec<u8>>],
    passphrase: Option<&str>,
) -> Option<Vec<Decryption>> {
    let keyring: Vec<Decryption> = secret_keys
        .iter()
        .map(|key| Decryption::Recipient {
            recipient_secret_key: key.to_vec(),
        })
        .chain(passphrase.map(|passphrase| Decryption::Passphrase {
            passphrase: passphrase.to_string(),
        }))
        .collect();
    (!keyring.is_empty()).then_some(keyring)
}

/// Read the `--record` file: the canonical bytes of a record, or their hex
/// text (the form other commands print). A record begins with a CBOR map
/// header, which is no hex digit, so the hex reading never takes real CBOR
/// for text.
fn load_record_bytes(path: &str) -> Result<Vec<u8>, CliError> {
    let raw = read_bounded(Path::new(path), SMALL_INPUT_BYTES).map_err(|e| {
        CliError::unreadable(
            format_args!("verify: cannot read --record {}", Foreign::from(path)),
            &e,
        )
    })?;
    if let Ok(text) = std::str::from_utf8(&raw) {
        let trimmed = text.trim();
        if is_all_hex(trimmed) {
            return hex_to_bytes(trimmed).map_err(|e| {
                CliError::input(format!("verify: --record {}: {e}", Foreign::from(path)))
            });
        }
    }
    Ok(raw)
}

/// The exit status of a report about a transaction: the one paired with its
/// verdict (`0` valid, `1` failed, `2` unverifiable, `3` pending). A status
/// other than `0` is an error the reader has been told of: the report has been
/// printed.
///
/// # Errors
///
/// As described.
pub fn exit_code_for_report(report: &VerifyReport) -> Result<(), CliError> {
    match i32::from(report.verdict.exit_code()) {
        0 => Ok(()),
        code => Err(CliError::told(
            code,
            answer_in_one_line(CMD, report.verdict.as_str(), report),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::test_support::FakeSecretEnv;

    fn base_args(tx_hash: &str) -> VerifyArgs {
        VerifyArgs {
            tx_hash: Some(tx_hash.to_string()),
            record: None,
            block_time: None,
            slot: None,
            confirmations: None,
            profile: None,
            chain: ChainOptions::default(),
            threshold: ThresholdOption::default(),
            content: ContentOptions::default(),
            secret_key: vec![],
            secret_key_file: None,
            secret_key_stdin: false,
            passphrase: PassphraseOptions::default(),
            ciphertext: CiphertextOption::default(),
            merkle_leaves: vec![],
            no_fetch: false,
            json: true,
            pretty: false,
        }
    }

    fn texts(specs: &[Zeroizing<String>]) -> Vec<&str> {
        specs.iter().map(|spec| spec.as_str()).collect()
    }

    #[test]
    fn what_the_command_line_alone_settles_is_refused_before_anything_is_read() {
        // No transaction id.
        assert_eq!(run(base_args("not-a-hex-string")).unwrap_err().code, 4);

        // Both sources, and neither.
        let mut both = base_args(&"0".repeat(64));
        both.record = Some("/some/record.cbor".to_string());
        assert_eq!(run(both).unwrap_err().code, 4);
        let mut neither = base_args("");
        neither.tx_hash = None;
        assert_eq!(run(neither).unwrap_err().code, 4);

        // A claim about the chain next to a transaction the chain is asked
        // about.
        let claims: [fn(&mut VerifyArgs); 3] = [
            |a| a.block_time = Some(1),
            |a| a.slot = Some(1),
            |a| a.confirmations = Some(1),
        ];
        for claim in claims {
            let mut args = base_args(&"0".repeat(64));
            claim(&mut args);
            assert_eq!(run(args).unwrap_err().code, 4);
        }

        // An explorer named for a record that asks none, and a depth no
        // transaction has.
        let record = || {
            let mut args = base_args("");
            args.tx_hash = None;
            args.record = Some("/some/record.cbor".to_string());
            args
        };
        let mut with_explorer = record();
        with_explorer.chain.cardano_gateway = vec!["https://explorer.example".to_string()];
        assert_eq!(run(with_explorer).unwrap_err().code, 4);
        let mut no_depth = record();
        no_depth.confirmations = Some(0);
        assert_eq!(run(no_depth).unwrap_err().code, 4);
    }

    #[test]
    fn the_keyring_holds_every_key_and_the_passphrase() {
        let keys = [Zeroizing::new(vec![0xcd; 32])];
        let keyring = build_keyring(&keys, Some("open sesame")).expect("a keyring");
        assert_eq!(keyring.len(), 2);
        assert!(keyring
            .iter()
            .any(|d| matches!(d, Decryption::Recipient { .. })));
        assert!(keyring.iter().any(
            |d| matches!(d, Decryption::Passphrase { passphrase } if passphrase == "open sesame")
        ));

        assert_eq!(
            build_keyring(&[], Some("just a passphrase"))
                .expect("a keyring")
                .len(),
            1
        );
        assert!(build_keyring(&[], None).is_none());
    }

    #[test]
    fn a_credential_selects_the_decrypting_profile_unless_one_is_named() {
        assert_eq!(choose_profile(None, false).unwrap(), Profile::Signed);
        assert_eq!(
            choose_profile(None, true).unwrap(),
            Profile::RecipientSealed
        );
        assert_eq!(
            choose_profile(Some("sealed"), true).unwrap(),
            Profile::Sealed
        );
        assert_eq!(choose_profile(Some("nope"), false).unwrap_err().code, 4);
    }

    #[test]
    fn secret_key_parses_bare_hex_and_rejects_indexed_specs() {
        let key = parse_secret_key(&"cd".repeat(32)).unwrap();
        assert_eq!(key.len(), 32);
        // The keyring is global to the run; a per-item index prefix is not a
        // valid spec and must fail as CLI input (exit 4) with a clear message
        // that reports only the length, never the key bytes.
        let indexed = format!("3:{}", "ab".repeat(32));
        let err = parse_secret_key(&indexed).unwrap_err();
        assert_eq!(err.code, 4);
        assert!(err.message.contains("bare hex"));
        assert!(!err.message.contains(&"ab".repeat(32)));
        assert!(!err.message.contains(&indexed));
        assert_eq!(parse_secret_key("not-hex").unwrap_err().code, 4);
    }

    #[test]
    fn secret_key_hex_error_does_not_leak_the_key() {
        // A 64-char secret-shaped value with one stray byte must reject without
        // echoing the value (the shared hex decoder enforces this).
        let mut bad = "ab".repeat(31);
        bad.push_str("ax");
        let err = parse_secret_key(&bad).unwrap_err();
        assert_eq!(err.code, 4);
        assert!(!err.message.contains(&bad));
        assert!(!err.message.contains(&"ab".repeat(31)));
    }

    #[test]
    fn secret_key_specs_from_a_single_flag_source_resolve_and_warn() {
        let mut args = base_args(&"0".repeat(64));
        args.secret_key = vec!["ab".repeat(32)];
        let env = FakeSecretEnv::default();
        let specs = collect_secret_key_specs(&args, &env).unwrap();
        assert_eq!(texts(&specs), ["ab".repeat(32)]);
        // The argv path warns through the captured sink, never echoing the key.
        let warnings = env.warnings.borrow();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("insecure"));
        assert!(warnings[0].contains("--secret-key"));
        assert!(!warnings[0].contains(&"ab".repeat(32)));
    }

    #[test]
    fn secret_key_specs_from_more_than_one_source_are_a_conflict_error() {
        // argv flag AND env var: verify shares the same single-source rule as the
        // rest of the CLI, so this must hard-error rather than silently first-win.
        let mut args = base_args(&"0".repeat(64));
        args.secret_key = vec!["ab".repeat(32)];
        let env = FakeSecretEnv {
            vars: std::collections::HashMap::from([(
                "CARDANOWALL_RECIPIENT_KEY".to_string(),
                "cd".repeat(32),
            )]),
            ..FakeSecretEnv::default()
        };
        let err = collect_secret_key_specs(&args, &env).unwrap_err();
        assert_eq!(err.code, 4);
        assert!(err.message.contains("more than one source"));
        assert!(err.message.contains("--secret-key"));
        assert!(err.message.contains("CARDANOWALL_RECIPIENT_KEY"));
        // The conflicting key bytes never appear in the message.
        assert!(!err.message.contains(&"ab".repeat(32)));
        assert!(!err.message.contains(&"cd".repeat(32)));

        // A file and argv conflict as well.
        let mut file_args = base_args(&"0".repeat(64));
        file_args.secret_key = vec!["ab".repeat(32)];
        file_args.secret_key_file = Some("/keys".to_string());
        let file_env = FakeSecretEnv {
            files: std::collections::HashMap::from([(
                "/keys".to_string(),
                format!("{}\n", "cd".repeat(32)),
            )]),
            ..FakeSecretEnv::default()
        };
        let err = collect_secret_key_specs(&file_args, &file_env).unwrap_err();
        assert_eq!(err.code, 4);
        assert!(err.message.contains("--secret-key-file"));
        assert!(err.message.contains("--secret-key"));
    }

    #[test]
    fn secret_key_specs_from_env_when_no_flag() {
        let args = base_args(&"0".repeat(64));
        let env = FakeSecretEnv {
            vars: std::collections::HashMap::from([(
                "CARDANOWALL_RECIPIENT_KEY".to_string(),
                format!("{}, {}", "ab".repeat(32), "cd".repeat(32)),
            )]),
            ..FakeSecretEnv::default()
        };
        let specs = collect_secret_key_specs(&args, &env).unwrap();
        assert_eq!(texts(&specs), ["ab".repeat(32), "cd".repeat(32)]);
        // The env source is silent: no argv warning.
        assert!(env.warnings.borrow().is_empty());
    }

    #[test]
    fn verify_args_debug_redacts_secret_keys_and_blockfrost() {
        // A `{:?}` of VerifyArgs must never surface the recipient key bytes,
        // the passphrase or the Blockfrost project id (an API credential);
        // fields that are no secret stay visible for debugging.
        let mut args = base_args(&"0".repeat(64));
        args.secret_key = vec!["ab".repeat(32), "cd".repeat(32)];
        args.chain.blockfrost = Some("mainnetSECRETprojectid".to_string());
        args.passphrase.passphrase = Some("a passphrase on argv".to_string());
        let rendered = format!("{args:?}");
        assert!(!rendered.contains(&"ab".repeat(32)));
        assert!(!rendered.contains(&"cd".repeat(32)));
        assert!(!rendered.contains("mainnetSECRETprojectid"));
        assert!(!rendered.contains("a passphrase on argv"));
        assert!(rendered.contains("redacted"));
        assert!(rendered.contains(&"0".repeat(64)));
    }
}
