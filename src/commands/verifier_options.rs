//! The options a command shares with `verify`, and what they resolve to.
//!
//! Every command that reads a transaction from the chain or fetches content a
//! record points to takes the same options under the same names, with the
//! same defaults and the same help text. Each group below is flattened into
//! the argument struct of the commands that need it, so the commands cannot
//! drift apart, and [`setup`] turns the groups into the one form the SDK's
//! verifier takes.

use std::collections::BTreeMap;
use std::time::Instant;

use cardanowall::certificate::ConfirmInclusionCertificateOptions;
use cardanowall::poe_standard::{ErrorCode, Severity};
use cardanowall::verifier::fetch::{
    wrap_fetch_outbound, Egress, EgressOptions, FetchTransport, Limit, VerifyLimits,
};
use cardanowall::verifier::{
    default_issue_class, resolve_cardano_tx, CardanoNetwork, IssueClass, ResolveCardanoTxInput,
    ResolveFailure, ResolveOutcome, VerifyReport, VerifyResolvedInput, VerifyRunError,
    VerifyTxInput, CONFIRMATION_DEPTH_THRESHOLD_DEFAULT,
};
use clap::{Args, ValueEnum};

use crate::config::{
    read_config_file, resolve_gateways, GatewayFlags, ResolvedGateways, SystemConfigEnv,
    SystemGatewayEnv,
};
use crate::output::Foreign;
use crate::secret::{SecretArgs, SecretKind};
use crate::util::CliError;

/// The Cardano network a command works on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum NetworkArg {
    /// Cardano mainnet (the production network).
    #[default]
    Mainnet,
    /// The Cardano preprod test network.
    Preprod,
}

impl NetworkArg {
    /// The name of the network, as a certificate anchor records it.
    pub(crate) fn name(self) -> &'static str {
        match self {
            NetworkArg::Mainnet => "mainnet",
            NetworkArg::Preprod => "preprod",
        }
    }

    /// The network as the verifier names it.
    pub(crate) fn cardano_network(self) -> CardanoNetwork {
        match self {
            NetworkArg::Mainnet => CardanoNetwork::Mainnet,
            NetworkArg::Preprod => CardanoNetwork::Preprod,
        }
    }

    /// The public explorer URLs for `tx_hash` on this network.
    ///
    /// Cardanoscan exposes a transaction at `/transaction/<tx>` and AdaStat at
    /// `/transactions/<tx>`, each with a `preprod.` host prefix on preprod.
    pub(crate) fn explorer_urls(self, tx_hash: &str) -> Vec<String> {
        let (cardanoscan, adastat) = match self {
            NetworkArg::Mainnet => ("https://cardanoscan.io", "https://adastat.net"),
            NetworkArg::Preprod => (
                "https://preprod.cardanoscan.io",
                "https://preprod.adastat.net",
            ),
        };
        vec![
            format!("{cardanoscan}/transaction/{tx_hash}"),
            format!("{adastat}/transactions/{tx_hash}"),
        ]
    }
}

/// How the chain is read: the network, its explorers, the hosts nothing is
/// sent to, and how long the whole run may take.
///
/// `blockfrost` is a Blockfrost project id (an API credential), so `Debug` is
/// hand-written to redact it.
#[derive(Args, Clone, Default)]
pub struct ChainOptions {
    /// Cardano network of the transaction (default: mainnet). Decides which
    /// public explorer is asked when none is named, and which addresses a
    /// wallet signature may bind to.
    #[arg(long, value_enum, value_name = "NETWORK")]
    pub network: Option<NetworkArg>,
    /// Cardano explorer URL (repeatable; Koios-compatible; or env
    /// CARDANOWALL_CARDANO_GATEWAY). Default: the public Koios of --network.
    #[arg(
        long = "cardano-gateway",
        visible_alias = "gateway",
        value_name = "URL"
    )]
    pub cardano_gateway: Vec<String>,
    /// Blockfrost project id: adds Blockfrost as an explorer (or env
    /// CARDANOWALL_BLOCKFROST_PROJECT_ID).
    #[arg(long, value_name = "PROJECT_ID")]
    pub blockfrost: Option<String>,
    /// how many different explorers must serve the same transaction and agree
    /// on its place in the chain (default: 1).
    #[arg(long = "min-explorers", value_name = "N")]
    pub min_explorers: Option<u32>,
    /// extra entries for the egress deny list (repeatable; or env
    /// CARDANOWALL_DENY_HOST), appended to the built-in defaults. Applies to
    /// every address the run asks: explorers, storage gateways and the URIs
    /// of the record.
    #[arg(long = "deny-host", value_name = "HOST")]
    pub deny_host: Vec<String>,
    /// the --deny-host entries REPLACE the built-in deny list instead of
    /// appending (or env CARDANOWALL_DENY_HOSTS_REPLACE / config
    /// deny_hosts_replace). With no entries listed, NOTHING is refused: you
    /// take over SSRF protection entirely. Meant for private-network
    /// resolvers (an internal Arweave mirror, or arlocal on loopback).
    #[arg(long = "deny-hosts-replace")]
    pub deny_hosts_replace: bool,
    /// the longest the whole run may take, in seconds (default: 600).
    #[arg(long, value_name = "SECONDS")]
    pub timeout: Option<u64>,
}

impl ChainOptions {
    /// The network of the run: the one named, or mainnet.
    #[must_use]
    pub fn network(&self) -> NetworkArg {
        self.network.unwrap_or_default()
    }

    /// Whether the command line says which explorers are asked. A command
    /// uses this to refuse a command line that names explorers for a run
    /// that asks none.
    #[must_use]
    pub fn names_an_explorer(&self) -> bool {
        !self.cardano_gateway.is_empty()
            || self.blockfrost.is_some()
            || self.min_explorers.is_some()
    }

    /// The options of this group that are on the command line, by name. A
    /// value from the environment or the configuration file is not one: it
    /// is there for every command, also for one that has no use for it.
    #[must_use]
    pub fn given(&self) -> Vec<&'static str> {
        [
            ("--network", self.network.is_some()),
            ("--cardano-gateway", !self.cardano_gateway.is_empty()),
            ("--blockfrost", self.blockfrost.is_some()),
            ("--min-explorers", self.min_explorers.is_some()),
            ("--deny-host", !self.deny_host.is_empty()),
            ("--deny-hosts-replace", self.deny_hosts_replace),
            ("--timeout", self.timeout.is_some()),
        ]
        .into_iter()
        .filter_map(|(name, given)| given.then_some(name))
        .collect()
    }
}

/// Refuse `--pretty` on a run that prints no JSON.
///
/// # Errors
///
/// As [`refuse_without_effect`].
pub fn pretty_needs_json(command: &str, pretty: bool, json: bool) -> Result<(), CliError> {
    if pretty && !json {
        return refuse_without_effect(
            command,
            &["--pretty"],
            "it indents the JSON document, and without --json none is printed",
        );
    }
    Ok(())
}

/// Refuse the options a run has no use for.
///
/// An option that changes nothing is a misunderstanding about what the
/// command does, and the place to clear it up is before the run: a caller
/// who names two explorers believes that two were asked.
///
/// # Errors
///
/// Returns [`CliError`] (exit `4`) naming the options in `given` and saying
/// `because` of what they have no effect.
pub fn refuse_without_effect(command: &str, given: &[&str], because: &str) -> Result<(), CliError> {
    match given {
        [] => Ok(()),
        [one] => Err(CliError::input(format!(
            "{command}: {one} has no effect here: {because}"
        ))),
        several => Err(CliError::input(format!(
            "{command}: {} have no effect here: {because}",
            several.join(", ")
        ))),
    }
}

impl std::fmt::Debug for ChainOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainOptions")
            .field("network", &self.network)
            .field("cardano_gateway", &self.cardano_gateway)
            .field(
                "blockfrost",
                &self.blockfrost.as_ref().map(|_| "[redacted]"),
            )
            .field("min_explorers", &self.min_explorers)
            .field("deny_host", &self.deny_host)
            .field("deny_hosts_replace", &self.deny_hosts_replace)
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// How deep a transaction must be before its record is looked at.
#[derive(Args, Clone, Debug, Default)]
pub struct ThresholdOption {
    /// how many blocks deep a transaction must be to count as confirmed
    /// (non-negative integer; default: 15; or env
    /// CARDANOWALL_CONFIRMATION_DEPTH_THRESHOLD). Below it a record is not
    /// checked, nothing is decrypted and a certificate is not confirmed.
    #[arg(long, value_name = "DEPTH")]
    pub threshold: Option<String>,
}

impl ThresholdOption {
    /// The depth a command asks for when the threshold is the only option of
    /// the verifier it takes: the option, then the environment, then the
    /// configuration file, then the default.
    ///
    /// # Errors
    ///
    /// As [`setup`].
    pub fn resolve(&self, command: &str) -> Result<u32, CliError> {
        Ok(setup(command, &ChainOptions::default(), Some(self), None)?.threshold())
    }
}

/// Where content is fetched from, and how much of it.
#[derive(Args, Clone, Debug, Default)]
pub struct ContentOptions {
    /// Arweave gateway URL (repeatable; or env CARDANOWALL_ARWEAVE_GATEWAY).
    #[arg(long = "arweave-gateway", value_name = "URL")]
    pub arweave_gateway: Vec<String>,
    /// IPFS gateway URL (repeatable; or env CARDANOWALL_IPFS_GATEWAY).
    /// Without one, ipfs:// URIs are not followed.
    #[arg(long = "ipfs-gateway", value_name = "URL")]
    pub ipfs_gateway: Vec<String>,
    /// the most bytes one fetch may bring (default: 64 MiB; `inbox decrypt`:
    /// 1 GiB). A fetch that reaches it is given up and reported as
    /// CONTENT_FETCH_LIMIT_EXCEEDED: a statement about this run, never about
    /// the record.
    #[arg(long = "max-fetch-bytes", value_name = "BYTES")]
    pub max_fetch_bytes: Option<u64>,
    /// the most content bytes the whole run may fetch (default: eight times
    /// --max-fetch-bytes).
    #[arg(long = "max-total-fetch-bytes", value_name = "BYTES")]
    pub max_total_fetch_bytes: Option<u64>,
}

impl ContentOptions {
    /// The options of this group that are on the command line, by name.
    #[must_use]
    pub fn given(&self) -> Vec<&'static str> {
        [
            ("--arweave-gateway", !self.arweave_gateway.is_empty()),
            ("--ipfs-gateway", !self.ipfs_gateway.is_empty()),
            ("--max-fetch-bytes", self.max_fetch_bytes.is_some()),
            (
                "--max-total-fetch-bytes",
                self.max_total_fetch_bytes.is_some(),
            ),
        ]
        .into_iter()
        .filter_map(|(name, given)| given.then_some(name))
        .collect()
    }
}

/// Ciphertext the caller already holds.
#[derive(Args, Clone, Debug, Default)]
pub struct CiphertextOption {
    /// ciphertext of a sealed item read from a file instead of the item's
    /// URIs, as `<item-index>=<path>` (repeatable).
    #[arg(long = "ciphertext", value_name = "INDEX=PATH")]
    pub ciphertext: Vec<String>,
}

impl CiphertextOption {
    /// The files, read, by item index.
    ///
    /// # Errors
    ///
    /// As [`parse_indexed_bytes`].
    pub fn read(&self, command: &str) -> Result<Option<BTreeMap<usize, Vec<u8>>>, CliError> {
        parse_indexed_bytes(&self.ciphertext, "--ciphertext", command)
    }
}

/// A passphrase for passphrase-sealed items.
///
/// `passphrase` is secret material, so `Debug` is hand-written to redact it.
#[derive(Args, Clone, Default)]
pub struct PassphraseOptions {
    /// passphrase for passphrase-sealed items. INSECURE on argv; prefer
    /// --passphrase-file / --passphrase-stdin / CARDANOWALL_PASSPHRASE.
    #[arg(long)]
    pub passphrase: Option<String>,
    /// read the passphrase from a file (used as it is; whitespace around it
    /// does not count, as the standard normalizes it away).
    #[arg(long = "passphrase-file", value_name = "PATH")]
    pub passphrase_file: Option<String>,
    /// read the passphrase from stdin.
    #[arg(long = "passphrase-stdin")]
    pub passphrase_stdin: bool,
}

impl PassphraseOptions {
    /// The sources in the form the secret layer resolves.
    #[must_use]
    pub fn secret_args(&self) -> SecretArgs {
        SecretArgs {
            value: self.passphrase.clone(),
            file: self.passphrase_file.clone(),
            stdin: self.passphrase_stdin,
        }
    }

    /// The option through which the passphrase reads stdin on this command
    /// line, if it does.
    #[must_use]
    pub fn stdin_reader(&self) -> Option<String> {
        self.secret_args().stdin_reader(SecretKind::Passphrase)
    }
}

impl std::fmt::Debug for PassphraseOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PassphraseOptions")
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[redacted]"),
            )
            .field("passphrase_file", &self.passphrase_file)
            .field("passphrase_stdin", &self.passphrase_stdin)
            .finish()
    }
}

/// The option groups of one command line, resolved against the environment
/// and the configuration file.
#[derive(Debug, Clone)]
pub struct VerifierSetup {
    /// The network of the run.
    pub network: CardanoNetwork,
    /// Explorers, storage gateways, the threshold and the deny list.
    pub gateways: ResolvedGateways,
    /// `--min-explorers`.
    pub min_explorers: Option<u32>,
    /// The limits of the run; a field the command line left alone keeps the
    /// SDK's default.
    pub limits: VerifyLimits,
}

/// Resolve the option groups `command` takes. A group the command does not
/// have is `None`, and its slots come from the environment and the
/// configuration file alone.
///
/// # Errors
///
/// Returns [`CliError`] (exit `4`) for an address, a threshold or a
/// configuration file that cannot be used.
pub fn setup(
    command: &str,
    chain: &ChainOptions,
    threshold: Option<&ThresholdOption>,
    content: Option<&ContentOptions>,
) -> Result<VerifierSetup, CliError> {
    let config = read_config_file(&SystemConfigEnv)?;
    let flags = GatewayFlags {
        gateway: chain.cardano_gateway.clone(),
        blockfrost: chain.blockfrost.clone(),
        arweave_gateway: content
            .map(|c| c.arweave_gateway.clone())
            .unwrap_or_default(),
        ipfs_gateway: content.map(|c| c.ipfs_gateway.clone()).unwrap_or_default(),
        threshold: parse_threshold(threshold.and_then(|t| t.threshold.as_deref()), command)?,
        deny_host: chain.deny_host.clone(),
        deny_hosts_replace: chain.deny_hosts_replace,
    };
    let gateways = resolve_gateways(&flags, &SystemGatewayEnv, config.as_ref(), command)?;

    let mut limits = VerifyLimits::default();
    if let Some(seconds) = chain.timeout {
        limits.run_timeout_ms = Limit::At(seconds.saturating_mul(1000));
    }
    if let Some(content) = content {
        limits.max_fetch_bytes = content.max_fetch_bytes;
        if let Some(total) = content.max_total_fetch_bytes {
            limits.max_total_fetch_bytes = Limit::At(total);
        }
    }
    Ok(VerifierSetup {
        network: chain.network().cardano_network(),
        gateways,
        min_explorers: chain.min_explorers,
        limits,
    })
}

impl VerifierSetup {
    /// The confirmation depth a transaction needs.
    #[must_use]
    pub fn threshold(&self) -> u32 {
        self.gateways
            .confirmation_depth_threshold
            .unwrap_or(CONFIRMATION_DEPTH_THRESHOLD_DEFAULT)
    }

    /// Read a transaction from the explorers, bound to its hash.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] (exit `4`) for an argument the resolver refuses
    /// before it asks anyone. Why no explorer gave the transaction is in the
    /// outcome.
    pub fn resolve_tx(&self, tx_hash: &str, command: &str) -> Result<ResolveOutcome, CliError> {
        let mut input = ResolveCardanoTxInput::new(tx_hash);
        input.cardano_network = self.network;
        input.cardano_gateway_chain = self.gateways.cardano_gateway_chain.clone();
        input.blockfrost_project_id = self.gateways.blockfrost_project_id.clone();
        input.min_explorers = self.min_explorers;
        input.limits = self.limits;
        input.deny_hosts = Some(self.gateways.deny_hosts.clone());
        resolve_cardano_tx(&input).map_err(|e| run_error(command, e))
    }

    /// The way out to the storage gateways for a command that fetches
    /// content itself: nothing is sent to a host of the deny list, and the
    /// limits of the run hold. The URIs it follows come from a record anyone
    /// can publish, so the record must not decide how much a command
    /// downloads or how long it runs.
    #[must_use]
    pub fn egress<'a>(&'a self, transport: &'a dyn FetchTransport) -> Egress<'a> {
        wrap_fetch_outbound(
            transport,
            EgressOptions {
                deny_hosts: &self.gateways.deny_hosts,
                limits: self.limits,
                cancel: None,
            },
        )
    }

    /// Take the time since `started` off the time the run may still take:
    /// a command that reads the transaction first and checks it afterwards
    /// is one run to the caller. Only a limit the command line set is
    /// counted down; the default bounds each step on its own.
    pub fn spent_since(&mut self, started: Instant) {
        if let Limit::At(whole) = self.limits.run_timeout_ms {
            let spent = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            self.limits.run_timeout_ms = Limit::At(whole.saturating_sub(spent).max(1));
        }
    }

    /// Fill the slots of a run that resolves its transaction itself.
    pub fn apply_to_tx(&self, input: &mut VerifyTxInput<'_>) {
        input.cardano_network = self.network;
        input.cardano_gateway_chain = self.gateways.cardano_gateway_chain.clone();
        input.blockfrost_project_id = self.gateways.blockfrost_project_id.clone();
        input.min_explorers = self.min_explorers;
        input.arweave_gateway_chain = Some(self.gateways.arweave_gateway_chain.clone());
        input.ipfs_gateway_chain = self.gateways.ipfs_gateway_chain.clone();
        input.confirmation_depth_threshold = Some(self.threshold());
        input.deny_hosts = Some(self.gateways.deny_hosts.clone());
        input.limits = self.limits;
    }

    /// The slots of a run that confirms an inclusion certificate on the
    /// chain.
    #[must_use]
    pub fn certificate_options(&self) -> ConfirmInclusionCertificateOptions<'static> {
        ConfirmInclusionCertificateOptions {
            cardano_network: self.network,
            cardano_gateway_chain: self.gateways.cardano_gateway_chain.clone(),
            blockfrost_project_id: self.gateways.blockfrost_project_id.clone(),
            min_explorers: self.min_explorers,
            confirmation_depth_threshold: Some(self.threshold()),
            limits: self.limits,
            deny_hosts: Some(self.gateways.deny_hosts.clone()),
            cancel: None,
            fetch_outbound: None,
        }
    }

    /// Fill the slots of a run over a transaction or a record the caller
    /// already holds.
    pub fn apply_to_resolved(&self, input: &mut VerifyResolvedInput<'_>) {
        input.cardano_network = self.network;
        input.arweave_gateway_chain = Some(self.gateways.arweave_gateway_chain.clone());
        input.ipfs_gateway_chain = self.gateways.ipfs_gateway_chain.clone();
        input.confirmation_depth_threshold = Some(self.threshold());
        input.deny_hosts = Some(self.gateways.deny_hosts.clone());
        input.limits = self.limits;
    }
}

/// The exit status of a finding of `code` raised with its usual weight: `1`
/// when it says something about the record, `2` when it says that this run
/// could not find out.
#[must_use]
pub fn exit_of(code: ErrorCode) -> i32 {
    match default_issue_class(code) {
        IssueClass::Record => 1,
        IssueClass::Run => 2,
    }
}

/// Why no explorer gave a transaction, as the error of `command`: a
/// negative answer when it says something about the transaction or the
/// setup of the run, otherwise something this run could not find out.
#[must_use]
pub fn resolve_failure(command: &str, failure: &ResolveFailure) -> CliError {
    CliError::new(
        exit_of(failure.code),
        format!(
            "{command}: {}: {}",
            failure.code.code(),
            Foreign::from(&failure.message)
        ),
    )
}

/// The exit status of a command that came to both `a` and `b`: a negative
/// answer outweighs one that could not be found out, which outweighs wrong
/// input, which outweighs a transaction that is not deep enough yet.
#[must_use]
pub fn worse(a: i32, b: i32) -> i32 {
    const ORDER: [i32; 5] = [1, 2, 4, 3, 0];
    ORDER
        .into_iter()
        .find(|code| *code == a || *code == b)
        .unwrap_or(a)
}

/// A run that ended without a report. The commands give the verifier no way
/// to give a run up and no callback that fails, so what remains is an
/// argument the verifier refused before it made a request.
#[must_use]
pub fn run_error(command: &str, error: VerifyRunError) -> CliError {
    match error {
        VerifyRunError::Input(refused) => {
            CliError::input(format!("{command}: {}", Foreign::display(&refused)))
        }
        other => CliError::network(format!("{command}: {}", Foreign::display(&other))),
    }
}

/// A transaction hash as the commands take it: 64 hex digits, returned in
/// lowercase.
///
/// # Errors
///
/// Returns [`CliError`] (exit `4`) for anything else.
pub fn checked_tx_hash(raw: &str, command: &str) -> Result<String, CliError> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CliError::input(format!(
            "{command}: <tx-hash> must be 64 hex chars; got \"{}\"",
            Foreign::from(raw)
        )));
    }
    Ok(raw.to_lowercase())
}

fn parse_threshold(raw: Option<&str>, command: &str) -> Result<Option<u32>, CliError> {
    let Some(raw) = raw else { return Ok(None) };
    // Parse as `u32` so negatives and values beyond `u32::MAX` are rejected
    // outright rather than wrapped; the round-trip comparison additionally
    // rejects a leading `+`, leading zeros, and embedded whitespace.
    match raw.parse::<u32>() {
        Ok(n) if n.to_string() == raw => Ok(Some(n)),
        _ => Err(CliError::input(format!(
            "{command}: --threshold must be a non-negative integer; got \"{}\"",
            Foreign::from(raw)
        ))),
    }
}

/// Read repeatable `<index>=<path>` values into the index → bytes map the
/// verifier takes for bytes the caller supplies. The files are read as they
/// are. No value gives `None`.
///
/// # Errors
///
/// Returns [`CliError`] exit `4` for a value of another shape or an index
/// given twice, and exit `2` for a file that cannot be read.
pub fn parse_indexed_bytes(
    specs: &[String],
    flag: &str,
    command: &str,
) -> Result<Option<BTreeMap<usize, Vec<u8>>>, CliError> {
    if specs.is_empty() {
        return Ok(None);
    }
    let mut map: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
    for spec in specs {
        let (index_str, path) = spec.split_once('=').ok_or_else(|| {
            CliError::input(format!(
                "{command}: {flag} expects <index>=<path>; got \"{}\"",
                Foreign::from(spec)
            ))
        })?;
        let index_str = index_str.trim();
        // Round-trip the parse so a leading `+`, leading zeros, or whitespace is
        // rejected rather than silently normalised.
        let index: usize = index_str
            .parse()
            .ok()
            .filter(|n: &usize| n.to_string() == index_str)
            .ok_or_else(|| {
                CliError::input(format!(
                    "{command}: {flag} index must be a non-negative integer; got \"{}\"",
                    Foreign::from(index_str)
                ))
            })?;
        if map.contains_key(&index) {
            return Err(CliError::input(format!(
                "{command}: {flag} index {index} was given more than once"
            )));
        }
        let bytes = std::fs::read(path).map_err(|e| {
            CliError::unreadable(
                format_args!("{command}: cannot read {flag} file {}", Foreign::from(path)),
                &e,
            )
        })?;
        map.insert(index, bytes);
    }
    Ok(Some(map))
}

/// The answer of a run in one line, for the error object of `--json`: the
/// answer and the codes of the findings, each named once. Findings that are
/// only information are named when there is nothing else, as for a transaction
/// that is not deep enough yet.
pub fn answer_in_one_line(command: &str, answer: &str, report: &VerifyReport) -> String {
    let only_information = report
        .issues
        .iter()
        .all(|issue| issue.severity == Severity::Info);
    let mut codes: Vec<&str> = Vec::new();
    for issue in &report.issues {
        let code = issue.code.code();
        if (only_information || issue.severity != Severity::Info) && !codes.contains(&code) {
            codes.push(code);
        }
    }
    if codes.is_empty() {
        format!("{command}: {answer}")
    } else {
        format!("{command}: {answer}: {}", codes.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_threshold_is_a_plain_non_negative_integer() {
        let of = |raw| parse_threshold(Some(raw), "verify");
        assert_eq!(of("15").unwrap(), Some(15));
        assert_eq!(parse_threshold(None, "verify").unwrap(), None);
        // The whole range of u32, and nothing beyond it that would wrap.
        assert_eq!(of("4294967295").unwrap(), Some(u32::MAX));
        for refused in ["banana", "-1", "4294967296", "4294967297", "+15", "015"] {
            assert_eq!(of(refused).unwrap_err().code, 4, "{refused}");
        }
    }

    #[test]
    fn mainnet_and_preprod_explorer_urls_match_the_web_map() {
        let tx = "ab".repeat(32);
        let mainnet = NetworkArg::Mainnet.explorer_urls(&tx);
        assert_eq!(
            mainnet[0],
            format!("https://cardanoscan.io/transaction/{tx}")
        );
        assert_eq!(mainnet[1], format!("https://adastat.net/transactions/{tx}"));
        let preprod = NetworkArg::Preprod.explorer_urls(&tx);
        assert_eq!(
            preprod[0],
            format!("https://preprod.cardanoscan.io/transaction/{tx}")
        );
        assert_eq!(
            preprod[1],
            format!("https://preprod.adastat.net/transactions/{tx}")
        );
    }

    #[test]
    fn bytes_by_index_are_read_from_their_files() {
        let dir = tempfile::tempdir().unwrap();
        let path_of = |name: &str, bytes: &[u8]| {
            let path = dir.path().join(name);
            std::fs::write(&path, bytes).unwrap();
            path.to_string_lossy().into_owned()
        };
        let p0 = path_of("zero", &[0x01, 0x02, 0x03]);
        let p1 = path_of("three", &[0xff]);
        let read = |specs: &[String]| parse_indexed_bytes(specs, "--ciphertext", "verify");

        let map = read(&[format!("0={p0}"), format!("3={p1}")])
            .unwrap()
            .expect("a map");
        assert_eq!(map.get(&0), Some(&vec![0x01, 0x02, 0x03]));
        assert_eq!(map.get(&3), Some(&vec![0xff]));
        assert!(read(&[]).unwrap().is_none());

        // No '=', an index that is no number, and an index given twice.
        assert_eq!(read(&["0".to_string()]).unwrap_err().code, 4);
        assert_eq!(read(&[format!("x={p0}")]).unwrap_err().code, 4);
        assert_eq!(
            read(&[format!("0={p0}"), format!("0={p1}")])
                .unwrap_err()
                .code,
            4
        );
        // A file that is not there could not be read now.
        assert_eq!(
            read(&["0=/no/such/file/xyzzy".to_string()])
                .unwrap_err()
                .code,
            2
        );
    }
}
