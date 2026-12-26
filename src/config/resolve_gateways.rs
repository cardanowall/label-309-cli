//! Resolve the gateway slots (cardano, arweave, ipfs, blockfrost) plus the two
//! scalar slots (threshold, deny-hosts) using the precedence:
//!
//! ```text
//! flag (repeatable / comma-list)  →
//! env  (comma-separated)          →
//! config-file (string or array)   →
//! built-in default chain
//! ```
//!
//! First non-empty source wins; lower-precedence sources are NOT merged in.
//! Every address is checked and brought into its one spelling by
//! [`crate::util::Endpoint`].
//!
//! Deny-hosts is the one slot with a second axis: the user's entries (picked
//! by the same first-non-empty precedence) are APPENDED to the built-in SSRF
//! deny list by default, so naming an extra host can never silently drop the
//! loopback/metadata protection. The explicit replace toggle
//! (`--deny-hosts-replace` / `CARDANOWALL_DENY_HOSTS_REPLACE` /
//! `deny_hosts_replace`) makes the user's entries the WHOLE list — the expert
//! escape hatch for a private-network resolver the defaults would block —
//! and replacing with no entries at all disables the deny list entirely.

use cardanowall::verifier::fetch::DENY_HOSTS_DEFAULT;
use cardanowall::verifier::{check_gateways, Gateways, ARWEAVE_GATEWAY_DEFAULTS};

use crate::config::read_config_file::CardanoWallConfig;
use crate::errln;
use crate::output::Foreign;
use crate::secret::argv_warning;
use crate::util::{CliError, Endpoint};

/// The resolved gateway chains and scalars the verifier / inbox paths consume.
///
/// `blockfrost_project_id` is a Blockfrost API credential, so `Debug` is
/// hand-written to redact it: no `{:?}`, log, or assert-failure path can surface
/// the project id.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ResolvedGateways {
    /// Cardano (Koios-compatible) explorers, when any source names one.
    /// `None` leaves the choice to the verifier: the public explorer of the
    /// network the run is about.
    pub cardano_gateway_chain: Option<Vec<String>>,
    /// Blockfrost project id, when configured.
    pub blockfrost_project_id: Option<String>,
    /// Arweave gateway chain.
    pub arweave_gateway_chain: Vec<String>,
    /// IPFS gateway chain, when configured (no baked-in default).
    pub ipfs_gateway_chain: Option<Vec<String>>,
    /// Confirmation-depth threshold, when set anywhere.
    pub confirmation_depth_threshold: Option<u32>,
    /// The effective egress deny list for fetches whose URLs derive from
    /// untrusted on-chain records: the built-in defaults plus the user's
    /// entries, or the user's entries alone under replace mode. May be empty
    /// (replace mode with no entries — the deny list is disabled).
    pub deny_hosts: Vec<String>,
}

impl std::fmt::Debug for ResolvedGateways {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedGateways")
            .field("cardano_gateway_chain", &self.cardano_gateway_chain)
            .field(
                "blockfrost_project_id",
                &self.blockfrost_project_id.as_ref().map(|_| "[redacted]"),
            )
            .field("arweave_gateway_chain", &self.arweave_gateway_chain)
            .field("ipfs_gateway_chain", &self.ipfs_gateway_chain)
            .field(
                "confirmation_depth_threshold",
                &self.confirmation_depth_threshold,
            )
            .field("deny_hosts", &self.deny_hosts)
            .finish()
    }
}

impl ResolvedGateways {
    /// The storage gateways in the form the SDK's content walk takes.
    ///
    /// # Errors
    ///
    /// An address is not one a gateway can have (exit `4`).
    pub fn storage_gateways(&self, command: &str) -> Result<Gateways, CliError> {
        check_gateways(
            Some(&self.arweave_gateway_chain),
            self.ipfs_gateway_chain.as_deref(),
        )
        .map_err(|e| CliError::input(format!("{command}: {e}")))
    }
}

/// Flag inputs, already collected by clap (empty vec = flag not given).
///
/// `blockfrost` is a Blockfrost API credential, so `Debug` is hand-written to
/// redact it: no `{:?}`, log, or panic path can surface the project id.
#[derive(Clone, Default)]
pub struct GatewayFlags {
    /// `--cardano-gateway` (repeatable).
    pub gateway: Vec<String>,
    /// `--blockfrost`.
    pub blockfrost: Option<String>,
    /// `--arweave-gateway` (repeatable).
    pub arweave_gateway: Vec<String>,
    /// `--ipfs-gateway` (repeatable).
    pub ipfs_gateway: Vec<String>,
    /// `--threshold` (already parsed to a non-negative integer).
    pub threshold: Option<u32>,
    /// `--deny-host` (repeatable).
    pub deny_host: Vec<String>,
    /// `--deny-hosts-replace`.
    pub deny_hosts_replace: bool,
}

impl std::fmt::Debug for GatewayFlags {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayFlags")
            .field("gateway", &self.gateway)
            .field(
                "blockfrost",
                &self.blockfrost.as_ref().map(|_| "[redacted]"),
            )
            .field("arweave_gateway", &self.arweave_gateway)
            .field("ipfs_gateway", &self.ipfs_gateway)
            .field("threshold", &self.threshold)
            .field("deny_host", &self.deny_host)
            .field("deny_hosts_replace", &self.deny_hosts_replace)
            .finish()
    }
}

/// The environment lookups the resolver needs, injected for tests.
pub trait GatewayEnv {
    /// Read an environment variable.
    fn var(&self, key: &str) -> Option<String>;
    /// Write a warning line to stderr.
    fn warn(&self, message: &str);
}

/// The production env: real process environment, real stderr.
pub struct SystemGatewayEnv;

impl GatewayEnv for SystemGatewayEnv {
    fn var(&self, key: &str) -> Option<String> {
        std::env::var(key).ok()
    }

    fn warn(&self, message: &str) {
        errln!("{message}");
    }
}

fn default_arweave_chain() -> Vec<String> {
    // Single source of truth: the SDK's `ar://` gateway rotation, so the CLI
    // resolves the same gateways the SDK verifier walk does.
    ARWEAVE_GATEWAY_DEFAULTS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// Split a comma-separated env value into a trimmed, non-empty list.
fn split_env_list(value: Option<&str>) -> Option<Vec<String>> {
    let trimmed = value?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let list: Vec<String> = trimmed
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if list.is_empty() {
        None
    } else {
        Some(list)
    }
}

/// Where a chain of addresses came from, for the text of an error about it.
struct ChainSources {
    flag: &'static str,
    env: &'static str,
    config_key: &'static str,
}

/// Pick the chain of the first source that names one, with that source's
/// name. `None` when no source names any.
fn pick_chain(
    sources: &ChainSources,
    flag: &[String],
    env: Option<&str>,
    cfg: Option<Vec<String>>,
) -> Option<(Vec<String>, String)> {
    if !flag.is_empty() {
        return Some((flag.to_vec(), sources.flag.to_string()));
    }
    if let Some(list) = split_env_list(env) {
        return Some((list, sources.env.to_string()));
    }
    cfg.filter(|list| !list.is_empty()).map(|list| {
        (
            list,
            format!("{} in the configuration file", sources.config_key),
        )
    })
}

fn pick_scalar_string(flag: Option<&str>, env: Option<&str>, cfg: Option<&str>) -> Option<String> {
    if let Some(f) = flag {
        if !f.is_empty() {
            return Some(f.to_string());
        }
    }
    if let Some(e) = env {
        let t = e.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    if let Some(c) = cfg {
        if !c.is_empty() {
            return Some(c.to_string());
        }
    }
    None
}

fn pick_threshold(
    flag: Option<u32>,
    env: Option<&str>,
    cfg: Option<i64>,
    command: &str,
) -> Result<Option<u32>, CliError> {
    if let Some(f) = flag {
        return Ok(Some(f));
    }
    if let Some(e) = env {
        let t = e.trim();
        if !t.is_empty() {
            // Parse as `u32` so negatives and values beyond `u32::MAX` are
            // rejected outright rather than wrapped.
            let n: u32 = t.parse().map_err(|_| {
                CliError::input(format!(
                    "{command}: CARDANOWALL_CONFIRMATION_DEPTH_THRESHOLD must be a non-negative \
                     integer; got \"{}\"",
                    Foreign::from(e)
                ))
            })?;
            return Ok(Some(n));
        }
    }
    if let Some(c) = cfg {
        // TOML integers are i64; the checked conversion rejects negatives and
        // values beyond `u32::MAX` rather than wrapping them.
        let n = u32::try_from(c).map_err(|_| {
            CliError::input(format!(
                "{command}: config-file confirmation_depth_threshold must be a non-negative integer; got {c}"
            ))
        })?;
        return Ok(Some(n));
    }
    Ok(None)
}

/// Resolve the deny-hosts replace toggle: flag presence wins, then the env
/// variable, then the config key; the default is append mode.
fn pick_deny_hosts_replace(
    flag: bool,
    env: Option<&str>,
    cfg: Option<bool>,
    command: &str,
) -> Result<bool, CliError> {
    if flag {
        return Ok(true);
    }
    if let Some(e) = env {
        let t = e.trim();
        if !t.is_empty() {
            return match t.to_ascii_lowercase().as_str() {
                "true" | "1" => Ok(true),
                "false" | "0" => Ok(false),
                _ => Err(CliError::input(format!(
                    "{command}: CARDANOWALL_DENY_HOSTS_REPLACE must be true/false/1/0; got \"{}\"",
                    Foreign::from(e)
                ))),
            };
        }
    }
    Ok(cfg.unwrap_or(false))
}

/// Compute the effective deny list. The user's entries come from the first
/// non-empty source (flag → env → config, like every other slot); append mode
/// unions them with the built-in defaults, replace mode makes them the whole
/// list. The union is deduplicated on the exact entry string, defaults first,
/// so the effective order is stable.
fn pick_deny_hosts(
    flag: &[String],
    env: Option<&str>,
    cfg: Option<&[String]>,
    replace: bool,
) -> Vec<String> {
    let user: Vec<String> = if !flag.is_empty() {
        flag.to_vec()
    } else if let Some(list) = split_env_list(env) {
        list
    } else {
        cfg.map(<[String]>::to_vec).unwrap_or_default()
    };

    let mut effective: Vec<String> = if replace {
        Vec::new()
    } else {
        DENY_HOSTS_DEFAULT
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    };
    for entry in user {
        if !effective.contains(&entry) {
            effective.push(entry);
        }
    }
    effective
}

/// Check every address of a chain and return them in their one spelling.
/// `source` names where the chain came from, for the error text.
fn checked_chain(chain: Vec<String>, source: &str, command: &str) -> Result<Vec<String>, CliError> {
    chain
        .iter()
        .map(|address| {
            Endpoint::parse(address)
                .map(|endpoint| endpoint.as_str().to_string())
                .map_err(|e| CliError::input(format!("{command}: {source} {e}")))
        })
        .collect()
}

/// Resolve all gateway slots for `command`, applying precedence and checking
/// every address.
///
/// # Errors
///
/// Returns [`CliError`] (exit `4`) on a refused address or a malformed
/// threshold.
pub fn resolve_gateways(
    flags: &GatewayFlags,
    env: &dyn GatewayEnv,
    config: Option<&CardanoWallConfig>,
    command: &str,
) -> Result<ResolvedGateways, CliError> {
    let chain = |sources: ChainSources,
                 flag: &[String],
                 cfg: Option<Vec<String>>|
     -> Result<Option<Vec<String>>, CliError> {
        pick_chain(&sources, flag, env.var(sources.env).as_deref(), cfg)
            .map(|(chain, source)| checked_chain(chain, &source, command))
            .transpose()
    };

    let cardano_gateway_chain = chain(
        ChainSources {
            flag: "--cardano-gateway",
            env: "CARDANOWALL_CARDANO_GATEWAY",
            config_key: "cardano_gateway",
        },
        &flags.gateway,
        config.and_then(|c| c.cardano_gateway.as_ref().map(|v| v.to_vec())),
    )?;

    let arweave_gateway_chain = chain(
        ChainSources {
            flag: "--arweave-gateway",
            env: "CARDANOWALL_ARWEAVE_GATEWAY",
            config_key: "arweave_gateway",
        },
        &flags.arweave_gateway,
        config.and_then(|c| c.arweave_gateway.as_ref().map(|v| v.to_vec())),
    )?
    .unwrap_or_else(default_arweave_chain);

    let ipfs_gateway_chain = chain(
        ChainSources {
            flag: "--ipfs-gateway",
            env: "CARDANOWALL_IPFS_GATEWAY",
            config_key: "ipfs_gateway",
        },
        &flags.ipfs_gateway,
        config.and_then(|c| c.ipfs_gateway.as_ref().map(|v| v.to_vec())),
    )?;

    // A project id on the command line is as visible as a seed there.
    if flags.blockfrost.as_deref().is_some_and(|id| !id.is_empty()) {
        env.warn(&argv_warning(
            "--blockfrost",
            "the CARDANOWALL_BLOCKFROST_PROJECT_ID environment variable or \
             blockfrost_project_id in the configuration file",
        ));
    }
    let blockfrost_project_id = pick_scalar_string(
        flags.blockfrost.as_deref(),
        env.var("CARDANOWALL_BLOCKFROST_PROJECT_ID").as_deref(),
        config.and_then(|c| c.blockfrost_project_id.as_deref()),
    );

    let confirmation_depth_threshold = pick_threshold(
        flags.threshold,
        env.var("CARDANOWALL_CONFIRMATION_DEPTH_THRESHOLD")
            .as_deref(),
        config.and_then(|c| c.confirmation_depth_threshold),
        command,
    )?;

    let deny_hosts_replace = pick_deny_hosts_replace(
        flags.deny_hosts_replace,
        env.var("CARDANOWALL_DENY_HOSTS_REPLACE").as_deref(),
        config.and_then(|c| c.deny_hosts_replace),
        command,
    )?;
    let deny_hosts = pick_deny_hosts(
        &flags.deny_host,
        env.var("CARDANOWALL_DENY_HOST").as_deref(),
        config.and_then(|c| c.deny_host.as_deref()),
        deny_hosts_replace,
    );

    Ok(ResolvedGateways {
        cardano_gateway_chain,
        blockfrost_project_id,
        arweave_gateway_chain,
        ipfs_gateway_chain,
        confirmation_depth_threshold,
        deny_hosts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::read_config_file::StringOrList;
    use std::cell::RefCell;
    use std::collections::HashMap;

    struct FakeEnv {
        vars: HashMap<String, String>,
        warnings: RefCell<Vec<String>>,
    }
    impl GatewayEnv for FakeEnv {
        fn var(&self, key: &str) -> Option<String> {
            self.vars.get(key).cloned()
        }
        fn warn(&self, message: &str) {
            self.warnings.borrow_mut().push(message.to_string());
        }
    }
    fn env(pairs: &[(&str, &str)]) -> FakeEnv {
        FakeEnv {
            vars: pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            warnings: RefCell::new(Vec::new()),
        }
    }

    #[test]
    fn no_explorer_named_anywhere_leaves_the_choice_to_the_verifier() {
        // The public explorer depends on the network of the run, which this
        // layer does not know: it must not pick one.
        let out = resolve_gateways(&GatewayFlags::default(), &env(&[]), None, "verify").unwrap();
        assert_eq!(out.cardano_gateway_chain, None);
    }

    #[test]
    fn flag_overrides_env_and_config() {
        let flags = GatewayFlags {
            gateway: vec!["https://flag-1.example".to_string()],
            ..GatewayFlags::default()
        };
        let cfg = CardanoWallConfig {
            cardano_gateway: Some(StringOrList::One("https://config.example".to_string())),
            ..CardanoWallConfig::default()
        };
        let out = resolve_gateways(
            &flags,
            &env(&[("CARDANOWALL_CARDANO_GATEWAY", "https://env.example")]),
            Some(&cfg),
            "verify",
        )
        .unwrap();
        assert_eq!(
            out.cardano_gateway_chain,
            Some(vec!["https://flag-1.example".to_string()])
        );
    }

    #[test]
    fn env_comma_splits_into_chain() {
        let out = resolve_gateways(
            &GatewayFlags::default(),
            &env(&[(
                "CARDANOWALL_CARDANO_GATEWAY",
                "https://a.example,https://b.example",
            )]),
            None,
            "verify",
        )
        .unwrap();
        assert_eq!(
            out.cardano_gateway_chain,
            Some(vec![
                "https://a.example".to_string(),
                "https://b.example".to_string()
            ])
        );
    }

    #[test]
    fn an_address_from_any_source_is_checked_and_the_error_names_that_source() {
        let cfg = CardanoWallConfig {
            ipfs_gateway: Some(StringOrList::One("http://ipfs.lan:8080".to_string())),
            ..CardanoWallConfig::default()
        };
        let from_config =
            resolve_gateways(&GatewayFlags::default(), &env(&[]), Some(&cfg), "verify")
                .unwrap_err();
        assert_eq!(from_config.code, 4);
        assert!(from_config.message.contains("ipfs_gateway"));

        let from_env = resolve_gateways(
            &GatewayFlags::default(),
            &env(&[("CARDANOWALL_ARWEAVE_GATEWAY", "https://user:pw@ar.example")]),
            None,
            "inbox decrypt",
        )
        .unwrap_err();
        assert_eq!(from_env.code, 4);
        assert!(from_env.message.starts_with("inbox decrypt: "));
        assert!(from_env.message.contains("CARDANOWALL_ARWEAVE_GATEWAY"));
        assert!(!from_env.message.contains("pw"));

        let flags = GatewayFlags {
            gateway: vec!["http://evil.example".to_string()],
            ..GatewayFlags::default()
        };
        let from_flag = resolve_gateways(&flags, &env(&[]), None, "verify").unwrap_err();
        assert_eq!(from_flag.code, 4);
        assert!(from_flag.message.contains("--cardano-gateway"));
    }

    #[test]
    fn a_chain_is_handed_on_in_the_checked_spelling() {
        let flags = GatewayFlags {
            gateway: vec![
                "http://localhost:8080/api/".to_string(),
                "HTTPS://Koios.Example/api/v1".to_string(),
            ],
            ..GatewayFlags::default()
        };
        let out = resolve_gateways(&flags, &env(&[]), None, "verify").unwrap();
        assert_eq!(
            out.cardano_gateway_chain,
            Some(vec![
                "http://localhost:8080/api".to_string(),
                "https://koios.example/api/v1".to_string()
            ])
        );
    }

    #[test]
    fn a_blockfrost_id_on_the_command_line_is_warned_about_without_repeating_it() {
        let flags = GatewayFlags {
            blockfrost: Some("mainnetSECRETprojectid".to_string()),
            ..GatewayFlags::default()
        };
        let argv_env = env(&[]);
        resolve_gateways(&flags, &argv_env, None, "verify").unwrap();
        let warnings = argv_env.warnings.borrow();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("--blockfrost"));
        assert!(!warnings[0].contains("mainnetSECRETprojectid"));

        // The same id from the environment is not on the command line.
        let quiet_env = env(&[(
            "CARDANOWALL_BLOCKFROST_PROJECT_ID",
            "mainnetSECRETprojectid",
        )]);
        let out = resolve_gateways(&GatewayFlags::default(), &quiet_env, None, "verify").unwrap();
        assert!(out.blockfrost_project_id.is_some());
        assert!(quiet_env.warnings.borrow().is_empty());
    }

    #[test]
    fn threshold_env_accepts_u32_max_and_rejects_beyond() {
        let max = resolve_gateways(
            &GatewayFlags::default(),
            &env(&[("CARDANOWALL_CONFIRMATION_DEPTH_THRESHOLD", "4294967295")]),
            None,
            "verify",
        )
        .unwrap();
        assert_eq!(max.confirmation_depth_threshold, Some(u32::MAX));
        // Beyond u32::MAX must fail loudly (4294967297 must never become 1).
        for bad in ["4294967296", "4294967297", "-1", "banana"] {
            let err = resolve_gateways(
                &GatewayFlags::default(),
                &env(&[("CARDANOWALL_CONFIRMATION_DEPTH_THRESHOLD", bad)]),
                None,
                "verify",
            )
            .unwrap_err();
            assert_eq!(err.code, 4, "env threshold {bad:?} must be an input error");
        }
    }

    #[test]
    fn threshold_config_accepts_u32_max_and_rejects_beyond() {
        let cfg = |threshold: i64| CardanoWallConfig {
            confirmation_depth_threshold: Some(threshold),
            ..CardanoWallConfig::default()
        };
        let max = resolve_gateways(
            &GatewayFlags::default(),
            &env(&[]),
            Some(&cfg(i64::from(u32::MAX))),
            "verify",
        )
        .unwrap();
        assert_eq!(max.confirmation_depth_threshold, Some(u32::MAX));
        for bad in [-1i64, 4_294_967_296, 4_294_967_297] {
            let err = resolve_gateways(
                &GatewayFlags::default(),
                &env(&[]),
                Some(&cfg(bad)),
                "verify",
            )
            .unwrap_err();
            assert_eq!(err.code, 4, "config threshold {bad} must be an input error");
        }
    }

    fn defaults() -> Vec<String> {
        DENY_HOSTS_DEFAULT
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    }

    #[test]
    fn deny_hosts_default_to_the_built_in_list() {
        let out = resolve_gateways(&GatewayFlags::default(), &env(&[]), None, "verify").unwrap();
        assert_eq!(out.deny_hosts, defaults());
    }

    #[test]
    fn deny_hosts_append_to_the_defaults_from_every_source() {
        // Flag entries extend the built-in list; the defaults are never dropped.
        let flags = GatewayFlags {
            deny_host: vec!["metadata.internal".to_string()],
            ..GatewayFlags::default()
        };
        let out = resolve_gateways(&flags, &env(&[]), None, "verify").unwrap();
        let mut expected = defaults();
        expected.push("metadata.internal".to_string());
        assert_eq!(out.deny_hosts, expected);

        // Env: comma-split, appended.
        let out = resolve_gateways(
            &GatewayFlags::default(),
            &env(&[("CARDANOWALL_DENY_HOST", "a.example, b.example")]),
            None,
            "verify",
        )
        .unwrap();
        let mut expected = defaults();
        expected.extend(["a.example".to_string(), "b.example".to_string()]);
        assert_eq!(out.deny_hosts, expected);

        // Config: appended.
        let cfg = CardanoWallConfig {
            deny_host: Some(vec!["c.example".to_string()]),
            ..CardanoWallConfig::default()
        };
        let out =
            resolve_gateways(&GatewayFlags::default(), &env(&[]), Some(&cfg), "verify").unwrap();
        let mut expected = defaults();
        expected.push("c.example".to_string());
        assert_eq!(out.deny_hosts, expected);
    }

    #[test]
    fn deny_hosts_union_is_deduplicated() {
        // Re-naming a default, or repeating an entry, yields exactly one slot.
        let flags = GatewayFlags {
            deny_host: vec![
                "localhost".to_string(),
                "x.example".to_string(),
                "x.example".to_string(),
            ],
            ..GatewayFlags::default()
        };
        let out = resolve_gateways(&flags, &env(&[]), None, "verify").unwrap();
        let mut expected = defaults();
        expected.push("x.example".to_string());
        assert_eq!(out.deny_hosts, expected);
    }

    #[test]
    fn deny_hosts_user_entries_follow_first_source_wins_precedence() {
        // The flag supplies the user entries; env and config entries are NOT
        // merged in (same precedence rule as every other slot) — only the
        // built-in defaults join the union.
        let flags = GatewayFlags {
            deny_host: vec!["flag.example".to_string()],
            ..GatewayFlags::default()
        };
        let cfg = CardanoWallConfig {
            deny_host: Some(vec!["config.example".to_string()]),
            ..CardanoWallConfig::default()
        };
        let out = resolve_gateways(
            &flags,
            &env(&[("CARDANOWALL_DENY_HOST", "env.example")]),
            Some(&cfg),
            "verify",
        )
        .unwrap();
        let mut expected = defaults();
        expected.push("flag.example".to_string());
        assert_eq!(out.deny_hosts, expected);
    }

    #[test]
    fn deny_hosts_replace_makes_the_user_entries_the_whole_list() {
        let flags = GatewayFlags {
            deny_host: vec!["only.example".to_string()],
            deny_hosts_replace: true,
            ..GatewayFlags::default()
        };
        let out = resolve_gateways(&flags, &env(&[]), None, "verify").unwrap();
        assert_eq!(out.deny_hosts, vec!["only.example".to_string()]);
    }

    #[test]
    fn deny_hosts_replace_with_no_entries_disables_the_list() {
        let flags = GatewayFlags {
            deny_hosts_replace: true,
            ..GatewayFlags::default()
        };
        let out = resolve_gateways(&flags, &env(&[]), None, "verify").unwrap();
        assert!(out.deny_hosts.is_empty());
    }

    #[test]
    fn deny_hosts_replace_toggle_resolves_from_env_and_config() {
        // Env toggle + config entries: the config list replaces the defaults.
        let cfg = CardanoWallConfig {
            deny_host: Some(vec!["mirror.internal".to_string()]),
            ..CardanoWallConfig::default()
        };
        let out = resolve_gateways(
            &GatewayFlags::default(),
            &env(&[("CARDANOWALL_DENY_HOSTS_REPLACE", "true")]),
            Some(&cfg),
            "verify",
        )
        .unwrap();
        assert_eq!(out.deny_hosts, vec!["mirror.internal".to_string()]);

        // Config toggle alone.
        let cfg = CardanoWallConfig {
            deny_host: Some(vec!["mirror.internal".to_string()]),
            deny_hosts_replace: Some(true),
            ..CardanoWallConfig::default()
        };
        let out =
            resolve_gateways(&GatewayFlags::default(), &env(&[]), Some(&cfg), "verify").unwrap();
        assert_eq!(out.deny_hosts, vec!["mirror.internal".to_string()]);

        // An explicit env "false" overrides a config "true".
        let out = resolve_gateways(
            &GatewayFlags::default(),
            &env(&[("CARDANOWALL_DENY_HOSTS_REPLACE", "false")]),
            Some(&cfg),
            "verify",
        )
        .unwrap();
        let mut expected = defaults();
        expected.push("mirror.internal".to_string());
        assert_eq!(out.deny_hosts, expected);
    }

    #[test]
    fn deny_hosts_replace_env_rejects_non_boolean_values() {
        for bad in ["banana", "yes", "2"] {
            let err = resolve_gateways(
                &GatewayFlags::default(),
                &env(&[("CARDANOWALL_DENY_HOSTS_REPLACE", bad)]),
                None,
                "verify",
            )
            .unwrap_err();
            assert_eq!(err.code, 4, "env toggle {bad:?} must be an input error");
        }
    }

    #[test]
    fn gateway_flags_debug_redacts_blockfrost() {
        let flags = GatewayFlags {
            gateway: vec!["https://koios.example".to_string()],
            blockfrost: Some("mainnetSECRETprojectid".to_string()),
            ..GatewayFlags::default()
        };
        let rendered = format!("{flags:?}");
        assert!(!rendered.contains("mainnetSECRETprojectid"));
        assert!(rendered.contains("[redacted]"));
        // Gateway URLs are not credentials and stay visible.
        assert!(rendered.contains("https://koios.example"));
    }

    #[test]
    fn resolved_gateways_debug_redacts_blockfrost() {
        let resolved = resolve_gateways(
            &GatewayFlags {
                gateway: vec!["https://koios.example".to_string()],
                blockfrost: Some("mainnetSECRETprojectid".to_string()),
                ..GatewayFlags::default()
            },
            &env(&[]),
            None,
            "verify",
        )
        .unwrap();
        let rendered = format!("{resolved:?}");
        assert!(!rendered.contains("mainnetSECRETprojectid"));
        assert!(rendered.contains("[redacted]"));
        assert!(rendered.contains("https://koios.example"));
    }
}
