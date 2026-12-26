//! Reads `~/.cardanowall/config.toml` (or the path overridden by
//! `CARDANOWALL_CONFIG_PATH`).
//!
//! A missing default file is NOT an error — it returns `None`. An explicit
//! `CARDANOWALL_CONFIG_PATH` that does not resolve, a TOML parse error, or a key
//! the CLI does not know (at the top level or inside a profile) is a CLI input
//! error (exit `4`): a setting that is silently ignored is worse than a clear
//! failure. A file that holds a credential and can be read by other users is
//! used, with a warning.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::errln;
use crate::output::Foreign;
use crate::util::files::{read_text_bounded, SMALL_INPUT_BYTES};
use crate::util::{CliError, Endpoint};

/// One or many strings — config values that accept either a scalar or a list.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum StringOrList {
    /// A single value.
    One(String),
    /// A list of values.
    Many(Vec<String>),
}

impl StringOrList {
    /// Flatten to a `Vec`, dropping empties — the resolver consumes a uniform list.
    #[must_use]
    pub fn to_vec(&self) -> Vec<String> {
        match self {
            StringOrList::One(s) => {
                if s.is_empty() {
                    Vec::new()
                } else {
                    vec![s.clone()]
                }
            }
            StringOrList::Many(v) => v.iter().filter(|s| !s.is_empty()).cloned().collect(),
        }
    }
}

/// One named service-gateway profile: a base URL plus an optional opaque API key.
///
/// This is NOT a login — the gateway API is key-only — so the profile just pairs
/// an endpoint with the bearer the user forwards to it. Persisted under
/// `[gateways.<name>]` in `config.toml`.
///
/// `api_key` is a bearer token, so `Debug` is hand-written to redact it (serde
/// still round-trips the real key to/from disk, which is the intended store);
/// no `{:?}`, log, or assert-failure path can surface the key.
#[derive(Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GatewayProfile {
    /// The service-gateway address as the file spells it, with its API version
    /// segment (e.g. `https://gateway.example.com/api/v1`). Private, because a
    /// file can hold anything: the only way to an address that may be dialled
    /// is [`GatewayProfile::address`], which checks it.
    base_url: String,
    /// The opaque bearer API key forwarded to this gateway, when set.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub api_key: Option<String>,
}

impl GatewayProfile {
    /// A profile for a checked address.
    #[must_use]
    pub fn new(address: &Endpoint, api_key: Option<String>) -> Self {
        Self {
            base_url: address.as_str().to_string(),
            api_key,
        }
    }

    /// The address of the profile called `name`, checked now: the file may
    /// have been written by hand or by an older version.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] (exit `4`) naming the profile when the stored
    /// address is refused.
    pub fn address(&self, name: &str) -> Result<Endpoint, CliError> {
        Endpoint::parse(&self.base_url).map_err(|e| {
            CliError::input(format!(
                "config: base_url of gateway profile \"{}\" {e}; save it again with \
                 'cardanowall gateway add'",
                Foreign::from(name)
            ))
        })
    }

    /// The address exactly as the file spells it, for display only.
    #[must_use]
    pub fn stored_base_url(&self) -> &str {
        &self.base_url
    }
}

impl std::fmt::Debug for GatewayProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayProfile")
            .field("base_url", &self.base_url)
            .field("api_key", &self.api_key.as_ref().map(|_| "[redacted]"))
            .finish()
    }
}

/// The parsed `config.toml` shape. Every field is optional; the gateway resolver
/// applies precedence and defaults.
///
/// `blockfrost_project_id` is a Blockfrost API credential and `gateways` carries
/// bearer tokens; `Debug` is hand-written to redact the project id (each profile
/// redacts its own key) so no `{:?}`, log, or assert-failure path surfaces a
/// credential. Serde still round-trips the real values to/from disk, the
/// intended store.
#[derive(Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CardanoWallConfig {
    /// Cardano gateway URL(s) (Koios-compatible).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub cardano_gateway: Option<StringOrList>,
    /// Blockfrost project id (enables the Blockfrost fallback).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub blockfrost_project_id: Option<String>,
    /// Arweave gateway URL(s).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub arweave_gateway: Option<StringOrList>,
    /// IPFS gateway URL(s).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub ipfs_gateway: Option<StringOrList>,
    /// Confirmation-depth threshold.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub confirmation_depth_threshold: Option<i64>,
    /// Extra deny-host patterns (appended to the built-in egress deny list).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub deny_host: Option<Vec<String>>,
    /// Make the `deny_host` entries REPLACE the built-in egress deny list
    /// instead of appending to it (replacing with none disables the list).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub deny_hosts_replace: Option<bool>,
    /// The active service-gateway profile name (`gateway use <name>`).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub default_gateway: Option<String>,
    /// The named service-gateway profiles (`[gateways.<name>]`). A `BTreeMap` so
    /// the on-disk order is stable (deterministic round-trips).
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    pub gateways: BTreeMap<String, GatewayProfile>,
}

impl std::fmt::Debug for CardanoWallConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CardanoWallConfig")
            .field("cardano_gateway", &self.cardano_gateway)
            .field(
                "blockfrost_project_id",
                &self.blockfrost_project_id.as_ref().map(|_| "[redacted]"),
            )
            .field("arweave_gateway", &self.arweave_gateway)
            .field("ipfs_gateway", &self.ipfs_gateway)
            .field(
                "confirmation_depth_threshold",
                &self.confirmation_depth_threshold,
            )
            .field("deny_host", &self.deny_host)
            .field("deny_hosts_replace", &self.deny_hosts_replace)
            .field("default_gateway", &self.default_gateway)
            // Each profile redacts its own api_key via GatewayProfile::Debug.
            .field("gateways", &self.gateways)
            .finish()
    }
}

impl CardanoWallConfig {
    /// Select the gateway profile a network command should use, with its
    /// name: the one named by `--gateway-profile <name>` when given, else the
    /// config `default_gateway`.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] (exit `4`) when an explicit `--gateway-profile` names
    /// a profile that is not defined.
    pub fn select_gateway<'a>(
        &'a self,
        requested: Option<&str>,
        cmd: &str,
    ) -> Result<Option<(&'a str, &'a GatewayProfile)>, CliError> {
        let named = |name: &str| {
            self.gateways
                .get_key_value(name)
                .map(|(name, profile)| (name.as_str(), profile))
        };
        match requested.map(str::trim).filter(|s| !s.is_empty()) {
            Some(name) => named(name).map(Some).ok_or_else(|| {
                CliError::input(format!(
                    "{cmd}: no gateway profile named \"{}\" (add one with 'cardanowall gateway add')",
                    Foreign::from(name)
                ))
            }),
            None => Ok(self.default_gateway.as_deref().and_then(named)),
        }
    }

    /// Whether the file stores something that must stay private: an API key
    /// of a profile, or the Blockfrost project id.
    fn holds_credential(&self) -> bool {
        self.blockfrost_project_id.is_some() || self.gateways.values().any(|p| p.api_key.is_some())
    }
}

/// The environment + filesystem surface the reader needs, injected for tests.
pub trait ConfigEnv {
    /// Read an environment variable.
    fn var(&self, key: &str) -> Option<String>;
    /// The user's home directory, when known.
    fn home_dir(&self) -> Option<PathBuf>;
    /// Read a file to a UTF-8 string; `Err(None)` means "not found".
    fn read_to_string(&self, path: &std::path::Path) -> Result<String, Option<std::io::Error>>;
    /// Whether users other than the owner may read the file.
    fn others_can_read(&self, path: &std::path::Path) -> bool;
    /// Write a diagnostic line to stderr.
    fn warn(&self, message: &str);
}

/// The production environment: real env vars, real home dir, real filesystem,
/// real stderr.
pub struct SystemConfigEnv;

impl ConfigEnv for SystemConfigEnv {
    fn var(&self, key: &str) -> Option<String> {
        std::env::var(key).ok()
    }

    fn home_dir(&self) -> Option<PathBuf> {
        // HOME on Unix, USERPROFILE on Windows — the same locations `dirs` checks,
        // without pulling the crate.
        std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)
    }

    fn read_to_string(&self, path: &std::path::Path) -> Result<String, Option<std::io::Error>> {
        match read_text_bounded(path, SMALL_INPUT_BYTES) {
            Ok(s) => Ok(s),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(None),
            Err(e) => Err(Some(e)),
        }
    }

    fn others_can_read(&self, path: &std::path::Path) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(path).is_ok_and(|meta| meta.permissions().mode() & 0o044 != 0)
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            false
        }
    }

    fn warn(&self, message: &str) {
        errln!("{message}");
    }
}

/// Read the config file, applying the `CARDANOWALL_CONFIG_PATH` override.
///
/// # Errors
///
/// Returns [`CliError`] (exit `4`) when an explicit config path is set but
/// missing, when the file cannot be read for another reason, or when the TOML
/// fails to parse, names an unknown key, or carries a malformed value.
pub fn read_config_file(env: &dyn ConfigEnv) -> Result<Option<CardanoWallConfig>, CliError> {
    let explicit = env.var("CARDANOWALL_CONFIG_PATH").filter(|p| !p.is_empty());
    let path = match &explicit {
        Some(p) => PathBuf::from(p),
        None => match env.home_dir() {
            Some(home) => home.join(".cardanowall").join("config.toml"),
            None => return Ok(None),
        },
    };
    let config = load_config_at(&path, env)?;
    if config.is_none() && explicit.is_some() {
        return Err(CliError::input(format!(
            "config: CARDANOWALL_CONFIG_PATH points at a file that does not exist: {}",
            Foreign::path(&path)
        )));
    }
    Ok(config)
}

/// Read and check the config file at `path`; `None` when there is no file.
/// Warns when the file holds a credential and other users can read it.
///
/// # Errors
///
/// Returns [`CliError`] when the file exists but cannot be read (exit `2`),
/// or its contents are refused by [`parse_config_str`] (exit `4`).
pub fn load_config_at(
    path: &std::path::Path,
    env: &dyn ConfigEnv,
) -> Result<Option<CardanoWallConfig>, CliError> {
    let raw = match env.read_to_string(path) {
        Ok(raw) => raw,
        Err(None) => return Ok(None),
        Err(Some(e)) => {
            return Err(CliError::unreadable(
                format_args!("config: cannot read {}", Foreign::path(path)),
                &e,
            ));
        }
    };
    let config = parse_config_str(&raw, path)?;
    if config.holds_credential() && env.others_can_read(path) {
        env.warn(&format!(
            "cardanowall: warning: {path} holds a credential and other users of this machine \
             can read it; run: chmod 600 {path}",
            path = Foreign::path(path)
        ));
    }
    Ok(Some(config))
}

/// Parse a config TOML string. An unknown key anywhere is refused with its
/// full path, so a setting written in the wrong place (a top-level key below a
/// `[gateways.<name>]` header belongs to that profile) is never dropped
/// without a word.
///
/// # Errors
///
/// Returns [`CliError`] (exit `4`) when the TOML fails to parse, names an
/// unknown key, or a value is the wrong type.
pub fn parse_config_str(raw: &str, path: &std::path::Path) -> Result<CardanoWallConfig, CliError> {
    // A document that is not TOML at all is reported by the typed parse
    // below, with its location.
    if let Ok(table) = raw.parse::<toml::Table>() {
        let unknown = unknown_keys(&table);
        if !unknown.is_empty() {
            let misplaced = unknown.iter().any(|key| {
                key.rsplit('.')
                    .next()
                    .is_some_and(|name| key.contains('.') && TOP_LEVEL_KEYS.contains(&name))
            });
            return Err(CliError::input(format!(
                "config: unknown key {} in {}{}",
                unknown
                    .iter()
                    .map(|key| format!("\"{}\"", Foreign::from(key)))
                    .collect::<Vec<_>>()
                    .join(", "),
                Foreign::path(path),
                if misplaced {
                    ". A top-level key must stand above the first [section] header"
                } else {
                    ""
                }
            )));
        }
    }

    toml::from_str(raw).map_err(|e| {
        // The config carries credentials (api_key, blockfrost_project_id). The
        // toml error's Display, and its message(), echo the offending value and
        // the surrounding source line verbatim, so neither may reach the user.
        // Report only the location, derived from the error's structured span,
        // never any value-bearing text.
        CliError::input(format!(
            "config: TOML parse failed at {} ({})",
            Foreign::path(path),
            sanitized_toml_location(&e, raw),
        ))
    })
}

/// Describe a toml deserialize error by LOCATION ONLY — never its message or
/// Display, both of which echo the offending value and source line verbatim
/// (a credential leak for a config carrying api_key / blockfrost_project_id).
///
/// The location is computed from the error's structured byte span against the
/// source, counting newlines and characters in the prefix before the span start;
/// the offending bytes themselves are never read.
fn sanitized_toml_location(error: &toml::de::Error, source: &str) -> String {
    match error.span() {
        Some(span) => {
            let start = span.start.min(source.len());
            let prefix = &source[..start];
            let line = prefix.matches('\n').count() + 1;
            let col = prefix
                .rsplit('\n')
                .next()
                .map_or(1, |last_line| last_line.chars().count() + 1);
            format!("line {line}, column {col}")
        }
        None => "location unavailable".to_string(),
    }
}

/// The keys of the file's top level: the fields of [`CardanoWallConfig`].
const TOP_LEVEL_KEYS: [&str; 9] = [
    "cardano_gateway",
    "blockfrost_project_id",
    "arweave_gateway",
    "ipfs_gateway",
    "confirmation_depth_threshold",
    "deny_host",
    "deny_hosts_replace",
    "default_gateway",
    "gateways",
];

/// The keys of one `[gateways.<name>]` table: the fields of [`GatewayProfile`].
const PROFILE_KEYS: [&str; 2] = ["base_url", "api_key"];

/// The full path of every key the CLI does not know, in file order.
fn unknown_keys(table: &toml::Table) -> Vec<String> {
    let mut unknown = Vec::new();
    for (key, value) in table {
        if !TOP_LEVEL_KEYS.contains(&key.as_str()) {
            unknown.push(key.clone());
            continue;
        }
        let Some(profiles) = (key == "gateways").then(|| value.as_table()).flatten() else {
            continue;
        };
        for (name, profile) in profiles {
            let Some(fields) = profile.as_table() else {
                continue;
            };
            for field in fields.keys() {
                if !PROFILE_KEYS.contains(&field.as_str()) {
                    unknown.push(format!("gateways.{name}.{field}"));
                }
            }
        }
    }
    unknown
}

/// The resolved on-disk config path: `CARDANOWALL_CONFIG_PATH` when set, else
/// `<HOME>/.cardanowall/config.toml`.
///
/// # Errors
///
/// Returns [`CliError`] (exit `4`) when no home directory is discoverable and no
/// explicit override is set (so a writer has nowhere to create the file).
pub fn config_path(env: &dyn ConfigEnv) -> Result<PathBuf, CliError> {
    if let Some(explicit) = env.var("CARDANOWALL_CONFIG_PATH").filter(|p| !p.is_empty()) {
        return Ok(PathBuf::from(explicit));
    }
    match env.home_dir() {
        Some(home) => Ok(home.join(".cardanowall").join("config.toml")),
        None => Err(CliError::input(
            "config: no home directory found and CARDANOWALL_CONFIG_PATH is unset; \
             set CARDANOWALL_CONFIG_PATH to choose where config.toml lives",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    struct FakeEnv {
        vars: HashMap<String, String>,
        files: HashMap<PathBuf, String>,
        /// Whether every file counts as readable by other users.
        shared: bool,
        warnings: RefCell<Vec<String>>,
    }

    impl ConfigEnv for FakeEnv {
        fn var(&self, key: &str) -> Option<String> {
            self.vars.get(key).cloned()
        }
        fn home_dir(&self) -> Option<PathBuf> {
            Some(PathBuf::from("/nonexistent-home"))
        }
        fn read_to_string(&self, path: &std::path::Path) -> Result<String, Option<std::io::Error>> {
            self.files.get(path).cloned().ok_or(None)
        }
        fn others_can_read(&self, _path: &std::path::Path) -> bool {
            self.shared
        }
        fn warn(&self, message: &str) {
            self.warnings.borrow_mut().push(message.to_string());
        }
    }

    fn env_with(files: &[(&str, &str)], vars: &[(&str, &str)]) -> FakeEnv {
        FakeEnv {
            vars: vars
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            files: files
                .iter()
                .map(|(p, c)| (PathBuf::from(p), c.to_string()))
                .collect(),
            shared: false,
            warnings: RefCell::new(Vec::new()),
        }
    }

    #[test]
    fn missing_default_file_returns_none() {
        let env = env_with(&[], &[]);
        assert_eq!(read_config_file(&env).unwrap(), None);
    }

    #[test]
    fn explicit_missing_path_is_input_error() {
        let env = env_with(&[], &[("CARDANOWALL_CONFIG_PATH", "/nope/config.toml")]);
        let err = read_config_file(&env).unwrap_err();
        assert_eq!(err.code, 4);
    }

    #[test]
    fn parses_valid_toml() {
        let env = env_with(
            &[(
                "/c.toml",
                "cardano_gateway = \"https://api.koios.rest/api/v1\"\narweave_gateway = [\"https://a.example\", \"https://b.example\"]\nconfirmation_depth_threshold = 7\n",
            )],
            &[("CARDANOWALL_CONFIG_PATH", "/c.toml")],
        );
        let cfg = read_config_file(&env).unwrap().unwrap();
        assert_eq!(
            cfg.cardano_gateway.unwrap().to_vec(),
            vec!["https://api.koios.rest/api/v1"]
        );
        assert_eq!(
            cfg.arweave_gateway.unwrap().to_vec(),
            vec!["https://a.example", "https://b.example"]
        );
        assert_eq!(cfg.confirmation_depth_threshold, Some(7));
    }

    #[test]
    fn malformed_toml_is_input_error() {
        let env = env_with(
            &[("/bad.toml", "this is = = = not valid toml")],
            &[("CARDANOWALL_CONFIG_PATH", "/bad.toml")],
        );
        assert_eq!(read_config_file(&env).unwrap_err().code, 4);
    }

    #[test]
    fn malformed_toml_error_never_echoes_planted_credentials() {
        // A type error: confirmation_depth_threshold is an integer field, so a
        // string value triggers the strict-parse deserialize error whose raw
        // Display would echo the offending value verbatim. Plant a recognizable
        // secret-shaped value and a credential line, then prove neither reaches
        // the sanitized error (location-only).
        const PLANTED_THRESHOLD: &str = "SECRETthresholdVALUE";
        const PLANTED_BLOCKFROST: &str = "mainnetSECRETprojectid";
        let raw = format!(
            "blockfrost_project_id = \"{PLANTED_BLOCKFROST}\"\n\
             confirmation_depth_threshold = \"{PLANTED_THRESHOLD}\"\n"
        );
        let env = env_with(
            &[("/leak.toml", raw.as_str())],
            &[("CARDANOWALL_CONFIG_PATH", "/leak.toml")],
        );
        let err = read_config_file(&env).unwrap_err();
        assert_eq!(err.code, 4);
        // Neither planted credential may appear in the error message.
        assert!(
            !err.message.contains(PLANTED_THRESHOLD),
            "error leaked the planted threshold value: {}",
            err.message
        );
        assert!(
            !err.message.contains(PLANTED_BLOCKFROST),
            "error leaked the planted blockfrost credential: {}",
            err.message
        );
        // It still reports a usable location so the user can self-diagnose.
        assert!(err.message.contains("line"));
        assert!(err.message.contains("column"));
    }

    #[test]
    fn syntax_error_on_credential_line_never_echoes_it() {
        // A pure syntax error (unterminated string) whose source-line snippet the
        // toml Display would print verbatim — including the credential on that
        // line. The sanitized boundary reports location only.
        const PLANTED_KEY: &str = "superSECRETbearerTOKEN";
        let raw = format!(
            "[gateways.prod]\n\
             base_url = \"https://gw.example/api/v1\"\n\
             api_key = \"{PLANTED_KEY}\n"
        );
        let env = env_with(
            &[("/syntax.toml", raw.as_str())],
            &[("CARDANOWALL_CONFIG_PATH", "/syntax.toml")],
        );
        let err = read_config_file(&env).unwrap_err();
        assert_eq!(err.code, 4);
        assert!(
            !err.message.contains(PLANTED_KEY),
            "error leaked the planted api_key: {}",
            err.message
        );
        assert!(err.message.contains("line"));
    }

    fn read_one(raw: &str) -> Result<CardanoWallConfig, CliError> {
        let env = env_with(
            &[("/c.toml", raw)],
            &[("CARDANOWALL_CONFIG_PATH", "/c.toml")],
        );
        read_config_file(&env).map(|config| config.expect("the file exists"))
    }

    #[test]
    fn an_unknown_key_is_refused_with_its_full_path() {
        let top =
            read_one("cardano_gateway = \"https://koios.example\"\nunknown_key = 1\n").unwrap_err();
        assert_eq!(top.code, 4);
        assert!(top.message.contains("\"unknown_key\""));

        let in_profile =
            read_one("[gateways.prod]\nbase_url = \"https://gw.example/api/v1\"\ntimeout = 5\n")
                .unwrap_err();
        assert_eq!(in_profile.code, 4);
        assert!(in_profile.message.contains("\"gateways.prod.timeout\""));
    }

    #[test]
    fn a_top_level_key_written_below_a_profile_header_is_refused_not_dropped() {
        // In TOML everything after a table header belongs to that table, so
        // these two keys are read as fields of the profile.
        let err = read_one(
            "[gateways.prod]\n\
             base_url = \"https://gw.example/api/v1\"\n\
             cardano_gateway = \"https://koios.example\"\n\
             arweave_gateway = \"https://ar.example\"\n",
        )
        .unwrap_err();
        assert_eq!(err.code, 4);
        assert!(err.message.contains("\"gateways.prod.cardano_gateway\""));
        assert!(err.message.contains("\"gateways.prod.arweave_gateway\""));
    }

    #[test]
    fn an_unknown_key_error_never_repeats_a_value_of_the_file() {
        let err = read_one(
            "blockfrost_project_id = \"mainnetPLANTEDid\"\n\
             api_key = \"PLANTEDkey\"\n",
        )
        .unwrap_err();
        assert_eq!(err.code, 4);
        assert!(err.message.contains("\"api_key\""));
        assert!(!err.message.contains("PLANTED"));
    }

    #[test]
    fn the_known_key_lists_are_exactly_the_fields_the_structs_store() {
        // A config with every field set serialises every key once; the lists
        // the unknown-key check uses must name the same keys, no more, no less.
        let mut full = CardanoWallConfig {
            cardano_gateway: Some(StringOrList::One("https://koios.example".to_string())),
            blockfrost_project_id: Some("id".to_string()),
            arweave_gateway: Some(StringOrList::One("https://ar.example".to_string())),
            ipfs_gateway: Some(StringOrList::One("https://ipfs.example".to_string())),
            confirmation_depth_threshold: Some(3),
            deny_host: Some(vec!["x.example".to_string()]),
            deny_hosts_replace: Some(false),
            default_gateway: Some("prod".to_string()),
            gateways: BTreeMap::new(),
        };
        full.gateways.insert(
            "prod".to_string(),
            GatewayProfile {
                base_url: "https://gw.example/api/v1".to_string(),
                api_key: Some("k".to_string()),
            },
        );
        let table: toml::Table = toml::to_string(&full).unwrap().parse().unwrap();
        let mut top: Vec<&str> = table.keys().map(String::as_str).collect();
        top.sort_unstable();
        let mut expected_top = TOP_LEVEL_KEYS.to_vec();
        expected_top.sort_unstable();
        assert_eq!(top, expected_top);

        let profile = table["gateways"]["prod"].as_table().unwrap();
        let mut fields: Vec<&str> = profile.keys().map(String::as_str).collect();
        fields.sort_unstable();
        let mut expected_fields = PROFILE_KEYS.to_vec();
        expected_fields.sort_unstable();
        assert_eq!(fields, expected_fields);
    }

    #[test]
    fn a_file_with_a_credential_that_others_can_read_is_used_with_a_warning() {
        let with_key =
            "[gateways.prod]\nbase_url = \"https://gw.example/api/v1\"\napi_key = \"k\"\n";
        let without = "[gateways.prod]\nbase_url = \"https://gw.example/api/v1\"\n";
        for (raw, shared, warned) in [
            (with_key, true, true),
            (with_key, false, false),
            (without, true, false),
            ("blockfrost_project_id = \"id\"\n", true, true),
        ] {
            let mut env = env_with(
                &[("/c.toml", raw)],
                &[("CARDANOWALL_CONFIG_PATH", "/c.toml")],
            );
            env.shared = shared;
            assert!(read_config_file(&env).unwrap().is_some());
            assert_eq!(
                !env.warnings.borrow().is_empty(),
                warned,
                "shared={shared} raw={raw:?}"
            );
        }
    }

    #[test]
    fn a_profile_address_is_checked_when_it_is_used_and_the_error_names_the_profile() {
        let config = read_one(
            "[gateways.good]\nbase_url = \"https://GW.example/api/v1/\"\n\
             [gateways.plain]\nbase_url = \"http://gw.example/api/v1\"\n\
             [gateways.keyed]\nbase_url = \"https://user:pw@gw.example/api/v1\"\n",
        )
        .unwrap();
        // The file as a whole loads: a profile nobody uses stops nothing.
        assert_eq!(
            config.gateways["good"].address("good").unwrap().as_str(),
            "https://gw.example/api/v1"
        );
        for name in ["plain", "keyed"] {
            let err = config.gateways[name].address(name).unwrap_err();
            assert_eq!(err.code, 4);
            assert!(
                err.message.contains(&format!("\"{name}\"")),
                "{}",
                err.message
            );
            assert!(!err.message.contains("pw"));
        }
    }

    #[test]
    fn gateway_profile_debug_redacts_api_key() {
        let profile = GatewayProfile {
            base_url: "https://gw.example/api/v1".to_string(),
            api_key: Some("super-secret-bearer".to_string()),
        };
        let rendered = format!("{profile:?}");
        assert!(!rendered.contains("super-secret-bearer"));
        assert!(rendered.contains("[redacted]"));
        assert!(rendered.contains("https://gw.example/api/v1"));
    }

    #[test]
    fn config_debug_redacts_blockfrost_and_profile_keys() {
        let mut config = CardanoWallConfig {
            blockfrost_project_id: Some("mainnetSECRETprojectid".to_string()),
            ..CardanoWallConfig::default()
        };
        config.gateways.insert(
            "prod".to_string(),
            GatewayProfile {
                base_url: "https://gw.example/api/v1".to_string(),
                api_key: Some("super-secret-bearer".to_string()),
            },
        );
        let rendered = format!("{config:?}");
        assert!(!rendered.contains("mainnetSECRETprojectid"));
        assert!(!rendered.contains("super-secret-bearer"));
        assert!(rendered.contains("[redacted]"));
        // Non-secret fields stay visible.
        assert!(rendered.contains("https://gw.example/api/v1"));
        assert!(rendered.contains("prod"));
    }
}
