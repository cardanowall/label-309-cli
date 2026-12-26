//! The service gateway a command talks to: which address, which API key, and
//! (in `failure`) what a failed request means.
//!
//! The address comes from `--base-url`, then `CARDANOWALL_BASE_URL`, then the
//! gateway profile in use. The key comes from `--api-key`, `--api-key-file`,
//! `--api-key-stdin`, `CARDANOWALL_API_KEY`, then that profile.
//!
//! The first four key sources are given for this very run, so they go with
//! whatever address the run uses. A key saved in a profile was given for that
//! profile's gateway: it is sent there and nowhere else. An address from the
//! command line or the environment that differs from the profile's therefore
//! runs without the saved key, with one note on stderr.
//!
//! No command requires a key. A gateway that wants one answers 401, and the
//! error then says where the key that was sent came from.

mod failure;

use std::fmt::Write as _;

use cardanowall::client::{
    ClientTimeouts, Label309Client, Label309ClientConfig, PoeNamespace, RecordsNamespace,
};
use clap::Args;
use zeroize::Zeroizing;

use crate::config::{load_config_for_edit, CardanoWallConfig, SystemConfigEnv};
use crate::output::Foreign;
use crate::secret::{argv_warning, SecretEnv};
use crate::util::{shell_word, CliError, Endpoint};

pub use failure::{price_above_limit, ClientFailure};

/// The options that name the service gateway and its API key, the same for
/// every command that talks to one.
///
/// `api_key` is a bearer token, so `Debug` is hand-written to redact it.
#[derive(Args, Clone, Default)]
pub struct GatewayOptions {
    /// gateway address including its API version segment, e.g.
    /// `https://gateway.example/api/v1` (or env CARDANOWALL_BASE_URL, or the
    /// gateway profile in use). Must be https; http only for localhost and
    /// loopback IP addresses.
    #[arg(long = "base-url", value_name = "URL")]
    pub base_url: Option<String>,
    /// API key for this run (or env CARDANOWALL_API_KEY). Without one, the
    /// key saved in the gateway profile is sent, and only to the address of
    /// that profile. Optional: a gateway that needs a key answers 401.
    /// INSECURE on argv (shell history / ps / CI logs); prefer --api-key-file /
    /// --api-key-stdin / CARDANOWALL_API_KEY.
    #[arg(
        long = "api-key",
        value_name = "KEY",
        conflicts_with_all = ["api_key_file", "api_key_stdin"]
    )]
    pub api_key: Option<String>,
    /// read the API key from a file (surrounding whitespace trimmed).
    #[arg(
        long = "api-key-file",
        value_name = "PATH",
        conflicts_with = "api_key_stdin"
    )]
    pub api_key_file: Option<String>,
    /// read the API key from stdin.
    #[arg(long = "api-key-stdin")]
    pub api_key_stdin: bool,
    /// use this saved gateway profile (overrides the config default_gateway).
    /// Not together with another address in --base-url or CARDANOWALL_BASE_URL.
    #[arg(long = "gateway-profile", value_name = "NAME")]
    pub gateway_profile: Option<String>,
}

impl GatewayOptions {
    /// The option through which the API key reads stdin on this command
    /// line, if it does.
    #[must_use]
    pub fn stdin_reader(&self) -> Option<String> {
        self.api_key_stdin.then(|| "--api-key-stdin".to_string())
    }
}

impl std::fmt::Debug for GatewayOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayOptions")
            .field("base_url", &self.base_url)
            .field("api_key", &self.api_key.as_ref().map(|_| "[redacted]"))
            .field("api_key_file", &self.api_key_file)
            .field("api_key_stdin", &self.api_key_stdin)
            .field("gateway_profile", &self.gateway_profile)
            .finish()
    }
}

/// Where the API key of a run came from. An error about a refused key names
/// this, never the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    /// `--api-key`.
    Flag,
    /// `--api-key-file`.
    File,
    /// `--api-key-stdin`.
    Stdin,
    /// `CARDANOWALL_API_KEY`.
    Variable,
    /// The key saved in the gateway profile of this name.
    Profile(String),
    /// No key is sent.
    None,
}

impl KeySource {
    /// The source as the user knows it, or `None` when no key is sent.
    fn label(&self) -> Option<String> {
        match self {
            KeySource::Flag => Some("--api-key".to_string()),
            KeySource::File => Some("--api-key-file".to_string()),
            KeySource::Stdin => Some("--api-key-stdin".to_string()),
            KeySource::Variable => Some("the CARDANOWALL_API_KEY variable".to_string()),
            KeySource::Profile(name) => {
                Some(format!("gateway profile \"{}\"", Foreign::from(name)))
            }
            KeySource::None => None,
        }
    }
}

/// What stands in a text where the gateway repeated the key of the run.
const KEY_REMOVED: &str = "[the API key]";

/// What selected the gateway of a run, as far as a command that has to reach
/// the same gateway again needs to know it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SelectedBy {
    /// Whether the address was given with `--base-url`.
    base_url: bool,
    /// The profile in use, when it saves the address of the run.
    profile: Option<String>,
}

/// What the options, the environment and the configuration file come to: a
/// checked address and, when one may be sent there, the API key.
struct Resolved {
    address: Endpoint,
    selected_by: SelectedBy,
    api_key: Option<String>,
    key_source: KeySource,
}

impl std::fmt::Debug for Resolved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolved")
            .field("address", &self.address)
            .field("selected_by", &self.selected_by)
            .field("api_key", &self.api_key.as_ref().map(|_| "[redacted]"))
            .field("key_source", &self.key_source)
            .finish()
    }
}

/// The options that name one gateway among those a local file knows, for a
/// command that reads what was saved about a gateway and sends it nothing.
#[derive(Args, Clone, Debug, Default)]
pub struct GatewayAddressOptions {
    /// only what belongs to the gateway at this address (its API version
    /// segment included, e.g. `https://gateway.example/api/v1`).
    #[arg(long = "base-url", value_name = "URL")]
    pub base_url: Option<String>,
    /// only what belongs to the gateway of this saved profile.
    #[arg(long = "gateway-profile", value_name = "NAME")]
    pub gateway_profile: Option<String>,
}

impl GatewayAddressOptions {
    /// The address the command line names, in its one spelling; `None` when
    /// it names none. The environment and the default profile take no part:
    /// they say where a command sends requests, not what a listing shows.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] (exit `4`) for an address that is refused, a
    /// profile that does not exist, or two options that name different
    /// gateways.
    pub fn address(&self, command: &str) -> Result<Option<Endpoint>, CliError> {
        let given = self
            .base_url
            .as_deref()
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(|text| {
                Endpoint::parse(text)
                    .map_err(|e| CliError::input(format!("{command}: --base-url {e}")))
            })
            .transpose()?;
        let saved = match self.gateway_profile.as_deref() {
            Some(requested) => {
                let config = load_config_for_edit(&SystemConfigEnv)?;
                match config.select_gateway(Some(requested), command)? {
                    Some((name, profile)) => Some(profile.address(name)?),
                    None => None,
                }
            }
            None => None,
        };
        match (given, saved) {
            (Some(given), Some(saved)) if given != saved => Err(CliError::input(format!(
                "{command}: --gateway-profile is the gateway at {saved}, but --base-url names \
                 {given}; pass only one of them"
            ))),
            (Some(address), _) | (None, Some(address)) => Ok(Some(address)),
            (None, None) => Ok(None),
        }
    }
}

/// The gateway one run talks to, ready for requests.
///
/// Its address is an [`Endpoint`], so an address that was not checked cannot
/// get here. The API key lives in the SDK client, which sends it, and in
/// `sent_key`, which only serves to keep it out of what the command prints.
pub struct ServiceGateway {
    command: String,
    address: Endpoint,
    selected_by: SelectedBy,
    key_source: KeySource,
    /// The key that is sent, when one is. A gateway may repeat a request in
    /// its answer, and what it says about a failure is shown to the user
    /// and written to logs: the key is taken out of that first.
    sent_key: Option<Zeroizing<String>>,
    client: Label309Client,
}

impl std::fmt::Debug for ServiceGateway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceGateway")
            .field("command", &self.command)
            .field("address", &self.address)
            .field("selected_by", &self.selected_by)
            .field("key_source", &self.key_source)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
impl ServiceGateway {
    /// The key of a gateway made for a unit test.
    pub(crate) const TEST_KEY: &'static str = "the-secret-key";

    /// A gateway for a unit test: an address nothing is sent to, and
    /// [`TEST_KEY`](Self::TEST_KEY) as its key unless the source is none.
    pub(crate) fn for_test(command: &str, key_source: KeySource) -> Self {
        Self::open(
            command,
            Resolved {
                address: Endpoint::parse("https://gw.example/api/v1").unwrap(),
                selected_by: SelectedBy::default(),
                api_key: (key_source != KeySource::None).then(|| Self::TEST_KEY.to_string()),
                key_source,
            },
        )
        .unwrap()
    }
}

impl ServiceGateway {
    fn open(command: &str, resolved: Resolved) -> Result<Self, CliError> {
        let sent_key = resolved
            .api_key
            .as_ref()
            .filter(|key| !key.is_empty())
            .map(|key| Zeroizing::new(key.clone()));
        let client = Label309Client::new(Label309ClientConfig {
            api_key: resolved.api_key,
            base_url: Some(resolved.address.as_str().to_string()),
            timeouts: ClientTimeouts::default(),
        })
        .map_err(|e| CliError::input(format!("{command}: {e}")))?;
        Ok(Self {
            command: command.to_string(),
            address: resolved.address,
            selected_by: resolved.selected_by,
            key_source: resolved.key_source,
            sent_key,
            client,
        })
    }

    /// `text` with the key of this run taken out, wherever a gateway put it.
    fn without_key(&self, text: String) -> String {
        match &self.sent_key {
            Some(key) if text.contains(key.as_str()) => text.replace(key.as_str(), KEY_REMOVED),
            _ => text,
        }
    }

    /// The address requests go to.
    #[must_use]
    pub fn address(&self) -> &Endpoint {
        &self.address
    }

    /// The address in its one spelling, without a trailing slash: the form
    /// that is written to receipts and compared with saved state.
    #[must_use]
    pub fn base_url(&self) -> &str {
        self.address.as_str()
    }

    /// The options that select this gateway, as words to append to a command
    /// that has to reach it again. The command may be run in another shell or
    /// after another profile became the default, so the gateway is named also
    /// when this run took it from the environment or the configuration file:
    /// by its profile where one saves the address, because the key of the
    /// profile goes with it, and by its address otherwise. The key is never
    /// among the words: a printed command must not carry a secret.
    #[must_use]
    pub fn selection_words(&self) -> String {
        let SelectedBy { base_url, profile } = &self.selected_by;
        let mut words = String::new();
        if *base_url || profile.is_none() {
            let _ = write!(words, " --base-url {}", shell_word(self.base_url()));
        }
        if let Some(name) = profile {
            let _ = write!(words, " --gateway-profile {}", shell_word(name));
        }
        words
    }

    /// The publish surface: quote, upload, publish, wait.
    #[must_use]
    pub fn poe(&self) -> PoeNamespace<'_> {
        self.client.poe()
    }

    /// The records feed.
    #[must_use]
    pub fn records(&self) -> RecordsNamespace<'_> {
        self.client.records()
    }
}

/// An address given for this run, with the name of the option or variable it
/// came from.
struct ExplicitAddress {
    address: Endpoint,
    source: &'static str,
}

/// The address named on the command line or in the environment, if any.
fn explicit_address(
    options: &GatewayOptions,
    command: &str,
    env: &dyn SecretEnv,
) -> Result<Option<ExplicitAddress>, CliError> {
    let flag = options
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(|text| (text.to_string(), "--base-url"));
    let Some((text, source)) = flag.or_else(|| {
        env.var("CARDANOWALL_BASE_URL")
            .map(|text| (text, "CARDANOWALL_BASE_URL"))
    }) else {
        return Ok(None);
    };
    let address =
        Endpoint::parse(&text).map_err(|e| CliError::input(format!("{command}: {source} {e}")))?;
    Ok(Some(ExplicitAddress { address, source }))
}

/// A key given for this run: from an option or from the variable.
fn explicit_key(
    options: &GatewayOptions,
    command: &str,
    env: &dyn SecretEnv,
) -> Result<Option<(String, KeySource)>, CliError> {
    let (raw, source) = if let Some(value) = &options.api_key {
        // The warning never repeats the value.
        env.warn(&argv_warning(
            "--api-key",
            "--api-key-file, --api-key-stdin, or the CARDANOWALL_API_KEY environment variable",
        ));
        (value.clone(), KeySource::Flag)
    } else if let Some(path) = &options.api_key_file {
        (env.read_file(path)?, KeySource::File)
    } else if options.api_key_stdin {
        (env.read_stdin()?, KeySource::Stdin)
    } else if let Some(value) = env.var("CARDANOWALL_API_KEY") {
        (value, KeySource::Variable)
    } else {
        return Ok(None);
    };
    let key = checked_key(&raw, &source.label().unwrap_or_default(), command)?;
    Ok(Some((key, source)))
}

/// Trim a key and make sure it can travel in an HTTP header. `label` says
/// where the key came from; the error names that, never the key.
pub(crate) fn checked_key(raw: &str, label: &str, command: &str) -> Result<String, CliError> {
    let key = raw.trim();
    if key.is_empty() {
        return Err(CliError::input(format!(
            "{command}: the API key from {label} is empty"
        )));
    }
    if !key.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(CliError::input(format!(
            "{command}: the API key from {label} holds a character that cannot be sent in an \
             HTTP header (a space, a line break or a letter outside ASCII)"
        )));
    }
    Ok(key.to_string())
}

/// Resolve the gateway `command` talks to from the options, the environment
/// and the configuration file.
///
/// # Errors
///
/// Returns [`CliError`] (exit `4`) when no address is named anywhere, an
/// address is refused, `--gateway-profile` names another gateway than the
/// address given for this run, or a key is empty or cannot be sent.
pub fn resolve(
    options: &GatewayOptions,
    command: &str,
    env: &dyn SecretEnv,
) -> Result<ServiceGateway, CliError> {
    resolve_optional(options, command, env)?.ok_or_else(|| {
        CliError::input(format!(
            "{command}: no gateway address: pass --base-url, set CARDANOWALL_BASE_URL, or save \
             a gateway profile with 'cardanowall gateway add'. The address includes the API \
             version segment, for example https://gateway.example/api/v1"
        ))
    })
}

/// [`resolve`] for a command that also works without a gateway: `None` when
/// no address is named anywhere.
///
/// # Errors
///
/// As [`resolve`], except that a missing address is not an error.
pub fn resolve_optional(
    options: &GatewayOptions,
    command: &str,
    env: &dyn SecretEnv,
) -> Result<Option<ServiceGateway>, CliError> {
    let config = load_config_for_edit(&SystemConfigEnv)?;
    resolve_in(options, &config, command, env)?
        .map(|resolved| ServiceGateway::open(command, resolved))
        .transpose()
}

/// Decide the address and the key over a configuration that is already
/// loaded. Nothing is sent and no client is built here.
fn resolve_in(
    options: &GatewayOptions,
    config: &CardanoWallConfig,
    command: &str,
    env: &dyn SecretEnv,
) -> Result<Option<Resolved>, CliError> {
    let profile = config.select_gateway(options.gateway_profile.as_deref(), command)?;
    let profile_named = options.gateway_profile.is_some();
    let explicit = explicit_address(options, command, env)?;

    // The profile's address is checked whenever the run depends on it: when
    // it is the address in use, and when the user named the profile. A
    // default profile that merely sits in the file next to an explicit
    // address does not stop the run; its key is then simply not sent.
    let depends_on_profile = explicit.is_none() || profile_named;
    let profile_address = match &profile {
        Some((name, profile)) if depends_on_profile => Some(profile.address(name)?),
        Some((name, profile)) => profile.address(name).ok(),
        None => None,
    };

    if let (Some(given), Some(saved), Some((name, _)), true) =
        (&explicit, &profile_address, &profile, profile_named)
    {
        if given.address != *saved {
            return Err(CliError::input(format!(
                "{command}: --gateway-profile \"{}\" is the gateway at {saved}, but {} names \
                 {}; pass only one of them",
                Foreign::from(*name),
                given.source,
                given.address
            )));
        }
    }

    let given_as_option = explicit
        .as_ref()
        .is_some_and(|given| given.source == "--base-url");
    let Some(address) = explicit
        .map(|given| given.address)
        .or_else(|| profile_address.clone())
    else {
        return Ok(None);
    };

    let selected_by = SelectedBy {
        base_url: given_as_option,
        profile: match &profile {
            Some((name, _)) if profile_address.as_ref() == Some(&address) => Some(name.to_string()),
            _ => None,
        },
    };

    let (api_key, key_source) = match explicit_key(options, command, env)? {
        Some((key, source)) => (Some(key), source),
        None => match profile
            .and_then(|(name, profile)| profile.api_key.as_deref().map(|key| (name, key)))
        {
            Some((name, key)) if profile_address.as_ref() == Some(&address) => {
                let source = KeySource::Profile(name.to_string());
                let key = checked_key(key, &source.label().unwrap_or_default(), command)?;
                (Some(key), source)
            }
            Some((name, _)) => {
                let belongs_to = match &profile_address {
                    Some(saved) => format!("belongs to {saved} and"),
                    // The saved address was refused; it is not repeated.
                    None => "belongs to another address and".to_string(),
                };
                env.warn(&format!(
                    "cardanowall: warning: the saved API key of gateway profile \"{}\" \
                     {belongs_to} is not sent to {address}",
                    Foreign::from(name)
                ));
                (None, KeySource::None)
            }
            None => (None, KeySource::None),
        },
    };

    Ok(Some(Resolved {
        address,
        selected_by,
        api_key,
        key_source,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GatewayProfile;
    use crate::secret::test_support::FakeSecretEnv;
    use std::collections::HashMap;

    const PROFILE_ADDRESS: &str = "https://gw.example/api/v1";
    const PROFILE_KEY: &str = "profile-key";

    /// A configuration whose default profile `prod` holds a key.
    fn config_with_default_profile() -> CardanoWallConfig {
        let mut config = CardanoWallConfig::default();
        config.gateways.insert(
            "prod".to_string(),
            GatewayProfile::new(
                &Endpoint::parse(PROFILE_ADDRESS).unwrap(),
                Some(PROFILE_KEY.to_string()),
            ),
        );
        config.gateways.insert(
            "other".to_string(),
            GatewayProfile::new(
                &Endpoint::parse("https://other.example/api/v1").unwrap(),
                Some("other-key".to_string()),
            ),
        );
        config.default_gateway = Some("prod".to_string());
        config
    }

    fn env(vars: &[(&str, &str)]) -> FakeSecretEnv {
        FakeSecretEnv {
            vars: vars
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<HashMap<_, _>>(),
            ..FakeSecretEnv::default()
        }
    }

    fn options(base_url: Option<&str>) -> GatewayOptions {
        GatewayOptions {
            base_url: base_url.map(str::to_string),
            ..GatewayOptions::default()
        }
    }

    fn resolved(
        options: &GatewayOptions,
        config: &CardanoWallConfig,
        env: &FakeSecretEnv,
    ) -> Resolved {
        resolve_in(options, config, "attest", env)
            .unwrap()
            .expect("an address resolves")
    }

    #[test]
    fn the_profile_supplies_address_and_key_together() {
        let env = env(&[]);
        let gateway = resolved(&options(None), &config_with_default_profile(), &env);
        assert_eq!(gateway.address.as_str(), PROFILE_ADDRESS);
        assert_eq!(gateway.api_key.as_deref(), Some(PROFILE_KEY));
        assert_eq!(gateway.key_source, KeySource::Profile("prod".to_string()));
        assert!(env.warnings.borrow().is_empty());
    }

    #[test]
    fn a_saved_key_is_not_sent_to_an_address_from_the_flag_or_the_variable() {
        let config = config_with_default_profile();
        for (flag, vars) in [
            (Some("https://elsewhere.example/api/v1"), vec![]),
            (
                None,
                vec![("CARDANOWALL_BASE_URL", "https://elsewhere.example/api/v1")],
            ),
            // Same host, another path or port, is another address.
            (Some("https://gw.example/api/v2"), vec![]),
            (Some("https://gw.example:8443/api/v1"), vec![]),
        ] {
            let env = env(&vars);
            let gateway = resolved(&options(flag), &config, &env);
            assert_eq!(gateway.api_key, None, "{flag:?} {vars:?}");
            assert_eq!(gateway.key_source, KeySource::None);
            let warnings = env.warnings.borrow();
            assert_eq!(warnings.len(), 1, "exactly one warning: {warnings:?}");
            assert!(warnings[0].contains("\"prod\""));
            assert!(warnings[0].contains(PROFILE_ADDRESS));
            assert!(warnings[0].contains(gateway.address.as_str()));
            assert!(!warnings[0].contains(PROFILE_KEY));
        }
    }

    #[test]
    fn another_spelling_of_the_profile_address_is_the_same_address() {
        let config = config_with_default_profile();
        for spelling in [
            "https://gw.example/api/v1/",
            "https://GW.EXAMPLE/api/v1",
            "https://gw.example:443/api/v1//",
        ] {
            let env = env(&[]);
            let gateway = resolved(&options(Some(spelling)), &config, &env);
            assert_eq!(gateway.api_key.as_deref(), Some(PROFILE_KEY), "{spelling}");
            assert_eq!(gateway.address.as_str(), PROFILE_ADDRESS);
            assert!(env.warnings.borrow().is_empty());
        }
    }

    #[test]
    fn a_printed_command_names_the_gateway_of_the_run_and_never_its_key() {
        let profiles = config_with_default_profile();
        let nothing_saved = CardanoWallConfig::default();
        let elsewhere = "https://elsewhere.example/api/v1";
        let in_the_environment = [
            ("CARDANOWALL_BASE_URL", elsewhere),
            ("CARDANOWALL_API_KEY", "env-key"),
        ];
        let by_profile = GatewayOptions {
            gateway_profile: Some("other".to_string()),
            ..options(None)
        };
        for (options, config, vars, expected) in [
            // Nothing on this command line says which gateway it was.
            (options(None), &profiles, &[][..], " --gateway-profile prod"),
            (
                options(None),
                &nothing_saved,
                &in_the_environment[..],
                " --base-url https://elsewhere.example/api/v1",
            ),
            (by_profile, &profiles, &[], " --gateway-profile other"),
            (
                options(Some(elsewhere)),
                &nothing_saved,
                &[],
                " --base-url https://elsewhere.example/api/v1",
            ),
            // The address was given as an option, over whatever the
            // environment names, and the key came from the profile.
            (
                options(Some(PROFILE_ADDRESS)),
                &profiles,
                &[("CARDANOWALL_BASE_URL", elsewhere)],
                " --base-url https://gw.example/api/v1 --gateway-profile prod",
            ),
        ] {
            let resolved = resolved(&options, config, &env(vars));
            let gateway = ServiceGateway::open("submit", resolved).unwrap();
            assert_eq!(gateway.selection_words(), expected);
        }
    }

    #[test]
    fn a_key_given_for_this_run_goes_with_any_address() {
        let config = config_with_default_profile();
        let elsewhere = Some("https://elsewhere.example/api/v1");

        let from_variable = env(&[("CARDANOWALL_API_KEY", "env-key")]);
        let gateway = resolved(&options(elsewhere), &config, &from_variable);
        assert_eq!(gateway.api_key.as_deref(), Some("env-key"));
        assert_eq!(gateway.key_source, KeySource::Variable);
        assert!(from_variable.warnings.borrow().is_empty());

        let mut from_file = env(&[("CARDANOWALL_API_KEY", "env-key")]);
        from_file
            .files
            .insert("/key".to_string(), "file-key\n".to_string());
        let gateway = resolved(
            &GatewayOptions {
                api_key_file: Some("/key".to_string()),
                ..options(elsewhere)
            },
            &config,
            &from_file,
        );
        assert_eq!(gateway.api_key.as_deref(), Some("file-key"));
        assert_eq!(gateway.key_source, KeySource::File);

        let from_stdin = FakeSecretEnv {
            stdin: Some("stdin-key\n".to_string()),
            ..FakeSecretEnv::default()
        };
        let gateway = resolved(
            &GatewayOptions {
                api_key_stdin: true,
                ..options(elsewhere)
            },
            &config,
            &from_stdin,
        );
        assert_eq!(gateway.api_key.as_deref(), Some("stdin-key"));
        assert_eq!(gateway.key_source, KeySource::Stdin);
    }

    #[test]
    fn a_key_on_the_command_line_is_warned_about_without_repeating_it() {
        let env = env(&[]);
        let gateway = resolved(
            &GatewayOptions {
                api_key: Some("argv-key".to_string()),
                ..options(Some(PROFILE_ADDRESS))
            },
            &CardanoWallConfig::default(),
            &env,
        );
        assert_eq!(gateway.key_source, KeySource::Flag);
        let warnings = env.warnings.borrow();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("--api-key"));
        assert!(!warnings[0].contains("argv-key"));
    }

    #[test]
    fn no_key_anywhere_is_not_an_error() {
        let env = env(&[]);
        let gateway = resolved(
            &options(Some(PROFILE_ADDRESS)),
            &CardanoWallConfig::default(),
            &env,
        );
        assert_eq!(gateway.api_key, None);
        assert_eq!(gateway.key_source, KeySource::None);
        assert!(env.warnings.borrow().is_empty());
    }

    #[test]
    fn a_named_profile_and_another_address_are_refused_with_both_sources() {
        let config = config_with_default_profile();
        for (flag, vars, source) in [
            (
                Some("https://elsewhere.example/api/v1"),
                vec![],
                "--base-url",
            ),
            (
                None,
                vec![("CARDANOWALL_BASE_URL", "https://elsewhere.example/api/v1")],
                "CARDANOWALL_BASE_URL",
            ),
        ] {
            let err = resolve_in(
                &GatewayOptions {
                    gateway_profile: Some("other".to_string()),
                    ..options(flag)
                },
                &config,
                "attest",
                &env(&vars),
            )
            .unwrap_err();
            assert_eq!(err.code, 4);
            assert!(err.message.contains("--gateway-profile \"other\""));
            assert!(err.message.contains(source));
        }

        // The profile's own address, spelled differently, is no conflict.
        let env = env(&[]);
        let gateway = resolved(
            &GatewayOptions {
                gateway_profile: Some("other".to_string()),
                ..options(Some("https://OTHER.example/api/v1/"))
            },
            &config,
            &env,
        );
        assert_eq!(gateway.api_key.as_deref(), Some("other-key"));
    }

    #[test]
    fn no_address_anywhere_is_none_and_an_unknown_profile_is_an_error() {
        let none = resolve_in(
            &options(None),
            &CardanoWallConfig::default(),
            "attest",
            &env(&[]),
        )
        .unwrap();
        assert!(none.is_none());

        let err = resolve_in(
            &GatewayOptions {
                gateway_profile: Some("missing".to_string()),
                ..options(None)
            },
            &config_with_default_profile(),
            "attest",
            &env(&[]),
        )
        .unwrap_err();
        assert_eq!(err.code, 4);
    }

    #[test]
    fn an_address_that_is_refused_stops_the_run_and_names_its_source() {
        let config = CardanoWallConfig::default();
        for (flag, vars, source) in [
            (Some("http://gw.example/api/v1"), vec![], "--base-url"),
            (
                Some("https://user:pw@gw.example/api/v1"),
                vec![],
                "--base-url",
            ),
            (
                None,
                vec![("CARDANOWALL_BASE_URL", "https://gw.example/api/v1?k=v")],
                "CARDANOWALL_BASE_URL",
            ),
        ] {
            let err = resolve_in(&options(flag), &config, "attest", &env(&vars)).unwrap_err();
            assert_eq!(err.code, 4);
            assert!(err.message.contains(source), "{}", err.message);
            assert!(!err.message.contains("pw"));
        }
    }

    /// A configuration as a file written by hand could hold it: the default
    /// profile's address is plain http to a host that is not this machine.
    fn config_with_forbidden_profile() -> CardanoWallConfig {
        crate::config::parse_config_str(
            "default_gateway = \"old\"\n\
             [gateways.old]\n\
             base_url = \"http://gw.example/api/v1\"\n\
             api_key = \"profile-key\"\n",
            std::path::Path::new("/c.toml"),
        )
        .unwrap()
    }

    #[test]
    fn a_profile_with_a_forbidden_address_is_refused_at_use_with_its_name() {
        let config = config_with_forbidden_profile();
        for options in [
            options(None),
            GatewayOptions {
                gateway_profile: Some("old".to_string()),
                ..options(None)
            },
            GatewayOptions {
                gateway_profile: Some("old".to_string()),
                ..options(Some(PROFILE_ADDRESS))
            },
        ] {
            let err = resolve_in(&options, &config, "attest", &env(&[])).unwrap_err();
            assert_eq!(err.code, 4);
            assert!(err.message.contains("\"old\""), "{}", err.message);
        }
    }

    #[test]
    fn a_forbidden_default_profile_does_not_lend_its_key_to_an_explicit_address() {
        let env = env(&[]);
        let gateway = resolved(
            &options(Some(PROFILE_ADDRESS)),
            &config_with_forbidden_profile(),
            &env,
        );
        assert_eq!(gateway.api_key, None);
        assert_eq!(env.warnings.borrow().len(), 1);
    }

    #[test]
    fn an_empty_or_unsendable_key_is_refused_and_never_repeated() {
        let config = CardanoWallConfig::default();
        let address = Some(PROFILE_ADDRESS);
        for raw in ["", "  \n", "two words", "line\nbreak", "kl\u{fc}cz"] {
            let from_stdin = FakeSecretEnv {
                stdin: Some(raw.to_string()),
                ..FakeSecretEnv::default()
            };
            let err = resolve_in(
                &GatewayOptions {
                    api_key_stdin: true,
                    ..options(address)
                },
                &config,
                "attest",
                &from_stdin,
            )
            .unwrap_err();
            assert_eq!(err.code, 4, "{raw:?}");
            assert!(err.message.contains("--api-key-stdin"));
            let shown = raw.trim();
            assert!(shown.is_empty() || !err.message.contains(shown));
        }
    }

    #[test]
    fn debug_output_never_shows_a_key() {
        let env = env(&[]);
        let options = GatewayOptions {
            api_key: Some("super-secret-bearer".to_string()),
            ..options(Some(PROFILE_ADDRESS))
        };
        let gateway = ServiceGateway::open(
            "attest",
            resolved(&options, &CardanoWallConfig::default(), &env),
        )
        .unwrap();
        for rendered in [format!("{options:?}"), format!("{gateway:?}")] {
            assert!(!rendered.contains("super-secret-bearer"));
            assert!(rendered.contains(PROFILE_ADDRESS));
        }
    }
}
