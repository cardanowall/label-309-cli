//! `cardanowall gateway` — manage named service-gateway profiles.
//!
//! A profile pairs a service-gateway `base_url` with an optional opaque `api_key`
//! and is stored under `[gateways.<name>]` in `config.toml` (created `0600`). This
//! is NOT a login: the gateway API is key-only, so a profile is just a saved
//! endpoint-plus-key the network commands resolve when no `--base-url` / env is
//! given.
//!
//! Verbs:
//!
//! - `add <name> --base-url <url> [--api-key-stdin]` — when `--api-key-stdin` is
//!   omitted and stdin is a TTY, the key is read from a hidden prompt.
//! - `use <name>`    — set `default_gateway = "<name>"`.
//! - `list`          — name + base_url + masked key + which is default.
//! - `show <name>`   — one profile (`--json` aware; key masked unless `--reveal`).
//! - `remove <name>` — drop a profile (and clear `default_gateway` if it pointed
//!   at it).

use clap::{Args, Subcommand};

use crate::config::{
    load_config_for_edit, system_config_path, write_config, GatewayProfile, SystemConfigEnv,
};
use crate::output::{stdout_json, Foreign};
use crate::secret::{SecretEnv, SystemSecretEnv};
use crate::service_gateway::checked_key;
use crate::util::{CliError, Endpoint};
use crate::{errln, outln};

/// Arguments for `cardanowall gateway`.
#[derive(Debug, Args)]
pub struct GatewayArgs {
    /// The gateway-profile verb to run.
    #[command(subcommand)]
    pub verb: GatewayVerb,
}

/// The gateway-profile verbs.
#[derive(Debug, Subcommand)]
pub enum GatewayVerb {
    /// Save a named gateway profile (base URL + optional API key).
    Add(GatewayAddArgs),
    /// Set the active gateway profile by name.
    Use(GatewayUseArgs),
    /// List saved gateway profiles (API keys masked).
    List(GatewayListArgs),
    /// Show one gateway profile (API key masked unless --reveal).
    Show(GatewayShowArgs),
    /// Remove a saved gateway profile.
    Remove(GatewayRemoveArgs),
}

impl GatewayArgs {
    /// Whether the active verb was invoked with `--json`.
    #[must_use]
    pub fn json_mode(&self) -> bool {
        match &self.verb {
            GatewayVerb::Add(a) => a.json,
            GatewayVerb::Use(a) => a.json,
            GatewayVerb::List(a) => a.json,
            GatewayVerb::Show(a) => a.json,
            GatewayVerb::Remove(a) => a.json,
        }
    }

    /// The verb's full name and the options that read stdin on this command
    /// line.
    #[must_use]
    pub fn stdin_readers(&self) -> (&'static str, Vec<String>) {
        match &self.verb {
            GatewayVerb::Add(a) => (
                "gateway add",
                a.api_key_stdin
                    .then(|| "--api-key-stdin".to_string())
                    .into_iter()
                    .collect(),
            ),
            GatewayVerb::Use(_) => ("gateway use", Vec::new()),
            GatewayVerb::List(_) => ("gateway list", Vec::new()),
            GatewayVerb::Show(_) => ("gateway show", Vec::new()),
            GatewayVerb::Remove(_) => ("gateway remove", Vec::new()),
        }
    }
}

/// Run the `gateway` command.
///
/// # Errors
///
/// Returns [`CliError`] with the verb's mapped exit code.
pub fn run(args: GatewayArgs) -> Result<(), CliError> {
    run_with_env(args, &SystemConfigEnv, &SystemSecretEnv)
}

/// Test-friendly entry point: the config + secret env are injected so the suite
/// drives `add`/`list`/`use`/`remove` against a temp config and a fake prompt.
///
/// # Errors
///
/// Returns [`CliError`] with the verb's mapped exit code.
pub fn run_with_env(
    args: GatewayArgs,
    config_env: &dyn crate::config::ConfigEnv,
    secret_env: &dyn SecretEnv,
) -> Result<(), CliError> {
    match args.verb {
        GatewayVerb::Add(a) => run_add(a, config_env, secret_env),
        GatewayVerb::Use(a) => run_use(a, config_env),
        GatewayVerb::List(a) => run_list(a, config_env),
        GatewayVerb::Show(a) => run_show(a, config_env),
        GatewayVerb::Remove(a) => run_remove(a, config_env),
    }
}

// ===========================================================================
// gateway add
// ===========================================================================

/// Arguments for `cardanowall gateway add`.
#[derive(Debug, Args)]
pub struct GatewayAddArgs {
    /// the profile name (e.g. `prod`).
    pub name: String,
    /// the gateway address including its API version segment, e.g.
    /// `https://gateway.example/api/v1`. Must be https; http only for localhost
    /// and loopback IP addresses.
    #[arg(long = "base-url", value_name = "URL")]
    pub base_url: String,
    /// read the opaque API key from stdin (otherwise prompt when a TTY).
    #[arg(long = "api-key-stdin")]
    pub api_key_stdin: bool,
    /// emit a machine-readable JSON acknowledgement.
    #[arg(long)]
    pub json: bool,
}

fn run_add(
    args: GatewayAddArgs,
    config_env: &dyn crate::config::ConfigEnv,
    secret_env: &dyn SecretEnv,
) -> Result<(), CliError> {
    validate_name(&args.name)?;
    // The address is checked before anything is saved, and saved in the
    // checked spelling: a profile never holds an address no command would use.
    let address = Endpoint::parse(&args.base_url)
        .map_err(|e| CliError::input(format!("gateway add: --base-url {e}")))?;

    // The API key is moderately-secret: read it from stdin when asked, else from a
    // hidden prompt on a TTY, else leave it unset (a key-less public gateway).
    let entered = if args.api_key_stdin {
        Some(("--api-key-stdin", secret_env.read_stdin()?))
    } else if secret_env.stdin_is_terminal() {
        let prompt = format!("Enter API key for gateway '{}' (blank = none): ", args.name);
        Some(("the prompt", secret_env.prompt_hidden(&prompt)?))
    } else {
        None
    };
    // A blank key means none. Any other key is checked now, so that a saved
    // profile never holds a key no request could carry.
    let api_key = match entered {
        Some((origin, raw)) if !raw.trim().is_empty() => {
            Some(checked_key(&raw, origin, "gateway add")?)
        }
        _ => None,
    };

    let mut config = load_config_for_edit(config_env)?;
    config
        .gateways
        .insert(args.name.clone(), GatewayProfile::new(&address, api_key));
    // First profile added becomes the default so the user need not also `use` it.
    if config.default_gateway.is_none() {
        config.default_gateway = Some(args.name.clone());
    }
    write_config(config_env, &config)?;

    let has_key = config
        .gateways
        .get(&args.name)
        .and_then(|p| p.api_key.as_ref())
        .is_some();
    if args.json {
        let value = serde_json::json!({
            "status": "ok",
            "name": args.name,
            "base_url": address.as_str(),
            "has_api_key": has_key,
            "is_default": config.default_gateway.as_deref() == Some(args.name.as_str()),
        });
        stdout_json(&value, false)?;
    } else {
        outln!("ok: saved gateway profile '{}' -> {address}", args.name)?;
        if config.default_gateway.as_deref() == Some(args.name.as_str()) {
            outln!("  (set as the default gateway)")?;
        }
    }
    Ok(())
}

// ===========================================================================
// gateway use
// ===========================================================================

/// Arguments for `cardanowall gateway use`.
#[derive(Debug, Args)]
pub struct GatewayUseArgs {
    /// the profile name to make active.
    pub name: String,
    /// emit a machine-readable JSON acknowledgement.
    #[arg(long)]
    pub json: bool,
}

fn run_use(
    args: GatewayUseArgs,
    config_env: &dyn crate::config::ConfigEnv,
) -> Result<(), CliError> {
    let mut config = load_config_for_edit(config_env)?;
    if !config.gateways.contains_key(&args.name) {
        return Err(unknown_profile(&args.name, &config));
    }
    config.default_gateway = Some(args.name.clone());
    write_config(config_env, &config)?;
    if args.json {
        outln!(
            "{}",
            serde_json::json!({ "status": "ok", "default_gateway": args.name })
        )?;
    } else {
        outln!("ok: default gateway is now '{}'", args.name)?;
    }
    Ok(())
}

// ===========================================================================
// gateway list
// ===========================================================================

/// Arguments for `cardanowall gateway list`.
#[derive(Debug, Args)]
pub struct GatewayListArgs {
    /// emit a machine-readable JSON array.
    #[arg(long)]
    pub json: bool,
}

fn run_list(
    args: GatewayListArgs,
    config_env: &dyn crate::config::ConfigEnv,
) -> Result<(), CliError> {
    let config = load_config_for_edit(config_env)?;
    let default = config.default_gateway.as_deref();

    if args.json {
        let profiles: Vec<serde_json::Value> = config
            .gateways
            .iter()
            .map(|(name, p)| {
                serde_json::json!({
                    "name": name,
                    "base_url": p.stored_base_url(),
                    "api_key": mask_key(p.api_key.as_deref()),
                    "has_api_key": p.api_key.is_some(),
                    "is_default": default == Some(name.as_str()),
                })
            })
            .collect();
        stdout_json(&serde_json::json!({ "gateways": profiles }), false)?;
        return Ok(());
    }

    if config.gateways.is_empty() {
        outln!(
            "no gateway profiles. Add one with 'cardanowall gateway add <name> --base-url <url>'."
        )?;
        return Ok(());
    }
    for (name, p) in &config.gateways {
        let marker = if default == Some(name.as_str()) {
            "* "
        } else {
            "  "
        };
        outln!(
            "{marker}{}\t{}\t{}",
            Foreign::from(name),
            Foreign::from(p.stored_base_url()),
            mask_key(p.api_key.as_deref())
        )?;
    }
    Ok(())
}

// ===========================================================================
// gateway show
// ===========================================================================

/// Arguments for `cardanowall gateway show`.
#[derive(Debug, Args)]
pub struct GatewayShowArgs {
    /// the profile name to show.
    pub name: String,
    /// reveal the full API key instead of masking it. With --json this adds
    /// the `api_key` field (the key, or null when the profile has none).
    #[arg(long)]
    pub reveal: bool,
    /// emit a machine-readable JSON object: name, base_url, is_default and
    /// has_api_key. The key itself is included only with --reveal.
    #[arg(long)]
    pub json: bool,
}

fn run_show(
    args: GatewayShowArgs,
    config_env: &dyn crate::config::ConfigEnv,
) -> Result<(), CliError> {
    let config = load_config_for_edit(config_env)?;
    let Some(profile) = config.gateways.get(&args.name) else {
        return Err(unknown_profile(&args.name, &config));
    };
    let is_default = config.default_gateway.as_deref() == Some(args.name.as_str());
    // --reveal prints the full API key to stdout (an explicit owner opt-in, key
    // already plaintext in the config file). Emit a one-line stderr caution when a
    // key is actually revealed so capturing it in a CI log is a conscious act.
    if args.reveal && profile.api_key.is_some() {
        errln!("warning: full API key printed to stdout");
    }

    if args.json {
        // `has_api_key` is always there. The key itself appears only on
        // request, so a script that logs this object never logs a key (or a
        // masked fragment of one) by accident.
        let mut value = serde_json::json!({
            "name": args.name,
            "base_url": profile.stored_base_url(),
            "has_api_key": profile.api_key.is_some(),
            "is_default": is_default,
        });
        if args.reveal {
            value["api_key"] = serde_json::Value::from(profile.api_key.clone());
        }
        stdout_json(&value, false)?;
    } else {
        let key_display = if args.reveal {
            profile.api_key.clone().unwrap_or_default()
        } else {
            mask_key(profile.api_key.as_deref())
        };
        outln!("name:      {}", Foreign::from(&args.name))?;
        outln!("base_url:  {}", Foreign::from(profile.stored_base_url()))?;
        outln!("api_key:   {}", Foreign::new(key_display))?;
        outln!("default:   {}", if is_default { "yes" } else { "no" })?;
    }
    Ok(())
}

// ===========================================================================
// gateway remove
// ===========================================================================

/// Arguments for `cardanowall gateway remove`.
#[derive(Debug, Args)]
pub struct GatewayRemoveArgs {
    /// the profile name to remove.
    pub name: String,
    /// emit a machine-readable JSON acknowledgement.
    #[arg(long)]
    pub json: bool,
}

fn run_remove(
    args: GatewayRemoveArgs,
    config_env: &dyn crate::config::ConfigEnv,
) -> Result<(), CliError> {
    let mut config = load_config_for_edit(config_env)?;
    if config.gateways.remove(&args.name).is_none() {
        return Err(unknown_profile(&args.name, &config));
    }
    // Clearing the default that pointed at the removed profile keeps the config
    // internally consistent (no dangling default_gateway).
    if config.default_gateway.as_deref() == Some(args.name.as_str()) {
        config.default_gateway = None;
    }
    write_config(config_env, &config)?;
    if args.json {
        outln!(
            "{}",
            serde_json::json!({ "status": "ok", "removed": args.name })
        )?;
    } else {
        outln!("ok: removed gateway profile '{}'", args.name)?;
    }
    Ok(())
}

// ===========================================================================
// Shared helpers
// ===========================================================================

/// Mask an API key for display: keep nothing, show a fixed sigil. A non-empty key
/// renders as `********` (length-hiding); an absent key renders as `<none>`.
fn mask_key(key: Option<&str>) -> String {
    match key {
        Some(k) if !k.is_empty() => "********".to_string(),
        _ => "<none>".to_string(),
    }
}

/// Profile names key a TOML table and a directory-free identifier; keep them to a
/// conservative `[A-Za-z0-9._-]+` so they never need quoting on disk.
fn validate_name(name: &str) -> Result<(), CliError> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(CliError::input(format!(
            "gateway: profile name must be non-empty and match [A-Za-z0-9._-]; got \"{}\"",
            Foreign::from(name)
        )));
    }
    Ok(())
}

fn unknown_profile(name: &str, config: &crate::config::CardanoWallConfig) -> CliError {
    // A name in the file is whatever the file holds, not what `gateway add`
    // would have accepted.
    let known: Vec<String> = config
        .gateways
        .keys()
        .map(|name| Foreign::from(name).to_string())
        .collect();
    let hint = if known.is_empty() {
        "no gateway profiles are defined".to_string()
    } else {
        format!("known profiles: {}", known.join(", "))
    };
    let path = system_config_path()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "config.toml".to_string());
    CliError::input(format!(
        "gateway: no profile named \"{}\" in {} ({hint})",
        Foreign::from(name),
        Foreign::from(&path)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_key() {
        assert_eq!(mask_key(Some("supersecret")), "********");
        assert_eq!(mask_key(Some("")), "<none>");
        assert_eq!(mask_key(None), "<none>");
    }

    #[test]
    fn validates_name() {
        assert!(validate_name("prod").is_ok());
        assert!(validate_name("prod.eu-1_test").is_ok());
        assert_eq!(validate_name("bad name").unwrap_err().code, 4);
        assert_eq!(validate_name("").unwrap_err().code, 4);
        assert_eq!(validate_name("a/b").unwrap_err().code, 4);
    }
}
