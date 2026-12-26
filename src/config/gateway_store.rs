//! Load + persist the `config.toml` that holds the gateway profiles.
//!
//! Reads round-trip EVERY known field (the data-gateway chains, thresholds, and
//! deny-hosts as well as the profiles), so a `gateway add` never drops a hand-
//! edited `cardano_gateway`. The file is written whole or not at all, readable
//! by the owner only (`0600`), and its directory is created private (`0700`).

use crate::config::read_config_file::{config_path, load_config_at, ConfigEnv, SystemConfigEnv};
use crate::config::CardanoWallConfig;
use crate::output::Foreign;
use crate::util::files::{create_private_dir, write_file, Access};
use crate::util::CliError;

/// Load the full config for editing — an absent file (even when
/// `CARDANOWALL_CONFIG_PATH` points at one that does not exist yet) yields the
/// default (empty) config so `gateway add` can create it from scratch. This is the
/// key difference from [`read_config_file`](fn@crate::config::read_config_file),
/// which treats a missing explicit path as a read-time error.
///
/// # Errors
///
/// Returns [`CliError`] when the file exists but cannot be read (exit `2`),
/// is refused by the parser, or no config path can be resolved (exit `4`).
pub fn load_config_for_edit(env: &dyn ConfigEnv) -> Result<CardanoWallConfig, CliError> {
    // A missing file is fine here: the caller is about to create it.
    Ok(load_config_at(&config_path(env)?, env)?.unwrap_or_default())
}

/// Serialise `config` to TOML and write it to the resolved config path at `0600`.
///
/// # Errors
///
/// Returns [`CliError`] exit `4` when the config cannot be serialised and exit
/// `2` when the directory or the file cannot be written.
pub fn write_config(env: &dyn ConfigEnv, config: &CardanoWallConfig) -> Result<(), CliError> {
    let path = config_path(env)?;
    let serialised = toml::to_string_pretty(config)
        .map_err(|e| CliError::input(format!("config: cannot serialise config.toml: {e}")))?;

    if let Some(dir) = path.parent() {
        create_private_dir(dir).map_err(|e| {
            CliError::network(format!(
                "config: cannot create config dir {}: {e}",
                Foreign::path(dir)
            ))
        })?;
    }

    write_file(&path, serialised.as_bytes(), Access::OwnerOnly).map_err(|e| {
        CliError::network(format!(
            "config: cannot write config at {}: {e}",
            Foreign::path(&path)
        ))
    })
}

/// Convenience: the resolved config path with the production env.
///
/// # Errors
///
/// Propagates [`config_path`]'s error.
pub fn system_config_path() -> Result<std::path::PathBuf, CliError> {
    config_path(&SystemConfigEnv)
}
