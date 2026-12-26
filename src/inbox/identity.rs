//! The identity an inbox command works for, from one of two sources.
//!
//! - The 32-byte master seed (`--seed` and its file, stdin and environment
//!   forms) gives the whole identity: the Ed25519 key that names it and a
//!   recipient key for each KEM. Only this source can find the bookmark file,
//!   whose name comes from the Ed25519 public key.
//! - A raw 32-byte recipient secret (`--secret-key` and its forms) carries no
//!   word about its KEM, so the same bytes are offered as the X25519 private
//!   key and as the X-Wing decapsulation seed, and the KEM of a sealed item
//!   picks the role. It names no identity: the Ed25519 key is absent, and a
//!   command that needs it has to say so.

use cardanowall::sealed_poe::RecipientKeyBundle;
use cardanowall::seed_derive::{
    derive_ed25519_keypair, derive_mlkem768x25519_keypair, derive_x25519_keypair,
};
use clap::Args;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::secret::{resolve_secret_bytes, SecretArgs, SecretEnv, SecretKind};
use crate::util::CliError;

/// The identity-input flags shared by every inbox verb: exactly one of the seed
/// family or the secret-key family, each with raw / `*-file` / `*-stdin` variants.
///
/// `seed` and `secret_key` carry raw secret material passed on argv, so `Debug`
/// is hand-written to redact both: no `{:?}`, log, or panic-backtrace path can
/// ever surface the value.
#[derive(Args, Clone, Default)]
pub struct IdentitySource {
    /// 32-byte master identity seed: 64-digit hex or the checksummed
    /// L309-SEED-1... form. INSECURE on argv (shell history / ps / CI logs);
    /// prefer --seed-file / --seed-stdin / CARDANOWALL_SEED.
    #[arg(long)]
    pub seed: Option<String>,
    /// read the seed from a file (trailing whitespace trimmed).
    #[arg(long = "seed-file")]
    pub seed_file: Option<String>,
    /// read the seed from stdin (also `--seed -`).
    #[arg(long = "seed-stdin")]
    pub seed_stdin: bool,
    /// raw 32-byte recipient secret as 64-char hex: an X25519 private key or
    /// an X-Wing decapsulation seed, tried as the KEM of the sealed item asks.
    /// It opens items and names no identity, so the commands that keep a
    /// bookmark need the seed. INSECURE on argv; prefer --secret-key-file /
    /// --secret-key-stdin / CARDANOWALL_RECIPIENT_KEY.
    #[arg(long = "secret-key")]
    pub secret_key: Option<String>,
    /// read the recipient secret from a file.
    #[arg(long = "secret-key-file")]
    pub secret_key_file: Option<String>,
    /// read the recipient secret from stdin.
    #[arg(long = "secret-key-stdin")]
    pub secret_key_stdin: bool,
}

impl std::fmt::Debug for IdentitySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentitySource")
            .field("seed", &self.seed.as_ref().map(|_| "[redacted]"))
            .field("seed_file", &self.seed_file)
            .field("seed_stdin", &self.seed_stdin)
            .field(
                "secret_key",
                &self.secret_key.as_ref().map(|_| "[redacted]"),
            )
            .field("secret_key_file", &self.secret_key_file)
            .field("secret_key_stdin", &self.secret_key_stdin)
            .finish()
    }
}

impl IdentitySource {
    fn seed_args(&self) -> SecretArgs {
        SecretArgs {
            value: self.seed.clone(),
            file: self.seed_file.clone(),
            stdin: self.seed_stdin,
        }
    }

    fn secret_key_args(&self) -> SecretArgs {
        SecretArgs {
            value: self.secret_key.clone(),
            file: self.secret_key_file.clone(),
            stdin: self.secret_key_stdin,
        }
    }

    /// The options through which the identity reads stdin on this command
    /// line.
    #[must_use]
    pub fn stdin_readers(&self) -> Vec<String> {
        self.seed_args()
            .stdin_reader(SecretKind::Seed)
            .into_iter()
            .chain(
                self.secret_key_args()
                    .stdin_reader(SecretKind::RecipientKey),
            )
            .collect()
    }

    /// Whether the user supplied any recipient identity (seed or secret-key)
    /// from argv or the environment. When false, a decrypt can still open a
    /// passphrase-sealed record from a supplied passphrase, so the caller treats
    /// the identity as optional rather than resolving (and erroring on) it.
    #[must_use]
    pub fn any_present(&self, env: &dyn SecretEnv) -> bool {
        self.seed_args().any_present()
            || env.var(SecretKind::Seed.env_var()).is_some()
            || self.secret_key_args().any_present()
            || env.var(SecretKind::RecipientKey.env_var()).is_some()
    }

    /// Resolve to exactly one identity, choosing the family the user supplied and
    /// routing its value through the shared secret layer (file > stdin > argv >
    /// env > prompt-on-TTY). Rejects supplying both families, or neither.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] (exit `4`) when neither or both families are present,
    /// or the chosen value is malformed / wrong length.
    pub fn resolve(&self, cmd: &str, env: &dyn SecretEnv) -> Result<ResolvedIdentity, CliError> {
        let seed_present =
            self.seed_args().any_present() || env.var(SecretKind::Seed.env_var()).is_some();
        let key_present = self.secret_key_args().any_present()
            || env.var(SecretKind::RecipientKey.env_var()).is_some();

        match (seed_present, key_present) {
            (true, true) => Err(CliError::input(format!(
                "{cmd}: exactly one of --seed / --secret-key MUST be supplied (got both)"
            ))),
            (true, false) => {
                let bytes = resolve_secret_bytes(
                    SecretKind::Seed,
                    &self.seed_args(),
                    true,
                    cmd,
                    env,
                )?
                .expect("required seed resolves or errors");
                resolve_from_seed_bytes(&bytes)
            }
            (false, true) => {
                let bytes = resolve_secret_bytes(
                    SecretKind::RecipientKey,
                    &self.secret_key_args(),
                    true,
                    cmd,
                    env,
                )?
                .expect("required secret-key resolves or errors");
                resolve_from_secret_key_bytes(&bytes)
            }
            (false, false) => Err(CliError::input(format!(
                "{cmd}: exactly one of --seed / --secret-key MUST be supplied \
                 (also accepts --seed-file/--seed-stdin/CARDANOWALL_SEED or the secret-key variants)"
            ))),
        }
    }
}

/// A resolved inbox identity. Holds live private-key material, so it wipes
/// itself on drop and its `Debug` impl redacts every field (a derived debug
/// print of this struct would be a key leak).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ResolvedIdentity {
    /// The raw X25519 private key (always present).
    pub x25519_private_key: Vec<u8>,
    /// The X-Wing decapsulation seed for hybrid records. On the `--seed` path it
    /// is derived distinctly from the seed; on the raw `--secret-key` path it is
    /// the same 32 bytes as [`x25519_private_key`](Self::x25519_private_key), so a
    /// raw key opens hybrid records too (KEM-agnostic, matching
    /// `verify --secret-key`). Always populated now.
    pub mlkem768x25519_secret_seed: Option<Vec<u8>>,
    /// The Ed25519 public key; `None` on the `--secret-key` path.
    pub ed25519_public_key: Option<Vec<u8>>,
}

impl std::fmt::Debug for ResolvedIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedIdentity")
            .field("x25519_private_key", &"<redacted>")
            .field(
                "mlkem768x25519_secret_seed",
                &self
                    .mlkem768x25519_secret_seed
                    .as_ref()
                    .map(|_| "<redacted>"),
            )
            .field("ed25519_public_key", &self.ed25519_public_key)
            .finish()
    }
}

impl ResolvedIdentity {
    /// Assemble the unified [`RecipientKeyBundle`] the trial-decrypt / unwrap
    /// dispatch consumes. The single active identity contributes a one-element
    /// X25519 chain plus, when seed-derived, a one-element X-Wing seed list.
    #[must_use]
    pub fn recipient_key_bundle(&self) -> RecipientKeyBundle {
        RecipientKeyBundle {
            x25519_private_keys: vec![self.x25519_private_key.clone()],
            mlkem768x25519_secret_seeds: self
                .mlkem768x25519_secret_seed
                .clone()
                .map(|s| vec![s])
                .unwrap_or_default(),
        }
    }
}

/// Derive the full identity (Ed25519 + X25519 + X-Wing) from a 32-byte seed.
/// The derived keypair locals are wiped once their needed halves are copied
/// into the (self-zeroizing) `ResolvedIdentity`.
fn resolve_from_seed_bytes(bytes: &[u8]) -> Result<ResolvedIdentity, CliError> {
    let mut x25519 =
        derive_x25519_keypair(bytes).map_err(|e| CliError::input(format!("inbox: --seed {e}")))?;
    let mut ed25519 =
        derive_ed25519_keypair(bytes).map_err(|e| CliError::input(format!("inbox: --seed {e}")))?;
    let mut xwing = derive_mlkem768x25519_keypair(bytes)
        .map_err(|e| CliError::input(format!("inbox: --seed {e}")))?;
    let resolved = ResolvedIdentity {
        x25519_private_key: x25519.secret_key.to_vec(),
        mlkem768x25519_secret_seed: Some(xwing.secret_seed.to_vec()),
        ed25519_public_key: Some(ed25519.public_key.to_vec()),
    };
    x25519.secret_key.zeroize();
    ed25519.secret_key.zeroize();
    xwing.secret_seed.zeroize();
    Ok(resolved)
}

/// Build a KEM-agnostic identity from 32 raw secret-key bytes (no seed → no
/// Ed25519 derivation, so no bookmark path).
///
/// A raw recipient secret carries no KEM tag, so the same 32 bytes populate BOTH
/// bundle roles: the X25519 private key AND the X-Wing decapsulation seed. The
/// bundle's KEM dispatch then selects the right role from the sealed record's
/// `kem`, so a raw key opens both classical and hybrid records, as the flat
/// key list of `verify --secret-key` does.
fn resolve_from_secret_key_bytes(bytes: &[u8]) -> Result<ResolvedIdentity, CliError> {
    Ok(ResolvedIdentity {
        x25519_private_key: bytes.to_vec(),
        mlkem768x25519_secret_seed: Some(bytes.to_vec()),
        ed25519_public_key: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::secret::test_support::FakeSecretEnv;

    fn source(seed: Option<&str>, secret_key: Option<&str>) -> IdentitySource {
        IdentitySource {
            seed: seed.map(str::to_string),
            secret_key: secret_key.map(str::to_string),
            ..IdentitySource::default()
        }
    }

    fn resolved(
        seed: Option<&str>,
        secret_key: Option<&str>,
    ) -> Result<ResolvedIdentity, CliError> {
        source(seed, secret_key).resolve("inbox sync", &FakeSecretEnv::default())
    }

    #[test]
    fn a_seed_gives_the_whole_identity_with_a_key_of_its_own_for_each_kem() {
        let id = resolved(Some(&"01".repeat(32)), None).unwrap();
        assert!(id.ed25519_public_key.is_some());
        let bundle = id.recipient_key_bundle();
        assert_eq!(bundle.x25519_private_keys.len(), 1);
        assert_eq!(bundle.mlkem768x25519_secret_seeds.len(), 1);
        assert_ne!(
            bundle.x25519_private_keys[0],
            bundle.mlkem768x25519_secret_seeds[0]
        );
    }

    #[test]
    fn a_raw_key_serves_either_kem_and_names_no_identity() {
        // The key carries no word about its KEM, so it is offered as both; no
        // Ed25519 key follows from it, and so no bookmark.
        let id = resolved(None, Some(&"ab".repeat(32))).unwrap();
        assert!(id.ed25519_public_key.is_none());
        let bundle = id.recipient_key_bundle();
        assert_eq!(bundle.x25519_private_keys, vec![vec![0xab; 32]]);
        assert_eq!(bundle.mlkem768x25519_secret_seeds, vec![vec![0xab; 32]]);
    }

    #[test]
    fn one_of_a_seed_and_a_raw_key_is_taken_never_both_or_neither() {
        assert_eq!(resolved(None, None).unwrap_err().code, 4);
        let both = resolved(Some(&"01".repeat(32)), Some(&"ab".repeat(32)));
        assert_eq!(both.unwrap_err().code, 4);
        // A seed in the environment next to a key on the command line is both.
        let env = FakeSecretEnv {
            vars: [("CARDANOWALL_SEED".to_string(), "01".repeat(32))].into(),
            ..FakeSecretEnv::default()
        };
        let mixed = source(None, Some(&"ab".repeat(32))).resolve("inbox sync", &env);
        assert_eq!(mixed.unwrap_err().code, 4);
    }

    #[test]
    fn a_malformed_secret_is_refused_without_being_repeated() {
        let mut bad = "ab".repeat(31);
        bad.push_str("ax");
        for err in [
            resolved(Some(&bad), None).unwrap_err(),
            resolved(None, Some(&bad)).unwrap_err(),
        ] {
            assert_eq!(err.code, 4);
            assert!(!err.message.contains(&bad));
            assert!(!err.message.contains(&"ab".repeat(31)));
        }
    }

    #[test]
    fn debug_redacts_seed_and_secret_key() {
        // A `{:?}` of IdentitySource (log line, panic backtrace) must never
        // surface the raw seed or secret-key argv values; the file/stdin flags
        // are not secret and stay visible for debugging.
        let source = IdentitySource {
            seed: Some("ab".repeat(32)),
            seed_file: Some("/path/to/seed".to_string()),
            seed_stdin: false,
            secret_key: Some("cd".repeat(32)),
            secret_key_file: None,
            secret_key_stdin: true,
        };
        let rendered = format!("{source:?}");
        assert!(!rendered.contains(&"ab".repeat(32)));
        assert!(!rendered.contains(&"cd".repeat(32)));
        assert!(rendered.contains("[redacted]"));
        assert!(rendered.contains("/path/to/seed"));
    }
}
