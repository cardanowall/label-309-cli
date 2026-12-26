//! The clap command tree and the top-level dispatcher.
//!
//! [`run`] is the single entry point shared by the binary and the integration
//! tests: it parses argv, routes to a command handler, and collapses the
//! handler's `Result<(), CliError>` into the process exit code. Clap's own parse
//! failures (bad flags, unknown subcommands, missing required args) map to `4`;
//! `--help` / `--version` map to `0`. What each exit code means is written
//! once ([`EXIT_CODES`]) and printed at the end of every `--help`.
//!
//! ## Global flags
//!
//! `--color <auto|always|never>` / `--no-color` set the color policy (honoured
//! together with `NO_COLOR` / `CLICOLOR_FORCE` / `is_terminal()`), `--quiet`
//! leaves out progress lines (never a warning, an error, or a line about
//! something that was not checked), and a global `--json` puts the active
//! command into machine-output mode (its own `--json` works too). In JSON mode
//! stdout carries exactly one JSON document, or none when the command failed
//! before it had a result. A failure is reported as a structured error object
//! on the last line of stderr instead of the plain `cardanowall: <message>`
//! line; notes and warnings before it stay plain text. This holds for argument
//! errors too, whenever `--json` is among the arguments.
//!
//! The environment variables are listed in the `--help` text of [`Cli`].

use std::ffi::OsString;

use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};

use crate::commands;
use crate::output::stream::{be_quiet, json_text, stderr_bytes, stderr_text, stdout_bytes};
use crate::util::color::ColorChoice;
use crate::util::error::EXIT_CODES;
use crate::util::stdin;
use crate::util::version::version_string;

/// The `cardanowall` CLI: a standalone Label 309 Proof-of-Existence toolkit.
#[derive(Debug, Parser)]
#[command(
    name = "cardanowall",
    bin_name = "cardanowall",
    about = "Label 309 standalone verifier and Proof-of-Existence toolkit",
    long_about = "Label 309 standalone verifier and Proof-of-Existence toolkit.\n\n\
        Environment (the same on every command):\n  \
        CARDANOWALL_BASE_URL       service gateway address with its API version,\n  \
        \x20                          e.g. https://gateway.example/api/v1  (--base-url)\n  \
        CARDANOWALL_API_KEY        API key for the service gateway  (--api-key,\n  \
        \x20                          --api-key-file, --api-key-stdin)\n  \
        CARDANOWALL_SEED           identity seed: hex or L309-SEED-1...  (--seed)\n  \
        CARDANOWALL_RECIPIENT_KEY  32-byte recipient secret, hex  (--secret-key)\n  \
        CARDANOWALL_PASSPHRASE     passphrase of a sealed record  (--passphrase)\n  \
        CARDANOWALL_CARDANO_GATEWAY, CARDANOWALL_ARWEAVE_GATEWAY,\n  \
        CARDANOWALL_IPFS_GATEWAY, CARDANOWALL_BLOCKFROST_PROJECT_ID,\n  \
        CARDANOWALL_CONFIRMATION_DEPTH_THRESHOLD, CARDANOWALL_DENY_HOST,\n  \
        CARDANOWALL_DENY_HOSTS_REPLACE\n  \
        CARDANOWALL_CONFIG_PATH    replaces ~/.cardanowall/config.toml\n  \
        HTTPS_PROXY, ALL_PROXY, NO_PROXY   proxy for outgoing requests\n\n\
        A gateway address is https://, or http:// on localhost, 127.0.0.0/8 or ::1.\n\
        The API key is optional. A key saved in a gateway profile is sent only to\n\
        the address of that profile.\n\n\
        A secret (--seed, --secret-key, --passphrase, --api-key) can come from a\n\
        file (--seed-file, ...), from standard input (--seed-stdin, ...) or from\n\
        the environment. On the command line it is visible in shell history, `ps`\n\
        and CI logs. At most one option of a command reads standard input.",
    version = version_string(),
    disable_version_flag = true
)]
pub struct Cli {
    /// Print the package version, git SHA, and build date.
    #[arg(long, action = clap::ArgAction::Version)]
    version: Option<bool>,

    /// Global color / quiet / json flags shared by every command.
    #[command(flatten)]
    pub global: GlobalArgs,

    /// The subcommand to run.
    #[command(subcommand)]
    pub command: Command,
}

/// Cross-command flags marked `global = true` so they may appear before OR after
/// the subcommand, e.g. `cardanowall --no-color verify …` or `cardanowall verify
/// … --quiet`.
#[derive(Debug, Clone, Default, Args)]
pub struct GlobalArgs {
    /// Color policy: auto (default), always, or never.
    #[arg(long, global = true, value_enum, default_value_t = ColorMode::Auto)]
    pub color: ColorMode,
    /// Disable colored output (shorthand for --color never).
    #[arg(long, global = true)]
    pub no_color: bool,
    /// Leave out progress lines on stderr. Warnings, errors and whatever a
    /// run did not check, compare or do are still written.
    #[arg(long, short = 'q', global = true)]
    pub quiet: bool,
    /// Machine-output mode: structured JSON on stdout, structured errors on stderr.
    #[arg(long, global = true)]
    pub json: bool,
}

/// The `--color` value surface (a clap value-enum mirror of [`ColorChoice`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum ColorMode {
    /// Decide from env + TTY.
    #[default]
    Auto,
    /// Always colorize.
    Always,
    /// Never colorize.
    Never,
}

impl GlobalArgs {
    /// The effective color choice: `--no-color` forces `Never`, else `--color`.
    #[must_use]
    pub fn color_choice(&self) -> ColorChoice {
        if self.no_color {
            return ColorChoice::Never;
        }
        match self.color {
            ColorMode::Auto => ColorChoice::Auto,
            ColorMode::Always => ColorChoice::Always,
            ColorMode::Never => ColorChoice::Never,
        }
    }
}

/// The top-level subcommand set.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Verify a Label 309 PoE record at a Cardano transaction hash.
    Verify(commands::verify::VerifyArgs),
    /// Anchor a Label 309 PoE on Cardano (hash / file / Merkle).
    Submit(commands::submit::SubmitArgs),
    /// Anchor files, git commits, or digests as one PoE (CI-oriented).
    Attest(commands::attest::AttestArgs),
    /// Publish a sealed PoE: encrypt files to recipients and anchor them.
    Seal(commands::seal::SealArgs),
    /// Offline PATH-1 (identity Ed25519) record signing.
    Sign(commands::sign::SignArgs),
    /// Derive and print the public identity from a 32-byte master seed (offline).
    Identity(commands::identity::IdentityArgs),
    /// Off-chain Merkle tooling.
    Merkle(commands::merkle::MerkleArgs),
    /// Build and verify Label 309 inclusion certificates.
    Certificate(commands::certificate::CertificateArgs),
    /// Sealed-PoE inbox commands.
    Inbox(commands::inbox::InboxArgs),
    /// Manage named service-gateway profiles (endpoint + API key).
    Gateway(commands::gateway::GatewayArgs),
    /// Print a shell completion script.
    Completion(commands::completion::CompletionArgs),
}

impl Command {
    /// The command's short name, used in the structured JSON-error object.
    fn name(&self) -> &'static str {
        match self {
            Command::Verify(_) => "verify",
            Command::Submit(_) => "submit",
            Command::Attest(_) => "attest",
            Command::Seal(_) => "seal",
            Command::Sign(_) => "sign",
            Command::Identity(_) => "identity",
            Command::Merkle(_) => "merkle",
            Command::Certificate(_) => "certificate",
            Command::Inbox(_) => "inbox",
            Command::Gateway(_) => "gateway",
            Command::Completion(_) => "completion",
        }
    }

    /// The command's full name and the options that read stdin on this
    /// command line.
    fn stdin_readers(&self) -> (&'static str, Vec<String>) {
        match self {
            Command::Verify(a) => ("verify", a.stdin_readers()),
            Command::Submit(a) => ("submit", a.stdin_readers()),
            Command::Attest(a) => ("attest", a.stdin_readers()),
            Command::Seal(a) => ("seal", a.stdin_readers()),
            Command::Sign(a) => a.stdin_readers(),
            Command::Identity(a) => ("identity", a.stdin_readers()),
            Command::Merkle(a) => a.stdin_readers(),
            Command::Certificate(a) => a.stdin_readers(),
            Command::Inbox(a) => a.stdin_readers(),
            Command::Gateway(a) => a.stdin_readers(),
            Command::Completion(_) => ("completion", Vec::new()),
        }
    }

    /// Whether this command was invoked in JSON (machine-output) mode, OR-ing the
    /// per-command `--json` with the global one so either placement works.
    fn json_mode(&self, global_json: bool) -> bool {
        global_json || self.local_json()
    }

    /// The per-command `--json` flag, where the command has one.
    fn local_json(&self) -> bool {
        match self {
            Command::Verify(a) => a.json,
            Command::Submit(a) => a.json,
            Command::Attest(a) => a.json,
            Command::Seal(a) => a.json,
            Command::Sign(a) => a.source_json(),
            Command::Identity(a) => a.json,
            Command::Merkle(a) => a.json_mode(),
            Command::Certificate(a) => a.json_mode(),
            Command::Inbox(a) => a.json_mode(),
            Command::Gateway(a) => a.json_mode(),
            Command::Completion(_) => false,
        }
    }
}

/// Cross-command runtime context resolved once from the global flags: the
/// color choice, plus the JSON mode the dispatcher computed.
#[derive(Debug, Clone, Copy)]
pub struct GlobalContext {
    /// The resolved color choice.
    pub color: ColorChoice,
    /// Whether the active command is in JSON (machine-output) mode.
    pub json: bool,
}

/// The subcommand names, for naming the command in an argument error.
const COMMAND_NAMES: &[&str] = &[
    "verify",
    "submit",
    "attest",
    "seal",
    "sign",
    "identity",
    "merkle",
    "certificate",
    "inbox",
    "gateway",
    "completion",
];

/// Whether `--json` is among the raw arguments (before a `--` separator). Used
/// only when parsing failed, so the caller's choice of output still holds.
fn json_requested(args: &[OsString]) -> bool {
    args.iter()
        .skip(1)
        .take_while(|arg| arg.as_os_str() != "--")
        .any(|arg| arg.as_os_str() == "--json")
}

/// The command an unparsable invocation was aimed at: the first argument that
/// names a subcommand, else the binary itself.
fn attempted_command(args: &[OsString]) -> &'static str {
    args.iter()
        .skip(1)
        .find_map(|arg| {
            COMMAND_NAMES
                .iter()
                .copied()
                .find(|name| arg.as_os_str() == *name)
        })
        .unwrap_or("cardanowall")
}

/// Report what clap produced instead of a parsed command line: help or the
/// version on stdout (exit `0`), or an argument error on stderr (exit `4`).
fn report_parse_outcome(err: &clap::Error, args: &[OsString]) -> i32 {
    use crate::util::color::{should_color, Stream, SystemColorEnv};
    use clap::error::ErrorKind;

    if matches!(
        err.kind(),
        ErrorKind::DisplayHelp
            | ErrorKind::DisplayVersion
            | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
    ) {
        let rendered = err.render();
        let text = if should_color(ColorChoice::Auto, false, Stream::Stdout, &SystemColorEnv) {
            rendered.ansi().to_string()
        } else {
            rendered.to_string()
        };
        return match stdout_bytes(text.as_bytes()) {
            Ok(()) => 0,
            Err(write_error) => {
                stderr_text(format_args!("cardanowall: {}", write_error.message));
                write_error.code
            }
        };
    }

    if json_requested(args) {
        // The first paragraph of clap's text is the error itself; the usage
        // block and the hint that follow are for a person at a terminal.
        let rendered = err.render().to_string();
        let message = rendered
            .split("\n\n")
            .next()
            .unwrap_or_default()
            .trim()
            .trim_start_matches("error: ")
            .to_string();
        let value = serde_json::json!({
            "error": {
                "code": 4,
                "message": message,
                "command": attempted_command(args),
            }
        });
        stderr_bytes(format!("{}\n", json_text(&value, false)).as_bytes());
    } else {
        let _ = err.print();
    }
    4
}

/// The command tree as the binary parses it: [`Cli`] with the meaning of the
/// exit codes at the end of the long help of every command.
#[must_use]
pub fn command() -> clap::Command {
    fn with_exit_codes(command: clap::Command) -> clap::Command {
        command
            .after_long_help(EXIT_CODES)
            .mut_subcommands(with_exit_codes)
    }
    with_exit_codes(Cli::command())
}

/// Parse `args`, dispatch, and return the process exit code (`0`–`4`).
///
/// A clap parse error or unknown subcommand maps to `4`; `--help` / `--version`
/// short-circuit to `0`. A handler's [`CliError`](crate::util::CliError) is
/// printed to stderr — as `cardanowall: <message>` in human mode, or as a
/// structured `{"error":{…}}` object in JSON mode — and its code returned.
pub fn run<I, T>(args: I) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let parsed = command()
        .try_get_matches_from(&args)
        .and_then(|matches| Cli::from_arg_matches(&matches));
    let cli = match parsed {
        Ok(cli) => cli,
        Err(err) => return report_parse_outcome(&err, &args),
    };

    let json = cli.command.json_mode(cli.global.json);
    let command_name = cli.command.name();
    let ctx = GlobalContext {
        color: cli.global.color_choice(),
        json,
    };
    if cli.global.quiet {
        be_quiet();
    }

    // Stdin has one reader. This is settled here, for every command, before
    // any of them reads anything.
    let (full_name, readers) = cli.command.stdin_readers();
    let result = stdin::single_reader(full_name, &readers).and_then(|()| match cli.command {
        Command::Verify(args) => commands::verify::run(args),
        Command::Submit(args) => commands::submit::run(args),
        Command::Attest(args) => commands::attest::run(args),
        Command::Seal(args) => commands::seal::run(args),
        Command::Sign(args) => commands::sign::run(args),
        Command::Identity(args) => commands::identity::run(args),
        Command::Merkle(args) => commands::merkle::run(args),
        Command::Certificate(args) => commands::certificate::run(args),
        Command::Inbox(args) => commands::inbox::run(args),
        Command::Gateway(args) => commands::gateway::run(args),
        Command::Completion(args) => commands::completion::run(args),
    });

    match result {
        Ok(()) => 0,
        Err(err) => {
            report_error(&err, command_name, &ctx);
            err.code
        }
    }
}

/// Write a command failure to stderr.
///
/// In human mode this is the familiar `cardanowall: <message>` line, with the
/// prefix dyed red when color is enabled, and nothing when the command has told
/// its reader already (`verify` has printed its report). In JSON mode it is a
/// single structured object so automation can parse the failure:
/// `{"error":{"code":<exit_code>,"message":"<text>","command":"<name>"}}`.
fn report_error(err: &crate::util::CliError, command: &str, ctx: &GlobalContext) {
    debug_assert!(
        !err.message.is_empty(),
        "{command}: an error says what it is"
    );
    if ctx.json {
        let value = serde_json::json!({
            "error": {
                "code": err.code,
                "message": err.message,
                "command": command,
            }
        });
        stderr_bytes(format!("{}\n", json_text(&value, false)).as_bytes());
    } else if !err.told {
        use crate::util::color::{should_color, Stream, SystemColorEnv};
        use owo_colors::OwoColorize;
        if should_color(ctx.color, false, Stream::Stderr, &SystemColorEnv) {
            // The prefix carries the binary's own colour sequence, so it is
            // written as it is; the message goes through the checked writer.
            stderr_bytes(format!("{}: ", "cardanowall".red()).as_bytes());
            stderr_text(format_args!("{}", err.message));
        } else {
            stderr_text(format_args!("cardanowall: {}", err.message));
        }
    }
}
