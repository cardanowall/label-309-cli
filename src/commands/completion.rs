//! `cardanowall completion <shell>` — print a shell completion script to stdout.
//!
//! Generated from the same clap command tree the binary uses, so the completions
//! never drift from the real flags. Install instructions live in the crate README.

use clap::{Args, ValueEnum};
use clap_complete::{generate, Shell};

use crate::output::stdout_bytes;
use crate::util::CliError;

/// Arguments for `cardanowall completion`.
#[derive(Debug, Args)]
pub struct CompletionArgs {
    /// the shell to generate a completion script for.
    #[arg(value_enum)]
    pub shell: CompletionShell,
}

/// The shells we emit completions for (a thin mirror of [`clap_complete::Shell`]
/// so the value-enum surface is part of our own help text).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CompletionShell {
    /// Bash.
    Bash,
    /// Zsh.
    Zsh,
    /// Fish.
    Fish,
    /// PowerShell.
    Powershell,
}

impl From<CompletionShell> for Shell {
    fn from(value: CompletionShell) -> Self {
        match value {
            CompletionShell::Bash => Shell::Bash,
            CompletionShell::Zsh => Shell::Zsh,
            CompletionShell::Fish => Shell::Fish,
            CompletionShell::Powershell => Shell::PowerShell,
        }
    }
}

/// Run the `completion` command: write the script to stdout.
///
/// The script is generated in memory and written once, so a reader that stops
/// early (`completion bash | head -1`) ends the command quietly.
///
/// # Errors
///
/// Returns [`CliError`] (exit `2`) when stdout cannot be written.
pub fn run(args: CompletionArgs) -> Result<(), CliError> {
    let mut cmd = crate::cli::command();
    let bin_name = cmd.get_name().to_string();
    let mut script = Vec::new();
    generate(Shell::from(args.shell), &mut cmd, bin_name, &mut script);
    stdout_bytes(&script)
}
