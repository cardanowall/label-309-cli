//! `inbox list`: print what the bookmark holds.
//!
//! The listing reads the local file and nothing else. With `--refresh` it
//! asks the explorers how deep each transaction is now: the chain says that,
//! not the gateway whose feed the match came from.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use clap::Args;

use super::resolve_identity_with_ed25519;
use crate::commands::verifier_options::{
    self, exit_of, pretty_needs_json, refuse_without_effect, worse, ChainOptions,
};
use crate::errln;
use crate::inbox::IdentitySource;
use crate::output::{render_inbox_list_human, stdout_json, Foreign, InboxRow};
use crate::service_gateway::GatewayAddressOptions;
use crate::state::{bookmark_path, ed25519_prefix, ed25519_pubkey_hex, load_or_init};
use crate::util::CliError;

const CMD: &str = "inbox list";

/// Arguments for `cardanowall inbox list`. The flattened groups that carry a
/// credential redact it in their own `Debug`.
#[derive(Debug, Args)]
pub struct InboxListArgs {
    /// Which feeds are listed; all of them when neither option is given.
    #[command(flatten)]
    pub feed: GatewayAddressOptions,
    /// ask the explorers how deep each transaction is now. Without it the
    /// listing reads the local bookmark alone and CONFIRMS shows what the
    /// feed stated when the match was first seen.
    #[arg(long)]
    pub refresh: bool,
    /// How the chain is read by --refresh.
    #[command(flatten)]
    pub chain: ChainOptions,
    /// The identity source (seed; raw / file / stdin / env).
    #[command(flatten)]
    pub identity: IdentitySource,
    /// emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// pretty-print JSON output.
    #[arg(long)]
    pub pretty: bool,
}

pub(super) fn run(args: InboxListArgs) -> Result<(), CliError> {
    pretty_needs_json(CMD, args.pretty, args.json)?;
    if !args.refresh {
        refuse_without_effect(
            CMD,
            &args.chain.given(),
            "without --refresh the listing reads the bookmark alone and asks nobody",
        )?;
    }
    let only = args.feed.address(CMD)?;
    let (_identity, ed25519) = resolve_identity_with_ed25519(&args.identity, CMD)?;
    let ed25519_hex = ed25519_pubkey_hex(&ed25519)?;
    let path = bookmark_path(&ed25519_prefix(&ed25519)?)?;
    if !path.exists() {
        errln!(
            "{CMD}: no bookmark file at {}; run 'cardanowall inbox sync' first",
            Foreign::path(&path)
        );
    }
    let bookmark = load_or_init(&path, &ed25519_hex)?;

    let shown = |feed: &str| only.as_ref().is_none_or(|address| address.as_str() == feed);
    let mut rows: Vec<InboxRow<'_>> = Vec::new();
    for (feed, state) in &bookmark.feeds {
        if !shown(feed) {
            continue;
        }
        for (entries, pending) in [(&state.matched, false), (&state.pending, true)] {
            rows.extend(entries.iter().map(|entry| InboxRow {
                feed,
                entry,
                pending,
                num_confirmations: None,
            }));
        }
    }
    // Newest first; the rest of the key keeps the order the same from run to
    // run.
    rows.sort_by(|a, b| {
        (&b.entry.first_seen, &a.entry.tx_hash, a.entry.item_idx).cmp(&(
            &a.entry.first_seen,
            &b.entry.tx_hash,
            b.entry.item_idx,
        ))
    });

    // A transaction the explorers do not answer for keeps its row; what went
    // wrong is on stderr and in the exit status.
    let mut exit = 0;
    let mut unread = 0_usize;
    if args.refresh {
        let setup = verifier_options::setup(CMD, &args.chain, None, None)?;
        let started = Instant::now();
        let transactions: BTreeSet<String> =
            rows.iter().map(|row| row.entry.tx_hash.clone()).collect();
        let mut depths: BTreeMap<String, u64> = BTreeMap::new();
        for tx_hash in transactions {
            let mut step = setup.clone();
            step.spent_since(started);
            match step.resolve_tx(&tx_hash, CMD).map(|outcome| outcome.result) {
                Ok(Ok(resolved)) => {
                    depths.insert(tx_hash, resolved.confirmation_depth);
                }
                Ok(Err(failure)) => {
                    errln!(
                        "{CMD}: {}: {}: {}",
                        Foreign::from(&tx_hash),
                        failure.code.code(),
                        Foreign::from(&failure.message)
                    );
                    exit = worse(exit, exit_of(failure.code));
                    unread += 1;
                }
                // The resolver refused to ask at all: the bookmark names
                // something that is no transaction.
                Err(refused) => {
                    errln!("{}", refused.message);
                    exit = worse(exit, refused.code);
                    unread += 1;
                }
            }
        }
        for row in &mut rows {
            row.num_confirmations = depths.get(&row.entry.tx_hash).copied();
        }
    }

    if args.json {
        let of = |pending: bool| -> Vec<serde_json::Value> {
            rows.iter()
                .filter(|row| row.pending == pending)
                .map(|row| {
                    serde_json::json!({
                        "feed": row.feed,
                        "tx_hash": row.entry.tx_hash,
                        "item_idx": row.entry.item_idx,
                        "slot_idx": row.entry.slot_idx,
                        "first_seen": row.entry.first_seen,
                        "block_height": row.entry.block_height,
                        "num_confirmations": row.num_confirmations,
                        "num_confirmations_at_first_seen":
                            row.entry.num_confirmations_at_first_seen,
                    })
                })
                .collect()
        };
        let feeds: Vec<serde_json::Value> = bookmark
            .feeds
            .iter()
            .filter(|(feed, _)| shown(feed))
            .map(|(feed, state)| {
                serde_json::json!({
                    "feed": feed,
                    "scanned_to_block": state.scanned_to_block,
                })
            })
            .collect();
        stdout_json(
            &serde_json::json!({
                "schema_version": bookmark.schema_version,
                "identity_pubkey_ed25519_hex": bookmark.identity_pubkey_ed25519_hex,
                "bookmark_path": path.display().to_string(),
                "feeds": feeds,
                "matched": of(false),
                "pending": of(true),
            }),
            args.pretty,
        )?;
    } else {
        render_inbox_list_human(&rows)?;
    }
    if exit == 0 {
        Ok(())
    } else {
        Err(CliError::told(
            exit,
            format!("{CMD}: the depth of {unread} transaction(s) could not be read"),
        ))
    }
}
