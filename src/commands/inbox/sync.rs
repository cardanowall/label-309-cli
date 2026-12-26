//! `inbox sync`: scan a gateway's records feed for items sealed to the
//! identity.
//!
//! A scan reads the feed from one block height to its end and tries every
//! sealed item against the identity's keys, from the record bytes alone. It
//! either completes, and what the bookmark holds for that feed is replaced
//! by what the scan found, or it ends early, and nothing is saved. The one
//! exception is a scan of the same feed that ended meanwhile and got
//! further: its result stays.
//!
//! The feed is somebody else's index of the chain, so what it states is
//! checked before it is used: a row whose shape or block height cannot be
//! right ends the scan.

use std::collections::{BTreeMap, HashSet};

use cardanowall::client::{RecordResource, RecordsListInput};
use cardanowall::poe_standard::{validate_poe_record, ValidateResult, ValidatorOptions};
use cardanowall::sealed_poe::{
    ecies_sealed_poe_trial_decrypt, RecipientKeyBundle, RecipientSecretKeys, TrialDecryptResult,
};
use clap::Args;

use super::{current_iso8601, item_hashes_map, resolve_identity_with_ed25519};
use crate::commands::verifier_options::{pretty_needs_json, ThresholdOption};
use crate::inbox::{envelope_from_item, IdentitySource};
use crate::output::{stdout_json, Foreign};
use crate::secret::SystemSecretEnv;
use crate::service_gateway::{self, GatewayOptions};
use crate::state::{
    bookmark_path, ed25519_prefix, ed25519_pubkey_hex, load_or_init, replace_feed, FeedBookmark,
    Saved, SealedMatchEntry,
};
use crate::util::{base64::decode_standard, CliError};
use crate::{errln, outln};

const CMD: &str = "inbox sync";

const PAGE_SIZE: u64 = 100;

/// How many blocks below the last scan's tip a scan reads again. The chain
/// never replaces a block deeper than this, so a match below the window
/// stays where it is.
const RESCAN_WINDOW_BLOCKS: u64 = 2160;

/// Arguments for `cardanowall inbox sync`.
/// The flattened gateway options and identity carry secret material and
/// redact it in their own `Debug`.
#[derive(Debug, Args)]
pub struct InboxSyncArgs {
    /// the gateway whose records feed is scanned, and its API key.
    #[command(flatten)]
    pub gateway: GatewayOptions,
    /// A match in a transaction below this depth is kept as pending.
    #[command(flatten)]
    pub threshold: ThresholdOption,
    /// The identity source (seed; raw / file / stdin / env).
    #[command(flatten)]
    pub identity: IdentitySource,
    /// emit the outcome of the scan as JSON on stdout.
    #[arg(long)]
    pub json: bool,
    /// pretty-print --json output.
    #[arg(long)]
    pub pretty: bool,
}

/// An item of the feed that a key of the identity opens.
struct Found {
    tx_hash: String,
    item_idx: usize,
    slot_idx: usize,
    block_height: u64,
    num_confirmations: u64,
}

impl Found {
    fn key(&self) -> (&str, usize, usize) {
        (&self.tx_hash, self.item_idx, self.slot_idx)
    }
}

/// What one scan has come to so far.
#[derive(Default)]
struct Scan {
    pages: usize,
    rows: usize,
    /// Rows that are not in a block yet. Only their owner is shown them.
    unanchored: usize,
    /// Rows whose bytes are not a valid record. Anyone can put such bytes on
    /// the chain, so they say nothing against the feed.
    invalid: usize,
    /// The lowest tip a page stated. Every block up to it was listed.
    tip: Option<u64>,
    /// In the order the feed listed them, each match once.
    found: Vec<Found>,
}

impl Scan {
    /// How far the scan came, for an outcome that ends it early.
    fn stopped(&self) -> String {
        format!(
            "the scan stopped after {} page(s) and {} record(s), and nothing was saved",
            self.pages, self.rows
        )
    }

    /// The feed stated something that cannot be right.
    fn broken(&self, what: &str) -> CliError {
        CliError::network(format!(
            "{CMD}: the gateway's answer cannot be right: {what}; {}",
            self.stopped()
        ))
    }
}

/// The block a scan of a feed starts from: the window below the tip of the
/// last complete scan, and never above a match that scan left pending. A
/// feed the bookmark does not know has no scan behind it, and is read from
/// its start.
fn scan_start(previous: &FeedBookmark, threshold: u32) -> u64 {
    let window = RESCAN_WINDOW_BLOCKS.max(u64::from(threshold));
    previous
        .pending
        .iter()
        .map(|entry| entry.block_height)
        .fold(previous.scanned_to_block.saturating_sub(window), u64::min)
}

/// Where a row says its record is: the transaction, in lowercase, and the
/// block. `None` for a row that is not in a block yet.
fn place_of(
    row: &RecordResource,
    from_block: u64,
    tip: Option<u64>,
) -> Result<Option<(String, u64)>, String> {
    let Some(block_height) = row.block_height else {
        return Ok(None);
    };
    let Some(tx_hash) = row.tx_hash.as_deref() else {
        return Err(format!(
            "a record in block {block_height} names no transaction"
        ));
    };
    if tx_hash.len() != 64 || !tx_hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!(
            "\"{}\" is not a transaction id",
            Foreign::from(tx_hash)
        ));
    }
    if block_height < from_block {
        return Err(format!(
            "transaction {tx_hash} is in block {block_height}, below block {from_block} the \
             scan asked from"
        ));
    }
    if let Some(tip) = tip.filter(|tip| block_height > *tip) {
        return Err(format!(
            "transaction {tx_hash} is in block {block_height}, above the tip {tip} of the feed"
        ));
    }
    Ok(Some((tx_hash.to_lowercase(), block_height)))
}

/// The items of one row that a key of the bundle opens, as `(item, slot)`.
/// `None` when the bytes are not a valid record.
fn matches_in(metadata: &[u8], bundle: &RecipientKeyBundle) -> Option<Vec<(usize, usize)>> {
    // The public reading of the validator: a record sealed under identifiers
    // this build does not support is a valid record of somebody else.
    let record = match validate_poe_record(metadata, &ValidatorOptions::default()) {
        ValidateResult::Ok { record, .. } => *record,
        ValidateResult::Fail { .. } => return None,
    };
    let mut matches = Vec::new();
    for (item_idx, item) in record.items.unwrap_or_default().iter().enumerate() {
        let Some(envelope) = envelope_from_item(item) else {
            continue;
        };
        // A slot is accepted only when its key agreement, its key wrap and
        // the MAC over all slots hold, with the item's digests bound in. An
        // envelope that cannot be read is nobody's match.
        if let Ok(TrialDecryptResult::Match { slot_idx, .. }) = ecies_sealed_poe_trial_decrypt(
            &envelope,
            &item_hashes_map(item),
            RecipientSecretKeys::Bundle(bundle),
            None,
        ) {
            matches.push((item_idx, slot_idx));
        }
    }
    Some(matches)
}

pub(super) fn run(args: InboxSyncArgs) -> Result<(), CliError> {
    pretty_needs_json(CMD, args.pretty, args.json)?;
    let (identity, ed25519) = resolve_identity_with_ed25519(&args.identity, CMD)?;
    let gateway = service_gateway::resolve(&args.gateway, CMD, &SystemSecretEnv)?;
    let threshold = args.threshold.resolve(CMD)?;
    let feed = gateway.base_url().to_string();

    let ed25519_hex = ed25519_pubkey_hex(&ed25519)?;
    let path = bookmark_path(&ed25519_prefix(&ed25519)?)?;
    let previous = load_or_init(&path, &ed25519_hex)?
        .feeds
        .remove(&feed)
        .unwrap_or_default();
    let from_block = scan_start(&previous, threshold);

    let bundle = identity.recipient_key_bundle();
    let records = gateway.records();
    let mut scan = Scan::default();
    let mut seen_cursors: HashSet<String> = HashSet::new();
    let mut seen_matches: HashSet<(String, usize, usize)> = HashSet::new();
    let mut cursor: Option<String> = None;
    loop {
        let page = records
            .list(Some(&RecordsListInput {
                cursor: cursor.clone(),
                limit: Some(PAGE_SIZE),
                sealed: Some(true),
                from_block: (from_block > 0).then_some(from_block),
                ..RecordsListInput::default()
            }))
            .map_err(|failure| {
                let mut error = gateway.error(failure);
                error.message = format!("{}; {}", error.message, scan.stopped());
                error
            })?;
        scan.pages += 1;

        if let Some(tip) = page.tip_block_height {
            if tip < from_block {
                return Err(scan.broken(&format!(
                    "the tip of the feed is block {tip}, below block {from_block} the scan \
                     asked from"
                )));
            }
            scan.tip = Some(scan.tip.map_or(tip, |lowest| lowest.min(tip)));
        }

        for row in &page.data {
            scan.rows += 1;
            let Some((tx_hash, block_height)) = place_of(row, from_block, page.tip_block_height)
                .map_err(|what| scan.broken(&what))?
            else {
                scan.unanchored += 1;
                continue;
            };
            let metadata = decode_standard(&row.metadata_cbor_base64).map_err(|_| {
                scan.broken(&format!(
                    "the record of transaction {tx_hash} is not base64"
                ))
            })?;
            let Some(matches) = matches_in(&metadata, &bundle) else {
                scan.invalid += 1;
                continue;
            };
            for (item_idx, slot_idx) in matches {
                if seen_matches.insert((tx_hash.clone(), item_idx, slot_idx)) {
                    scan.found.push(Found {
                        tx_hash: tx_hash.clone(),
                        item_idx,
                        slot_idx,
                        block_height,
                        num_confirmations: row.num_confirmations,
                    });
                }
            }
        }

        if !page.has_more {
            break;
        }
        let Some(next) = page.next_cursor else {
            return Err(scan.broken("it says that more pages follow and names none"));
        };
        if !seen_cursors.insert(next.clone()) {
            return Err(scan.broken("it names a page that was read before as the next one"));
        }
        cursor = Some(next);
    }

    // The scan is complete: what it found replaces what the bookmark held
    // for the blocks it read.
    let known: BTreeMap<(&str, usize, usize), &SealedMatchEntry> = previous
        .matched
        .iter()
        .chain(&previous.pending)
        .map(|entry| (entry.key(), entry))
        .collect();
    let now = current_iso8601();
    let mut matched: Vec<SealedMatchEntry> = previous
        .matched
        .iter()
        .filter(|entry| entry.block_height < from_block)
        .cloned()
        .collect();
    let below_window: HashSet<(String, usize, usize)> = matched
        .iter()
        .map(|entry| (entry.tx_hash.clone(), entry.item_idx, entry.slot_idx))
        .collect();
    let mut pending: Vec<SealedMatchEntry> = Vec::new();
    let mut new_matches = 0usize;
    for found in &scan.found {
        if below_window.contains(&(found.tx_hash.clone(), found.item_idx, found.slot_idx)) {
            continue;
        }
        let before = known.get(&found.key());
        let entry = SealedMatchEntry {
            tx_hash: found.tx_hash.clone(),
            item_idx: found.item_idx,
            slot_idx: found.slot_idx,
            first_seen: before.map_or_else(|| now.clone(), |entry| entry.first_seen.clone()),
            block_height: found.block_height,
            num_confirmations_at_first_seen: before.map_or(found.num_confirmations, |entry| {
                entry.num_confirmations_at_first_seen
            }),
        };
        if found.num_confirmations >= u64::from(threshold) {
            if !previous.matched.iter().any(|old| old.key() == entry.key()) {
                new_matches += 1;
            }
            matched.push(entry);
        } else {
            pending.push(entry);
        }
    }
    // A match the window held before and the feed no longer lists was in a
    // block the chain has replaced.
    let rolled_back = previous
        .matched
        .iter()
        .filter(|entry| entry.block_height >= from_block)
        .chain(&previous.pending)
        .filter(|entry| {
            !seen_matches.contains(&(entry.tx_hash.clone(), entry.item_idx, entry.slot_idx))
        })
        .count();
    let scanned_to_block = scan.tip.unwrap_or(previous.scanned_to_block);

    let (matched_total, pending_total) = (matched.len(), pending.len());
    let saved = replace_feed(
        &path,
        &ed25519_hex,
        &feed,
        &previous,
        FeedBookmark {
            scanned_to_block,
            matched,
            pending,
        },
    )?;
    if let Saved::Overtaken(block) = saved {
        errln!(
            "{CMD}: note: another scan of this feed ended meanwhile and got to block {block}. \
             The bookmark keeps what that scan found, and not the result of this one."
        );
    }

    let outcome = serde_json::json!({
        "feed": feed,
        "from_block": from_block,
        "scanned_to_block": scanned_to_block,
        "pages": scan.pages,
        "scanned": scan.rows,
        "matched": new_matches,
        "matched_total": matched_total,
        "pending": pending_total,
        "rolled_back": rolled_back,
        "invalid": scan.invalid,
        "unanchored": scan.unanchored,
        "saved": saved == Saved::Replaced,
    });

    if args.json {
        stdout_json(&outcome, args.pretty)?;
    } else {
        outln!(
            "synced {feed} from block {from_block} to block {scanned_to_block}: {} record(s) \
             scanned, {new_matches} new match(es), {matched_total} in all, {pending_total} \
             pending below the threshold of {threshold}, {rolled_back} rolled back, {} not a \
             valid record, {} not in a block yet",
            scan.rows,
            scan.invalid,
            scan.unanchored
        )?;
    }
    Ok(())
}
