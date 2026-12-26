//! Fixed-width human-readable table of the inbox bookmark.
//!
//! One row per match, with the feed it was found in. CONFIRMS is the depth
//! the chain gave when it was asked; a `*` marks the depth the feed stated
//! when the match was first seen.

use crate::outln;
use crate::output::Foreign;
use crate::state::SealedMatchEntry;
use crate::util::CliError;

const COL_TX: usize = 64;
const COL_ITEM: usize = 5;
const COL_SLOT: usize = 5;
const COL_FIRST_SEEN: usize = 24;
const COL_CONFIRMS: usize = 9;
const COL_STATUS: usize = 9;

/// One line of the listing.
#[derive(Debug, Clone, Copy)]
pub struct InboxRow<'a> {
    /// The address of the gateway whose feed held the match.
    pub feed: &'a str,
    /// The match as the bookmark holds it.
    pub entry: &'a SealedMatchEntry,
    /// Whether the last scan of the feed found it below the threshold.
    pub pending: bool,
    /// How deep the transaction is now, when the chain was asked and
    /// answered.
    pub num_confirmations: Option<u64>,
}

fn pad_r(s: &str, n: usize) -> String {
    if s.len() >= n {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(n - s.len()))
    }
}

fn pad_l(s: &str, n: usize) -> String {
    if s.len() >= n {
        s.to_string()
    } else {
        format!("{}{s}", " ".repeat(n - s.len()))
    }
}

/// Print the rows as a table on stdout, in the order given.
///
/// # Errors
///
/// Returns [`CliError`] when stdout cannot be written.
pub fn render_inbox_list_human(rows: &[InboxRow<'_>]) -> Result<(), CliError> {
    if rows.is_empty() {
        outln!("(no matches; run 'cardanowall inbox sync' to scan a gateway's feed)")?;
        return Ok(());
    }

    outln!(
        "{}  {}  {}  {}  {}  {}  FEED",
        pad_r("TX_HASH", COL_TX),
        pad_r("ITEM", COL_ITEM),
        pad_r("SLOT", COL_SLOT),
        pad_r("FIRST_SEEN", COL_FIRST_SEEN),
        pad_r("CONFIRMS", COL_CONFIRMS),
        pad_r("STATUS", COL_STATUS),
    )?;

    let mut any_stated = false;
    for row in rows {
        let confirms = match row.num_confirmations {
            Some(depth) => depth.to_string(),
            None => {
                any_stated = true;
                format!("{}*", row.entry.num_confirmations_at_first_seen)
            }
        };
        outln!(
            "{}  {}  {}  {}  {}  {}  {}",
            // The bookmark is a file on disk; what it holds is shown escaped.
            pad_r(&Foreign::from(&row.entry.tx_hash).to_string(), COL_TX),
            pad_l(&row.entry.item_idx.to_string(), COL_ITEM),
            pad_l(&row.entry.slot_idx.to_string(), COL_SLOT),
            pad_r(
                &Foreign::from(&row.entry.first_seen).to_string(),
                COL_FIRST_SEEN
            ),
            pad_l(&confirms, COL_CONFIRMS),
            pad_r(
                if row.pending { "pending" } else { "confirmed" },
                COL_STATUS
            ),
            Foreign::from(row.feed),
        )?;
    }

    if any_stated {
        outln!(
            "(* the depth the feed stated when the match was first seen; pass --refresh to ask \
             the chain)"
        )?;
    }
    Ok(())
}
