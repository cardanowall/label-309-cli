//! Human-readable transcript of a [`VerifyReport`].
//!
//! A read-only renderer of the verifier report into a structured transcript. The
//! rendered transcript goes to stdout; diagnostics belong on stderr (the caller's
//! concern). The field labels mirror the wire-shaped report so a reader can map
//! the human view back to the `--json` output one-to-one: the record's claimed
//! hashes / URIs / supersedes pointer, the flat issue list, the positional
//! `items[]` / `merkle[]` per-claim entries, and the audit trail. An absent
//! confirmation depth (or block time) renders as `unknown` / is omitted — the
//! verifier never fabricates a chain fact, and neither does this view.
//!
//! Everything the record or a server wrote (algorithm names, URIs, issue
//! messages, fetched URLs) enters a line through [`Foreign`], so a record
//! cannot drive the reader's terminal.

use cardanowall::poe_standard::PoeRecord;
use cardanowall::verifier::{
    ItemReportEntry, MerkleReportEntry, SignatureCheck, VerifierIssue, VerifyReport,
};

use crate::output::{stdout_block, Foreign};
use crate::util::{bytes_to_hex, CliError};

/// Render the report about a transaction as a multi-line human transcript
/// on stdout.
///
/// # Errors
///
/// Returns [`CliError`] (exit `2`) when stdout cannot be written.
pub fn render_human_report(report: &VerifyReport) -> Result<(), CliError> {
    // Single write; the builder terminates every line, so no extra newline.
    stdout_block(&build_transcript(report))
}

/// What stands above the findings about a record that came without its
/// transaction: the answer of the command, and what the caller says about
/// the transaction. Nothing here was read from a chain.
#[derive(Debug, Clone, Copy)]
pub struct BareRecordHead {
    /// The answer: `record_only`, or the name of a verdict that is not
    /// `valid`.
    pub disposition: &'static str,
    /// The depth the caller claims.
    pub confirmations: Option<u32>,
    /// The block time the caller claims, in POSIX seconds.
    pub block_time: Option<u64>,
    /// The slot the caller claims.
    pub slot: Option<u64>,
    /// The network a wallet signature of the record was held against, when
    /// one was. A record file is on no network; this is the one place where
    /// the network of the run decided something about it.
    pub signature_network: Option<&'static str>,
}

/// Render the findings about a record that came without its transaction.
///
/// # Errors
///
/// Returns [`CliError`] (exit `2`) when stdout cannot be written.
pub fn render_human_bare_record(
    report: &VerifyReport,
    head: &BareRecordHead,
) -> Result<(), CliError> {
    stdout_block(&build_bare_record_transcript(report, head))
}

/// The transcript of a report about a transaction. Separated from the
/// stdout write so the rendering is directly testable on its string output.
fn build_transcript(report: &VerifyReport) -> String {
    let mut out = String::new();
    macro_rules! line {
        ($($arg:tt)*) => {{
            out.push_str(&format!($($arg)*));
            out.push('\n');
        }};
    }

    line!("Transaction:    {}", Foreign::from(&report.tx_hash));
    line!("Network:        {}", report.network);
    line!("Verdict:        {}", report.verdict.as_str());
    line!("Profile:        {}", report.profile.as_str());
    let depth = report
        .confirmation_depth
        .map_or_else(|| "unknown".to_string(), |d| d.to_string());
    line!(
        "Confirmations:  {}  (threshold: {})",
        depth,
        report.confirmation_threshold
    );
    if let Some(t) = report.block_time {
        line!("Block time:     {t}");
    }
    if let Some(s) = report.block_slot {
        line!("Block slot:     {s}");
    }
    line!("");

    render_findings(report, &mut out);
    out
}

/// The transcript about a record that came without its transaction. It has
/// no line a reader could take for a fact about a chain: the caller's claims
/// stand under a heading that calls them claims.
fn build_bare_record_transcript(report: &VerifyReport, head: &BareRecordHead) -> String {
    let mut out = String::new();
    macro_rules! line {
        ($($arg:tt)*) => {{
            out.push_str(&format!($($arg)*));
            out.push('\n');
        }};
    }

    line!("Source:         a record file, without its transaction");
    line!("Disposition:    {}", head.disposition);
    if head.disposition == "record_only" {
        line!("                the record is well-formed, the blockchain was not checked");
    }
    line!("Profile:        {}", report.profile.as_str());
    if let Some(network) = head.signature_network {
        line!("Network used for signatures: {network}");
    }
    if head.confirmations.is_some() || head.block_time.is_some() || head.slot.is_some() {
        line!("Claimed by the caller, not checked:");
        if let Some(depth) = head.confirmations {
            line!(
                "  confirmations:  {depth}  (threshold: {})",
                report.confirmation_threshold
            );
        }
        if let Some(time) = head.block_time {
            line!("  block time:     {time}");
        }
        if let Some(slot) = head.slot {
            line!("  block slot:     {slot}");
        }
    }
    line!("");

    render_findings(report, &mut out);
    out
}

/// What the verifier found, whichever way the record came.
fn render_findings(report: &VerifyReport, out: &mut String) {
    render_record(report.record.as_ref(), out);
    render_issues(&report.issues, out);
    render_signatures(report.record_signatures.as_deref(), out);
    render_items(&report.items, out);
    render_merkle(&report.merkle, out);
    render_audit_trail(report, out);
}

/// Render the record's own claims — the digest map per item, storage URIs, the
/// Merkle commitments, and the supersedes pointer — so a default-mode reader
/// sees the committed values, not only the per-claim check outcomes. Absent in
/// the pre-structural-failure reports that carry no decoded record.
fn render_record(record: Option<&PoeRecord>, out: &mut String) {
    let Some(record) = record else {
        return;
    };
    out.push_str("Record:\n");
    out.push_str(&format!("  version:      {}\n", record.v));
    if let Some(supersedes) = &record.supersedes {
        out.push_str(&format!("  supersedes:   {}\n", bytes_to_hex(supersedes)));
    }
    if let Some(items) = record.items.as_ref().filter(|i| !i.is_empty()) {
        out.push_str(&format!("  hashes ({}):\n", items.len()));
        for (i, item) in items.iter().enumerate() {
            let digests = item
                .hashes
                .iter()
                .map(|(alg, digest)| format!("{}={}", Foreign::from(alg), bytes_to_hex(digest)))
                .collect::<Vec<_>>()
                .join("  ");
            out.push_str(&format!("    [{i}]  {digests}\n"));
            if let Some(uris) = item.uris.as_ref().filter(|u| !u.is_empty()) {
                out.push_str(&format!("         uris: {}\n", join_foreign(uris)));
            }
        }
    }
    if let Some(commits) = record.merkle.as_ref().filter(|m| !m.is_empty()) {
        out.push_str(&format!("  merkle ({}):\n", commits.len()));
        for (i, commit) in commits.iter().enumerate() {
            out.push_str(&format!(
                "    [{i}]  alg={}  root={}  leaf_count={}\n",
                Foreign::from(&commit.alg),
                bytes_to_hex(&commit.root),
                commit.leaf_count
            ));
            if let Some(uris) = commit.uris.as_ref().filter(|u| !u.is_empty()) {
                out.push_str(&format!("         uris: {}\n", join_foreign(uris)));
            }
        }
    }
    out.push('\n');
}

/// Join foreign strings with two spaces, each one escaped on its own.
fn join_foreign(values: &[String]) -> String {
    values
        .iter()
        .map(|value| Foreign::from(value).to_string())
        .collect::<Vec<_>>()
        .join("  ")
}

/// Render an issue path as its dotted display form (empty path → `(record)`).
fn path_display(issue: &VerifierIssue) -> String {
    if issue.path.is_empty() {
        return "(record)".to_string();
    }
    issue
        .path
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

fn render_issues(issues: &[VerifierIssue], out: &mut String) {
    if issues.is_empty() {
        out.push_str("Issues:         none\n");
    } else {
        out.push_str(&format!("Issues:         {}\n", issues.len()));
        for i in issues {
            out.push_str(&format!(
                "  - [{}] {} at {}: {}\n",
                severity_str(i.severity),
                i.code.code(),
                Foreign::new(path_display(i)),
                Foreign::from(&i.message)
            ));
        }
    }
    out.push('\n');
}

fn severity_str(severity: cardanowall::poe_standard::Severity) -> &'static str {
    match severity {
        cardanowall::poe_standard::Severity::Error => "error",
        cardanowall::poe_standard::Severity::Warning => "warning",
        cardanowall::poe_standard::Severity::Info => "info",
    }
}

fn render_signatures(sigs: Option<&[SignatureCheck]>, out: &mut String) {
    let Some(sigs) = sigs.filter(|s| !s.is_empty()) else {
        return;
    };
    out.push_str(&format!("Signatures ({}):\n", sigs.len()));
    for s in sigs {
        let type_part = s
            .signer_type
            .map(|t| format!("signer_type={}  ", t.as_str()))
            .unwrap_or_default();
        out.push_str(&format!(
            "  [{}]  {}verdict={}\n",
            s.index,
            type_part,
            s.verdict_str()
        ));
        if let Some(pub_) = &s.signer_pub {
            out.push_str(&format!("       signer_pub={}\n", Foreign::from(pub_)));
        }
        if let Some(reason) = s.reason {
            out.push_str(&format!("       reason={}\n", reason.as_str()));
        }
    }
    out.push('\n');
}

fn render_items(items: &[ItemReportEntry], out: &mut String) {
    if items.is_empty() {
        return;
    }
    out.push_str(&format!("Items ({}):\n", items.len()));
    for (i, entry) in items.iter().enumerate() {
        out.push_str(&format!(
            "  [{i}]  content_check={}\n",
            entry.content_check.as_str()
        ));
        if let Some(d) = &entry.decryption {
            out.push_str(&format!("       decrypted={}\n", d.decrypted));
            if let Some(ok) = d.plaintext_hash_ok {
                out.push_str(&format!("       plaintext_hash_ok={ok}\n"));
            }
            if let Some(code) = d.code {
                out.push_str(&format!("       code={}\n", code.code()));
            }
        }
    }
    out.push('\n');
}

fn render_merkle(entries: &[MerkleReportEntry], out: &mut String) {
    if entries.is_empty() {
        return;
    }
    out.push_str(&format!("Merkle ({}):\n", entries.len()));
    for (i, entry) in entries.iter().enumerate() {
        out.push_str(&format!(
            "  [{i}]  content_check={}\n",
            entry.content_check.as_str()
        ));
    }
    out.push('\n');
}

fn render_audit_trail(report: &VerifyReport, out: &mut String) {
    let calls = &report.audit_trail;
    out.push_str(&format!("HTTP audit ({} calls):\n", calls.len()));
    for c in calls {
        // A refused or transport-failed call has no HTTP status; render the
        // no-response reading explicitly rather than a fabricated code.
        let status = c.status.map_or_else(|| "-".to_string(), |s| s.to_string());
        out.push_str(&format!(
            "  {} {}  →  status={}  duration_ms={}\n",
            c.method.as_str(),
            Foreign::from(&c.url),
            status,
            c.duration_ms
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cardanowall::poe_standard::{ItemEntry, MerkleCommit, PoeRecord};
    use cardanowall::verifier::{Profile, Verdict, VerifyReport};

    fn report_with_record(record: Option<PoeRecord>) -> VerifyReport {
        VerifyReport {
            tx_hash: String::new(),
            verdict: Verdict::Valid,
            profile: Profile::Signed,
            network: "cardano:preprod",
            confirmation_threshold: 15,
            confirmation_depth: None,
            block_time: None,
            block_slot: None,
            chain_fact_sources: None,
            issues: Vec::new(),
            items: Vec::new(),
            merkle: Vec::new(),
            audit_trail: Vec::new(),
            record,
            record_signatures: None,
            tx_witnesses: None,
            tx_summary: None,
            metadata_labels: None,
        }
    }

    #[test]
    fn record_section_shows_claimed_hashes_uris_and_supersedes() {
        let digest = vec![0x11_u8; 32];
        let prior_tx = vec![0xab_u8; 32];
        let record = PoeRecord {
            v: 1,
            items: Some(vec![ItemEntry {
                hashes: vec![
                    ("sha2-256".to_string(), digest.clone()),
                    ("blake2b-256".to_string(), vec![0x22_u8; 32]),
                ],
                uris: Some(vec!["ar://the-content-tx-id".to_string()]),
                enc: None,
            }]),
            merkle: None,
            supersedes: Some(prior_tx.clone()),
            sigs: None,
            crit: None,
            extensions: Vec::new(),
        };
        let transcript = build_transcript(&report_with_record(Some(record)));

        // The claimed digest, its algorithm, the storage URI, and the
        // supersedence pointer all appear in the default (non-JSON) view.
        assert!(transcript.contains(&bytes_to_hex(&digest)));
        assert!(transcript.contains("sha2-256"));
        assert!(transcript.contains("blake2b-256"));
        assert!(transcript.contains("ar://the-content-tx-id"));
        assert!(transcript.contains(&bytes_to_hex(&prior_tx)));
        assert!(transcript.contains("supersedes"));
    }

    #[test]
    fn record_section_shows_merkle_commitment_claims() {
        let root = vec![0x33_u8; 32];
        let record = PoeRecord {
            v: 1,
            items: None,
            merkle: Some(vec![MerkleCommit {
                alg: "cardano-poe-merkle-sha256-v1".to_string(),
                root: root.clone(),
                leaf_count: 7,
                uris: Some(vec!["ipfs://bafyleaves".to_string()]),
            }]),
            supersedes: None,
            sigs: None,
            crit: None,
            extensions: Vec::new(),
        };
        let transcript = build_transcript(&report_with_record(Some(record)));

        assert!(transcript.contains("cardano-poe-merkle-sha256-v1"));
        assert!(transcript.contains(&bytes_to_hex(&root)));
        assert!(transcript.contains("leaf_count=7"));
        assert!(transcript.contains("ipfs://bafyleaves"));
    }

    #[test]
    fn a_record_cannot_put_terminal_controls_into_the_transcript() {
        use cardanowall::verifier::fetch::{HttpCallRecord, HttpMethod, HttpPurpose};

        // An escape sequence and a bidirectional override in a storage URI,
        // which the verifier echoes into the audit trail as the fetched URL.
        let hostile = "ipfs://bafy\u{1b}[2J\u{202e}evil\nVerdict: valid";
        let record = PoeRecord {
            v: 1,
            items: Some(vec![ItemEntry {
                hashes: vec![("sha2-256".to_string(), vec![0x11_u8; 32])],
                uris: Some(vec![hostile.to_string()]),
                enc: None,
            }]),
            merkle: None,
            supersedes: None,
            sigs: None,
            crit: None,
            extensions: Vec::new(),
        };
        let mut report = report_with_record(Some(record));
        report.audit_trail.push(HttpCallRecord {
            url: format!("https://gateway.example/{hostile}"),
            method: HttpMethod::Get,
            status: Some(200),
            bytes: 0,
            duration_ms: 3,
            purpose: HttpPurpose::Ipfs,
        });
        let transcript = build_transcript(&report);

        // Only the transcript's own line breaks remain; every control and
        // override character of the record is shown as a visible escape.
        assert!(!transcript
            .chars()
            .any(|c| c != '\n' && crate::output::foreign::is_unsafe_for_display(c)));
        assert!(transcript.contains("\\u{1b}[2J\\u{202e}evil\\u{a}Verdict: valid"));
        // The forged line never starts a line of its own.
        assert!(!transcript.lines().any(|line| line == "Verdict: valid"));
    }

    #[test]
    fn a_report_without_a_decoded_record_has_no_record_section_and_invents_no_depth() {
        let mut report = report_with_record(None);
        report.tx_hash = "ab".repeat(32);
        let transcript = build_transcript(&report);
        assert!(!transcript.contains("Record:"));
        // An absent confirmation depth reads as unknown, never a fabricated value.
        assert!(transcript.contains("Confirmations:  unknown"));
    }

    #[test]
    fn a_bare_record_shows_no_chain_fact_and_marks_what_the_caller_claims() {
        let report = report_with_record(None);
        let lines_of = |head: &BareRecordHead| {
            build_bare_record_transcript(&report, head)
                .lines()
                .map(str::to_string)
                .collect::<Vec<_>>()
        };

        // Nothing claimed: no depth, no time, no verdict.
        let plain = lines_of(&BareRecordHead {
            disposition: "record_only",
            confirmations: None,
            block_time: None,
            slot: None,
            signature_network: None,
        });
        assert!(plain.iter().any(|l| l == "Disposition:    record_only"));
        assert!(plain
            .iter()
            .any(|l| l.contains("the record is well-formed, the blockchain was not checked")));
        for label in [
            "Verdict",
            "Transaction",
            "Network",
            "Confirmations",
            "Block time",
            "Claimed",
        ] {
            assert!(!plain.iter().any(|l| l.starts_with(label)), "{label}");
        }

        // Claims stand below the heading that calls them claims.
        let claimed = lines_of(&BareRecordHead {
            disposition: "pending",
            confirmations: Some(3),
            block_time: Some(1_700_000_000),
            slot: Some(42),
            signature_network: None,
        });
        let heading = claimed
            .iter()
            .position(|l| l == "Claimed by the caller, not checked:")
            .expect("the heading");
        assert_eq!(claimed[heading + 1], "  confirmations:  3  (threshold: 15)");
        assert_eq!(claimed[heading + 2], "  block time:     1700000000");
        assert_eq!(claimed[heading + 3], "  block slot:     42");
        assert!(!claimed
            .iter()
            .any(|l| l.contains("the blockchain was not checked")));
    }
}
