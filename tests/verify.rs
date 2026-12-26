//! `cardanowall verify` integration tests.
//!
//! The exit-code contract (`0` valid / `1` integrity / `2` network / `3` pending
//! / `4` CLI input) is a public UX promise. These tests pin it four ways:
//!
//! 1. **Corpus replay** — for every captured mainnet record, drive the SDK
//!    verifier with a deterministic mock transport and confirm the CLI's
//!    verdict → exit-code mapping reproduces the golden report's `exitCode`. The
//!    same replay asserts service-independence: no call ever reaches a
//!    deny-listed host.
//! 2. **Network-class replay** — an NXDOMAIN-style transport that fails every
//!    gateway call yields an `unverifiable` verdict and exit `2`, with no
//!    deny-listed egress.
//! 3. **CLI-input cases** — bad tx hash, unparseable gateway URL, bad threshold,
//!    and an unknown subcommand all exit `4`, driven through the real arg parser.
//! 4. **The binary against a stub of the network**: what a record that
//!    comes without its transaction is answered, and the options that bound
//!    a run.

mod common;

use std::collections::HashMap;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Mutex;

use cardanowall::poe_standard::{ItemEntry, PoeRecord};
use common::chain::{
    ar, body_of, item_of, record_of, signed_by, tx_carrying, wallet_signed_record, BoundTo,
    StubChain,
};
use common::stub_gateway::isolated_cli;

use cardanowall::verifier::fetch::{
    FetchTransport, OutboundError, TransportAnswer, TransportRequest,
};
use cardanowall::verifier::{verify_tx, Decryption, VerifyTxInput};
use cardanowall_cli::commands::verify::exit_code_for_report;

const KOIOS_URL: &str = "https://api.koios.rest/api/v1";
const CONFORMANCE_DENY: [&str; 4] = [
    "operator.example",
    "*.operator.example",
    "localhost",
    "127.0.0.1",
];

// ---------------------------------------------------------------------------
// Mock transport (mirrors the SDK corpus harness)
// ---------------------------------------------------------------------------

struct MockTransport {
    tx_cbor_body: Option<Vec<u8>>,
    tx_info_body: Option<Vec<u8>>,
    tip_body: Option<Vec<u8>>,
    bf_tx_cbor_body: Option<Vec<u8>>,
    bf_tx_body: Option<Vec<u8>>,
    bf_blocks_latest_body: Option<Vec<u8>>,
    arweave: HashMap<String, Vec<u8>>,
    misses: Mutex<Vec<String>>,
}

fn compact_json(value: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(value).expect("corpus capture re-serialises")
}

impl MockTransport {
    fn from_corpus_record(record: &serde_json::Value) -> Self {
        let captures = &record["captured_gateway_responses"];
        let capture = |key: &str| captures.get(key).map(compact_json);
        let mut arweave = HashMap::new();
        if let Some(map) = captures
            .get("arweave_responses")
            .and_then(serde_json::Value::as_object)
        {
            for (ar_tx_id, hex_str) in map {
                if let Some(hex) = hex_str.as_str() {
                    if let Ok(bytes) = hex::decode(hex) {
                        arweave.insert(format!("https://arweave.net/{ar_tx_id}"), bytes);
                    }
                }
            }
        }
        Self {
            tx_cbor_body: capture("koios_tx_cbor"),
            tx_info_body: capture("koios_tx_info"),
            tip_body: capture("koios_tip"),
            bf_tx_cbor_body: capture("blockfrost_tx_cbor"),
            bf_tx_body: capture("blockfrost_tx"),
            bf_blocks_latest_body: capture("blockfrost_blocks_latest"),
            arweave,
            misses: Mutex::new(Vec::new()),
        }
    }

    fn ok(bytes: &[u8]) -> Result<TransportAnswer, OutboundError> {
        Ok(TransportAnswer::new(200, bytes.to_vec()))
    }
}

impl FetchTransport for MockTransport {
    fn fetch(
        &self,
        url: &str,
        _request: &TransportRequest,
    ) -> Result<TransportAnswer, OutboundError> {
        if url.ends_with("/tx_cbor") {
            if let Some(b) = &self.tx_cbor_body {
                return Self::ok(b);
            }
        } else if url.ends_with("/tx_info") {
            if let Some(b) = &self.tx_info_body {
                return Self::ok(b);
            }
        } else if url.ends_with("/tip") {
            if let Some(b) = &self.tip_body {
                return Self::ok(b);
            }
        } else if url.ends_with("/blocks/latest") {
            if let Some(b) = &self.bf_blocks_latest_body {
                return Self::ok(b);
            }
        } else if url.ends_with("/cbor") && url.contains("/txs/") {
            if let Some(b) = &self.bf_tx_cbor_body {
                return Self::ok(b);
            }
        } else if url.contains("/txs/") {
            if let Some(b) = &self.bf_tx_body {
                return Self::ok(b);
            }
        } else if let Some(bytes) = self.arweave.get(url) {
            return Self::ok(bytes);
        }
        self.misses.lock().unwrap().push(url.to_string());
        Err(OutboundError::Transport {
            url: url.to_string(),
            message: format!("no captured response for {url}"),
        })
    }
}

/// Build the recipient keyring for a corpus record from its
/// `recipient_secret_keys` field (absent for non-sealed records). The keyring
/// is global to the run; per-entry item indices in the corpus identify which
/// item the key was minted for but are not part of the input shape.
fn corpus_decryption_inputs(record: &serde_json::Value) -> Vec<Decryption> {
    record
        .get("recipient_secret_keys")
        .and_then(serde_json::Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .filter_map(|e| {
                    let secret_key =
                        hex::decode(e.get("secret_key").and_then(serde_json::Value::as_str)?)
                            .ok()?;
                    Some(Decryption::Recipient {
                        recipient_secret_key: secret_key,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn load_corpus() -> Vec<serde_json::Value> {
    let path = common::sdk_py_fixtures().join("mainnet-corpus.json");
    let value = common::read_fixture_json(&path);
    value["records"]
        .as_array()
        .expect("corpus.records is an array")
        .clone()
}

/// Collapse the CLI exit-code mapping to its numeric code (`0` on `Ok`).
fn cli_exit_code(report: &cardanowall::verifier::VerifyReport) -> i32 {
    match exit_code_for_report(report) {
        Ok(()) => 0,
        Err(e) => e.code,
    }
}

#[test]
fn corpus_exit_codes_match_golden_through_cli_mapping() {
    let corpus = load_corpus();
    assert!(
        corpus.len() >= 100,
        "corpus truncated: {} records",
        corpus.len()
    );
    let deny: Vec<String> = CONFORMANCE_DENY.iter().map(|s| (*s).to_string()).collect();
    let mut replayed = 0usize;

    for record in &corpus {
        let tx_hash = record["tx_hash"].as_str().expect("tx_hash is a string");
        let transport = MockTransport::from_corpus_record(record);
        let use_blockfrost =
            record.get("provider").and_then(serde_json::Value::as_str) == Some("blockfrost");
        let decryption = corpus_decryption_inputs(record);

        let mut input = VerifyTxInput::new(tx_hash);
        if use_blockfrost {
            input.cardano_gateway_chain = Some(vec![]);
            input.blockfrost_project_id = Some("corpus".to_string());
        } else {
            input.cardano_gateway_chain = Some(vec![KOIOS_URL.to_string()]);
        }
        if !decryption.is_empty() {
            input.decryption = Some(decryption);
        }
        input.deny_hosts = Some(deny.clone());
        input.fetch_outbound = Some(&transport);

        let report = verify_tx(&input).expect("a report");

        // The CLI passes the verifier's verdict-paired exit code straight
        // through; assert it equals the golden report's exitCode.
        let golden_path = common::sdk_ts_fixtures()
            .join("verify-reports")
            .join(format!("{tx_hash}.json"));
        let golden = common::read_fixture_json(&golden_path);
        let expected_exit = golden["exitCode"].as_i64().expect("golden exitCode") as i32;
        assert_eq!(
            cli_exit_code(&report),
            expected_exit,
            "CLI exit-code diverged from golden for tx {tx_hash}"
        );

        // Service-independence: no call ever reached the operator's own host.
        assert!(
            report
                .audit_trail
                .iter()
                .all(|c| !c.url.contains("operator.example")),
            "a call reached a deny-listed host for tx {tx_hash}"
        );
        replayed += 1;
    }
    assert!(replayed >= 100, "only replayed {replayed} corpus records");
}

#[test]
fn corpus_exercises_the_happy_path_end_to_end() {
    // The captured mainnet corpus is the full set of well-formed, sufficiently
    // confirmed records, so every golden is exit-0 (valid). This test pins that
    // the happy path is exercised across the whole corpus (≥100 records); the
    // non-zero classes (1/2/3) are covered by the targeted network / deny-host
    // cases below and by the SDK's own pipeline unit tests.
    let corpus = load_corpus();
    assert!(corpus.len() >= 100, "corpus truncated: {}", corpus.len());
    for record in &corpus {
        let tx_hash = record["tx_hash"].as_str().unwrap();
        let golden = common::read_fixture_json(
            &common::sdk_ts_fixtures()
                .join("verify-reports")
                .join(format!("{tx_hash}.json")),
        );
        assert_eq!(
            golden["exitCode"].as_i64().unwrap(),
            0,
            "golden for {tx_hash} is not exit-0; the corpus-replay test must cover its class"
        );
    }
}

#[test]
fn network_failure_maps_to_exit_2_with_service_independence() {
    // An NXDOMAIN / connection-refused transport: every gateway call fails. The
    // verifier exhausts the chain → unverifiable verdict → network class
    // (exit 2). No call may reach a deny-listed host.
    struct NxdomainTransport {
        seen: Mutex<Vec<String>>,
    }
    impl FetchTransport for NxdomainTransport {
        fn fetch(
            &self,
            url: &str,
            _request: &TransportRequest,
        ) -> Result<TransportAnswer, OutboundError> {
            self.seen.lock().unwrap().push(url.to_string());
            Err(OutboundError::Transport {
                url: url.to_string(),
                message: "nodename nor servname provided, or not known".to_string(),
            })
        }
    }
    let transport = NxdomainTransport {
        seen: Mutex::new(Vec::new()),
    };
    let mut input = VerifyTxInput::new("ab".repeat(32));
    input.cardano_gateway_chain = Some(vec![KOIOS_URL.to_string()]);
    input.deny_hosts = Some(CONFORMANCE_DENY.iter().map(|s| (*s).to_string()).collect());
    input.fetch_outbound = Some(&transport);

    let report = verify_tx(&input).expect("a report");
    assert_eq!(cli_exit_code(&report), 2, "network failure must exit 2");
    assert!(
        report
            .audit_trail
            .iter()
            .all(|c| !c.url.contains("operator.example")),
        "a call reached a deny-listed host"
    );
}

#[test]
fn deny_host_violation_maps_to_exit_1() {
    // Pointing the gateway at the operator's own host trips the deny-host short
    // circuit before any transport call: a service-independence violation, which
    // is integrity-class (exit 1).
    struct UnusedTransport;
    impl FetchTransport for UnusedTransport {
        fn fetch(
            &self,
            url: &str,
            _request: &TransportRequest,
        ) -> Result<TransportAnswer, OutboundError> {
            panic!("transport must not be called: {url}");
        }
    }
    let transport = UnusedTransport;
    let mut input = VerifyTxInput::new("cd".repeat(32));
    input.cardano_gateway_chain = Some(vec!["https://api.operator.example/v1".to_string()]);
    input.deny_hosts = Some(CONFORMANCE_DENY.iter().map(|s| (*s).to_string()).collect());
    input.fetch_outbound = Some(&transport);

    let report = verify_tx(&input).expect("a report");
    assert_eq!(
        cli_exit_code(&report),
        1,
        "deny-host violation must be integrity-class (exit 1)"
    );
}

// ---------------------------------------------------------------------------
// CLI-input cases (exit 4), driven through the real arg parser.
// ---------------------------------------------------------------------------

/// Drive the CLI through its real arg parser from `&str` args.
fn run_cli(args: &[&str]) -> i32 {
    cardanowall_cli::run(args.iter().map(|s| s.to_string()))
}

#[test]
fn malformed_tx_hash_exits_4() {
    assert_eq!(run_cli(&["cardanowall", "verify", "not-a-hex"]), 4);
}

#[test]
fn unparseable_gateway_url_exits_4() {
    let tx = "0".repeat(64);
    assert_eq!(
        run_cli(&["cardanowall", "verify", &tx, "--gateway", "not-a-url"]),
        4
    );
}

#[test]
fn bad_threshold_exits_4() {
    let tx = "0".repeat(64);
    assert_eq!(
        run_cli(&["cardanowall", "verify", &tx, "--threshold", "banana"]),
        4
    );
}

#[test]
fn unknown_subcommand_exits_4() {
    assert_eq!(run_cli(&["cardanowall", "no-such-subcommand"]), 4);
}

#[test]
fn help_and_version_exit_0() {
    assert_eq!(run_cli(&["cardanowall", "--help"]), 0);
    assert_eq!(run_cli(&["cardanowall", "--version"]), 0);
}

// ---------------------------------------------------------------------------
// The binary against a stub of the network.
// ---------------------------------------------------------------------------

const DEEP: u64 = 20;

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn json_of(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", text(&output.stdout)))
}

fn exit_of(output: &Output) -> i32 {
    output.status.code().expect("an exit status")
}

/// The binary in a directory of its own, with an empty configuration file.
fn cli_in(dir: &Path) -> Command {
    std::fs::write(dir.join("config.toml"), "").unwrap();
    isolated_cli(dir)
}

/// `verify <tx>` reading the chain and the content from the stub.
fn verify_on(dir: &Path, chain: &StubChain, tx_hash: &str) -> Command {
    let mut command = cli_in(dir);
    command.args([
        "verify",
        tx_hash,
        "--cardano-gateway",
        &chain.url(),
        "--arweave-gateway",
        &chain.url(),
        "--deny-hosts-replace",
    ]);
    command
}

/// `verify --record` over the bytes of `record`, written as hex text.
fn verify_record(dir: &Path, record_body: &[u8]) -> Command {
    std::fs::write(dir.join("record.hex"), hex::encode(record_body)).unwrap();
    let mut command = cli_in(dir);
    command.args(["verify", "--record", "record.hex"]);
    command
}

fn hash_only_record() -> PoeRecord {
    record_of(vec![item_of(b"a document", &[])])
}

#[test]
fn a_record_without_its_transaction_is_never_called_valid() {
    let dir = tempfile::tempdir().unwrap();
    let record = signed_by(hash_only_record(), &[0x11; 32]);

    let output = verify_record(dir.path(), &body_of(&record))
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 3, "{}", text(&output.stderr));
    let document = json_of(&output);
    assert_eq!(document["disposition"], "record_only");
    assert_eq!(document["exitCode"], 3);
    assert_eq!(document["issues"], serde_json::json!([]));
    // The signature was checked all the same.
    assert_eq!(document["signatures"][0]["verdict"], "valid");
    // Nothing reads like a fact about a chain, and no verdict is given.
    for absent in [
        "verdict",
        "txHash",
        "confirmationDepth",
        "confirmationThreshold",
        "block_time",
        "block_slot",
        "chainFactSources",
        "claimed",
    ] {
        assert_eq!(document.get(absent), None, "{absent}");
    }

    let output = verify_record(dir.path(), &body_of(&record))
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 3, "{}", text(&output.stderr));
    let transcript = text(&output.stdout);
    assert!(
        transcript.contains("the record is well-formed, the blockchain was not checked"),
        "{transcript}"
    );
    assert!(
        !transcript.lines().any(|line| line.starts_with("Verdict")),
        "{transcript}"
    );
}

/// A record file is on no network. The network of the run is named only
/// where it decided something: a wallet signature is held against the
/// address of its key on that network.
#[test]
fn a_record_file_is_on_no_network_unless_a_signature_was_judged_by_one() {
    let dir = tempfile::tempdir().unwrap();
    let answers = |record: &PoeRecord, more: &[&str]| {
        let json = verify_record(dir.path(), &body_of(record))
            .args(more)
            .arg("--json")
            .output()
            .unwrap();
        let shown = verify_record(dir.path(), &body_of(record))
            .args(more)
            .output()
            .unwrap();
        (exit_of(&json), json_of(&json), text(&shown.stdout))
    };

    // Unsigned, and signed by an identity key: the network took no part.
    for record in [
        hash_only_record(),
        signed_by(hash_only_record(), &[0x11; 32]),
    ] {
        let (exit, document, transcript) = answers(&record, &["--network", "preprod"]);
        assert_eq!(exit, 3);
        assert_eq!(document.get("network"), None);
        assert_eq!(document.get("networkUsedForSignatures"), None);
        assert!(!transcript.contains("preprod"), "{transcript}");
        assert!(!transcript.contains("Network"), "{transcript}");
    }

    // A wallet signature holds on the network of its address and on no other.
    let by_wallet = wallet_signed_record(&[BoundTo::Mainnet]);
    let (exit, document, transcript) = answers(&by_wallet, &[]);
    assert_eq!(exit, 3);
    assert_eq!(document["signatures"][0]["verdict"], "valid");
    assert_eq!(document.get("network"), None);
    assert_eq!(document["networkUsedForSignatures"], "cardano:mainnet");
    assert!(
        transcript.contains("Network used for signatures: cardano:mainnet"),
        "{transcript}"
    );
    let (exit, document, transcript) = answers(&by_wallet, &["--network", "preprod"]);
    assert_eq!(exit, 1);
    assert_eq!(
        document["signatures"][0]["reason"],
        "WALLET_ADDRESS_MISMATCH"
    );
    assert_eq!(document["networkUsedForSignatures"], "cardano:preprod");
    assert!(
        transcript.contains("Network used for signatures: cardano:preprod"),
        "{transcript}"
    );
}

/// `--pretty` indents the JSON document. Without one it is refused; with
/// `--json` before or after the command it is taken.
#[test]
fn pretty_is_refused_where_no_json_is_printed() {
    let dir = tempfile::tempdir().unwrap();
    let body = body_of(&hash_only_record());

    let output = verify_record(dir.path(), &body)
        .arg("--pretty")
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 4, "{}", text(&output.stderr));
    assert!(output.stdout.is_empty());
    assert!(text(&output.stderr).contains("--pretty has no effect here"));

    let after = verify_record(dir.path(), &body)
        .args(["--pretty", "--json"])
        .output()
        .unwrap();
    let before = cli_in(dir.path())
        .args(["--json", "verify", "--record", "record.hex", "--pretty"])
        .output()
        .unwrap();
    for output in [after, before] {
        assert_eq!(exit_of(&output), 3, "{}", text(&output.stderr));
        assert_eq!(json_of(&output)["disposition"], "record_only");
        assert!(text(&output.stdout).lines().count() > 1, "indented");
    }
}

#[test]
fn a_record_file_with_a_fault_keeps_its_negative_answer() {
    let dir = tempfile::tempdir().unwrap();
    // A signature over other bytes than the record's.
    let mut forged = signed_by(hash_only_record(), &[0x11; 32]);
    forged.items = Some(vec![item_of(b"another document", &[])]);

    let output = verify_record(dir.path(), &body_of(&forged))
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 1, "{}", text(&output.stderr));
    let document = json_of(&output);
    assert_eq!(document["disposition"], "failed");
    assert_eq!(document["exitCode"], 1);
    assert_eq!(document.get("verdict"), None);

    // Bytes that are no record at all.
    let output = verify_record(dir.path(), &[0xa1, 0x00, 0x00])
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 1, "{}", text(&output.stderr));
    assert_eq!(json_of(&output)["disposition"], "failed");
}

#[test]
fn what_the_caller_says_about_the_chain_is_repeated_as_a_claim() {
    let dir = tempfile::tempdir().unwrap();
    let body = body_of(&hash_only_record());
    let claims = ["--block-time", "1700000000", "--slot", "42"];

    // Deep enough by the caller's word: still no more than a sound record.
    let output = verify_record(dir.path(), &body)
        .args(claims)
        .args(["--confirmations", "20", "--json"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 3, "{}", text(&output.stderr));
    let document = json_of(&output);
    assert_eq!(document["disposition"], "record_only");
    assert_eq!(
        document["claimed"],
        serde_json::json!({"confirmations": 20, "block_time": 1_700_000_000u64, "slot": 42})
    );
    assert_eq!(document["confirmationThreshold"], 15);
    for absent in [
        "confirmationDepth",
        "block_time",
        "block_slot",
        "chainFactSources",
    ] {
        assert_eq!(document.get(absent), None, "{absent}");
    }

    // Too shallow by the caller's word: the later checks are not run.
    let output = verify_record(dir.path(), &body)
        .args(["--confirmations", "3", "--json"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 3, "{}", text(&output.stderr));
    let document = json_of(&output);
    assert_eq!(document["disposition"], "pending");
    assert_eq!(document["claimed"], serde_json::json!({"confirmations": 3}));

    // A threshold is held against a claimed depth, and there is none.
    let output = verify_record(dir.path(), &body)
        .args(["--threshold", "30"])
        .output()
        .unwrap();
    let stderr = text(&output.stderr);
    assert_eq!(exit_of(&output), 4, "{stderr}");
    assert!(
        stderr.contains("--threshold has no effect here"),
        "{stderr}"
    );
    let output = verify_record(dir.path(), &body)
        .args(["--threshold", "30", "--confirmations", "20", "--json"])
        .output()
        .unwrap();
    assert_eq!(json_of(&output)["disposition"], "pending");

    // A person reads the claims under a heading that calls them claims.
    let output = verify_record(dir.path(), &body)
        .args(claims)
        .output()
        .unwrap();
    let transcript = text(&output.stdout);
    let lines: Vec<&str> = transcript.lines().collect();
    let heading = lines
        .iter()
        .position(|line| *line == "Claimed by the caller, not checked:")
        .unwrap_or_else(|| panic!("{transcript}"));
    assert_eq!(lines[heading + 1].trim(), "block time:     1700000000");
    assert_eq!(lines[heading + 2].trim(), "block slot:     42");
    assert!(
        !lines.iter().any(|line| line.starts_with("Block time")),
        "{transcript}"
    );
}

#[test]
fn a_record_file_asks_no_explorer_and_a_transaction_takes_no_claim() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let record = hash_only_record();
    let tx_hash = chain.add_record(&record, DEEP);

    let output = verify_record(dir.path(), &body_of(&record))
        .args(["--cardano-gateway", &chain.url()])
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 4, "{}", text(&output.stderr));
    assert!(output.stdout.is_empty());

    let output = verify_on(dir.path(), &chain, &tx_hash)
        .args(["--confirmations", "100"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 4, "{}", text(&output.stderr));
    assert!(output.stdout.is_empty());
    assert!(chain.requests().is_empty());
}

#[test]
fn a_transaction_several_explorers_must_agree_on_is_asked_of_each() {
    let dir = tempfile::tempdir().unwrap();
    let (first, second) = (StubChain::start(), StubChain::start());
    let (tx_hash, tx) = tx_carrying(&body_of(&hash_only_record()), 0);
    first.add_tx(&tx_hash, &tx, DEEP);
    second.add_tx(&tx_hash, &tx, DEEP);

    // More explorers asked for than there are: nobody is asked.
    let output = verify_on(dir.path(), &first, &tx_hash)
        .args(["--min-explorers", "2", "--json"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 4, "{}", text(&output.stderr));
    assert!(first.requests().is_empty());

    let output = verify_on(dir.path(), &first, &tx_hash)
        .args(["--cardano-gateway", &second.url()])
        .args(["--min-explorers", "2", "--json"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    let document = json_of(&output);
    assert_eq!(document["verdict"], "valid");
    assert_eq!(
        document["chainFactSources"].as_array().map(Vec::len),
        Some(2)
    );
    assert_eq!(first.explorer_requests("tx_cbor").len(), 1);
    assert_eq!(second.explorer_requests("tx_cbor").len(), 1);

    // One of the two no longer has it: the run cannot say.
    second.take_explorer_down();
    let output = verify_on(dir.path(), &first, &tx_hash)
        .args(["--cardano-gateway", &second.url()])
        .args(["--min-explorers", "2", "--json"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 2, "{}", text(&output.stderr));
    assert_eq!(json_of(&output)["verdict"], "unverifiable");
}

#[test]
fn the_bytes_a_run_may_fetch_are_bounded_per_fetch_and_in_all() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    // Larger than anything an explorer answers with: the ceiling of one
    // fetch holds for an explorer's answer as well.
    let (one, two) = (vec![0x41u8; 8192], vec![0x42u8; 8192]);
    chain.serve_ar('a', &one);
    chain.serve_ar('b', &two);
    let record = record_of(vec![item_of(&one, &[ar('a')]), item_of(&two, &[ar('b')])]);
    let tx_hash = chain.add_record(&record, DEEP);
    let run = |extra: &[&str]| {
        let output = verify_on(dir.path(), &chain, &tx_hash)
            .args(extra)
            .arg("--json")
            .output()
            .unwrap();
        (exit_of(&output), text(&output.stderr), json_of(&output))
    };
    let codes = |document: &serde_json::Value| -> Vec<String> {
        document["issues"]
            .as_array()
            .unwrap()
            .iter()
            .map(|issue| issue["code"].as_str().unwrap().to_string())
            .collect()
    };

    let (exit, stderr, document) = run(&[]);
    assert_eq!(exit, 0, "{stderr}");
    assert_eq!(document["items"][1]["contentCheck"], "checked");

    // Room for one of the two in all: the second is given up, and that says
    // nothing against the record.
    let (exit, stderr, document) = run(&["--max-total-fetch-bytes", "12000"]);
    assert_eq!(exit, 2, "{stderr}");
    assert_eq!(document["items"][0]["contentCheck"], "checked");
    assert_eq!(document["items"][1]["contentCheck"], "not_checked");
    assert_eq!(codes(&document), ["CONTENT_FETCH_LIMIT_EXCEEDED"]);

    // No room for either in one fetch.
    let (exit, stderr, document) = run(&["--max-fetch-bytes", "4096"]);
    assert_eq!(exit, 2, "{stderr}");
    let over_the_limit = codes(&document)
        .iter()
        .filter(|code| *code == "CONTENT_FETCH_LIMIT_EXCEEDED")
        .count();
    assert_eq!(over_the_limit, 2);
    assert_eq!(document["items"][0]["contentCheck"], "not_checked");
    assert_eq!(document["items"][1]["contentCheck"], "not_checked");
}

#[test]
fn a_run_that_may_take_no_time_is_refused_before_anybody_is_asked() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let tx_hash = chain.add_record(&hash_only_record(), DEEP);

    let output = verify_on(dir.path(), &chain, &tx_hash)
        .args(["--timeout", "0"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 4, "{}", text(&output.stderr));
    assert!(chain.requests().is_empty());

    let output = verify_on(dir.path(), &chain, &tx_hash)
        .args(["--timeout", "30"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
}

#[test]
fn an_ipfs_path_with_an_escape_sequence_never_reaches_the_terminal() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    // An escape sequence, a bidirectional override and a forged line in the
    // path of a storage URI the verifier goes on to fetch.
    let hostile = "ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/\u{1b}[2J\u{202e}\nVerdict: valid";
    let record = record_of(vec![ItemEntry {
        hashes: vec![("sha2-256".to_string(), vec![0x11; 32])],
        uris: Some(vec![hostile.to_string()]),
        enc: None,
    }]);
    let tx_hash = chain.add_record(&record, DEEP);

    for json in [false, true] {
        let mut command = verify_on(dir.path(), &chain, &tx_hash);
        command.args(["--ipfs-gateway", &chain.url()]);
        if json {
            command.arg("--json");
        }
        let output = command.output().unwrap();
        // Whatever the verifier makes of such a URI, it is not `valid`.
        assert_ne!(exit_of(&output), 0);
        for (name, stream) in [("stdout", &output.stdout), ("stderr", &output.stderr)] {
            let shown = text(stream);
            assert!(
                !shown.contains('\u{1b}') && !shown.contains('\u{202e}'),
                "{name} carries the control characters of the record: {shown:?}"
            );
            assert!(
                !shown.lines().any(|line| line == "Verdict: valid"),
                "{name} carries the forged line of the record"
            );
        }
        // The URI is shown, with the escape character spelled out.
        let stdout = text(&output.stdout);
        assert!(
            stdout.contains(if json { "\\u001b[2J" } else { "\\u{1b}[2J" }),
            "{stdout}"
        );
    }
}
