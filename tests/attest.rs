//! End-to-end tests for `attest`, driving the real binary against an
//! in-process stub gateway.
//!
//! The stub records every request, so the assertions pin the wire contract:
//! exact quote sizing for items records, upper-bound sizing for Merkle
//! records, dedup-replay normalization, the order in which money is spent
//! (outputs, permission, quote, price limit, upload, publish), what is left
//! after a publish that was or was not answered, the wait (reached, timed
//! out, not followable), and the determinism of the manifest / root across
//! runs.

mod common;

use std::path::Path;
use std::process::Command;

use cardanowall::hash::sha256;
use cardanowall::merkle::{encode_leaves_list, merkle_root};

use common::stub_gateway::{
    cli, isolated_cli, snapshot_json, stub_ar_uri, stub_tx_hash, PublishBehavior, Refusal,
    SseFrame, StubConfig, StubGateway, NO_SUCH_RECORD, STUB_POE_ID,
};
use common::{captured_record, error_object, read_json, record_files};

/// The paths a manifest lists, in its order.
fn manifest_paths(manifest: &Path) -> Vec<String> {
    read_json(manifest)["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|file| file["path"].as_str().unwrap().to_string())
        .collect()
}

// ---------------------------------------------------------------------------
// 1. Manifest determinism
// ---------------------------------------------------------------------------

#[test]
fn attest_paths_manifest_is_deterministic_and_byte_sorted() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir_all(data.join("sub")).unwrap();
    // Created deliberately out of byte order.
    std::fs::write(data.join("b.txt"), b"bravo").unwrap();
    std::fs::write(data.join("A.txt"), b"alpha-upper").unwrap();
    std::fs::write(data.join("sub/c.bin"), [0u8, 1, 2, 3]).unwrap();

    let run = |manifest: &str, receipt: &str| {
        let stub = StubGateway::start(StubConfig::default());
        let out = cli(&stub, dir.path())
            .args([
                "attest",
                "--paths",
                "data/**/*",
                "--manifest-out",
                manifest,
                "--receipt-out",
                receipt,
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "attest failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run("m1.json", "r1.json");
    run("m2.json", "r2.json");

    // Byte-identical manifests across runs over the identical tree.
    let m1 = std::fs::read(dir.path().join("m1.json")).unwrap();
    let m2 = std::fs::read(dir.path().join("m2.json")).unwrap();
    assert_eq!(m1, m2, "the manifest must be byte-deterministic");

    // Rows are byte-sorted by normalized relative path ('A' < 'a' < 's').
    let manifest = read_json(&dir.path().join("m1.json"));
    assert_eq!(manifest["format"], "label-309-poe-manifest-v1");
    let paths: Vec<&str> = manifest["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    assert_eq!(paths, vec!["data/A.txt", "data/b.txt", "data/sub/c.bin"]);
    // Each row's hash and size describe the real file bytes.
    let first = &manifest["files"][0];
    assert_eq!(first["size"], 11);
    assert_eq!(
        first["sha2_256"].as_str().unwrap(),
        hex::encode(sha256(b"alpha-upper"))
    );

    // Both runs derived the same root.
    let r1 = read_json(&dir.path().join("r1.json"));
    let r2 = read_json(&dir.path().join("r2.json"));
    assert_eq!(r1["merkle"]["root"], r2["merkle"]["root"]);
    assert_eq!(r1["merkle"]["leaf_count"], 3);
}

// ---------------------------------------------------------------------------
// 2. Root correctness against the conformance vectors
// ---------------------------------------------------------------------------

#[test]
fn attest_leaf_mode_reproduces_the_conformance_root() {
    let kat = common::read_fixture_json(
        &common::sdk_py_fixtures().join("merkle/rfc9162-sha256-root-kat.json"),
    );
    let vector = kat["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "4-leaf")
        .expect("the 4-leaf KAT vector exists");
    let leaves: Vec<String> = vector["leaves"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l.as_str().unwrap().to_string())
        .collect();
    let expected_root = vector["root"].as_str().unwrap();

    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let mut cmd = cli(&stub, dir.path());
    cmd.args([
        "attest",
        "--publish",
        "root",
        "--receipt-out",
        "r.json",
        "--json",
    ]);
    for leaf in &leaves {
        cmd.args(["--leaf", leaf]);
    }
    let out = cmd.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "attest failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let receipt = read_json(&dir.path().join("r.json"));
    assert_eq!(receipt["merkle"]["root"].as_str().unwrap(), expected_root);
    assert_eq!(receipt["merkle"]["leaf_count"], 4);
    // Root mode publishes no leaves-list: no upload happened, no ar_uri exists.
    assert!(stub.requests_to("/poe/uploads").is_empty());
    assert!(receipt["merkle"]["ar_uri"].is_null());
}

// ---------------------------------------------------------------------------
// 3. Mode selection: 1 leaf → items, 2 → merkle, --anchor-manifest adds one
// ---------------------------------------------------------------------------

#[test]
fn attest_single_file_publishes_a_plain_items_record() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("only.txt"), b"single artifact").unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args(["attest", "--paths", "only.txt", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    let (_, record) = captured_record(&stub);
    let items = record.items.expect("a 1-leaf attest publishes items[]");
    assert!(record.merkle.is_none(), "one leaf must not build a tree");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].hashes[0].0, "sha2-256");
    assert_eq!(items[0].hashes[0].1, sha256(b"single artifact").to_vec());
}

#[test]
fn attest_sends_nothing_when_the_receipt_cannot_be_written() {
    // The receipt's directory cannot exist: a regular file sits where one of
    // its parents would be. That is found before the first request, so no
    // quote, no upload and no publish reach the gateway.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("only.txt"), b"single artifact").unwrap();
    std::fs::write(dir.path().join("blocker"), b"a file, not a directory").unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args(["attest", "--paths", "only.txt", "--json"])
        .args(["--receipt-out", "blocker/receipts/poe-receipt.json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(
        stub.requests().is_empty(),
        "no request may reach the gateway: {:?}",
        stub.requests()
            .iter()
            .map(|r| r.path.clone())
            .collect::<Vec<_>>()
    );
}

#[test]
fn attest_creates_a_missing_receipt_directory_and_leaves_no_temporary_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("only.txt"), b"single artifact").unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args(["attest", "--paths", "only.txt", "--json"])
        .args(["--receipt-out", "out/receipts/poe-receipt.json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let receipts = dir.path().join("out/receipts");
    assert_eq!(
        read_json(&receipts.join("poe-receipt.json"))["format"],
        "label-309-attest-receipt-v1"
    );
    let names: Vec<_> = std::fs::read_dir(&receipts)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, vec![std::ffi::OsString::from("poe-receipt.json")]);
}

#[test]
fn attest_two_files_publish_a_merkle_record() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.bin"), b"first").unwrap();
    std::fs::write(dir.path().join("b.bin"), b"second").unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args([
            "attest",
            "--paths",
            "a.bin",
            "--paths",
            "b.bin",
            "--publish",
            "root",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    let (_, record) = captured_record(&stub);
    assert!(record.items.is_none());
    let merkle = record.merkle.expect("two leaves publish merkle[]");
    assert_eq!(merkle[0].leaf_count, 2);
    let expected = merkle_root(&[sha256(b"first"), sha256(b"second")]).unwrap();
    assert_eq!(merkle[0].root, expected.to_vec());
}

#[test]
fn attest_anchor_manifest_appends_the_manifest_hash_as_the_final_leaf() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("only.txt"), b"single artifact").unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args([
            "attest",
            "--paths",
            "only.txt",
            "--anchor-manifest",
            "--publish",
            "root",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    // One file + the manifest leaf → a 2-leaf tree, manifest hash LAST.
    let manifest_bytes = std::fs::read(dir.path().join("poe-manifest.json")).unwrap();
    let (_, record) = captured_record(&stub);
    let merkle = record.merkle.expect("--anchor-manifest makes it a tree");
    assert_eq!(merkle[0].leaf_count, 2);
    let expected = merkle_root(&[sha256(b"single artifact"), sha256(&manifest_bytes)]).unwrap();
    assert_eq!(
        merkle[0].root,
        expected.to_vec(),
        "the manifest hash must be the final leaf"
    );
}

/// --supersedes lands in the record's supersedes field.
#[test]
fn attest_supersedes_lands_in_the_record() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args([
            "attest",
            "--leaf",
            &"bb".repeat(32),
            "--leaf",
            &"cc".repeat(32),
            "--publish",
            "root",
            "--supersedes",
            &"1f".repeat(32),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let (_, merkle_record) = captured_record(&stub);
    assert_eq!(merkle_record.supersedes, Some(vec![0x1f; 32]));
    assert!(merkle_record.merkle.is_some());
}

// ---------------------------------------------------------------------------
// 4. Quote sizing: exact for items, upper bound for merkle
// ---------------------------------------------------------------------------

#[test]
fn attest_quotes_items_records_at_their_exact_encoded_length() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args(["attest", "--leaf", &"ab".repeat(32), "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    let quotes = stub.requests_to("/poe/quote");
    assert_eq!(quotes.len(), 1);
    let quote_body = quotes[0].body_json();
    let (record_bytes, _) = captured_record(&stub);
    assert_eq!(
        quote_body["record_bytes"].as_u64().unwrap(),
        record_bytes.len() as u64,
        "an items record is quoted at its exact canonical length"
    );
    assert_eq!(quote_body["file_bytes_total"], 0);
}

#[test]
fn attest_quotes_merkle_records_as_an_upper_bound_with_exact_storage_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let leaves: Vec<[u8; 32]> = (0u8..3).map(|i| sha256(&[i])).collect();
    let stub = StubGateway::start(StubConfig::default());
    let mut cmd = cli(&stub, dir.path());
    cmd.args(["attest", "--json"]);
    for leaf in &leaves {
        cmd.args(["--leaf", &hex::encode(leaf)]);
    }
    let out = cmd.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "attest failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let quote_body = stub.requests_to("/poe/quote")[0].body_json();
    let (record_bytes, _) = captured_record(&stub);
    let quoted = quote_body["record_bytes"].as_u64().unwrap();
    assert!(
        quoted >= record_bytes.len() as u64,
        "the merkle quote ({quoted}) must cover the published record ({})",
        record_bytes.len()
    );
    // The storage side is exact: the canonical leaves-list byte count
    // (pass-through leaves carry no advisory leaf_alg).
    let root = merkle_root(&leaves).unwrap();
    let leaves_list = encode_leaves_list(&leaves, &root, None).unwrap();
    assert_eq!(
        quote_body["file_bytes_total"].as_u64().unwrap(),
        leaves_list.len() as u64
    );
    // Full-tree mode really uploaded the leaves-list once.
    assert_eq!(stub.requests_to("/poe/uploads").len(), 1);
}

/// No request carries an `Idempotency-Key`. A key derived from the bytes makes
/// the gateway repeat its first answer for a day, a passing refusal included,
/// while the same bytes are stored, anchored and paid for once without any
/// key.
#[test]
fn uploads_and_publishes_send_no_idempotency_key() {
    let home = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, home.path())
        .args(["attest", "--leaf", &"ab".repeat(32)])
        .args(["--leaf", &"cd".repeat(32), "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let uploads = stub.requests_to("/poe/uploads");
    assert_eq!(uploads.len(), 1);
    assert_eq!(uploads[0].header("idempotency-key"), None);
    assert_eq!(
        stub.requests_to("/poe/publish")[0].header("idempotency-key"),
        None
    );
}

// ---------------------------------------------------------------------------
// 5. Running again: the gateway recognises the same record bytes
// ---------------------------------------------------------------------------

/// A second run over the same input publishes the same bytes. The gateway
/// answers with the record it has, and the summary says so and shows no
/// price, because nothing was charged.
#[test]
fn attest_of_a_record_the_gateway_has_reports_replayed_and_no_price() {
    let leaf = "ef".repeat(32);
    let submitted_frames = vec![SseFrame {
        event: "state",
        data: snapshot_json("submitted", true),
    }];

    let dir1 = tempfile::tempdir().unwrap();
    let stub1 = StubGateway::start(StubConfig {
        sse_frames: submitted_frames.clone(),
        ..StubConfig::default()
    });
    let out1 = cli(&stub1, dir1.path())
        .args(["attest", "--leaf", &leaf, "--wait", "submitted", "--json"])
        .output()
        .unwrap();
    assert_eq!(out1.status.code(), Some(0));
    let outcome1: serde_json::Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert_eq!(outcome1["replayed"], false);
    // Nothing was stored, so the publish cost the network and service parts
    // of its quote, not the 1.50 the quote names in all.
    assert_eq!(outcome1["price_usd_micros"], "1300000");

    // The same input against a gateway that has the record: 200 echoing the
    // stored row with the RAW engine `submitted` status.
    let dir2 = tempfile::tempdir().unwrap();
    let stub2 = StubGateway::start(StubConfig {
        publish: PublishBehavior::DedupRawSubmitted,
        sse_frames: submitted_frames,
        ..StubConfig::default()
    });
    let out2 = cli(&stub2, dir2.path())
        .args(["attest", "--leaf", &leaf, "--wait", "submitted", "--json"])
        .output()
        .unwrap();
    assert_eq!(out2.status.code(), Some(0), "a replay is a success");
    assert_eq!(
        stub1.requests_to("/poe/publish")[0].body_json()["record"],
        stub2.requests_to("/poe/publish")[0].body_json()["record"],
        "the same input gives the same record bytes"
    );

    let outcome: serde_json::Value =
        serde_json::from_slice(&out2.stdout).expect("stdout is the JSON outcome");
    assert_eq!(outcome["replayed"], true);
    // The raw engine `submitted` never leaks: it reports as `confirming`.
    assert_eq!(outcome["status"], "confirming");
    assert_eq!(outcome["id"], STUB_POE_ID);
    // Nothing was charged, so the price of the unused quote is not shown.
    assert!(outcome.get("price_usd_micros").is_none());
    assert!(outcome.get("idempotency_key").is_none());
}

// ---------------------------------------------------------------------------
// 6. Wait: confirmed success + timeout semantics
// ---------------------------------------------------------------------------

#[test]
fn attest_wait_confirmed_lands_the_snapshot_in_the_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args([
            "attest",
            "--leaf",
            &"aa".repeat(32),
            "--receipt-out",
            "r.json",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    let receipt = read_json(&dir.path().join("r.json"));
    assert_eq!(receipt["format"], "label-309-attest-receipt-v1");
    assert_eq!(receipt["status"], "confirmed");
    assert_eq!(receipt["tx_hash"].as_str().unwrap(), stub_tx_hash());
    assert_eq!(receipt["wait"]["reached"], true);
    assert_eq!(receipt["wait"]["timed_out"], false);
    assert_eq!(receipt["wait"]["block_height"], 123_456);
    assert_eq!(receipt["wait"]["num_confirmations"], 6);
    assert_eq!(
        receipt["gateway_base_url"].as_str().unwrap(),
        stub.base_url()
    );
}

#[test]
fn attest_wait_timeout_exits_3_with_complete_outputs() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig {
        // The record reaches `confirming` and then nothing but keep-alives.
        sse_frames: vec![
            SseFrame {
                event: "state",
                data: snapshot_json("submitting", false),
            },
            SseFrame {
                event: "poe_status_changed",
                data: snapshot_json("confirming", true),
            },
        ],
        sse_pings_after: true,
        ..StubConfig::default()
    });
    let out = cli(&stub, dir.path())
        .args([
            "attest",
            "--leaf",
            &"bb".repeat(32),
            "--timeout",
            "1",
            "--receipt-out",
            "r.json",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(3),
        "a wait timeout exits 3 (pending)"
    );

    // The outputs are complete: the outcome landed on stdout, the receipt on
    // disk with the last observed status, and the structured error on stderr.
    let outcome: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(outcome["wait_reached"], false);
    assert_eq!(outcome["status"], "confirming");
    // The time limit ended the wait, not a failure to follow the record.
    assert!(outcome.get("wait_error").is_none());
    assert_eq!(outcome["balance_after_usd_micros"], "8500000");
    let receipt = read_json(&dir.path().join("r.json"));
    assert_eq!(receipt["status"], "confirming");
    assert_eq!(receipt["wait"]["timed_out"], true);
    // What the account holds is not a fact about the record.
    assert!(receipt.get("balance_after_usd_micros").is_none());
    assert_eq!(error_object(&out.stderr)["error"]["code"], 3);
}

/// The record fails for good while it is waited for: the outcome and the
/// receipt say so, and the run ends as a failure, not as pending.
#[test]
fn attest_of_a_record_that_fails_during_the_wait_exits_1_with_its_outcome() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig {
        sse_frames: vec![SseFrame {
            event: "state",
            data: snapshot_json("failed", false),
        }],
        ..StubConfig::default()
    });
    let out = cli(&stub, dir.path())
        .args(["attest", "--leaf", &"b0".repeat(32), "--json"])
        .args(["--receipt-out", "r.json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let outcome: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(outcome["id"], STUB_POE_ID);
    assert_eq!(outcome["status"], "failed");
    assert_eq!(outcome["wait_reached"], false);
    assert_eq!(read_json(&dir.path().join("r.json"))["status"], "failed");
    assert_eq!(error_object(&out.stderr)["error"]["code"], 1);
}

/// The key may read the records (the check before the quote passed), yet the
/// event stream refuses it afterwards. The record is published and paid for,
/// so the outcome and the receipt are complete and the run ends as pending.
#[test]
fn attest_wait_that_cannot_be_followed_exits_3_with_the_reason() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig {
        refusals: vec![Refusal {
            path_suffix: STUB_POE_ID,
            status: 403,
            code: "forbidden",
            detail: "stub: this key may not follow records",
            retry_after: None,
        }],
        ..StubConfig::default()
    });
    let out = cli(&stub, dir.path())
        .args(["attest", "--leaf", &"b1".repeat(32), "--json"])
        .args(["--receipt-out", "r.json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(3),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stub.requests_to("/poe/publish").len(), 1);

    let outcome: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(outcome["id"], STUB_POE_ID);
    assert_eq!(outcome["status"], "submitting");
    assert_eq!(outcome["wait_reached"], false);
    assert!(
        outcome["wait_error"]
            .as_str()
            .is_some_and(|reason| reason.contains("403")),
        "the outcome says why: {outcome}"
    );
    let receipt = read_json(&dir.path().join("r.json"));
    assert_eq!(receipt["poe_id"], STUB_POE_ID);
    assert_eq!(receipt["wait"]["reached"], false);
    assert_eq!(receipt["wait"]["timed_out"], false);
    assert_eq!(error_object(&out.stderr)["error"]["code"], 3);
}

/// A key that may create records and not read them would publish, pay, and
/// then fail to follow the record. That is found out before the quote, from
/// the event stream the wait reads: the public list of records answers such
/// a key.
#[test]
fn a_key_that_cannot_follow_the_record_is_refused_before_the_quote() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig {
        key_may_read: false,
        ..StubConfig::default()
    });
    let out = cli(&stub, dir.path())
        .args(["attest", "--leaf", &"b2".repeat(32)])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(4));
    assert!(out.stdout.is_empty());
    let paths: Vec<String> = stub.requests().iter().map(|r| r.path.clone()).collect();
    assert_eq!(paths, vec![format!("/api/v1/poe/events/{NO_SUCH_RECORD}")]);
}

// ---------------------------------------------------------------------------
// 7. --max-usd refusal happens before any spend
// ---------------------------------------------------------------------------

#[test]
fn attest_max_usd_refuses_before_upload_and_publish() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.bin"), b"first").unwrap();
    std::fs::write(dir.path().join("b.bin"), b"second").unwrap();
    // The stub quotes $1.50; the cap is $1.00.
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args([
            "attest",
            "--paths",
            "a.bin",
            "--paths",
            "b.bin",
            "--max-usd",
            "1.00",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "the price-cap refusal exits 1");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--max-usd"), "stderr: {stderr}");

    // The refusal fired after the quote and before any spend.
    assert_eq!(stub.requests_to("/poe/quote").len(), 1);
    assert!(stub.requests_to("/poe/uploads").is_empty());
    assert!(stub.requests_to("/poe/publish").is_empty());
    // A run that publishes nothing leaves no manifest behind either.
    assert!(!dir.path().join("poe-manifest.json").exists());
}

/// The quote that replaces an expired one is held to the same rule: the user
/// agreed to dollars, and the parts of the quote are numbers in any currency.
#[test]
fn a_replacement_quote_in_another_currency_is_not_consumed() {
    for limit in [&["--max-usd", "5"][..], &["--yes"]] {
        let dir = tempfile::tempdir().unwrap();
        let stub = StubGateway::start(StubConfig {
            expired_quotes: 1,
            quote_currencies: vec!["USD", "EUR"],
            ..StubConfig::default()
        });
        let out = cli(&stub, dir.path())
            .args(["attest", "--leaf", &"aa".repeat(32)])
            .args(["--leaf", &"bb".repeat(32), "--json"])
            .args(limit)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{limit:?}");
        assert!(out.stdout.is_empty());
        assert_eq!(stub.requests_to("/poe/quote").len(), 2);
        assert!(stub.requests_to("/poe/publish").is_empty(), "{limit:?}");
        let message = error_object(&out.stderr)["error"]["message"].to_string();
        assert!(message.contains(&stub_ar_uri()), "{message}");
    }
}

/// `--quote` asks for the price and does nothing else: no read of the
/// records, no upload, no publish, no file.
#[test]
fn quote_prints_the_price_and_spends_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.bin"), b"first").unwrap();
    std::fs::write(dir.path().join("b.bin"), b"second").unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args(["attest", "--paths", "*.bin", "--quote", "--json"])
        .args(["--receipt-out", "r.json", "--certificates-dir", "certs"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let printed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(printed["quote"]["amount_usd_micros"], "1500000");
    assert_eq!(printed["quote"]["currency"], "USD");
    let quotes = stub.requests_to("/poe/quote");
    assert_eq!(
        printed["record_bytes"],
        quotes[0].body_json()["record_bytes"]
    );

    let paths: Vec<String> = stub.requests().iter().map(|r| r.path.clone()).collect();
    assert_eq!(paths, vec!["/api/v1/poe/quote"]);
    for name in ["poe-manifest.json", "r.json", "certs"] {
        assert!(!dir.path().join(name).exists(), "{name} was written");
    }
    assert!(record_files(dir.path()).is_empty());
}

/// A pattern that selects no file is a mistake in the pattern, also when
/// another pattern selects some: its author believes its files are under
/// the root. `**` alone matches directories, and the message says what to
/// write. Nothing is asked of the gateway.
#[test]
fn a_pattern_that_selects_no_file_ends_the_run_before_any_request() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("dist/sub")).unwrap();
    std::fs::write(dir.path().join("dist/a.bin"), b"first").unwrap();
    std::fs::write(dir.path().join("dist/sub/b.bin"), b"second").unwrap();
    // What an earlier run left: a wildcard never selects it.
    std::fs::write(dir.path().join("poe-manifest.json"), b"{}").unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let attest = |patterns: &[&str]| {
        let mut command = cli(&stub, dir.path());
        command.args(["attest", "--quote"]);
        for pattern in patterns {
            command.args(["--paths", pattern]);
        }
        command.output().unwrap()
    };

    for (patterns, says) in [
        (
            &["dist/**/*", "*.txt"][..],
            "--paths \"*.txt\" selects no file",
        ),
        (
            &["dist/**/*", "dist/**"],
            "--paths \"dist/**\" selects directories and no file; \"dist/**/*\" selects the \
             files inside them",
        ),
        (
            &["dist/**/*", "poe-*.json"],
            "--paths \"poe-*.json\" selects only symbolic links and files that this program \
             writes",
        ),
    ] {
        let out = attest(patterns);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(4), "{patterns:?}: {stderr}");
        assert!(stderr.contains(says), "{stderr}");
        assert!(out.stdout.is_empty());
    }
    assert!(stub.requests().is_empty());

    // The pattern is looked at before the seed is, and before the gateway is
    // chosen.
    let out = isolated_cli(dir.path())
        .args(["attest", "--paths", "*.txt", "--seed-file", "no-such-seed"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(4), "{stderr}");
    assert!(stderr.contains("selects no file"), "{stderr}");

    // The pattern the message names selects both files.
    let out = attest(&["dist/**/*"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stub.requests_to("/poe/quote").len(), 1);
}

// ---------------------------------------------------------------------------
// 8. --commits: raw commit objects, rev-list --reverse order
// ---------------------------------------------------------------------------

#[test]
fn attest_commits_hashes_raw_commit_objects_oldest_first() {
    let dir = tempfile::tempdir().unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir.path())
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    };
    git(&["init", "-q"]);
    for i in 0..3 {
        std::fs::write(dir.path().join("f.txt"), format!("rev {i}")).unwrap();
        git(&["add", "f.txt"]);
        git(&[
            "commit",
            "-q",
            "--no-gpg-sign",
            "-m",
            &format!("commit {i}"),
        ]);
    }
    // The expected leaves: SHA-256 of each raw commit object, oldest first.
    let rev_list = String::from_utf8(git(&["rev-list", "--reverse", "HEAD"])).unwrap();
    let shas: Vec<&str> = rev_list.lines().collect();
    assert_eq!(shas.len(), 3);
    let expected_leaves: Vec<[u8; 32]> = shas
        .iter()
        .map(|sha| sha256(&git(&["cat-file", "commit", sha])))
        .collect();
    let expected_root = merkle_root(&expected_leaves).unwrap();

    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args([
            "attest",
            "--commits",
            "HEAD",
            "--publish",
            "root",
            "--receipt-out",
            "r.json",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "attest --commits failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let receipt = read_json(&dir.path().join("r.json"));
    assert_eq!(
        receipt["merkle"]["root"].as_str().unwrap(),
        hex::encode(expected_root),
        "root over sha256(raw commit objects) in rev-list --reverse order"
    );
    // The receipt attributes every leaf to its commit, in order.
    let commits = receipt["commits"].as_array().unwrap();
    assert_eq!(commits.len(), 3);
    for (i, sha) in shas.iter().enumerate() {
        assert_eq!(commits[i]["commit"].as_str().unwrap(), *sha);
        assert_eq!(
            commits[i]["sha2_256"].as_str().unwrap(),
            hex::encode(expected_leaves[i])
        );
    }
}

/// Git runs programs of its own, so it must not be handed the tool's
/// variables, however their names are spelled. The stand-in answers like git
/// for one commit, so every git process the command starts is seen.
#[cfg(unix)]
#[test]
fn attest_commits_runs_git_without_the_tools_variables() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    std::fs::write(
        bin.join("git"),
        "#!/bin/sh\n\
         env | sed 's/=.*//' | sed \"s/^/$1 /\" >> git-variables.txt\n\
         case \"$1\" in\n\
         rev-parse) echo false ;;\n\
         rev-list) echo 1111111111111111111111111111111111111111 ;;\n\
         cat-file) read sha; printf '%s commit 4\\nabcd\\n' \"$sha\" ;;\n\
         esac\n",
    )
    .unwrap();
    std::fs::set_permissions(bin.join("git"), std::fs::Permissions::from_mode(0o755)).unwrap();

    let stub = StubGateway::start(StubConfig::default());
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let out = cli(&stub, dir.path())
        .env("PATH", path)
        .env("CARDANOWALL_SEED", "11".repeat(32))
        .env("cardanowall_api_key", "spelled in small letters")
        .args(["attest", "--commits", "HEAD", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The one commit the stand-in named was hashed as its raw object.
    let (_, record) = captured_record(&stub);
    assert_eq!(
        record.items.unwrap()[0].hashes[0].1,
        sha256(b"abcd").to_vec()
    );

    let names = std::fs::read_to_string(dir.path().join("git-variables.txt")).unwrap();
    for process in ["rev-parse", "rev-list", "cat-file"] {
        let given: Vec<&str> = names
            .lines()
            .filter_map(|line| line.strip_prefix(process)?.strip_prefix(' '))
            .collect();
        assert!(given.contains(&"PATH"), "git {process} did not run");
        // A commit is read as it is stored, whatever the checkout replaces.
        assert!(given.contains(&"GIT_NO_REPLACE_OBJECTS"), "git {process}");
        let leaked: Vec<&&str> = given
            .iter()
            .filter(|name| name.to_ascii_uppercase().starts_with("CARDANOWALL_"))
            .collect();
        assert!(leaked.is_empty(), "git {process} was given {leaked:?}");
    }
}

/// A repository with three commits.
#[cfg(unix)]
fn repository_with_three_commits(dir: &Path) {
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-q"]);
    for i in 0..3 {
        std::fs::write(dir.join("f.txt"), format!("rev {i}")).unwrap();
        git(&["add", "f.txt"]);
        git(&[
            "commit",
            "-q",
            "--no-gpg-sign",
            "-m",
            &format!("commit {i}"),
        ]);
    }
}

/// A shallow clone holds only part of the history, so a range in it selects
/// fewer commits than the repository has. Nothing is anchored from one.
#[cfg(unix)]
#[test]
fn attest_commits_refuses_a_shallow_clone() {
    let dir = tempfile::tempdir().unwrap();
    let origin = dir.path().join("origin");
    std::fs::create_dir(&origin).unwrap();
    repository_with_three_commits(&origin);
    let cloned = Command::new("git")
        .args(["clone", "-q", "--depth", "1"])
        .arg(format!("file://{}", origin.display()))
        .arg(dir.path().join("shallow"))
        .output()
        .unwrap();
    assert!(
        cloned.status.success(),
        "{}",
        String::from_utf8_lossy(&cloned.stderr)
    );

    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, &dir.path().join("shallow"))
        .args(["attest", "--commits", "HEAD", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(4));
    assert!(out.stdout.is_empty());
    assert!(stub.requests().is_empty());
}

/// What follows `--commits` is a revision. A value that looks like an option
/// of git is not taken for one: `--all` would otherwise select every commit.
#[cfg(unix)]
#[test]
fn attest_commits_takes_its_value_as_a_revision_never_as_an_option() {
    let dir = tempfile::tempdir().unwrap();
    repository_with_three_commits(dir.path());
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args(["attest", "--commits=--all", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(4));
    assert!(stub.requests().is_empty());
}

// ---------------------------------------------------------------------------
// 9. Certificates: written on a confirmed anchor, their arithmetic holds
// ---------------------------------------------------------------------------

#[test]
fn attest_certificates_are_written_and_their_arithmetic_holds() {
    let dir = tempfile::tempdir().unwrap();
    // The last file has the content of the first. The two are two leaves with
    // one digest, and each certificate has to prove the place of its own.
    let files = [
        ("a.bin", "one"),
        ("b.bin", "two"),
        ("c.bin", "three"),
        ("d.bin", "one"),
    ];
    for (name, content) in files {
        std::fs::write(dir.path().join(name), content).unwrap();
    }
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args([
            "attest",
            "--paths",
            "*.bin",
            "--certificates-dir",
            "certs",
            "--receipt-out",
            "r.json",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "attest failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let receipt = read_json(&dir.path().join("r.json"));
    assert_eq!(receipt["certificates_written"], files.len());

    for (index, (expected_label, _)) in files.iter().enumerate() {
        let path = dir.path().join(format!("certs/{index}.certificate.json"));
        assert!(path.exists(), "missing {}", path.display());
        let cert = read_json(&path);
        assert_eq!(cert["items"][0]["label"].as_str().unwrap(), *expected_label);
        assert_eq!(cert["items"][0]["index"], index);
        assert_eq!(cert["anchor"]["tx_hash"].as_str().unwrap(), stub_tx_hash());

        // The arithmetic of every certificate holds. Without the blockchain
        // that is all the real verb can say: exit 3, never 0.
        let verify = cli(&stub, dir.path())
            .args(["certificate", "verify", path.to_str().unwrap()])
            .args(["--offline", "--json"])
            .output()
            .unwrap();
        assert_eq!(
            verify.status.code(),
            Some(3),
            "certificate {index}: {}",
            String::from_utf8_lossy(&verify.stderr)
        );
        let outcome: serde_json::Value = serde_json::from_slice(&verify.stdout).unwrap();
        assert_eq!(outcome["state"], "math_only");
        assert_eq!(outcome["items"][0]["verified"], true);
    }
}

// ---------------------------------------------------------------------------
// 10. Signed attest + secret hygiene
// ---------------------------------------------------------------------------

#[test]
fn attest_with_seed_signs_the_record_and_leaks_no_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let seed_hex = "cd".repeat(32);
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args([
            "attest",
            "--leaf",
            &"11".repeat(32),
            "--receipt-out",
            "r.json",
            "--json",
        ])
        .env("CARDANOWALL_SEED", &seed_hex)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "signed attest failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The published record carries a path-1 signature from the seed's key.
    let (_, record) = captured_record(&stub);
    assert!(record.sigs.is_some(), "the record must be signed");
    let seed: [u8; 32] = hex::decode(&seed_hex).unwrap().try_into().unwrap();
    let signer = cardanowall::seed_derive::signer_from_seed(&seed).unwrap();
    let expected_pubkey = {
        use cardanowall::client::Signer as _;
        hex::encode(signer.signer_pubkey())
    };
    let receipt_text = std::fs::read_to_string(dir.path().join("r.json")).unwrap();
    let receipt: serde_json::Value = serde_json::from_str(&receipt_text).unwrap();
    assert_eq!(receipt["signed"], true);
    assert_eq!(receipt["signer_ed25519"].as_str().unwrap(), expected_pubkey);

    // Neither output surface carries the seed or the API key.
    let stdout_text = String::from_utf8_lossy(&out.stdout);
    for surface in [receipt_text.as_str(), &stdout_text] {
        assert!(!surface.contains(&seed_hex), "the seed leaked");
        assert!(!surface.contains("stub-test-key"), "the API key leaked");
    }
}

// ---------------------------------------------------------------------------
// Regressions: non-UTF-8 paths and quote-TTL expiry across the upload
// ---------------------------------------------------------------------------

/// A non-UTF-8 filename inside a globbed tree must be a loud exit-4 refusal
/// naming the path — never a silent omission. The glob engine cannot even
/// test such a name against the pattern, and two names differing only in
/// their invalid byte would lossily collapse onto one manifest entry.
#[cfg(unix)]
#[test]
fn attest_refuses_non_utf8_paths_instead_of_silently_dropping_them() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("good.bin"), b"good").unwrap();
    // Two names differing ONLY in their invalid byte: the lossy projections
    // are identical, so a lossy dedupe key would silently drop one of them.
    let bad_names: [&[u8]; 2] = [b"bad\x80.bin", b"bad\x81.bin"];
    for raw in bad_names {
        if std::fs::write(data.join(OsStr::from_bytes(raw)), b"x").is_err() {
            // This filesystem (e.g. APFS) refuses non-UTF-8 names outright,
            // so the hazard cannot exist here; the refusal path is covered by
            // the unit tests over in-memory paths.
            eprintln!("skipping: the filesystem refuses non-UTF-8 names");
            return;
        }
    }

    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args(["attest", "--paths", "data/*.bin", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(4),
        "a non-UTF-8 name must refuse, not drop: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("not valid UTF-8"), "stderr: {stderr}");
    assert!(
        stderr.contains("bad"),
        "the offending path is named: {stderr}"
    );
    // The refusal fired before any network traffic or manifest write.
    assert!(stub.requests().is_empty());
    assert!(!dir.path().join("poe-manifest.json").exists());
}

/// When the leaves-list upload outlives the quote TTL, attest re-quotes and
/// publishes exactly once against the fresh price lock.
#[test]
fn attest_requotes_when_the_price_lock_expires_before_publish() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig {
        expired_quotes: 1,
        ..StubConfig::default()
    });
    let out = cli(&stub, dir.path())
        .args([
            "attest",
            "--leaf",
            &"aa".repeat(32),
            "--leaf",
            &"bb".repeat(32),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "attest failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The stale lock was replaced: two quotes, ONE publish, and the publish
    // consumed the fresh quote id.
    assert_eq!(stub.requests_to("/poe/quote").len(), 2);
    assert_eq!(stub.requests_to("/poe/uploads").len(), 1);
    let publishes = stub.requests_to("/poe/publish");
    assert_eq!(publishes.len(), 1, "exactly one publish");
    assert_eq!(publishes[0].body_json()["quote_id"], "q_2");
}

/// The --max-usd cap is a promise about what gets spent, so a re-quote after
/// an expired lock re-enforces it against the NEW price: a fresh quote above
/// the cap refuses before the publish even though the original quote passed.
#[test]
fn attest_requote_reenforces_max_usd_against_the_fresh_price() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig {
        expired_quotes: 1,
        // First quote $0.90 (under the $1.00 cap), the re-quote $1.50 (over).
        quote_amounts: vec!["900000".to_string(), "1500000".to_string()],
        ..StubConfig::default()
    });
    let out = cli(&stub, dir.path())
        .args([
            "attest",
            "--leaf",
            &"cc".repeat(32),
            "--leaf",
            &"dd".repeat(32),
            "--max-usd",
            "1.00",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "the re-quote refusal exits 1");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--max-usd"), "stderr: {stderr}");

    // The original quote passed, the upload ran, the fresh quote refused,
    // and nothing was published.
    assert_eq!(stub.requests_to("/poe/quote").len(), 2);
    assert_eq!(stub.requests_to("/poe/uploads").len(), 1);
    assert!(stub.requests_to("/poe/publish").is_empty());
    // The leaves list is stored and paid for: the error says where.
    assert!(stderr.contains(&stub_ar_uri()), "stderr: {stderr}");
}

// ---------------------------------------------------------------------------
// What a selection leaves out
// ---------------------------------------------------------------------------

/// A name proves nothing. A file that only looks like one of the program's
/// own is anybody's file, and leaving it out would let whoever can name a
/// file keep it out of the attestation.
#[test]
fn a_file_that_only_carries_the_name_of_an_own_file_is_hashed() {
    let dir = tempfile::tempdir().unwrap();
    let tree = dir.path().join("tree");
    std::fs::create_dir_all(tree.join("sub")).unwrap();
    let resume_name = format!("{}.l309-seal-resume.jsonl", "ab".repeat(8));
    let record_name = "0123456789abcdef.l309-record.cbor";
    let genuine_tag = "{\"format\":\"label-309-seal-resume\",\"version\":2}\n";
    std::fs::write(tree.join("a.bin"), b"an ordinary file").unwrap();
    std::fs::write(tree.join(record_name), b"not a record").unwrap();
    // The format tag alone makes no resume file, and neither does the name.
    std::fs::write(tree.join(&resume_name), genuine_tag).unwrap();
    std::fs::write(tree.join("sub").join(&resume_name), genuine_tag).unwrap();
    std::fs::write(tree.join("sub").join(record_name), b"not a record").unwrap();

    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, &tree)
        .args(["attest", "--paths", "**/*", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut expected = vec![
        "a.bin".to_string(),
        record_name.to_string(),
        resume_name.clone(),
        format!("sub/{record_name}"),
        format!("sub/{resume_name}"),
    ];
    expected.sort();
    assert_eq!(manifest_paths(&tree.join("poe-manifest.json")), expected);
}

/// What an earlier run of the program left behind is not part of the tree:
/// the root is the one the tree had before, and a second run over the same
/// wildcard publishes the same record.
#[test]
fn a_record_left_by_an_unanswered_publish_does_not_change_the_root() {
    let dir = tempfile::tempdir().unwrap();
    let tree = dir.path().join("tree");
    std::fs::create_dir(&tree).unwrap();
    std::fs::write(tree.join("a.bin"), b"first").unwrap();
    std::fs::write(tree.join("b.bin"), b"second").unwrap();
    let attest = |stub: &StubGateway| {
        cli(stub, &tree)
            .args(["attest", "--paths", "**/*", "--publish", "root", "--json"])
            .output()
            .unwrap()
    };

    let unanswered = StubGateway::start(StubConfig {
        publish: PublishBehavior::Unanswered,
        ..StubConfig::default()
    });
    assert_eq!(attest(&unanswered).status.code(), Some(2));
    let left = record_files(&tree);
    assert_eq!(left.len(), 1, "the unanswered record stays");
    assert!(tree.join("poe-manifest.json").exists());
    let kept_name = left[0].file_name().unwrap().to_str().unwrap().to_string();
    let kept_bytes = std::fs::read(&left[0]).unwrap();

    let answering = StubGateway::start(StubConfig::default());
    let second = attest(&answering);
    assert_eq!(
        second.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(
        answering.requests_to("/poe/publish")[0].body_json()["record"],
        unanswered.requests_to("/poe/publish")[0].body_json()["record"],
        "neither the kept record nor the manifest of the first run was hashed"
    );
    assert_eq!(
        manifest_paths(&tree.join("poe-manifest.json")),
        ["a.bin", "b.bin"]
    );

    // Named one by one, such a file is not dropped without a word.
    let dir2 = tempfile::tempdir().unwrap();
    std::fs::write(dir2.path().join("a.bin"), b"first").unwrap();
    std::fs::write(dir2.path().join(&kept_name), kept_bytes).unwrap();
    for own in [kept_name.as_str(), "poe-manifest.json"] {
        std::fs::write(dir2.path().join("poe-manifest.json"), b"{}").unwrap();
        let stub = StubGateway::start(StubConfig::default());
        let out = cli(&stub, dir2.path())
            .args(["attest", "--paths", "a.bin", "--paths", own])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{own}");
        assert!(stub.requests().is_empty(), "{own}");
    }
}

/// The resume file of a sealed publish holds a sealed copy of the content
/// and is gone once the publish is finished, so it is left out as well,
/// whether the content is sealed to recipients or to a passphrase. Under a
/// name that is not the one of its own content it is anybody's file, and so
/// is a file under that name that cannot be continued.
#[test]
fn a_resume_file_is_left_out_only_under_the_name_of_its_own_content() {
    let dir = tempfile::tempdir().unwrap();
    let tree = dir.path().join("tree");
    std::fs::create_dir(&tree).unwrap();
    std::fs::write(tree.join("a.bin"), b"first").unwrap();
    std::fs::write(tree.join("b.bin"), b"second").unwrap();
    let refusing = StubGateway::start(StubConfig {
        publish: PublishBehavior::Reject,
        ..StubConfig::default()
    });
    let to_self = cli(&refusing, &tree)
        .args(["seal", "--file", "a.bin", "--to-self"])
        .env("CARDANOWALL_SEED", "5e".repeat(32))
        .output()
        .unwrap();
    assert_eq!(to_self.status.code(), Some(1));
    let to_passphrase = cli(&refusing, &tree)
        .args(["seal", "--file", "b.bin"])
        .env("CARDANOWALL_PASSPHRASE", "correct horse battery staple")
        .output()
        .unwrap();
    assert_eq!(to_passphrase.status.code(), Some(1));
    let resume_files: Vec<std::path::PathBuf> = std::fs::read_dir(&tree)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.to_str().unwrap().ends_with(".l309-seal-resume.jsonl"))
        .collect();
    assert_eq!(
        resume_files.len(),
        2,
        "each failed seal left its resume file"
    );
    let renamed = format!("{}.l309-seal-resume.jsonl", "ab".repeat(8));
    std::fs::copy(&resume_files[0], tree.join(&renamed)).unwrap();

    let attested = || {
        let stub = StubGateway::start(StubConfig::default());
        let out = cli(&stub, &tree)
            .args(["attest", "--paths", "**/*", "--json"])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        manifest_paths(&tree.join("poe-manifest.json"))
    };
    let mut expected = vec!["a.bin".to_string(), "b.bin".to_string(), renamed];
    expected.sort();
    assert_eq!(attested(), expected, "both resume files are left out");

    // The right name, on a file that starts like a resume file and cannot
    // be continued.
    let text = std::fs::read_to_string(&resume_files[1]).unwrap();
    let first_line = text.split_inclusive('\n').next().unwrap();
    std::fs::write(
        &resume_files[1],
        format!("{first_line}not the sealed content\n"),
    )
    .unwrap();
    let own_name = resume_files[1].file_name().unwrap().to_str().unwrap();
    expected.push(own_name.to_string());
    expected.sort();
    assert_eq!(attested(), expected);
}

/// The certificates may go into the directory that is attested. Only the
/// certificates themselves are left out of the next run; everything else in
/// that directory is the user's and is hashed.
#[test]
fn only_certificates_are_left_out_of_the_certificates_directory() {
    let dir = tempfile::tempdir().unwrap();
    let dist = dir.path().join("dist");
    std::fs::create_dir_all(dist.join("sub")).unwrap();
    for name in [
        "a.js",
        "007.certificate.json",
        "notes.certificate.json",
        "sub/0.certificate.json",
    ] {
        std::fs::write(dist.join(name), name).unwrap();
    }
    let attest = || {
        let stub = StubGateway::start(StubConfig::default());
        let out = cli(&stub, dir.path())
            .args(["attest", "--paths", "dist/**/*", "--json"])
            .args(["--certificates-dir", "dist"])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        (
            manifest_paths(&dir.path().join("poe-manifest.json")),
            stub.requests_to("/poe/publish")[0].body_json()["record"].clone(),
        )
    };

    let (selected, record) = attest();
    assert_eq!(
        selected,
        [
            "dist/007.certificate.json",
            "dist/a.js",
            "dist/notes.certificate.json",
            "dist/sub/0.certificate.json",
        ]
    );
    assert!(dist.join("3.certificate.json").exists());
    assert_eq!(attest(), (selected, record), "a second run says the same");
}

/// A file of the user under the name of a certificate would be hashed, and
/// then overwritten by the certificate of the record that covers it.
#[test]
fn a_file_the_certificates_would_overwrite_ends_the_run_before_any_request() {
    for selection in ["dist/*", "dist/0.certificate.json"] {
        let dir = tempfile::tempdir().unwrap();
        let dist = dir.path().join("dist");
        std::fs::create_dir(&dist).unwrap();
        std::fs::write(dist.join("a.js"), b"code").unwrap();
        let tag_only = br#"{"format":"label-309-inclusion-certificate-v1"}"#;
        std::fs::write(dist.join("0.certificate.json"), tag_only).unwrap();
        let stub = StubGateway::start(StubConfig::default());
        let out = cli(&stub, dir.path())
            .args(["attest", "--paths", selection, "--certificates-dir", "dist"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{selection}");
        assert!(stub.requests().is_empty(), "{selection}");
        assert_eq!(
            std::fs::read(dist.join("0.certificate.json")).unwrap(),
            tag_only
        );
    }
}

/// Every file a run writes is a file of its own. Two options that name one
/// file, in whatever spelling, end the run before the first request, and so
/// does a file with a name the run gives to one of its certificates.
#[test]
fn outputs_that_would_land_on_each_other_end_the_run_before_any_request() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.txt"), b"first").unwrap();
    std::fs::write(dir.path().join("b.txt"), b"second").unwrap();
    let stub = StubGateway::start(StubConfig::default());
    for outputs in [
        ["--receipt-out", "out.json", "--manifest-out", "out.json"],
        [
            "--receipt-out",
            "out.json",
            "--manifest-out",
            "sub/../OUT.json",
        ],
        [
            "--manifest-out",
            "certs/1.certificate.json",
            "--certificates-dir",
            "certs",
        ],
        ["--receipt-out", "out", "--certificates-dir", "Out/certs"],
        ["--manifest-out", "out", "--receipt-out", "out/receipt.json"],
    ] {
        let out = cli(&stub, dir.path())
            .args(["attest", "--paths", "a.txt", "b.txt", "--json"])
            .args(outputs)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(4), "{outputs:?}");
        assert!(out.stdout.is_empty(), "{outputs:?}");
        let message = error_object(&out.stderr)["error"]["message"].to_string();
        assert!(message.contains(outputs[0]), "{message}");
        assert!(stub.requests().is_empty(), "{outputs:?}");
    }
    let left: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    // The home directory is the one the test gives the command.
    let mut expected = vec!["a.txt", "b.txt", "home"];
    expected.retain(|name| left.iter().any(|found| found == name));
    assert_eq!(left.len(), expected.len(), "nothing is created: {left:?}");
}

/// No output takes the place of a file the run reads: a selected file under
/// another of its names, the seed, the API key, the configuration.
#[cfg(unix)]
#[test]
fn an_output_never_replaces_a_file_the_run_reads() {
    let dir = tempfile::tempdir().unwrap();
    for (name, content) in [
        ("a.txt", "first"),
        ("b.txt", "second"),
        ("seed.hex", &"5e".repeat(32)),
        ("key.txt", "stub-test-key"),
        ("config.toml", ""),
    ] {
        std::fs::write(dir.path().join(name), content).unwrap();
    }
    std::fs::hard_link(dir.path().join("a.txt"), dir.path().join("second-name")).unwrap();
    let stub = StubGateway::start(StubConfig::default());
    for (output, input) in [
        ("second-name", "--paths a.txt"),
        ("./Seed.hex", "--seed-file"),
        ("key.txt", "--api-key-file"),
        ("config.toml", "the configuration file"),
    ] {
        let read = |name: &str| std::fs::read(dir.path().join(name)).ok();
        let before = read(output);
        let out = cli(&stub, dir.path())
            .args(["attest", "--paths", "a.txt", "b.txt"])
            .args(["--seed-file", "seed.hex", "--api-key-file", "key.txt"])
            .args(["--receipt-out", output])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(4), "{output}: {stderr}");
        assert!(stderr.contains(input), "{output}: {stderr}");
        assert_eq!(read(output), before);
    }
    assert!(stub.requests().is_empty());
}

/// When the outcome cannot be printed, the record file stays and the command
/// that sends it again is named. That command does not do everything this
/// one does, and the message says what is left.
#[cfg(unix)]
#[test]
fn the_hint_after_an_outcome_that_cannot_be_printed_names_what_it_leaves_out() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.txt"), b"first").unwrap();
    std::fs::write(dir.path().join("b.txt"), b"second").unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let attest = |more: &[&str]| {
        let mut child = cli(&stub, dir.path())
            .args(["attest", "--paths", "a.txt", "b.txt", "--json"])
            .args(more)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // The reader goes away while the command is still running.
        drop(child.stdout.take());
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(stderr.contains("cardanowall submit --record "), "{stderr}");
        stderr
    };

    let with_files = attest(&["--receipt-out", "r.json", "--certificates-dir", "certs"]);
    assert!(
        with_files.contains("writes no receipt and no certificates"),
        "{with_files}"
    );
    assert!(
        with_files.contains("cardanowall certificate build"),
        "{with_files}"
    );
    let without = attest(&["--publish", "root"]);
    assert!(!without.contains("that command writes no"), "{without}");
}

/// A link would make the root depend on what lies outside the selection.
/// Naming one is refused; a wildcard leaves the links it meets out.
#[cfg(unix)]
#[test]
fn symbolic_links_are_neither_followed_nor_hashed() {
    let dir = tempfile::tempdir().unwrap();
    let tree = dir.path().join("tree");
    std::fs::create_dir_all(tree.join("real")).unwrap();
    std::fs::write(dir.path().join("outside.bin"), b"outside the tree").unwrap();
    std::fs::write(tree.join("a.bin"), b"first").unwrap();
    std::fs::write(tree.join("real/b.bin"), b"second").unwrap();
    std::os::unix::fs::symlink("../outside.bin", tree.join("link.bin")).unwrap();
    std::os::unix::fs::symlink("real", tree.join("linked")).unwrap();

    for named in ["link.bin", "linked/b.bin", "linked/*"] {
        let stub = StubGateway::start(StubConfig::default());
        let out = cli(&stub, &tree)
            .args(["attest", "--paths", "a.bin", "--paths", named])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(4), "{named}");
        assert!(stub.requests().is_empty(), "{named}");

        // The same path written in full is the same selection.
        let in_full = tree.canonicalize().unwrap().join(named);
        let out = cli(&stub, &tree)
            .args(["attest", "--paths", "a.bin", "--paths"])
            .arg(&in_full)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(4), "{named}, written in full");
        assert!(stub.requests().is_empty(), "{named}, written in full");
    }

    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, &tree)
        .args(["attest", "--paths", "**/*", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        manifest_paths(&tree.join("poe-manifest.json")),
        ["a.bin", "real/b.bin"]
    );
}

// ---------------------------------------------------------------------------
// attest single-item hashes map: every digest is labelled by its algorithm,
// and the legacy `sha2_256` / `item_sha2_256` field never carries a non-sha2
// digest.
// ---------------------------------------------------------------------------

/// A blake2b-256 pass-through leaf is reported under `blake2b-256` — never
/// mislabelled as sha2-256 — and the legacy `sha2_256` convenience field is
/// absent because the item carries no sha2-256 digest. Covers both the stdout
/// JSON and the portable receipt file.
#[test]
fn attest_single_leaf_blake2b_is_labelled_and_omits_the_sha2_legacy_field() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let blake = "ab".repeat(32);
    let out = cli(&stub, dir.path())
        .args([
            "attest",
            "--leaf",
            &blake,
            "--hash-alg",
            "blake2b-256",
            "--receipt-out",
            "r.json",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "attest --leaf blake2b failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The published record labels the digest blake2b-256, not sha2-256.
    let (_, record) = captured_record(&stub);
    let items = record.items.expect("a 1-leaf attest publishes items[]");
    assert_eq!(items[0].hashes.len(), 1);
    assert_eq!(items[0].hashes[0].0, "blake2b-256");

    // stdout JSON: the hashes map carries the blake2b entry under its own
    // label, no sha2-256 entry, and no legacy item_sha2_256 field.
    let stdout: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        stdout["item_hashes"]["blake2b-256"].as_str().unwrap(),
        blake
    );
    assert!(stdout["item_hashes"]["sha2-256"].is_null());
    assert!(
        stdout.get("item_sha2_256").is_none(),
        "item_sha2_256 must be absent for a non-sha2 item: {stdout}"
    );

    // Portable receipt file: same shape on items[0].
    let receipt = read_json(&dir.path().join("r.json"));
    let item = &receipt["items"][0];
    assert_eq!(item["hashes"]["blake2b-256"].as_str().unwrap(), blake);
    assert!(item["hashes"]["sha2-256"].is_null());
    assert!(
        item.get("sha2_256").is_none(),
        "receipt item sha2_256 must be absent for a non-sha2 item: {item}"
    );
}

/// A co-hashed single file reports both digests, each under its own algorithm,
/// and the legacy `sha2_256` field carries the sha2-256 digest (never the
/// blake2b one). Covers both the stdout JSON and the receipt file.
#[test]
fn attest_single_file_cohash_labels_every_digest_and_keeps_the_sha2_legacy_field() {
    let dir = tempfile::tempdir().unwrap();
    let content = b"co-hash artifact";
    std::fs::write(dir.path().join("only.txt"), content).unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args([
            "attest",
            "--paths",
            "only.txt",
            "--hash-alg",
            "sha2-256",
            "--hash-alg",
            "blake2b-256",
            "--receipt-out",
            "r.json",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "attest co-hash failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let sha = hex::encode(sha256(content));
    let blake = hex::encode(cardanowall::hash::blake2b256(content));

    let stdout: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stdout["item_hashes"]["sha2-256"].as_str().unwrap(), sha);
    assert_eq!(
        stdout["item_hashes"]["blake2b-256"].as_str().unwrap(),
        blake
    );
    // The legacy field is the sha2-256 digest, never the blake2b one.
    assert_eq!(stdout["item_sha2_256"].as_str().unwrap(), sha);

    let receipt = read_json(&dir.path().join("r.json"));
    let item = &receipt["items"][0];
    assert_eq!(item["hashes"]["sha2-256"].as_str().unwrap(), sha);
    assert_eq!(item["hashes"]["blake2b-256"].as_str().unwrap(), blake);
    assert_eq!(item["sha2_256"].as_str().unwrap(), sha);
}

/// The default (sha2-256-only) single-item case keeps the legacy `sha2_256` /
/// `item_sha2_256` field populated — the CI wrappers that parse it must keep
/// working — and the same digest appears in the hashes map under `sha2-256`.
#[test]
fn attest_single_file_default_sha2_keeps_the_legacy_field_and_maps_it() {
    let dir = tempfile::tempdir().unwrap();
    let content = b"default sha2 artifact";
    std::fs::write(dir.path().join("only.txt"), content).unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args([
            "attest",
            "--paths",
            "only.txt",
            "--receipt-out",
            "r.json",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "attest default sha2 failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let sha = hex::encode(sha256(content));
    let stdout: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stdout["item_hashes"]["sha2-256"].as_str().unwrap(), sha);
    assert_eq!(stdout["item_sha2_256"].as_str().unwrap(), sha);
    assert!(stdout["item_hashes"]["blake2b-256"].is_null());

    let receipt = read_json(&dir.path().join("r.json"));
    let item = &receipt["items"][0];
    assert_eq!(item["hashes"]["sha2-256"].as_str().unwrap(), sha);
    assert_eq!(item["sha2_256"].as_str().unwrap(), sha);
}
