//! End-to-end tests for `submit`, driving the real binary against an
//! in-process stub gateway.
//!
//! The stub records every request, so the assertions pin the wire contract:
//! exact quote sizing, the price limit, what is left after a publish that
//! was or was not answered, and the records `submit` builds from hashes, a
//! prebuilt record, a Merkle root or stored content.

mod common;

use cardanowall::hash::sha256;
use cardanowall::merkle::{encode_leaves_list, merkle_root};

use common::chain::{
    body_of, item_of, record_of, signed_by, signed_with_alg, wallet_signed_record, BoundTo,
};
use common::stub_gateway::{
    cli, isolated_cli, stub_ar_uri, stub_tx_hash, Held, PublishBehavior, Refusal, StubConfig,
    StubGateway, UnknownRecord, NO_SUCH_RECORD, STUB_POE_ID,
};
use common::{captured_record, error_object, record_files};

// ---------------------------------------------------------------------------
// Exact quote, and the wait
// ---------------------------------------------------------------------------

#[test]
fn submit_hash_quotes_exactly_and_waits() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args([
            "submit",
            "--hash",
            &"aa".repeat(32),
            "--wait",
            "confirmed",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "submit failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let quote_body = stub.requests_to("/poe/quote")[0].body_json();
    let (record_bytes, _) = captured_record(&stub);
    assert_eq!(
        quote_body["record_bytes"].as_u64().unwrap(),
        record_bytes.len() as u64,
        "submit --hash is quoted at the exact canonical length"
    );
    let outcome: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(outcome["status"], "confirmed", "--wait updates the summary");
    assert_eq!(outcome["tx_hash"].as_str().unwrap(), stub_tx_hash());
    assert_eq!(outcome["wait_target"], "confirmed");
    assert_eq!(outcome["wait_reached"], true);
}

#[test]
fn submit_merkle_quote_covers_the_actual_record_and_storage_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let leaves: Vec<[u8; 32]> = (0u8..2).map(|i| sha256(&[0x40 + i])).collect();
    let leaves_file = dir.path().join("leaves.txt");
    std::fs::write(
        &leaves_file,
        leaves
            .iter()
            .map(|l| format!("{}\n", hex::encode(l)))
            .collect::<String>(),
    )
    .unwrap();

    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args([
            "submit",
            "--merkle",
            leaves_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "submit --merkle failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let quote_body = stub.requests_to("/poe/quote")[0].body_json();
    let (record_bytes, record) = captured_record(&stub);
    let quoted = quote_body["record_bytes"].as_u64().unwrap();
    assert!(
        quoted >= record_bytes.len() as u64,
        "quote ({quoted}) must cover the record ({}) — the old 320-byte constant undershot",
        record_bytes.len()
    );
    // The record genuinely carries the ar:// URI that made it bigger.
    let merkle = record.merkle.unwrap();
    assert!(merkle[0].uris.as_ref().is_some_and(|u| !u.is_empty()));
    // The storage side is the exact canonical leaves-list byte count.
    let root = merkle_root(&leaves).unwrap();
    let leaves_list = encode_leaves_list(&leaves, &root, None).unwrap();
    assert_eq!(
        quote_body["file_bytes_total"].as_u64().unwrap(),
        leaves_list.len() as u64
    );
}

/// `merkle build --leaf-alg` → `submit --merkle <artifact>`: the advisory
/// `leaf_alg` recorded offline travels byte-for-byte into the uploaded
/// leaves-list, the record anchors the same root, and the outcome archives
/// the exact published record bytes.
#[test]
fn submit_merkle_artifact_carries_leaf_alg_into_the_uploaded_list_and_record() {
    use cardanowall::merkle::decode_leaves_list;
    use common::stub_gateway::multipart_file_bytes;

    let dir = tempfile::tempdir().unwrap();
    let leaves: Vec<[u8; 32]> = (0u8..3).map(|i| sha256(&[0x60 + i])).collect();
    let digests_file = dir.path().join("digests.txt");
    std::fs::write(
        &digests_file,
        leaves
            .iter()
            .map(|l| format!("{}\n", hex::encode(l)))
            .collect::<String>(),
    )
    .unwrap();

    // The offline build records the leaf_alg claim in the artifact.
    let stub = StubGateway::start(StubConfig::default());
    let build = cli(&stub, dir.path())
        .args([
            "merkle",
            "build",
            "--in",
            digests_file.to_str().unwrap(),
            "--leaf-alg",
            "sha2-256",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        build.status.code(),
        Some(0),
        "merkle build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    let built: serde_json::Value = serde_json::from_slice(&build.stdout).unwrap();
    let artifact_hex = built["leaves_list_cbor_hex"].as_str().unwrap().to_string();
    let artifact_file = dir.path().join("leaves-list.hex");
    std::fs::write(&artifact_file, &artifact_hex).unwrap();

    let out = cli(&stub, dir.path())
        .args([
            "submit",
            "--merkle",
            artifact_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "submit --merkle artifact failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The uploaded leaves-list is byte-identical to the built artifact —
    // leaf_alg included — and decodes back to the same claim.
    let uploads = stub.requests_to("/poe/uploads");
    assert_eq!(uploads.len(), 1);
    let uploaded = multipart_file_bytes(&uploads[0]);
    assert_eq!(uploaded, hex::decode(&artifact_hex).unwrap());
    let decoded = decode_leaves_list(&uploaded).unwrap();
    assert_eq!(decoded.leaf_alg.as_deref(), Some("sha2-256"));
    assert_eq!(decoded.leaves.len(), 3);

    // The record anchors the artifact's root, and the outcome archives the
    // exact record bytes that were published.
    let (record_bytes, record) = captured_record(&stub);
    let root = merkle_root(&leaves).unwrap();
    let merkle = record.merkle.expect("merkle[] present");
    assert_eq!(merkle[0].root, root.to_vec());
    assert_eq!(merkle[0].leaf_count, 3);
    let outcome: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        outcome["record_hex"].as_str().unwrap(),
        hex::encode(&record_bytes)
    );
    assert_eq!(outcome["root"].as_str().unwrap(), hex::encode(root));
}

// ---------------------------------------------------------------------------
// The price: a quote in USD, and a limit that holds
// ---------------------------------------------------------------------------

/// Every price this program shows, asks about or keeps to is in dollars. A
/// quote in another currency, or one whose amount is not a number of
/// micro-dollars, has no such price, so the run ends before anybody agrees to
/// it, with and without a limit.
#[test]
fn a_quote_that_is_not_a_price_in_usd_is_refused_whatever_the_options() {
    let too_large = format!("{}0", u64::MAX);
    for (currency, amount) in [("EUR", "1500000"), ("USD", "1.5"), ("USD", &too_large)] {
        for options in [&["--max-usd", "5"][..], &["--yes"], &["--quote"], &[]] {
            let dir = tempfile::tempdir().unwrap();
            let stub = StubGateway::start(StubConfig {
                quote_currencies: vec![currency],
                quote_amounts: vec![amount.to_string()],
                ..StubConfig::default()
            });
            let out = cli(&stub, dir.path())
                .args(["submit", "--hash", &"c1".repeat(32)])
                .args(options)
                .output()
                .unwrap();
            let case = format!("{amount} {currency} {options:?}");
            assert_eq!(out.status.code(), Some(1), "{case}");
            assert!(out.stdout.is_empty(), "{case}");
            assert!(stub.requests_to("/poe/publish").is_empty(), "{case}");
        }
    }
}

/// Storage is charged when the bytes arrive, at the price of that moment.
/// When that is more than the quote forecast, the publish is held against
/// what storage was charged plus what the publish itself costs, with and
/// without `--max-usd`.
#[test]
fn a_publish_is_refused_when_storage_cost_more_than_the_quote_said() {
    let content = b"a file that costs more to store than was forecast";
    for limit in [&["--max-usd", "1.60"][..], &[][..]] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("paper.bin"), content).unwrap();
        // The quote says $1.50, of which $0.20 for storage. Storage is then
        // charged $0.90, so the publish would bring the total to $2.20.
        let stub = StubGateway::start(StubConfig {
            upload_charge_usd_micros: Some(900_000),
            ..StubConfig::default()
        });
        let out = cli(&stub, dir.path())
            .args(["submit", "--file", "paper.bin", "--store", "--json"])
            .args(limit)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{limit:?}");
        assert!(out.stdout.is_empty());
        assert_eq!(stub.requests_to("/poe/uploads").len(), 1);
        assert!(stub.requests_to("/poe/publish").is_empty(), "{limit:?}");
        let message = error_object(&out.stderr)["error"]["message"].to_string();
        assert!(message.contains(&stub_ar_uri()), "{message}");
        assert!(record_files(dir.path()).is_empty());
    }
}

/// The same charge within the limit publishes.
#[test]
fn a_publish_goes_through_when_storage_and_publish_stay_within_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("paper.bin"), b"stored within the limit").unwrap();
    let stub = StubGateway::start(StubConfig {
        upload_charge_usd_micros: Some(900_000),
        ..StubConfig::default()
    });
    let out = cli(&stub, dir.path())
        .args(["submit", "--file", "paper.bin", "--store", "--json"])
        .args(["--max-usd", "2.20"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stub.requests_to("/poe/publish").len(), 1);
}

// ---------------------------------------------------------------------------
// After the publish request: nothing that was paid for is lost
// ---------------------------------------------------------------------------

/// The record bytes are on disk from before their publish request. They
/// stay when the request got nothing that says yes or no: a failure of the
/// gateway, an answer that cannot be read, one that is too long to read, a
/// redirect, a status that says the request was not finished in time. They
/// are gone after a refusal and a publish whose outcome is out.
#[test]
fn the_record_file_stays_exactly_when_the_publish_got_no_answer() {
    let cases = [
        (PublishBehavior::Unanswered, 2, 1),
        (PublishBehavior::Garbled, 2, 1),
        (PublishBehavior::TooLarge, 2, 1),
        (PublishBehavior::Reject, 1, 0),
        (PublishBehavior::Redirect, 2, 1),
        (PublishBehavior::Fresh, 0, 0),
    ];
    for (publish, exit_code, kept) in cases {
        let dir = tempfile::tempdir().unwrap();
        let stub = StubGateway::start(StubConfig {
            publish,
            ..StubConfig::default()
        });
        let out = cli(&stub, dir.path())
            .args(["submit", "--hash", &"d0".repeat(32), "--json"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(exit_code), "{publish:?}");
        assert_eq!(stub.requests_to("/poe/publish").len(), 1, "{publish:?}");
        assert_eq!(record_files(dir.path()).len(), kept, "{publish:?}");
    }

    for (status, exit_code, kept) in [(403, 4, 0), (404, 1, 0), (408, 2, 1), (499, 2, 1)] {
        let dir = tempfile::tempdir().unwrap();
        let stub = StubGateway::start(StubConfig {
            refusals: vec![Refusal {
                path_suffix: "/poe/publish",
                status,
                code: "stub",
                detail: "stub",
                retry_after: None,
            }],
            ..StubConfig::default()
        });
        let out = cli(&stub, dir.path())
            .args(["submit", "--hash", &"d9".repeat(32), "--json"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(exit_code), "HTTP {status}");
        assert_eq!(record_files(dir.path()).len(), kept, "HTTP {status}");
    }
}

/// The file holds the bytes that were sent, and sending it again is the way
/// to find out what became of them: the gateway recognises the bytes and
/// charges nothing twice.
#[test]
fn an_unanswered_record_is_published_again_from_its_file() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig {
        publish: PublishBehavior::UnansweredFirstThenReplay,
        ..StubConfig::default()
    });
    let first = cli(&stub, dir.path())
        .args(["submit", "--hash", &"d1".repeat(32), "--json"])
        .env("CARDANOWALL_SEED", "22".repeat(32))
        .output()
        .unwrap();
    assert_eq!(first.status.code(), Some(2));
    assert!(first.stdout.is_empty());

    let files = record_files(dir.path());
    assert_eq!(files.len(), 1);
    let sent = stub.requests_to("/poe/publish")[0].body_json()["record"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(hex::encode(std::fs::read(&files[0]).unwrap()), sent);
    let name = files[0].file_name().unwrap().to_str().unwrap();
    let message = error_object(&first.stderr)["error"]["message"].to_string();
    assert!(
        message.contains(&format!("cardanowall submit --record {name}")),
        "{message}"
    );
    // Another account would pay for the record a second time.
    assert!(message.contains("of the account that sent it"), "{message}");

    // No seed this time: the signed bytes are in the file.
    let again = cli(&stub, dir.path())
        .args(["submit", "--record", name, "--json"])
        .output()
        .unwrap();
    assert_eq!(
        again.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&again.stderr)
    );
    let publishes = stub.requests_to("/poe/publish");
    assert_eq!(publishes.len(), 2);
    assert_eq!(publishes[1].body_json()["record"], sent.as_str());
    let outcome: serde_json::Value = serde_json::from_slice(&again.stdout).unwrap();
    assert_eq!(outcome["replayed"], true);
    assert_eq!(outcome["id"], STUB_POE_ID);
    assert!(record_files(dir.path()).is_empty(), "answered, so removed");
}

/// The command that sends a record again has to reach the gateway that may
/// have it. A gateway named on the command line is not in the environment of
/// the next command, so the hint names it.
#[test]
fn the_hint_to_send_a_record_again_names_the_gateway_of_the_run() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig {
        publish: PublishBehavior::Unanswered,
        ..StubConfig::default()
    });
    let out = isolated_cli(dir.path())
        .env("CARDANOWALL_API_KEY", "stub-test-key")
        .args(["submit", "--hash", &"d4".repeat(32), "--json"])
        .args(["--base-url", &stub.base_url()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let files = record_files(dir.path());
    let name = files[0].file_name().unwrap().to_str().unwrap();
    let message = error_object(&out.stderr)["error"]["message"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        message.contains(&format!(
            "cardanowall submit --record {name} --base-url {}",
            stub.base_url()
        )),
        "{message}"
    );
    assert!(!message.contains("stub-test-key"), "{message}");
}

/// A run that is killed while it waits for the record has been charged. The
/// file is still there, and sending it again gives the same record without a
/// second charge.
#[test]
fn a_run_killed_while_it_waits_leaves_the_record_file() {
    let dir = tempfile::tempdir().unwrap();
    // The event stream of the record the stub hands out.
    let events = "/poe/events/poe_0123456789abcdefghijklmn";
    assert!(events.ends_with(STUB_POE_ID));
    let stub = StubGateway::start(StubConfig {
        held: Some(Held {
            path_suffix: events,
            nth: 1,
        }),
        ..StubConfig::default()
    });
    let mut child = cli(&stub, dir.path())
        .args(["submit", "--hash", &"d5".repeat(32), "--wait", "confirmed"])
        .args(["--json"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    stub.wait_for_requests(events, 1);
    child.kill().unwrap();
    child.wait().unwrap();

    let files = record_files(dir.path());
    assert_eq!(
        files.len(),
        1,
        "the publish was answered, its outcome is not out"
    );
    let (sent, _) = captured_record(&stub);
    assert_eq!(std::fs::read(&files[0]).unwrap(), sent);

    let name = files[0].file_name().unwrap().to_str().unwrap();
    let replaying = StubGateway::start(StubConfig {
        publish: PublishBehavior::DedupRawSubmitted,
        ..StubConfig::default()
    });
    let again = cli(&replaying, dir.path())
        .args(["submit", "--record", name, "--json"])
        .output()
        .unwrap();
    assert_eq!(
        again.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&again.stderr)
    );
    let outcome: serde_json::Value = serde_json::from_slice(&again.stdout).unwrap();
    assert_eq!(outcome["replayed"], true);
    assert!(outcome.get("price_usd_micros").is_none());
    assert_eq!(captured_record(&replaying).0, sent);
    assert!(record_files(dir.path()).is_empty(), "the outcome is out");
}

/// A file with the name of the record file and other content belongs to
/// somebody else. It is not replaced: the run ends before the publish.
#[test]
fn a_file_with_the_name_of_the_record_file_and_other_content_is_not_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let leaf = "d6".repeat(32);
    let unanswered = StubGateway::start(StubConfig {
        publish: PublishBehavior::Unanswered,
        ..StubConfig::default()
    });
    let first = cli(&unanswered, dir.path())
        .args(["submit", "--hash", &leaf, "--json"])
        .output()
        .unwrap();
    assert_eq!(first.status.code(), Some(2));
    let file = record_files(dir.path()).remove(0);
    let name = file.file_name().unwrap().to_str().unwrap().to_string();

    // Short content, and content far longer than any record.
    for other in [b"not this record".to_vec(), vec![0u8; 3 * 1024 * 1024]] {
        std::fs::write(&file, &other).unwrap();
        let stub = StubGateway::start(StubConfig::default());
        let out = cli(&stub, dir.path())
            .args(["submit", "--hash", &leaf, "--json"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(4));
        assert!(out.stdout.is_empty());
        assert!(stub.requests_to("/poe/publish").is_empty());
        assert_eq!(std::fs::read(&file).unwrap(), other);
        let message = error_object(&out.stderr)["error"]["message"].to_string();
        assert!(message.contains(&name), "{message}");
    }
}

/// A refusal answers the request it was given, not the one before it: the
/// record may have been taken then, and the file is the only copy of its
/// bytes.
#[test]
fn a_refused_repeat_keeps_the_record_of_the_unanswered_publish() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = |publish| {
        StubGateway::start(StubConfig {
            publish,
            ..StubConfig::default()
        })
    };
    let first = cli(&gateway(PublishBehavior::Unanswered), dir.path())
        .args(["submit", "--hash", &"d3".repeat(32), "--json"])
        .output()
        .unwrap();
    assert_eq!(first.status.code(), Some(2));
    let left = record_files(dir.path());
    assert_eq!(left.len(), 1);
    let bytes = std::fs::read(&left[0]).unwrap();
    let name = left[0].file_name().unwrap().to_str().unwrap();

    let refused = cli(&gateway(PublishBehavior::Reject), dir.path())
        .args(["submit", "--record", name, "--json"])
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1));
    assert_eq!(std::fs::read(&left[0]).unwrap(), bytes);

    let taken = cli(&gateway(PublishBehavior::Fresh), dir.path())
        .args(["submit", "--record", name, "--json"])
        .output()
        .unwrap();
    assert_eq!(taken.status.code(), Some(0));
    assert!(record_files(dir.path()).is_empty());
}

/// The gateway has these bytes and their record failed for good. That is an
/// answer: the outcome is printed, and the run ends as a failure.
#[test]
fn a_record_that_failed_before_is_reported_with_its_outcome() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig {
        publish: PublishBehavior::FailedBefore,
        ..StubConfig::default()
    });
    let out = cli(&stub, dir.path())
        .args(["submit", "--hash", &"d2".repeat(32), "--wait", "confirmed"])
        .args(["--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let outcome: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(outcome["id"], STUB_POE_ID);
    assert_eq!(outcome["status"], "failed");
    assert_eq!(outcome["replayed"], true);
    // Nothing is waited for: the record will not change any more.
    assert!(stub.requests_to(STUB_POE_ID).is_empty());
    assert!(record_files(dir.path()).is_empty());
}

/// The outcome of a paid publish cannot be produced again. When standard
/// output does not take it, the run fails and stderr names the record.
#[cfg(unix)]
#[test]
fn an_outcome_that_cannot_be_printed_fails_the_run_and_names_the_record() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let mut child = cli(&stub, dir.path())
        .args(["submit", "--hash", &"d3".repeat(32), "--json"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // The reader goes away while the command is still talking to the gateway.
    drop(child.stdout.take());
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stub.requests_to("/poe/publish").len(), 1);
    let message = error_object(&out.stderr)["error"]["message"].to_string();
    assert!(message.contains(STUB_POE_ID), "{message}");

    // The record file stays, and stderr says how the outcome is asked for
    // again.
    let files = record_files(dir.path());
    assert_eq!(files.len(), 1);
    assert_eq!(std::fs::read(&files[0]).unwrap(), captured_record(&stub).0);
    let name = files[0].file_name().unwrap().to_str().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&format!("cardanowall submit --record {name}")),
        "{stderr}"
    );
}

/// The gateway does not take a record that failed for good for the same one
/// again, so the hint does not promise that sending it once more is free.
#[cfg(unix)]
#[test]
fn the_hint_about_a_record_that_failed_for_good_says_it_is_charged_again() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig {
        publish: PublishBehavior::FailedBefore,
        ..StubConfig::default()
    });
    let mut child = cli(&stub, dir.path())
        .args(["submit", "--hash", &"d8".repeat(32), "--json"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let out = child.wait_with_output().unwrap();
    assert_ne!(out.status.code(), Some(0));
    assert_eq!(record_files(dir.path()).len(), 1);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("is a new publish, which is charged"),
        "{stderr}"
    );
    assert!(!stderr.contains("charges nothing more"), "{stderr}");
}

/// A record that failed for good is not announced as a success to a person
/// either.
#[test]
fn a_record_that_failed_for_good_is_printed_under_failed() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig {
        publish: PublishBehavior::FailedBefore,
        ..StubConfig::default()
    });
    let out = cli(&stub, dir.path())
        .args(["submit", "--hash", &"d7".repeat(32)])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.starts_with(&format!("failed: {STUB_POE_ID}\n")),
        "{stdout}"
    );
}

/// The outcome says what the publish cost and how many items the record
/// has. Neither is what the gateway happens to repeat: storage was charged
/// when the bytes arrived, on top of what the publish charges, and the items
/// are those of the record that was sent.
#[test]
fn the_outcome_names_the_cost_of_the_publish_and_the_items_of_the_record() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("paper.bin"), b"stored content").unwrap();
    // The quote is 1.50 in all: 0.20 for storage, 1.30 for the publish. The
    // upload is charged 0.70.
    let stub = StubGateway::start(StubConfig {
        upload_charge_usd_micros: Some(700_000),
        ..StubConfig::default()
    });
    let out = cli(&stub, dir.path())
        .args(["submit", "--file", "paper.bin", "--store", "--json"])
        .args(["--max-usd", "2.20"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let outcome: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(outcome["price_usd_micros"], "2000000");
    assert_eq!(outcome["items_count"], 1);

    // Two items, of which the stub's answer counts one.
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args(["submit", "--hash", &"d8".repeat(32)])
        .args(["--hash", &"d9".repeat(32), "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let outcome: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(outcome["items_count"], 2);
    assert_eq!(outcome["price_usd_micros"], "1300000");
}

// ---------------------------------------------------------------------------
// The items surface: --record, multi --hash, --supersedes, --store
// ---------------------------------------------------------------------------

/// The air-gap loop closes: a record built and signed elsewhere (the
/// `sign prepare` → external signer → `sign assemble` chain) publishes
/// byte-for-byte — no re-encoding, no re-signing.
#[test]
fn submit_record_publishes_prebuilt_bytes_verbatim() {
    use cardanowall::client::{assemble_cose_sign1, prepare_sig_structure, Signer as _};
    use cardanowall::poe_standard::{encode_poe_record, EncodeRecordOptions, ItemEntry, PoeRecord};

    // Build + sign the record exactly the way the air-gap flow would.
    let record = PoeRecord {
        v: 1,
        items: Some(vec![ItemEntry {
            hashes: vec![(
                "sha2-256".to_string(),
                sha256(b"air-gapped content").to_vec(),
            )],
            uris: None,
            enc: None,
        }]),
        ..PoeRecord::default()
    };
    let signer = cardanowall::seed_derive::signer_from_seed(&[0x42u8; 32]).unwrap();
    let pubkey = signer.signer_pubkey();
    let prepared =
        prepare_sig_structure(&record, &pubkey, &EncodeRecordOptions::default()).unwrap();
    let signature = signer.sign(&prepared.sig_structure_bytes).unwrap();
    let assembled = assemble_cose_sign1(
        &record,
        &pubkey,
        &signature,
        &EncodeRecordOptions::default(),
    )
    .unwrap();
    let mut signed = record;
    signed.sigs = Some(vec![assembled.sig_entry]);
    let signed_bytes = encode_poe_record(&signed, &EncodeRecordOptions::default()).unwrap();
    let signed_hex = hex::encode(&signed_bytes);

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("record.hex"), &signed_hex).unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args(["submit", "--record", "record.hex", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "submit --record failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Byte-preserving: the gateway received EXACTLY the pre-built bytes.
    let publish_body = stub.requests_to("/poe/publish")[0].body_json();
    assert_eq!(publish_body["record"].as_str().unwrap(), signed_hex);
    // And the quote priced the exact canonical length.
    let quote_body = stub.requests_to("/poe/quote")[0].body_json();
    assert_eq!(
        quote_body["record_bytes"].as_u64().unwrap(),
        signed_bytes.len() as u64
    );
}

/// A malformed --record fails the local structural validator: exit 4 with the
/// validator's own error codes, before any network call.
#[test]
fn submit_record_rejects_invalid_cbor_with_validator_codes() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("junk.bin"), [0x00u8, 0x01, 0x02, 0xff]).unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args(["submit", "--record", "junk.bin"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(4));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("not a valid Label 309 record"),
        "stderr: {stderr}"
    );
    assert!(stub.requests().is_empty(), "no quote for an invalid record");
}

/// A record whose signature no verifier accepts is refused before a quote is
/// asked for: nothing is paid for a record that fails wherever it is read.
#[test]
fn a_record_with_a_signature_that_does_not_verify_is_refused_before_the_quote() {
    // Signed, and then changed: the signature is over other bytes.
    let mut forged = signed_by(record_of(vec![item_of(b"as signed", &[])]), &[0x42; 32]);
    forged.items = Some(vec![item_of(b"as changed afterwards", &[])]);

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("record.hex"), hex::encode(body_of(&forged))).unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args(["submit", "--record", "record.hex", "--json"])
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(4));
    assert!(out.stdout.is_empty());
    let message = error_object(&out.stderr)["error"]["message"].to_string();
    assert!(
        message.contains("sigs[0]") && message.contains("SIGNATURE_INVALID"),
        "{message}"
    );
    assert!(stub.requests().is_empty(), "no quote for such a record");
}

/// A verifier holds every signature of a record against the network of its
/// transaction. Wallet signatures bound to addresses of two networks can
/// therefore never hold together, and such a record is not paid for.
#[test]
fn a_record_no_single_network_accepts_is_refused_before_the_quote() {
    let send = |record: &cardanowall::poe_standard::PoeRecord| {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("record.hex"), hex::encode(body_of(record))).unwrap();
        let stub = StubGateway::start(StubConfig::default());
        let out = cli(&stub, dir.path())
            .args(["submit", "--record", "record.hex", "--json"])
            .output()
            .unwrap();
        (out, stub.requests().len())
    };

    let (out, requests) = send(&wallet_signed_record(&[BoundTo::Mainnet, BoundTo::Preprod]));
    assert_eq!(out.status.code(), Some(4));
    assert!(out.stdout.is_empty());
    let message = error_object(&out.stderr)["error"]["message"].to_string();
    assert!(
        message.contains("sigs[0]") && message.contains("sigs[1]"),
        "{message}"
    );
    assert_eq!(requests, 0, "no quote for such a record");

    // Bound to one network: sent, with a note that says which.
    let (out, _) = send(&wallet_signed_record(&[BoundTo::Preprod]));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("sigs[0] is bound to an address of preprod"),
        "{stderr}"
    );
}

/// An option that changes nothing about the run is refused before a file,
/// a key or the gateway is touched: whoever gave it expects something of it.
#[test]
fn an_option_without_an_effect_on_the_publish_is_refused_before_anything_is_touched() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let hash = "ab".repeat(32);
    for (idle, command) in [
        // A record that is sent as it is carries its own digests. The file
        // is not even opened.
        (
            "--hash-alg",
            &["--record", "absent.cbor", "--hash-alg", "sha2-256"][..],
        ),
        // Nothing is stored, so nothing is uploaded in chunks.
        ("--chunk-bytes", &["--hash", &hash, "--chunk-bytes", "1024"]),
        (
            "--chunk-bytes",
            &["--file", "absent.bin", "--chunk-bytes", "1024"],
        ),
        // Nothing is waited for.
        ("--timeout", &["--hash", &hash, "--timeout", "5"]),
    ] {
        let out = cli(&stub, dir.path())
            .arg("submit")
            .args(command)
            // A key file that is not there: reading it would be exit 2.
            .args(["--api-key-file", "absent.key"])
            .env_remove("CARDANOWALL_API_KEY")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(4), "{command:?}: {stderr}");
        assert!(
            stderr.contains(&format!("{idle} has no effect")),
            "{stderr}"
        );
    }
    assert!(stub.requests().is_empty());
}

/// `--quiet` leaves out progress, and nothing a reader must not miss: what
/// was not checked, a warning and an error are said all the same.
#[test]
fn a_quiet_run_still_says_what_was_not_checked_and_what_went_wrong() {
    // -7 is ES256: a signature this tool does not check.
    let record = signed_with_alg(record_of(vec![item_of(b"content", &[])]), &[0x42; 32], -7);
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("record.hex"), hex::encode(body_of(&record))).unwrap();
    let stub = StubGateway::start(StubConfig::default());
    // The key on the command line is a warning.
    let run = |extra: &[&str]| {
        let out = cli(&stub, dir.path())
            .args(["submit", "--record", "record.hex"])
            .args(["--api-key", "stub-test-key"])
            .args(extra)
            .env_remove("CARDANOWALL_API_KEY")
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    const NOT_CHECKED: &str = "uses a signature algorithm this tool does not check";
    const WARNING: &str = "passing --api-key on the command line is insecure";

    let (exit, stderr) = run(&["--quiet"]);
    assert_eq!(exit, Some(0), "{stderr}");
    assert!(stderr.contains(NOT_CHECKED), "{stderr}");
    assert!(stderr.contains(WARNING), "{stderr}");

    // An error: the price is above the limit.
    let (exit, stderr) = run(&["--quiet", "--max-usd", "0.01"]);
    assert_eq!(exit, Some(1), "{stderr}");
    assert!(stderr.contains("exceeds --max-usd"), "{stderr}");
}

/// A signature in an algorithm this tool does not check says nothing against
/// the record: it is sent as it is, and the user is told.
#[test]
fn a_signature_in_an_algorithm_the_tool_does_not_check_is_published_with_a_note() {
    // -7 is ES256: registered with COSE, and not one a Label 309 verifier checks.
    let record = signed_with_alg(record_of(vec![item_of(b"content", &[])]), &[0x42; 32], -7);
    let record_hex = hex::encode(body_of(&record));

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("record.hex"), &record_hex).unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args(["submit", "--record", "record.hex", "--json"])
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("note: submit: sigs[0] uses a signature algorithm"),
        "{stderr}"
    );
    let publish_body = stub.requests_to("/poe/publish")[0].body_json();
    assert_eq!(publish_body["record"].as_str().unwrap(), record_hex);
}

/// Repeatable --hash publishes one record with one items[i] per digest, in
/// argument order, quoted at its exact canonical length.
#[test]
fn submit_multi_hash_publishes_one_item_per_digest() {
    let first = sha256(b"artifact one");
    let second = sha256(b"artifact two");
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args([
            "submit",
            "--hash",
            &hex::encode(first),
            "--hash",
            &hex::encode(second),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "multi --hash failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let (record_bytes, record) = captured_record(&stub);
    let items = record.items.expect("items present");
    assert_eq!(items.len(), 2, "one item per digest");
    assert_eq!(items[0].hashes[0].1, first.to_vec());
    assert_eq!(items[1].hashes[0].1, second.to_vec());
    let quote_body = stub.requests_to("/poe/quote")[0].body_json();
    assert_eq!(
        quote_body["record_bytes"].as_u64().unwrap(),
        record_bytes.len() as u64
    );
}

/// --supersedes lands in the record's supersedes field.
#[test]
fn supersedes_lands_in_the_record() {
    let old_tx = "1f".repeat(32);
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args([
            "submit",
            "--hash",
            &"aa".repeat(32),
            "--supersedes",
            &old_tx,
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let (_, record) = captured_record(&stub);
    assert_eq!(record.supersedes, Some(vec![0x1f; 32]));
}

/// --store uploads the PLAINTEXT (a public attachment, the opposite of seal)
/// and binds the returned ar:// URI into the record.
#[test]
fn submit_store_uploads_content_and_binds_the_uri() {
    let content = b"public whitepaper content, stored alongside its hash";
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("paper.bin"), content).unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args(["submit", "--file", "paper.bin", "--store", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "submit --store failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The content itself went to storage (public attachment semantics).
    let uploads = stub.requests_to("/poe/uploads");
    assert_eq!(uploads.len(), 1);
    assert!(uploads[0].body.windows(content.len()).any(|w| w == content));

    // The record binds hash + URI; the quote covered the record and priced
    // the exact content size on the storage side.
    let (record_bytes, record) = captured_record(&stub);
    let items = record.items.expect("items present");
    assert_eq!(items[0].hashes[0].1, sha256(content).to_vec());
    assert_eq!(
        items[0].uris.as_deref(),
        Some(&[common::stub_gateway::stub_ar_uri()][..])
    );
    let quote_body = stub.requests_to("/poe/quote")[0].body_json();
    assert!(quote_body["record_bytes"].as_u64().unwrap() >= record_bytes.len() as u64);
    assert_eq!(
        quote_body["file_bytes_total"].as_u64().unwrap(),
        content.len() as u64
    );

    // The summary surfaces the storage URI.
    let outcome: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        outcome["ar_uri"].as_str().unwrap(),
        common::stub_gateway::stub_ar_uri()
    );
}

/// A stale or broken CARDANOWALL_SEED in the environment must not fail a
/// --record publish: that mode never signs, so the seed is never resolved.
#[test]
fn submit_record_ignores_a_garbage_seed_in_the_environment() {
    use cardanowall::poe_standard::{encode_poe_record, EncodeRecordOptions, ItemEntry, PoeRecord};
    let record = PoeRecord {
        v: 1,
        items: Some(vec![ItemEntry {
            hashes: vec![(
                "sha2-256".to_string(),
                sha256(b"env-seed-agnostic").to_vec(),
            )],
            uris: None,
            enc: None,
        }]),
        ..PoeRecord::default()
    };
    let record_hex =
        hex::encode(encode_poe_record(&record, &EncodeRecordOptions::default()).unwrap());

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("record.hex"), &record_hex).unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args(["submit", "--record", "record.hex", "--json"])
        .env("CARDANOWALL_SEED", "not-a-valid-seed-at-all")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "a garbage env seed must not break --record: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        stub.requests_to("/poe/publish")[0].body_json()["record"]
            .as_str()
            .unwrap(),
        record_hex
    );
}

/// Explicit seed flags alongside --record are refused with a clear message:
/// the mode cannot sign.
#[test]
fn submit_record_refuses_explicit_seed_flags() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args(["submit", "--record", "-", "--seed-file", "seed.txt"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(4));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("never signs"),
        "the refusal explains itself: {stderr}"
    );
    assert!(
        stub.requests().is_empty(),
        "refused before any network call"
    );
}

/// A submit dedup replay (the gateway's 200 for byte-identical record bytes)
/// surfaces as `replayed: true` — the caller can tell nothing new was
/// anchored and nothing was debited.
#[test]
fn submit_dedup_replay_reports_replayed_with_no_new_debit() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig {
        publish: PublishBehavior::DedupRawSubmitted,
        ..StubConfig::default()
    });
    let out = cli(&stub, dir.path())
        .args(["submit", "--hash", &"9d".repeat(32), "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "a dedup replay is a success: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let outcome: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(outcome["replayed"], true);
    // The raw engine `submitted` status never leaks.
    assert_eq!(outcome["status"], "confirming");
    assert_eq!(outcome["balance_after_usd_micros"], "8500000");
}

/// No request carries an `Idempotency-Key`. A key derived from the bytes makes
/// the gateway repeat its first answer for a day, a passing refusal included,
/// while the same bytes are stored, anchored and paid for once without any
/// key.
#[test]
fn a_stored_publish_sends_no_idempotency_key() {
    let dir = tempfile::tempdir().unwrap();
    let content_file = dir.path().join("payload.bin");
    std::fs::write(&content_file, b"the quick brown fox").unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args(["submit", "--store", "--file"])
        .arg(&content_file)
        .arg("--json")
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

/// A key that may create records and not read them would publish, pay, and
/// then fail to follow the record. That is found out before the quote, and
/// only when the record is to be followed. The list of records is public and
/// answers such a key, so the question goes to the event stream, which is
/// what the wait reads.
#[test]
fn a_key_that_cannot_follow_the_record_is_refused_before_the_quote() {
    let cannot_read = || StubConfig {
        key_may_read: false,
        ..StubConfig::default()
    };
    let leaf = "b2".repeat(32);

    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(cannot_read());
    let out = cli(&stub, dir.path())
        .args(["submit", "--hash", &leaf, "--wait", "confirmed", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(4));
    assert!(out.stdout.is_empty());
    let paths: Vec<String> = stub.requests().iter().map(|r| r.path.clone()).collect();
    assert_eq!(paths, vec![format!("/api/v1/poe/events/{NO_SUCH_RECORD}")]);
    let message = error_object(&out.stderr)["error"]["message"].to_string();
    assert!(message.contains("poe:read"), "{message}");
    assert!(record_files(dir.path()).is_empty());

    // Without a wait nothing is read, so the same key publishes.
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(cannot_read());
    let out = cli(&stub, dir.path())
        .args(["submit", "--hash", &leaf, "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(stub.requests_to(NO_SUCH_RECORD).is_empty());
    let outcome: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(outcome.get("wait_target").is_none());
    assert!(outcome.get("wait_reached").is_none());
}

/// A gateway that refuses the question for a reason other than the key has
/// answered it: the key may read, the record of the question does not exist.
#[test]
fn a_refusal_that_is_not_about_the_key_lets_the_run_go_on() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig {
        unknown_record: UnknownRecord::BadRequest,
        ..StubConfig::default()
    });
    let out = cli(&stub, dir.path())
        .args(["submit", "--hash", &"b3".repeat(32), "--wait", "confirmed"])
        .args(["--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stub.requests_to(NO_SUCH_RECORD).len(), 1);
    assert_eq!(stub.requests_to("/poe/publish").len(), 1);
}

/// The longest wait a command line can name ends like any other.
#[test]
fn the_longest_timeout_that_can_be_named_ends_normally() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args(["submit", "--hash", &"b4".repeat(32), "--wait", "confirmed"])
        .args(["--timeout", "18446744073709551615", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let outcome: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(outcome["wait_reached"], true);
}
