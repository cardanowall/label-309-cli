//! End-to-end tests for `seal` — sealed-PoE sending through the real binary
//! against the stub gateway. The load-bearing assertions: the plaintext never
//! leaves the process except as a hash (the uploaded bytes are ciphertext),
//! the published record carries a well-formed envelope with one slot per
//! recipient under one KEM, and the self slot really decrypts.

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use cardanowall::client::DEFAULT_RESUMABLE_THRESHOLD_BYTES;
use cardanowall::hash::sha256;
use cardanowall::poe_standard::EncryptionEnvelope;
use cardanowall::sealed_poe::{
    ecies_sealed_poe_unwrap, RecipientKeyBundle, RecipientSecretKeys, UnwrapResult,
};
use cardanowall::seed_derive::{derive_mlkem768x25519_keypair, derive_x25519_keypair};

use common::stub_gateway::{
    captured_publish_record, cli, multipart_file_bytes, stub_ar_uri, stub_upload_uri, Held,
    PublishBehavior, StubConfig, StubGateway, STUB_SESSION,
};

/// Encode a raw public key as its age recipient string.
fn age_recipient(hrp: &str, key: &[u8]) -> String {
    cardanowall::recipient::bech32_encode_no_limit(hrp, key).unwrap()
}

const PLAINTEXT: &[u8] = b"the sealed payload: confidential draft, hashes-only on chain";

#[test]
fn seal_uploads_ciphertext_not_plaintext_and_publishes_the_envelope() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("draft.bin"), PLAINTEXT).unwrap();
    let recipients: Vec<String> = [1u8, 2]
        .iter()
        .map(|i| age_recipient("age", &derive_x25519_keypair(&[*i; 32]).unwrap().public_key))
        .collect();

    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args([
            "seal",
            "--file",
            "draft.bin",
            "--to",
            &recipients[0],
            "--to",
            &recipients[1],
            "--receipt-out",
            "r.json",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "seal failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Exactly one storage upload, and its bytes are NOT the plaintext: the
    // plaintext appears nowhere in the multipart body, and the extracted file
    // part has the STREAM ciphertext length (plaintext + one 16-byte tag).
    let uploads = stub.requests_to("/poe/uploads");
    assert_eq!(uploads.len(), 1);
    assert!(
        !uploads[0]
            .body
            .windows(PLAINTEXT.len())
            .any(|w| w == PLAINTEXT),
        "the plaintext must never be uploaded"
    );
    let ciphertext = multipart_file_bytes(&uploads[0]);
    assert_eq!(ciphertext.len(), PLAINTEXT.len() + 16);
    assert_ne!(&ciphertext[..PLAINTEXT.len()], PLAINTEXT);

    // The record: one item, sha2-256 of the plaintext, the storage URI, and a
    // scheme-1 envelope with one classical slot per recipient.
    let (record_bytes, record) = captured_publish_record(&stub);
    let items = record.items.expect("sealed record carries items[]");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].hashes[0].0, "sha2-256");
    assert_eq!(items[0].hashes[0].1, sha256(PLAINTEXT).to_vec());
    assert_eq!(items[0].uris.as_deref(), Some(&[stub_ar_uri()][..]));
    let EncryptionEnvelope::Scheme1(env) = items[0].enc.as_ref().expect("enc present") else {
        panic!("expected a scheme-1 envelope");
    };
    assert_eq!(env.kem.as_deref(), Some("x25519"));
    let slots = env.slots.as_ref().expect("slots present");
    assert_eq!(slots.len(), 2, "one slot per recipient");
    assert!(slots.iter().all(|s| s.epk.is_some() && s.kem_ct.is_none()));

    // The quote priced the real shape: both recipients and the exact
    // ciphertext size.
    let quote_body = stub.requests_to("/poe/quote")[0].body_json();
    assert_eq!(quote_body["recipient_count"], 2);
    assert_eq!(
        quote_body["file_bytes_total"].as_u64().unwrap(),
        (PLAINTEXT.len() + 16) as u64
    );

    // The receipt names the public facts only, and archives the exact
    // published record bytes.
    let receipt: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("r.json")).unwrap()).unwrap();
    assert_eq!(receipt["format"], "label-309-seal-receipt-v1");
    assert_eq!(receipt["sealed"]["recipient_count"], 2);
    assert_eq!(receipt["sealed"]["kem"], "x25519");
    let receipt_items = receipt["items"].as_array().expect("items[] present");
    assert_eq!(receipt_items.len(), 1);
    assert_eq!(receipt_items[0]["ar_uri"].as_str().unwrap(), stub_ar_uri());
    assert_eq!(
        receipt_items[0]["sha2_256"].as_str().unwrap(),
        hex::encode(sha256(PLAINTEXT))
    );
    assert_eq!(
        receipt["record_hex"].as_str().unwrap(),
        hex::encode(&record_bytes),
        "the receipt archives the exact published record bytes"
    );
    assert_eq!(receipt["status"], "confirmed");
}

/// The outcome names what the publish cost: what storage was charged when
/// the ciphertext arrived plus what the publish charged. The receipt keeps
/// the quote that was consumed as the gateway gave it.
#[test]
fn seal_names_the_cost_of_the_publish_and_keeps_the_quote_in_the_receipt() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("draft.bin"), PLAINTEXT).unwrap();
    // The quote is 1.50 in all: 0.20 for storage, 1.30 for the publish. The
    // upload is charged 0.70.
    let stub = StubGateway::start(StubConfig {
        upload_charge_usd_micros: Some(700_000),
        ..StubConfig::default()
    });
    let out = cli(&stub, dir.path())
        .args(["seal", "--file", "draft.bin", "--to", &x25519_recipient(1)])
        .args(["--max-usd", "2.20", "--receipt-out", "r.json", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));
    let outcome: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(outcome["price_usd_micros"], "2000000");
    let receipt: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("r.json")).unwrap()).unwrap();
    assert_eq!(receipt["quote"]["amount"], "1500000");
}

#[test]
fn seal_multiple_files_publishes_one_record_with_one_item_per_file() {
    let dir = tempfile::tempdir().unwrap();
    let first: &[u8] = b"first sealed item";
    let second: &[u8] = b"second sealed item, a little longer";
    std::fs::write(dir.path().join("a.bin"), first).unwrap();
    std::fs::write(dir.path().join("b.bin"), second).unwrap();
    let recipients: Vec<String> = [1u8, 2]
        .iter()
        .map(|i| age_recipient("age", &derive_x25519_keypair(&[*i; 32]).unwrap().public_key))
        .collect();

    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args([
            "seal",
            "--file",
            "a.bin",
            "--file",
            "b.bin",
            "--to",
            &recipients[0],
            "--to",
            &recipients[1],
            "--receipt-out",
            "r.json",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "multi-file seal failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // One ciphertext upload per file, in input order, each the STREAM size of
    // its own plaintext.
    let uploads = stub.requests_to("/poe/uploads");
    assert_eq!(uploads.len(), 2);
    assert_eq!(
        multipart_file_bytes(&uploads[0]).len(),
        first.len() + 16,
        "upload 1 carries the first file's ciphertext"
    );
    assert_eq!(
        multipart_file_bytes(&uploads[1]).len(),
        second.len() + 16,
        "upload 2 carries the second file's ciphertext"
    );

    // ONE published record with items[] in input order: each item binds its
    // own plaintext hash, its own storage URI, and a full recipient slot set.
    let (record_bytes, record) = captured_publish_record(&stub);
    let items = record.items.expect("items[] present");
    assert_eq!(items.len(), 2);
    for (item, (plaintext, uri)) in items
        .iter()
        .zip([(first, stub_upload_uri(1)), (second, stub_upload_uri(2))])
    {
        assert_eq!(item.hashes[0].1, sha256(plaintext).to_vec());
        assert_eq!(item.uris.as_deref(), Some(&[uri][..]));
        let EncryptionEnvelope::Scheme1(env) = item.enc.as_ref().expect("enc present") else {
            panic!("expected a scheme-1 envelope");
        };
        assert_eq!(env.slots.as_ref().unwrap().len(), 2);
    }

    // ONE quote priced the whole shape: 2 items × 2 recipients = 4 slots, and
    // the size of each ciphertext, since storage is charged per file.
    let quotes = stub.requests_to("/poe/quote");
    assert_eq!(quotes.len(), 1, "one quote covers the whole multi-item run");
    assert_eq!(quotes[0].body_json()["recipient_count"], 4);
    assert_eq!(
        quotes[0].body_json()["file_bytes_total"].as_u64().unwrap(),
        (first.len() + 16 + second.len() + 16) as u64
    );
    assert_eq!(
        quotes[0].body_json()["file_sizes"],
        serde_json::json!([first.len() + 16, second.len() + 16])
    );

    // The receipt carries one entry per item plus the exact record bytes.
    let receipt: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("r.json")).unwrap()).unwrap();
    let receipt_items = receipt["items"].as_array().unwrap();
    assert_eq!(receipt_items.len(), 2);
    for (entry, (plaintext, uri)) in receipt_items
        .iter()
        .zip([(first, stub_upload_uri(1)), (second, stub_upload_uri(2))])
    {
        assert_eq!(
            entry["sha2_256"].as_str().unwrap(),
            hex::encode(sha256(plaintext))
        );
        assert_eq!(entry["ar_uri"].as_str().unwrap(), uri);
        assert_eq!(
            entry["ciphertext_bytes"].as_u64().unwrap(),
            (plaintext.len() + 16) as u64
        );
    }
    assert_eq!(
        receipt["record_hex"].as_str().unwrap(),
        hex::encode(&record_bytes)
    );

    // The stdout summary maps every item back to its input file.
    let outcome: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let outcome_items = outcome["items"].as_array().unwrap();
    assert_eq!(outcome_items.len(), 2);
    assert_eq!(outcome_items[0]["file"], "a.bin");
    assert_eq!(outcome_items[1]["file"], "b.bin");
    assert_eq!(
        outcome_items[1]["ar_uri"].as_str().unwrap(),
        stub_upload_uri(2)
    );
}

#[test]
fn seal_publish_failure_after_paid_uploads_reports_the_completed_uploads() {
    let scripted = StubConfig {
        publish: PublishBehavior::Reject,
        ..StubConfig::default()
    };
    let recipient = age_recipient(
        "age",
        &derive_x25519_keypair(&[4u8; 32]).unwrap().public_key,
    );

    // Human mode: the gateway rejection is integrity-class (exit 1) and the
    // diagnostic lists each completed upload — file, storage URI, byte count,
    // ciphertext hash — because that storage work was already paid for.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.bin"), PLAINTEXT).unwrap();
    std::fs::write(dir.path().join("b.bin"), PLAINTEXT).unwrap();
    let stub = StubGateway::start(scripted.clone());
    let out = cli(&stub, dir.path())
        .args([
            "seal", "--file", "a.bin", "--file", "b.bin", "--to", &recipient,
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stub.requests_to("/poe/uploads").len(),
        2,
        "both uploads completed before the publish was rejected"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("record-rejected"), "stderr: {stderr}");
    for (file, uri) in [("a.bin", stub_upload_uri(1)), ("b.bin", stub_upload_uri(2))] {
        assert!(
            stderr.contains(&format!("{file}: {uri}")),
            "stderr must list the paid upload for {file}: {stderr}"
        );
    }

    // JSON mode: the same diagnostic travels inside the structured error
    // object, so automation sees the completed uploads too.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.bin"), PLAINTEXT).unwrap();
    let stub = StubGateway::start(scripted);
    let out = cli(&stub, dir.path())
        .args(["seal", "--file", "a.bin", "--to", &recipient, "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let error: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim())
            .expect("JSON mode emits a structured error object");
    assert_eq!(error["error"]["code"], 1);
    assert_eq!(error["error"]["command"], "seal");
    let message = error["error"]["message"].as_str().unwrap();
    assert!(
        message.contains(&format!("a.bin: {}", stub_upload_uri(1))),
        "message must list the paid upload: {message}"
    );
    assert!(out.stdout.is_empty(), "no summary on a failed publish");
}

#[test]
fn seal_to_self_hybrid_slot_really_decrypts() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("note.bin"), PLAINTEXT).unwrap();
    let seed_hex = "5e".repeat(32);

    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args(["seal", "--file", "note.bin", "--to-self", "--json"])
        .env("CARDANOWALL_SEED", &seed_hex)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "seal --to-self failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Self-only sealing takes the hybrid (post-quantum) default: one X-Wing
    // slot.
    let (_, record) = captured_publish_record(&stub);
    let items = record.items.expect("items present");
    let EncryptionEnvelope::Scheme1(env) = items[0].enc.as_ref().unwrap() else {
        panic!("expected a scheme-1 envelope");
    };
    assert_eq!(env.kem.as_deref(), Some("mlkem768x25519"));
    let slots = env.slots.as_ref().unwrap();
    assert_eq!(slots.len(), 1);
    assert!(slots[0].kem_ct.is_some() && slots[0].epk.is_none());

    // The uploaded ciphertext opens with the seed's own recipient bundle and
    // recovers the exact plaintext — the slot is genuinely addressed to self.
    let ciphertext = multipart_file_bytes(&stub.requests_to("/poe/uploads")[0]);
    let seed: [u8; 32] = hex::decode(&seed_hex).unwrap().try_into().unwrap();
    let own_keys = RecipientKeyBundle {
        x25519_private_keys: vec![derive_x25519_keypair(&seed).unwrap().secret_key.to_vec()],
        mlkem768x25519_secret_seeds: vec![derive_mlkem768x25519_keypair(&seed)
            .unwrap()
            .secret_seed
            .to_vec()],
    };
    let envelope =
        cardanowall_cli::inbox::envelope::envelope_from_item(&items[0]).expect("sealed item");
    let hashes: BTreeMap<String, Vec<u8>> = items[0].hashes.iter().cloned().collect();
    let unwrap = ecies_sealed_poe_unwrap(
        &envelope,
        &ciphertext,
        &hashes,
        RecipientSecretKeys::Bundle(&own_keys),
        None,
    )
    .unwrap();
    match unwrap {
        UnwrapResult::Matched { plaintext } => assert_eq!(plaintext, PLAINTEXT),
        UnwrapResult::NotMatched { reason } => {
            panic!("the self slot did not decrypt: {}", reason.as_str())
        }
    }
}

#[test]
fn seal_cohash_reports_the_hashes_map_in_stdout_and_receipt() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("draft.bin"), PLAINTEXT).unwrap();
    let recipient = age_recipient(
        "age",
        &derive_x25519_keypair(&[1u8; 32]).unwrap().public_key,
    );
    let sha = hex::encode(sha256(PLAINTEXT));
    let blake = hex::encode(cardanowall::hash::blake2b256(PLAINTEXT));

    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args([
            "seal",
            "--file",
            "draft.bin",
            "--to",
            &recipient,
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
        "co-hash seal failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The published record binds BOTH digests, each under its own algorithm
    // label — the on-chain claim the ciphertext is bound to.
    let (_, record) = captured_publish_record(&stub);
    let hashes: BTreeMap<String, Vec<u8>> =
        record.items.unwrap()[0].hashes.iter().cloned().collect();
    assert_eq!(hashes.get("sha2-256").unwrap(), &sha256(PLAINTEXT).to_vec());
    assert_eq!(
        hashes.get("blake2b-256").unwrap(),
        &cardanowall::hash::blake2b256(PLAINTEXT).to_vec()
    );

    // stdout summary: the per-item `hashes` map carries every algorithm, and the
    // legacy `sha2_256` scalar stays populated because a sha2-256 entry exists.
    let outcome: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let item = &outcome["items"][0];
    assert_eq!(item["hashes"]["sha2-256"].as_str().unwrap(), sha);
    assert_eq!(item["hashes"]["blake2b-256"].as_str().unwrap(), blake);
    assert_eq!(item["sha2_256"].as_str().unwrap(), sha);

    // The receipt item mirrors the same shape exactly.
    let receipt: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("r.json")).unwrap()).unwrap();
    let r_item = &receipt["items"][0];
    assert_eq!(r_item["hashes"]["sha2-256"].as_str().unwrap(), sha);
    assert_eq!(r_item["hashes"]["blake2b-256"].as_str().unwrap(), blake);
    assert_eq!(r_item["sha2_256"].as_str().unwrap(), sha);
}

#[test]
fn seal_blake2b_only_labels_the_digest_and_omits_the_sha2_legacy_field() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("draft.bin"), PLAINTEXT).unwrap();
    let recipient = age_recipient(
        "age",
        &derive_x25519_keypair(&[1u8; 32]).unwrap().public_key,
    );
    let blake = hex::encode(cardanowall::hash::blake2b256(PLAINTEXT));

    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args([
            "seal",
            "--file",
            "draft.bin",
            "--to",
            &recipient,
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
        "blake2b-only seal failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // stdout: the map carries only blake2b-256, no sha2-256 entry, and the
    // legacy `sha2_256` scalar is omitted entirely (never a mislabelled digest).
    let outcome: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let item = &outcome["items"][0];
    assert_eq!(item["hashes"]["blake2b-256"].as_str().unwrap(), blake);
    assert!(item["hashes"]["sha2-256"].is_null());
    assert!(
        item.get("sha2_256").is_none(),
        "sha2_256 must be absent for a blake2b-only item: {item}"
    );

    // The receipt mirrors it: a blake2b-only map, no legacy sha2_256 field.
    let receipt: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("r.json")).unwrap()).unwrap();
    let r_item = &receipt["items"][0];
    assert_eq!(r_item["hashes"]["blake2b-256"].as_str().unwrap(), blake);
    assert!(r_item["hashes"]["sha2-256"].is_null());
    assert!(
        r_item.get("sha2_256").is_none(),
        "receipt sha2_256 must be absent for a blake2b-only item: {r_item}"
    );
}

#[test]
fn seal_mixed_kem_recipients_are_refused_before_any_network() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("x.bin"), b"x").unwrap();
    let classical = age_recipient(
        "age",
        &derive_x25519_keypair(&[1u8; 32]).unwrap().public_key,
    );
    let hybrid = age_recipient(
        "age1pqc",
        &derive_mlkem768x25519_keypair(&[2u8; 32])
            .unwrap()
            .public_key,
    );

    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args([
            "seal", "--file", "x.bin", "--to", &classical, "--to", &hybrid,
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(4));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("forbids mixed-KEM"), "stderr: {stderr}");
    assert!(
        stub.requests().is_empty(),
        "the refusal must fire before any network call"
    );
}

#[test]
fn seal_sign_attaches_the_identity_signature_and_leaks_no_secrets() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("x.bin"), PLAINTEXT).unwrap();
    let seed_hex = "6f".repeat(32);
    let recipient = age_recipient(
        "age",
        &derive_x25519_keypair(&[3u8; 32]).unwrap().public_key,
    );

    let stub = StubGateway::start(StubConfig::default());
    let out = cli(&stub, dir.path())
        .args([
            "seal",
            "--file",
            "x.bin",
            "--to",
            &recipient,
            "--sign",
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
        "seal --sign failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The published record validates AND carries a path-1 signature from the
    // seed's identity key.
    let (_, record) = captured_publish_record(&stub);
    assert!(record.sigs.is_some(), "--sign must attach a signature");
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

    // No secret crosses any output surface.
    let stdout_text = String::from_utf8_lossy(&out.stdout);
    for surface in [receipt_text.as_str(), &stdout_text] {
        assert!(!surface.contains(&seed_hex), "the seed leaked");
        assert!(!surface.contains("stub-test-key"), "the API key leaked");
    }

    // Signing is an explicit opt-in: without --sign the record is unsigned.
    let dir2 = tempfile::tempdir().unwrap();
    std::fs::write(dir2.path().join("x.bin"), PLAINTEXT).unwrap();
    let stub2 = StubGateway::start(StubConfig::default());
    let out2 = cli(&stub2, dir2.path())
        .args(["seal", "--file", "x.bin", "--to", &recipient, "--json"])
        .env("CARDANOWALL_SEED", &seed_hex)
        .output()
        .unwrap();
    assert_eq!(out2.status.code(), Some(0));
    let (_, unsigned) = captured_publish_record(&stub2);
    assert!(
        unsigned.sigs.is_none(),
        "encryption must not imply authorship"
    );
}

// ---------------------------------------------------------------------------
// The resume file: written before the first upload, continued with --resume
// ---------------------------------------------------------------------------

const SECOND_PLAINTEXT: &[u8] = b"the second sealed payload";

/// Every resume file in a directory, by the name `seal` gives its own.
fn resume_files(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.ends_with(".l309-seal-resume.jsonl"))
        })
        .collect()
}

/// The one resume file a run left in a directory, as a name relative to it.
fn the_resume_file(dir: &Path) -> String {
    let files = resume_files(dir);
    assert_eq!(files.len(), 1, "one resume file: {files:?}");
    files[0].file_name().unwrap().to_str().unwrap().to_string()
}

/// The complete lines of a resume file, without their line breaks.
fn resume_lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap()
        .split_inclusive('\n')
        .filter_map(|line| line.strip_suffix('\n'))
        .map(str::to_string)
        .collect()
}

/// The first line of a resume file: what the run was asked for.
fn resume_header(path: &Path) -> serde_json::Value {
    serde_json::from_str(&resume_lines(path)[0]).unwrap()
}

/// The storage addresses a resume file has on record, in the order the
/// uploads ended.
fn recorded_uploads(path: &Path) -> Vec<String> {
    resume_lines(path)[2..]
        .iter()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .map(|line| line["uploaded"]["uri"].as_str().unwrap().to_string())
        .collect()
}

/// The decoded record bytes of every `POST /poe/publish` the stub captured, in
/// order.
fn published_records(stub: &StubGateway) -> Vec<Vec<u8>> {
    stub.requests_to("/poe/publish")
        .iter()
        .map(|r| hex::decode(r.body_json()["record"].as_str().unwrap()).unwrap())
        .collect()
}

/// Structurally validate and decode published record bytes.
fn decode_record(bytes: &[u8]) -> cardanowall::poe_standard::PoeRecord {
    use cardanowall::poe_standard::{validate_poe_record, ValidateResult, ValidatorOptions};
    match validate_poe_record(bytes, &ValidatorOptions::default()) {
        ValidateResult::Ok { record, .. } => *record,
        ValidateResult::Fail { issues } => panic!("published record is invalid: {issues:?}"),
    }
}

/// Where each item of a record is stored.
fn record_uris(record: &cardanowall::poe_standard::PoeRecord) -> Vec<String> {
    record
        .items
        .as_ref()
        .unwrap()
        .iter()
        .map(|item| item.uris.as_ref().unwrap()[0].clone())
        .collect()
}

/// A stub that takes the `nth` request to a path and never answers it.
fn stub_holding(path_suffix: &'static str, nth: usize, config: StubConfig) -> StubGateway {
    StubGateway::start(StubConfig {
        held: Some(Held { path_suffix, nth }),
        ..config
    })
}

/// Start a run and leave it waiting for the answer the stub holds back.
fn run_until_held(stub: &StubGateway, command: &mut Command) -> Child {
    let held = stub.held().expect("the stub holds a request");
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    stub.wait_for_requests(held.path_suffix, held.nth);
    child
}

/// A run that dies between two steps: it is killed while it waits for the
/// answer the stub holds back.
fn kill_when_held(stub: &StubGateway, command: &mut Command) {
    let mut child = run_until_held(stub, command);
    child.kill().unwrap();
    child.wait().unwrap();
}

fn x25519_recipient(seed_byte: u8) -> String {
    age_recipient(
        "age",
        &derive_x25519_keypair(&[seed_byte; 32]).unwrap().public_key,
    )
}

fn two_files(dir: &Path) {
    std::fs::write(dir.join("a.bin"), PLAINTEXT).unwrap();
    std::fs::write(dir.join("b.bin"), SECOND_PLAINTEXT).unwrap();
}

fn stderr_of(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// The file is there before the first upload, and each upload is on record
/// before the next one starts. A run that is killed between two uploads is
/// continued from it: the item that was stored is not sent again, the other
/// one is, and one record is published.
#[test]
fn a_seal_killed_between_two_uploads_is_continued_without_storing_an_item_twice() {
    let dir = tempfile::tempdir().unwrap();
    two_files(dir.path());
    let stub = stub_holding("/poe/uploads", 2, StubConfig::default());
    kill_when_held(
        &stub,
        cli(&stub, dir.path())
            .args(["seal", "--file", "a.bin", "--file", "b.bin"])
            .args(["--to", &x25519_recipient(9)]),
    );

    let name = the_resume_file(dir.path());
    let path = dir.path().join(&name);
    let header = resume_header(&path);
    assert_eq!(header["format"], "label-309-seal-resume");
    assert_eq!(header["version"], 2);
    assert_eq!(header["files"], serde_json::json!(["a.bin", "b.bin"]));
    assert_eq!(header["hash_algs"], serde_json::json!(["sha2-256"]));
    assert_eq!(header["to_self"], false);
    assert_eq!(header["gateway_base_url"], stub.base_url());
    // The second line is the sealed content as the SDK reads it back, and
    // the file carries the name of that content.
    let prepared = cardanowall::client::PreparedSeal::from_json(&resume_lines(&path)[1]).unwrap();
    assert_eq!(
        name,
        format!(
            "{}.l309-seal-resume.jsonl",
            &prepared.prepared_sha256()[..16]
        )
    );
    assert_eq!(recorded_uploads(&path), [stub_upload_uri(1)]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "the file is the owner's alone");
    }
    assert!(!std::fs::read_to_string(&path)
        .unwrap()
        .contains("stub-test-key"));

    let resumed = cli(&stub, dir.path())
        .args(["seal", "--resume", &name, "--json"])
        .output()
        .unwrap();
    assert_eq!(resumed.status.code(), Some(0), "{}", stderr_of(&resumed));
    // a.bin, the upload the kill cut off, and b.bin once more: the very
    // ciphertext the first run sealed.
    let uploads = stub.requests_to("/poe/uploads");
    assert_eq!(uploads.len(), 3);
    assert_eq!(
        multipart_file_bytes(&uploads[2]),
        prepared.items()[1].ciphertext()
    );
    let records = published_records(&stub);
    assert_eq!(records.len(), 1);
    assert_eq!(
        record_uris(&decode_record(&records[0])),
        [stub_upload_uri(1), stub_upload_uri(3)]
    );
    assert!(!path.exists(), "a published seal leaves no resume file");
}

/// A passphrase is passed on as it was given. The standard holds its limit
/// against the text before normalization, so nothing is taken off first: a
/// passphrase the CLI accepted and another implementation refuses could not
/// be opened there.
#[test]
fn a_passphrase_is_held_against_its_limit_as_it_was_given() {
    let dir = tempfile::tempdir().unwrap();
    two_files(dir.path());
    let stub = StubGateway::start(StubConfig::default());
    // 4096 bytes are the most a passphrase may hold. The line break is one
    // more.
    std::fs::write(
        dir.path().join("passphrase.txt"),
        format!("{}\n", "x".repeat(4096)),
    )
    .unwrap();

    let out = cli(&stub, dir.path())
        .args(["seal", "--file", "a.bin", "--quote"])
        .args(["--passphrase-file", "passphrase.txt"])
        .output()
        .unwrap();
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(4), "{stderr}");
    assert!(stderr.contains("PASSPHRASE_INPUT_TOO_LONG"), "{stderr}");
    assert!(stub.requests().is_empty(), "nothing was asked");
}

/// A passphrase seal is continued like any other, and without its
/// passphrase: the sealed content holds none, and the record needs none.
#[test]
fn a_passphrase_seal_is_continued_without_its_passphrase() {
    let passphrase = "correct horse battery staple";
    let dir = tempfile::tempdir().unwrap();
    two_files(dir.path());
    let stub = stub_holding("/poe/uploads", 2, StubConfig::default());
    kill_when_held(
        &stub,
        cli(&stub, dir.path())
            .args(["seal", "--file", "a.bin", "--file", "b.bin"])
            .env("CARDANOWALL_PASSPHRASE", passphrase),
    );

    let name = the_resume_file(dir.path());
    let path = dir.path().join(&name);
    assert!(!std::fs::read_to_string(&path).unwrap().contains(passphrase));
    assert_eq!(recorded_uploads(&path), [stub_upload_uri(1)]);

    let resumed = cli(&stub, dir.path())
        .args(["seal", "--resume", &name, "--receipt-out", "receipt.json"])
        .output()
        .unwrap();
    assert_eq!(resumed.status.code(), Some(0), "{}", stderr_of(&resumed));
    assert_eq!(stub.requests_to("/poe/uploads").len(), 3);
    let records = published_records(&stub);
    assert_eq!(records.len(), 1);
    let record = decode_record(&records[0]);
    assert_eq!(
        record_uris(&record),
        [stub_upload_uri(1), stub_upload_uri(3)]
    );
    for item in record.items.as_ref().unwrap() {
        let Some(EncryptionEnvelope::Scheme1(envelope)) = &item.enc else {
            panic!("a sealed item carries an envelope");
        };
        assert!(envelope.passphrase.is_some() && envelope.slots.is_none());
    }
    // The receipt of the continued run names the work factors of the seal.
    let receipt: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("receipt.json")).unwrap()).unwrap();
    assert_eq!(receipt["sealed"]["kem"], "passphrase");
    assert_eq!(
        receipt["passphrase_kdf"],
        serde_json::json!({"m": 65536, "t": 3, "p": 4})
    );
    assert!(!path.exists());
}

/// A run killed after its last upload has every address on record: the
/// continued run stores nothing and sends the record the first run sent.
#[test]
fn a_seal_killed_after_its_last_upload_only_publishes_when_continued() {
    let dir = tempfile::tempdir().unwrap();
    two_files(dir.path());
    let stub = stub_holding("/poe/publish", 1, StubConfig::default());
    kill_when_held(
        &stub,
        cli(&stub, dir.path())
            .args(["seal", "--file", "a.bin", "--file", "b.bin", "--to-self"])
            .env("CARDANOWALL_SEED", "5e".repeat(32)),
    );

    let name = the_resume_file(dir.path());
    let path = dir.path().join(&name);
    assert_eq!(
        recorded_uploads(&path),
        [stub_upload_uri(1), stub_upload_uri(2)]
    );
    // A seed that only opens the self slot is not kept, and not asked for.
    assert!(!std::fs::read_to_string(&path)
        .unwrap()
        .contains(&"5e".repeat(32)));

    let resumed = cli(&stub, dir.path())
        .args(["seal", "--resume", &name])
        .output()
        .unwrap();
    assert_eq!(resumed.status.code(), Some(0), "{}", stderr_of(&resumed));
    assert_eq!(
        stub.requests_to("/poe/uploads").len(),
        2,
        "nothing stored again"
    );
    let sent = published_records(&stub);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[1], sent[0], "the same record as the first run sent");
    assert!(!path.exists());
}

/// A publish request without an answer may have reached the gateway. The
/// sealed content, the storage addresses, the supersedes link and the seed
/// give the same record again, signature included, so the gateway recognises
/// it: nothing is stored or charged twice, and the outcome says so.
#[test]
fn an_unanswered_publish_is_repeated_with_the_very_same_record() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("draft.bin"), PLAINTEXT).unwrap();
    let seed_hex = "7a".repeat(32);
    let superseded = "c4".repeat(32);
    let stub = StubGateway::start(StubConfig {
        publish: PublishBehavior::UnansweredFirstThenReplay,
        ..StubConfig::default()
    });
    let first = cli(&stub, dir.path())
        .args(["seal", "--file", "draft.bin", "--to", &x25519_recipient(5)])
        .args(["--sign", "--supersedes", &superseded])
        .args(["--resume-state", "state.jsonl"])
        .env("CARDANOWALL_SEED", &seed_hex)
        .output()
        .unwrap();
    assert_eq!(first.status.code(), Some(2));
    let stderr = stderr_of(&first);
    assert!(
        stderr.contains("cardanowall seal --resume state.jsonl"),
        "the error names the command that continues: {stderr}"
    );
    // Another account would pay for the record a second time.
    assert!(stderr.contains("of the account that sent it"), "{stderr}");

    let resumed = cli(&stub, dir.path())
        .args(["seal", "--resume", "state.jsonl", "--json"])
        .env("CARDANOWALL_SEED", &seed_hex)
        .output()
        .unwrap();
    assert_eq!(resumed.status.code(), Some(0), "{}", stderr_of(&resumed));
    assert_eq!(stub.requests_to("/poe/uploads").len(), 1);
    let sent = published_records(&stub);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[1], sent[0], "both requests carry the same bytes");
    let record = decode_record(&sent[1]);
    assert!(record.sigs.is_some(), "the record is signed");
    assert_eq!(
        record.supersedes.as_deref(),
        Some(hex::decode(&superseded).unwrap().as_slice())
    );
    let outcome: serde_json::Value = serde_json::from_slice(&resumed.stdout).unwrap();
    assert_eq!(outcome["replayed"], true);
    assert!(!dir.path().join("state.jsonl").exists());
}

/// A continued publish keeps its signer. The seed is never in the file, so
/// it is given again, and a seed that owns another key is refused before
/// anything is sent. The summary says what the run is about to do.
#[test]
fn a_continued_publish_keeps_its_signer() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("x.bin"), PLAINTEXT).unwrap();
    let seed_hex = "7a".repeat(32);
    let signer_hex = {
        use cardanowall::client::Signer as _;
        let seed: [u8; 32] = hex::decode(&seed_hex).unwrap().try_into().unwrap();
        hex::encode(
            cardanowall::seed_derive::signer_from_seed(&seed)
                .unwrap()
                .signer_pubkey(),
        )
    };
    let stub = StubGateway::start(StubConfig {
        publish: PublishBehavior::RejectFirstThenAccept,
        ..StubConfig::default()
    });
    let first = cli(&stub, dir.path())
        .args(["seal", "--file", "x.bin", "--to", &x25519_recipient(8)])
        .args(["--sign", "--resume-state", "state.jsonl"])
        .env("CARDANOWALL_SEED", &seed_hex)
        .output()
        .unwrap();
    assert_eq!(first.status.code(), Some(1));
    let path = dir.path().join("state.jsonl");
    assert_eq!(resume_header(&path)["signer_ed25519"], signer_hex);
    assert!(!std::fs::read_to_string(&path).unwrap().contains(&seed_hex));

    let before = stub.requests().len();
    let resume = |seed: Option<&str>| {
        let mut command = cli(&stub, dir.path());
        command.args(["seal", "--resume", "state.jsonl"]);
        command.args(["--receipt-out", "receipt.json"]);
        if let Some(seed) = seed {
            command.env("CARDANOWALL_SEED", seed);
        }
        command.output().unwrap()
    };
    for refused in [resume(None), resume(Some(&"7b".repeat(32)))] {
        assert_eq!(refused.status.code(), Some(4), "{}", stderr_of(&refused));
        assert!(path.exists(), "a refused run leaves the file");
        assert_eq!(stub.requests().len(), before, "nothing was sent");
    }

    let resumed = resume(Some(&seed_hex));
    assert_eq!(resumed.status.code(), Some(0), "{}", stderr_of(&resumed));
    let record = decode_record(published_records(&stub).last().unwrap());
    assert!(record.sigs.is_some());
    let receipt: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("receipt.json")).unwrap()).unwrap();
    assert_eq!(receipt["signer_ed25519"], signer_hex);
    // What the run is about to do is said before it does it.
    let summary = stderr_of(&resumed);
    for fact in [
        stub.base_url(),
        "1 recipient(s), x25519".to_string(),
        format!("signer {signer_hex}"),
        "supersedes:  none".to_string(),
        "1 of 1 item(s)".to_string(),
        format!("x.bin  sha2-256 {}", &hex::encode(sha256(PLAINTEXT))[..16]),
        stub_upload_uri(1),
    ] {
        assert!(
            summary.contains(&fact),
            "the summary lacks {fact:?}: {summary}"
        );
    }
}

/// Two runs on one resume file would store and publish the same content
/// twice. The file is locked by the run that works on it.
#[test]
fn a_resume_file_in_use_is_not_continued_by_a_second_run() {
    let dir = tempfile::tempdir().unwrap();
    two_files(dir.path());
    let stub = stub_holding("/poe/uploads", 2, StubConfig::default());
    let mut first = run_until_held(
        &stub,
        cli(&stub, dir.path())
            .args(["seal", "--file", "a.bin", "--file", "b.bin"])
            .args(["--to", &x25519_recipient(2)]),
    );
    let name = the_resume_file(dir.path());

    let before = stub.requests().len();
    let second = cli(&stub, dir.path())
        .args(["seal", "--resume", &name])
        .output()
        .unwrap();
    assert_eq!(second.status.code(), Some(4), "{}", stderr_of(&second));
    assert!(stderr_of(&second).contains("another run"));
    assert_eq!(stub.requests().len(), before, "the second run sent nothing");

    // The lock goes with the process that held it.
    first.kill().unwrap();
    first.wait().unwrap();
    let resumed = cli(&stub, dir.path())
        .args(["seal", "--resume", &name])
        .output()
        .unwrap();
    assert_eq!(resumed.status.code(), Some(0), "{}", stderr_of(&resumed));
}

/// A kill in the middle of an append leaves a last line without its line
/// break: it is cut off before anything is added. Any other line that cannot
/// be read makes the file unusable.
#[test]
fn a_torn_last_line_is_cut_off_and_a_broken_line_elsewhere_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    two_files(dir.path());
    let stub = stub_holding(
        "/poe/uploads",
        2,
        StubConfig {
            publish: PublishBehavior::RejectFirstThenAccept,
            ..StubConfig::default()
        },
    );
    kill_when_held(
        &stub,
        cli(&stub, dir.path())
            .args(["seal", "--file", "a.bin", "--file", "b.bin"])
            .args(["--to", &x25519_recipient(3)])
            .args(["--resume-state", "state.jsonl"]),
    );
    let path = dir.path().join("state.jsonl");
    let lines = resume_lines(&path);
    assert_eq!(lines.len(), 3, "the sealed content and one upload");

    let broken = format!("{}\n{}\nnot a line\n{}\n", lines[0], lines[1], lines[2]);
    std::fs::write(dir.path().join("broken.jsonl"), broken).unwrap();
    let before = stub.requests().len();
    let refused = cli(&stub, dir.path())
        .args(["seal", "--resume", "broken.jsonl"])
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(4), "{}", stderr_of(&refused));
    assert_eq!(stub.requests().len(), before);

    let mut torn = std::fs::read(&path).unwrap();
    torn.extend_from_slice(br#"{"uploaded":{"item_id":""#);
    std::fs::write(&path, &torn).unwrap();
    // A run that only asks for the price adds no line and changes nothing.
    let quoted = cli(&stub, dir.path())
        .args(["seal", "--resume", "state.jsonl", "--quote"])
        .output()
        .unwrap();
    assert_eq!(quoted.status.code(), Some(0), "{}", stderr_of(&quoted));
    assert!(
        std::fs::read(&path).unwrap() == torn,
        "the file is as it was"
    );
    // This gateway refuses the first record, so the run ends after it has
    // put the second upload on record.
    let first = cli(&stub, dir.path())
        .args(["seal", "--resume", "state.jsonl"])
        .output()
        .unwrap();
    assert_eq!(first.status.code(), Some(1), "{}", stderr_of(&first));
    assert_eq!(
        recorded_uploads(&path),
        [stub_upload_uri(1), stub_upload_uri(3)],
        "the half line is gone and the new upload follows the first"
    );
    assert!(std::fs::read(&path).unwrap().ends_with(b"\n"));

    let second = cli(&stub, dir.path())
        .args(["seal", "--resume", "state.jsonl"])
        .output()
        .unwrap();
    assert_eq!(second.status.code(), Some(0), "{}", stderr_of(&second));
    assert_eq!(stub.requests_to("/poe/uploads").len(), 3);
}

/// A chunked upload that a failed run left unfinished on the gateway is on
/// record with its session. The continued run asks the gateway about that
/// session before it sends the item; a gateway that no longer has the
/// session gets the item from the start.
#[test]
fn an_unfinished_upload_on_record_is_taken_up_with_the_gateway() {
    let dir = tempfile::tempdir().unwrap();
    two_files(dir.path());
    let stub = stub_holding("/poe/uploads", 2, StubConfig::default());
    kill_when_held(
        &stub,
        cli(&stub, dir.path())
            .args(["seal", "--file", "a.bin", "--file", "b.bin"])
            .args(["--to", &x25519_recipient(9)])
            .args(["--resume-state", "state.jsonl"]),
    );
    let path = dir.path().join("state.jsonl");
    let prepared = cardanowall::client::PreparedSeal::from_json(&resume_lines(&path)[1]).unwrap();
    let line = serde_json::json!({"upload_session": {
        "item_id": prepared.items()[1].item_id(),
        "session_id": "sess_left_open",
    }});
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str(&format!("{line}\n"));
    std::fs::write(&path, text).unwrap();

    let resumed = cli(&stub, dir.path())
        .args(["seal", "--resume", "state.jsonl"])
        .output()
        .unwrap();
    assert_eq!(resumed.status.code(), Some(0), "{}", stderr_of(&resumed));
    let asked = stub.requests_to("/poe/uploads/sessions/sess_left_open");
    assert_eq!(asked.len(), 1, "the session was asked about once");
    assert_eq!(asked[0].method, "GET");
    assert_eq!(stub.requests_to("/poe/uploads").len(), 3);
    assert_eq!(published_records(&stub).len(), 1);
}

/// A large ciphertext travels in chunks. Its session is on record before the
/// first chunk, so a run that is killed in the middle leaves behind what the
/// next one needs: that one sends only the chunks the gateway does not have.
#[test]
fn a_killed_upload_in_chunks_goes_on_from_the_chunks_the_gateway_has() {
    let dir = tempfile::tempdir().unwrap();
    let plaintext = vec![0u8; DEFAULT_RESUMABLE_THRESHOLD_BYTES as usize];
    std::fs::write(dir.path().join("large.bin"), &plaintext).unwrap();
    let second_chunk = "/chunks/1";
    let stub = stub_holding(second_chunk, 1, StubConfig::default());
    let path = dir.path().join("state.jsonl");
    let mut child = run_until_held(
        &stub,
        cli(&stub, dir.path())
            .args(["seal", "--file", "large.bin", "--to", &x25519_recipient(4)])
            .args(["--resume-state", "state.jsonl"]),
    );
    let lines = resume_lines(&path);
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(lines.len(), 3, "the session is on record during the upload");
    let line: serde_json::Value = serde_json::from_str(&lines[2]).unwrap();
    assert_eq!(line["upload_session"]["session_id"], STUB_SESSION);

    let resumed = cli(&stub, dir.path())
        .args(["seal", "--resume", "state.jsonl"])
        .output()
        .unwrap();
    assert_eq!(resumed.status.code(), Some(0), "{}", stderr_of(&resumed));
    assert_eq!(stub.requests_to("/poe/uploads/sessions").len(), 1);
    assert_eq!(stub.requests_to("/chunks/0").len(), 1, "sent once");
    let sent = stub.requests_to(second_chunk);
    assert_eq!(sent.len(), 2);
    assert!(sent[0].body == sent[1].body);
    let record = decode_record(&published_records(&stub)[0]);
    assert_eq!(record_uris(&record), [stub_upload_uri(1)]);
    assert!(!path.exists());
}

/// The session is written before anything is sent into it, so there is no
/// moment at which the gateway holds a chunk of an upload nobody can find.
#[test]
fn the_session_of_an_upload_in_chunks_is_on_record_before_its_first_chunk() {
    let dir = tempfile::tempdir().unwrap();
    let plaintext = vec![0u8; DEFAULT_RESUMABLE_THRESHOLD_BYTES as usize];
    std::fs::write(dir.path().join("large.bin"), &plaintext).unwrap();
    let stub = stub_holding("/chunks/0", 1, StubConfig::default());
    let mut child = run_until_held(
        &stub,
        cli(&stub, dir.path())
            .args(["seal", "--file", "large.bin", "--to", &x25519_recipient(4)])
            .args(["--resume-state", "state.jsonl"]),
    );
    let lines = resume_lines(&dir.path().join("state.jsonl"));
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(lines.len(), 3);
    let line: serde_json::Value = serde_json::from_str(&lines[2]).unwrap();
    assert_eq!(line["upload_session"]["session_id"], STUB_SESSION);

    // A quiet run says which upload it takes up, and in which session.
    let quoted = cli(&stub, dir.path())
        .args(["seal", "--resume", "state.jsonl", "--quote", "--quiet"])
        .output()
        .unwrap();
    let stderr = stderr_of(&quoted);
    assert_eq!(quoted.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains(&format!("large.bin, continued in session {STUB_SESSION}")),
        "{stderr}"
    );
}

/// The layout has a version, and no other version is read: neither a file
/// that names another one, nor the one-document layout of earlier versions.
#[test]
fn a_resume_file_of_another_version_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let other_version =
        "{\"format\":\"label-309-seal-resume\",\"version\":3,\"files\":[\"a.bin\"]}\n";
    let earlier_layout = serde_json::to_string_pretty(&serde_json::json!({
        "format": "label-309-seal-resume",
        "version": 1,
        "files": ["a.bin"],
        "uploads": [],
    }))
    .unwrap();
    for (name, text) in [
        ("other.jsonl", other_version),
        ("old.json", &earlier_layout),
    ] {
        std::fs::write(dir.path().join(name), text).unwrap();
        let out = cli(&stub, dir.path())
            .args(["seal", "--resume", name])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(4), "{name}: {}", stderr_of(&out));
        assert_eq!(
            std::fs::read_to_string(dir.path().join(name)).unwrap(),
            text,
            "a file that is not continued is not touched"
        );
    }
    assert!(stub.requests().is_empty());
}

/// A run that could not keep its uploads does not start: the place of the
/// resume file is proven before the first request, and a file that is there
/// is never replaced.
#[test]
fn nothing_is_sent_when_the_resume_file_cannot_be_written() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.bin"), PLAINTEXT).unwrap();
    std::fs::write(dir.path().join("blocker"), b"a file, not a directory").unwrap();
    std::fs::write(dir.path().join("taken.jsonl"), b"somebody's file").unwrap();
    let stub = StubGateway::start(StubConfig::default());
    for (state, code) in [("blocker/state.jsonl", 2), ("taken.jsonl", 4)] {
        let out = cli(&stub, dir.path())
            .args(["seal", "--file", "a.bin", "--to", &x25519_recipient(4)])
            .args(["--resume-state", state])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code), "{}", stderr_of(&out));
    }
    assert!(stub.requests().is_empty(), "no request reached the gateway");
    assert_eq!(
        std::fs::read(dir.path().join("taken.jsonl")).unwrap(),
        b"somebody's file"
    );
}

/// An upload that cannot be put on record is the last thing a run spends.
/// The run is given a file size limit below the size of its resume file, so
/// the file can be read and not grown.
#[cfg(unix)]
#[test]
fn an_upload_that_cannot_be_recorded_ends_the_spending() {
    let dir = tempfile::tempdir().unwrap();
    let mut seal = vec!["seal".to_string()];
    for name in ["a.bin", "b.bin", "c.bin"] {
        std::fs::write(dir.path().join(name), vec![name.as_bytes()[0]; 8192]).unwrap();
        seal.extend(["--file".to_string(), name.to_string()]);
    }
    let stub = stub_holding("/poe/uploads", 2, StubConfig::default());
    kill_when_held(
        &stub,
        cli(&stub, dir.path())
            .args(&seal)
            .args(["--to", &x25519_recipient(6)])
            .args(["--resume-state", "state.jsonl"]),
    );
    let path = dir.path().join("state.jsonl");
    assert_eq!(recorded_uploads(&path), [stub_upload_uri(1)]);
    let size = std::fs::metadata(&path).unwrap().len();
    assert!(
        size > 16 * 1024,
        "the file is larger than the limit: {size}"
    );

    // `ulimit -f` counts in blocks of 512 or 1024 bytes, depending on the
    // shell. The signal that comes with the limit is ignored, so the write
    // fails as it does on a full disk.
    let mut limited = Command::new("sh");
    limited
        .arg("-c")
        .arg("trap '' XFSZ; ulimit -f 8; exec \"$0\" \"$@\"")
        .arg(env!("CARGO_BIN_EXE_cardanowall"))
        .args(["seal", "--resume", "state.jsonl"]);
    // The environment of a run against the stub, on the wrapped command.
    let template = cli(&stub, dir.path());
    limited.current_dir(dir.path());
    for (name, value) in template.get_envs() {
        match value {
            Some(value) => limited.env(name, value),
            None => limited.env_remove(name),
        };
    }
    let out = limited.output().unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", stderr_of(&out));
    // b.bin was stored, could not be recorded, and c.bin was never sent.
    assert_eq!(stub.requests_to("/poe/uploads").len(), 3);
    assert!(stub.requests_to("/poe/publish").is_empty());
    assert!(
        stderr_of(&out).contains("cardanowall seal --resume state.jsonl"),
        "{}",
        stderr_of(&out)
    );
    assert_eq!(std::fs::metadata(&path).unwrap().len(), size);

    // Without the limit the run goes on: the upload that is not on record
    // is sent again, then the last one, then the record.
    let resumed = cli(&stub, dir.path())
        .args(["seal", "--resume", "state.jsonl"])
        .output()
        .unwrap();
    assert_eq!(resumed.status.code(), Some(0), "{}", stderr_of(&resumed));
    assert_eq!(stub.requests_to("/poe/uploads").len(), 5);
    assert_eq!(
        record_uris(&decode_record(&published_records(&stub)[0])),
        [stub_upload_uri(1), stub_upload_uri(4), stub_upload_uri(5)]
    );
}

/// The receipt of a seal is a file of its own: not a file that is sealed,
/// not the resume file of the run, and not the file a continued run reads.
#[test]
fn the_receipt_of_a_seal_never_lands_on_another_file_of_the_run() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.bin"), PLAINTEXT).unwrap();
    std::fs::write(dir.path().join("key.txt"), "stub-test-key").unwrap();
    let stub = stub_holding("/poe/uploads", 1, StubConfig::default());
    let new_run = |outputs: &[&str]| {
        cli(&stub, dir.path())
            .args(["seal", "--file", "a.bin", "--to", &x25519_recipient(5)])
            .args(outputs)
            .output()
            .unwrap()
    };
    for outputs in [
        &["--receipt-out", "./A.bin"][..],
        &[
            "--receipt-out",
            "state.jsonl",
            "--resume-state",
            "state.jsonl",
        ],
        &["--receipt-out", "key.txt", "--api-key-file", "key.txt"],
        &[
            "--receipt-out",
            "state",
            "--resume-state",
            "state/run.jsonl",
        ],
    ] {
        let refused = new_run(outputs);
        assert_eq!(refused.status.code(), Some(4), "{}", stderr_of(&refused));
        assert!(stub.requests().is_empty(), "{outputs:?}");
    }
    assert_eq!(std::fs::read(dir.path().join("a.bin")).unwrap(), PLAINTEXT);
    assert!(resume_files(dir.path()).is_empty());

    kill_when_held(
        &stub,
        cli(&stub, dir.path())
            .args(["seal", "--file", "a.bin", "--to", &x25519_recipient(5)])
            .args(["--resume-state", "state.jsonl"]),
    );
    let path = dir.path().join("state.jsonl");
    let (state, before) = (std::fs::read(&path).unwrap(), stub.requests().len());
    let refused = cli(&stub, dir.path())
        .args([
            "seal",
            "--resume",
            "state.jsonl",
            "--receipt-out",
            "state.jsonl",
        ])
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(4), "{}", stderr_of(&refused));
    assert_eq!(stub.requests().len(), before);
    assert!(
        std::fs::read(&path).unwrap() == state,
        "the resume file is as it was"
    );
}

/// The price of a continued run is asked for again and held to the rules of
/// a new run: `--quote` prints it and stops, and a price above the limit is
/// refused before anything is stored. The limit of the first run still
/// holds, until the continued run names its own.
#[test]
fn a_continued_run_is_held_to_the_limit_of_the_first_run_unless_it_names_another() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.bin"), PLAINTEXT).unwrap();
    // The price has risen by the time the run is continued.
    let stub = stub_holding(
        "/poe/uploads",
        1,
        StubConfig {
            quote_amounts: vec!["1500000".to_string(), "2500000".to_string()],
            ..StubConfig::default()
        },
    );
    kill_when_held(
        &stub,
        cli(&stub, dir.path())
            .args(["seal", "--file", "a.bin", "--to", &x25519_recipient(7)])
            .args(["--max-usd", "2.00", "--resume-state", "state.jsonl"]),
    );
    let path = dir.path().join("state.jsonl");
    assert_eq!(resume_header(&path)["max_usd_micros"], 2_000_000);
    let resume = |more: &[&str]| {
        cli(&stub, dir.path())
            .args(["seal", "--resume", "state.jsonl"])
            .args(more)
            .output()
            .unwrap()
    };

    let quoted = resume(&["--quote", "--max-usd", "3.00", "--json"]);
    assert_eq!(quoted.status.code(), Some(0), "{}", stderr_of(&quoted));
    let price: serde_json::Value = serde_json::from_slice(&quoted.stdout).unwrap();
    assert_eq!(price["quote"]["amount_usd_micros"], "2500000");

    let above = resume(&[]);
    assert_eq!(above.status.code(), Some(1), "{}", stderr_of(&above));
    assert_eq!(stub.requests_to("/poe/uploads").len(), 1, "nothing stored");
    assert!(path.exists(), "neither run touched the file");
    assert!(recorded_uploads(&path).is_empty());

    let allowed = resume(&["--max-usd", "3.00"]);
    assert_eq!(allowed.status.code(), Some(0), "{}", stderr_of(&allowed));
    assert_eq!(published_records(&stub).len(), 1);
    assert!(!path.exists());
}

/// A continued run is about the files of the user, to recipients and to a
/// passphrase alike. A resume file whose sealed content names other digests
/// than those files have is refused, and so is one whose files are gone.
#[test]
fn a_continued_run_compares_the_sealed_content_with_the_files() {
    for to_recipients in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("draft.bin"), PLAINTEXT).unwrap();
        let stub = StubGateway::start(StubConfig {
            publish: PublishBehavior::RejectFirstThenAccept,
            ..StubConfig::default()
        });
        let mut seal = cli(&stub, dir.path());
        seal.args(["seal", "--file", "draft.bin"]);
        seal.args(["--resume-state", "state.jsonl"]);
        if to_recipients {
            seal.args(["--to", &x25519_recipient(4)]);
        } else {
            seal.env("CARDANOWALL_PASSPHRASE", "correct horse battery staple");
        }
        let first = seal.output().unwrap();
        assert_eq!(first.status.code(), Some(1), "{}", stderr_of(&first));
        let before = stub.requests().len();
        let resume = || {
            cli(&stub, dir.path())
                .args(["seal", "--resume", "state.jsonl"])
                .output()
                .unwrap()
        };

        // The file changed since it was sealed.
        std::fs::write(dir.path().join("draft.bin"), b"another content").unwrap();
        let changed = resume();
        assert_eq!(changed.status.code(), Some(4), "{}", stderr_of(&changed));
        // The file is gone.
        std::fs::remove_file(dir.path().join("draft.bin")).unwrap();
        let missing = resume();
        assert_eq!(missing.status.code(), Some(4), "{}", stderr_of(&missing));
        assert!(stderr_of(&missing).contains("--skip-plaintext-recheck"));
        assert_eq!(stub.requests().len(), before, "nothing was sent");
        assert!(dir.path().join("state.jsonl").exists());

        // The same file again: the run goes on.
        std::fs::write(dir.path().join("draft.bin"), PLAINTEXT).unwrap();
        let resumed = resume();
        assert_eq!(resumed.status.code(), Some(0), "{}", stderr_of(&resumed));
        assert_eq!(stub.requests_to("/poe/uploads").len(), 1);
    }
}

/// `--skip-plaintext-recheck` continues without the files, and the summary
/// says that nothing was compared.
#[test]
fn a_continued_run_without_its_files_goes_on_only_when_the_comparison_is_waived() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("draft.bin"), PLAINTEXT).unwrap();
    let stub = StubGateway::start(StubConfig {
        publish: PublishBehavior::RejectFirstThenAccept,
        ..StubConfig::default()
    });
    let first = cli(&stub, dir.path())
        .args(["seal", "--file", "draft.bin", "--to", &x25519_recipient(7)])
        .args(["--resume-state", "state.jsonl"])
        .output()
        .unwrap();
    assert_eq!(first.status.code(), Some(1));
    std::fs::remove_file(dir.path().join("draft.bin")).unwrap();

    let waived = cli(&stub, dir.path())
        .args([
            "seal",
            "--resume",
            "state.jsonl",
            "--skip-plaintext-recheck",
        ])
        .output()
        .unwrap();
    assert_eq!(waived.status.code(), Some(0), "{}", stderr_of(&waived));
    assert!(stderr_of(&waived).contains("NOT compared"));
    assert!(stderr_of(&waived).contains("stored:"));
    assert_eq!(stub.requests_to("/poe/uploads").len(), 1);
}

/// The summary of a continued run exists for what the comparison with the
/// files cannot vouch for, so a quiet run shows it too: the gateway, and
/// that nothing was compared. What is stored already is progress.
#[test]
fn a_quiet_continued_run_still_shows_what_it_takes_from_the_resume_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("draft.bin"), PLAINTEXT).unwrap();
    let stub = StubGateway::start(StubConfig {
        publish: PublishBehavior::RejectFirstThenAccept,
        ..StubConfig::default()
    });
    let first = cli(&stub, dir.path())
        .args(["seal", "--file", "draft.bin", "--to", &x25519_recipient(7)])
        .args(["--resume-state", "state.jsonl"])
        .output()
        .unwrap();
    assert_eq!(first.status.code(), Some(1));
    std::fs::remove_file(dir.path().join("draft.bin")).unwrap();

    let quiet = cli(&stub, dir.path())
        .args(["seal", "--resume", "state.jsonl", "--quiet"])
        .arg("--skip-plaintext-recheck")
        .output()
        .unwrap();
    let stderr = stderr_of(&quiet);
    assert_eq!(quiet.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains(&format!("gateway:     {}", stub.base_url())),
        "{stderr}"
    );
    assert!(stderr.contains("NOT compared"), "{stderr}");
    assert!(!stderr.contains("stored:"), "{stderr}");
    assert!(!stderr.contains("items:"), "{stderr}");
}

/// The gateway of a continued run is the one of this command line, never
/// the one the file names, and it has to be the gateway the content is
/// stored on.
#[test]
fn a_continued_run_goes_only_to_the_gateway_the_content_is_stored_on() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("draft.bin"), PLAINTEXT).unwrap();
    let stub = StubGateway::start(StubConfig {
        publish: PublishBehavior::Reject,
        ..StubConfig::default()
    });
    let first = cli(&stub, dir.path())
        .args(["seal", "--file", "draft.bin", "--to", &x25519_recipient(3)])
        .args(["--resume-state", "state.jsonl"])
        .output()
        .unwrap();
    assert_eq!(first.status.code(), Some(1));

    // The same content, with another address in the first line.
    let path = dir.path().join("state.jsonl");
    let text = std::fs::read_to_string(&path).unwrap();
    let before = stub.requests().len();
    let resumed_from = |address: &str| {
        std::fs::write(&path, text.replacen(&stub.base_url(), address, 1)).unwrap();
        assert_eq!(resume_header(&path)["gateway_base_url"], address);
        let resumed = cli(&stub, dir.path())
            .args(["seal", "--resume", "state.jsonl"])
            .output()
            .unwrap();
        assert_eq!(resumed.status.code(), Some(4), "{}", stderr_of(&resumed));
        assert_eq!(stub.requests().len(), before, "the key went nowhere");
        stderr_of(&resumed)
    };

    // An address a gateway could have is named, so the user can select it.
    let elsewhere = resumed_from("https://other-gateway.example/api/v1");
    assert!(elsewhere.contains("https://other-gateway.example/api/v1"));
    // What no run could have been started on is not repeated.
    for unusable in [
        "http://attacker.example.invalid/api/v1",
        "https://user:hunter2@attacker.example.invalid/api/v1",
        "attacker.example.invalid says: run this",
    ] {
        let refused = resumed_from(unusable);
        assert!(!refused.contains("attacker.example.invalid"), "{refused}");
        assert!(refused.contains("no usable address"), "{refused}");
    }
}

#[test]
fn seal_resume_refuses_any_input_flag() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig::default());
    // A content-shaping flag is refused before the file is read, so the
    // path need not exist.
    let out = cli(&stub, dir.path())
        .args(["seal", "--resume", "nonexistent.jsonl"])
        .args(["--file", "whatever.bin"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(4));
    assert!(stderr_of(&out).contains("--file"), "{}", stderr_of(&out));
    assert!(stub.requests().is_empty());
}

/// A record that failed for good is the end of its publish, and the resume
/// file is what is left to say what was sealed and stored.
#[test]
fn a_record_that_failed_for_good_keeps_its_resume_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.bin"), PLAINTEXT).unwrap();
    let stub = StubGateway::start(StubConfig {
        publish: PublishBehavior::FailedBefore,
        ..StubConfig::default()
    });
    let out = cli(&stub, dir.path())
        .args(["seal", "--file", "a.bin", "--to", &x25519_recipient(1)])
        .args(["--resume-state", "state.jsonl", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    let outcome: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(outcome["status"], "failed");
    assert_eq!(
        recorded_uploads(&dir.path().join("state.jsonl")),
        [stub_upload_uri(1)]
    );
}

/// The file goes last. When the outcome of a published record could not be
/// written, the file is what a later run asks the gateway with again.
#[cfg(unix)]
#[test]
fn a_seal_whose_outcome_could_not_be_written_keeps_its_resume_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.bin"), PLAINTEXT).unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let mut child = cli(&stub, dir.path())
        .args(["seal", "--file", "a.bin", "--to", &x25519_recipient(1)])
        .args(["--resume-state", "state.jsonl", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The reader goes away while the command is still talking to the gateway.
    drop(child.stdout.take());
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", stderr_of(&out));
    assert_eq!(stub.requests_to("/poe/publish").len(), 1);
    assert!(dir.path().join("state.jsonl").exists());

    let resumed = cli(&stub, dir.path())
        .args(["seal", "--resume", "state.jsonl", "--json"])
        .output()
        .unwrap();
    assert_eq!(resumed.status.code(), Some(0), "{}", stderr_of(&resumed));
    assert_eq!(stub.requests_to("/poe/uploads").len(), 1);
    let sent = published_records(&stub);
    assert_eq!(sent[1], sent[0]);
    assert!(!dir.path().join("state.jsonl").exists());
}

/// A quote that runs out is replaced, before the ciphertext is stored or after.
/// The user agreed to dollars, so a replacement in another currency is not
/// consumed, and what was stored by then stays usable.
#[test]
fn seal_does_not_consume_a_replacement_quote_in_another_currency() {
    for (currencies, stored) in [(vec!["USD", "EUR"], 0), (vec!["USD", "USD", "EUR"], 1)] {
        let quotes = currencies.len();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("note.bin"), PLAINTEXT).unwrap();
        let stub = StubGateway::start(StubConfig {
            expired_quotes: quotes - 1,
            quote_currencies: currencies,
            ..StubConfig::default()
        });
        let out = cli(&stub, dir.path())
            .args(["seal", "--file", "note.bin", "--to-self", "--yes"])
            .env("CARDANOWALL_SEED", "5e".repeat(32))
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(stub.requests_to("/poe/quote").len(), quotes);
        assert_eq!(stub.requests_to("/poe/uploads").len(), stored);
        assert!(stub.requests_to("/poe/publish").is_empty());
        let kept = dir.path().join(the_resume_file(dir.path()));
        assert_eq!(recorded_uploads(&kept).len(), stored);
    }
}

/// The total the stub quotes for a publish once its content is stored: the
/// network fee and the service fee, without the storage forecast.
fn publish_part_usd_micros(stub: &StubGateway) -> u64 {
    let dir = tempfile::tempdir().unwrap();
    let quote: serde_json::Value = serde_json::from_slice(
        &cli(stub, dir.path())
            .args(["submit", "--hash", &"00".repeat(32), "--quote", "--json"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let part = |name: &str| -> u64 {
        quote["quote"]["breakdown"][name]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()
    };
    part("network_usd_micros") + part("service_usd_micros")
}

/// The resume file keeps what the gateway charged for every stored
/// ciphertext. A continued run is held against that charge plus what the
/// publish costs, to the micro-dollar.
#[test]
fn a_continued_run_counts_what_storage_was_charged() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("draft.bin"), PLAINTEXT).unwrap();
    // Storage is charged more than the quote forecast for it.
    let charged: u64 = 700_000;
    let stub = StubGateway::start(StubConfig {
        upload_charge_usd_micros: Some(charged),
        ..StubConfig::default()
    });
    let path = dir.path().join("state.jsonl");
    let resume = |limit: u64| {
        let usd = format!("{}.{:06}", limit / 1_000_000, limit % 1_000_000);
        cli(&stub, dir.path())
            .args(["seal", "--resume", "state.jsonl", "--max-usd", &usd])
            .output()
            .unwrap()
    };
    let charge_on_record = || -> serde_json::Value {
        let line: serde_json::Value = serde_json::from_str(&resume_lines(&path)[2]).unwrap();
        line["uploaded"]["charged_usd_micros"].clone()
    };

    // Without a limit of its own the run may spend the price it was shown,
    // which the storage charge has pushed the total above: no publish.
    let first = cli(&stub, dir.path())
        .args(["seal", "--file", "draft.bin", "--to", &x25519_recipient(4)])
        .args(["--resume-state", "state.jsonl"])
        .output()
        .unwrap();
    assert_eq!(first.status.code(), Some(1));
    assert!(stub.requests_to("/poe/publish").is_empty());
    assert_eq!(charge_on_record(), charged);

    // One micro-dollar short of what storage was charged plus the publish.
    let total = charged + publish_part_usd_micros(&stub);
    let too_low = resume(total - 1);
    assert_eq!(too_low.status.code(), Some(1), "{}", stderr_of(&too_low));
    assert!(stub.requests_to("/poe/publish").is_empty());
    assert_eq!(
        charge_on_record(),
        charged,
        "a refused run keeps the charge"
    );

    let enough = resume(total);
    assert_eq!(enough.status.code(), Some(0), "{}", stderr_of(&enough));
    assert_eq!(stub.requests_to("/poe/uploads").len(), 1, "stored once");
    assert_eq!(published_records(&stub).len(), 1);
    assert!(!path.exists());
}

/// What a continued run is asked to agree to is the price of the whole
/// publish: what storage was charged already, and what is still to come.
/// `--quote` names both, and a run without a limit may spend that price and
/// no more.
#[test]
fn a_continued_run_shows_the_price_with_what_was_charged_already() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("draft.bin"), PLAINTEXT).unwrap();
    // The quote is 1.50 in all, 0.20 of it for storage, and storing the file
    // is charged 0.70.
    let stub = StubGateway::start(StubConfig {
        upload_charge_usd_micros: Some(700_000),
        ..StubConfig::default()
    });
    let first = cli(&stub, dir.path())
        .args(["seal", "--file", "draft.bin", "--to", &x25519_recipient(4)])
        .args(["--resume-state", "state.jsonl"])
        .output()
        .unwrap();
    assert_eq!(first.status.code(), Some(1), "above the price it was shown");
    let resume = |more: &[&str]| {
        cli(&stub, dir.path())
            .args(["seal", "--resume", "state.jsonl"])
            .args(more)
            .output()
            .unwrap()
    };

    let quoted = resume(&["--quote", "--json"]);
    assert_eq!(quoted.status.code(), Some(0), "{}", stderr_of(&quoted));
    let price: serde_json::Value = serde_json::from_slice(&quoted.stdout).unwrap();
    assert_eq!(price["price_usd_micros"], "2000000");
    assert_eq!(price["charged_usd_micros"], "700000");
    assert_eq!(price["quote"]["amount_usd_micros"], "1500000");

    let refused = resume(&["--max-usd", "1.99"]);
    assert_eq!(refused.status.code(), Some(1));
    let stderr = stderr_of(&refused);
    assert!(
        stderr.contains("$2.00 in total, $0.70 of it charged already"),
        "{stderr}"
    );
    assert!(stub.requests_to("/poe/publish").is_empty());

    let finished = resume(&[]);
    assert_eq!(finished.status.code(), Some(0), "{}", stderr_of(&finished));
    assert_eq!(stub.requests_to("/poe/uploads").len(), 1, "stored once");
}
