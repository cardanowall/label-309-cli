//! `cardanowall inbox` against stubs of the public network: an explorer and
//! a storage gateway for `decrypt` and the refresh of `list`, a service
//! gateway's records feed for `sync`. Each test runs the real binary and
//! looks at its exit status, its streams, the files it left and the requests
//! it made.

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use cardanowall::merkle::MERKLE_ALG_ID;
use cardanowall::poe_standard::{EncryptionEnvelope, MerkleCommit, PoeRecord};
use cardanowall::seed_derive::{derive_mlkem768x25519_keypair, derive_x25519_keypair};
use common::chain::{
    ar, base64, body_of, hybrid_recipient_of_seed, item_of, recipient_of_seed, record_of,
    seal_to_hybrid_keys, seal_to_keys, seal_to_passphrase, signed_by, signed_with_alg, StubChain,
};
use common::stub_gateway::{
    isolated_cli, CapturedRequest, StubConfig, StubGateway, STUB_BASE_URL_MARK,
};
use common::{error_object, read_json};
use serde_json::{json, Value};

const MY_SEED: [u8; 32] = [0x11; 32];
const OTHER_SEED: [u8; 32] = [0x22; 32];
const DEEP: u64 = 20;

fn me() -> Vec<u8> {
    recipient_of_seed(&MY_SEED)
}

fn somebody_else() -> Vec<u8> {
    recipient_of_seed(&OTHER_SEED)
}

fn write_seed(dir: &Path, seed: &[u8; 32]) {
    std::fs::write(dir.join("seed.txt"), hex::encode(seed)).unwrap();
}

/// The binary in a directory of its own, with an empty configuration file:
/// the commands that read the chain refuse a configuration path that names
/// no file.
fn cli_in(dir: &Path) -> Command {
    let config = dir.join("config.toml");
    if !config.exists() {
        std::fs::write(config, "").unwrap();
    }
    isolated_cli(dir)
}

/// `inbox decrypt <tx>` reading the chain and the content from the stub.
fn decrypt(dir: &Path, chain: &StubChain, tx_hash: &str) -> Command {
    let mut command = cli_in(dir);
    command.args([
        "inbox",
        "decrypt",
        tx_hash,
        "--cardano-gateway",
        &chain.url(),
        "--arweave-gateway",
        &chain.url(),
        "--deny-hosts-replace",
    ]);
    command
}

fn with_my_seed(dir: &Path, mut command: Command) -> Command {
    write_seed(dir, &MY_SEED);
    command.args(["--seed-file", "seed.txt"]);
    command
}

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

#[cfg(unix)]
fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

// ---------------------------------------------------------------------------
// inbox decrypt
// ---------------------------------------------------------------------------

#[test]
fn an_item_sealed_to_the_seed_is_verified_and_written_for_its_owner_alone() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let sealed = seal_to_keys(b"for my eyes", &[me()], &[ar('a')]);
    chain.serve_ar('a', &sealed.ciphertext);
    let tx_hash = chain.add_record(&record_of(vec![sealed.item]), DEEP);

    let mut command = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &tx_hash));
    let output = command
        .args(["--out", "plain.bin", "--json"])
        .output()
        .unwrap();

    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    let written = dir.path().join("plain.bin");
    assert_eq!(std::fs::read(&written).unwrap(), b"for my eyes");
    #[cfg(unix)]
    assert_eq!(mode_of(&written), 0o600);

    let document = json_of(&output);
    assert_eq!(document["tx_hash"], tx_hash);
    assert_eq!(document["items"][0]["status"], "decrypted");
    assert_eq!(document["items"][0]["bytes_written_to"], "plain.bin");
    assert_eq!(document["items"][0]["byte_count"], 11);
    // The report is the verifier's, with the chain facts the explorer gave.
    assert_eq!(document["report"]["verdict"], "valid");
    assert_eq!(document["report"]["confirmationDepth"], DEEP);
    assert_eq!(
        document["report"]["chainFactSources"][0]["source"],
        "explorer"
    );

    // The transaction is read from the explorer once.
    assert_eq!(chain.explorer_requests("tx_cbor").len(), 1);
    assert_eq!(chain.explorer_requests("tx_info").len(), 1);
}

#[test]
fn an_item_sealed_to_the_post_quantum_key_of_a_seed_opens_with_the_seed() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let sealed = seal_to_hybrid_keys(
        b"for later, too",
        &[hybrid_recipient_of_seed(&MY_SEED)],
        &[ar('a')],
    );
    chain.serve_ar('a', &sealed.ciphertext);
    let tx_hash = chain.add_record(&record_of(vec![sealed.item]), DEEP);

    let mut mine = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &tx_hash));
    let output = mine.args(["--out", "plain.bin"]).output().unwrap();
    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    assert_eq!(
        std::fs::read(dir.path().join("plain.bin")).unwrap(),
        b"for later, too"
    );

    // The seed of somebody else finds no slot of its own.
    let theirs = tempfile::tempdir().unwrap();
    write_seed(theirs.path(), &OTHER_SEED);
    let output = decrypt(theirs.path(), &chain, &tx_hash)
        .args(["--seed-file", "seed.txt", "--out", "plain.bin"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    assert!(!theirs.path().join("plain.bin").exists());
}

#[test]
fn a_raw_recipient_key_opens_an_item_of_either_kem() {
    let chain = StubChain::start();
    let classical = seal_to_keys(b"classical", &[me()], &[ar('a')]);
    let hybrid = seal_to_hybrid_keys(b"hybrid", &[hybrid_recipient_of_seed(&MY_SEED)], &[ar('b')]);
    chain.serve_ar('a', &classical.ciphertext);
    chain.serve_ar('b', &hybrid.ciphertext);
    let tx_hash = chain.add_record(&record_of(vec![classical.item, hybrid.item]), DEEP);

    // The key says nothing about its KEM: the X25519 private key opens the
    // classical item, the X-Wing seed the hybrid one, and each leaves the
    // other item to its own recipients.
    let x25519 = derive_x25519_keypair(&MY_SEED).unwrap().secret_key;
    let xwing = derive_mlkem768x25519_keypair(&MY_SEED).unwrap().secret_seed;
    for (key, opened, content) in [
        (x25519.to_vec(), 0, &b"classical"[..]),
        (xwing.to_vec(), 1, &b"hybrid"[..]),
    ] {
        let home = tempfile::tempdir().unwrap();
        std::fs::write(home.path().join("key.txt"), hex::encode(key)).unwrap();
        let output = decrypt(home.path(), &chain, &tx_hash)
            .args(["--secret-key-file", "key.txt", "--out", "got", "--json"])
            .output()
            .unwrap();
        assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
        let written = home.path().join(format!("got.item-{opened}.bin"));
        assert_eq!(std::fs::read(written).unwrap(), content);
        let document = json_of(&output);
        assert_eq!(document["items"][opened]["status"], "decrypted");
        assert_eq!(document["items"][1 - opened]["status"], "skipped");
    }
}

#[test]
fn whoever_opens_a_record_is_told_who_signed_it_and_when_nobody_did() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let sealed = seal_to_keys(b"who wrote this", &[me()], &[ar('a')]);
    chain.serve_ar('a', &sealed.ciphertext);
    let unsigned = record_of(vec![sealed.item]);
    let unsigned_tx = chain.add_record(&unsigned, DEEP);
    let signed_tx = chain.add_record(&signed_by(unsigned, &OTHER_SEED), DEEP);

    // The text a person reads, next to the content.
    let told = |tx_hash: &str, out: &str| {
        let mut command = with_my_seed(dir.path(), decrypt(dir.path(), &chain, tx_hash));
        let output = command.args(["--out", out]).output().unwrap();
        assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
        assert_eq!(
            std::fs::read(dir.path().join(out)).unwrap(),
            b"who wrote this"
        );
        text(&output.stderr)
    };
    let about_unsigned = told(&unsigned_tx, "unsigned.txt");
    assert!(
        about_unsigned.contains("authorship: the record is unsigned"),
        "{about_unsigned}"
    );
    let about_signed = told(&signed_tx, "signed.txt");
    assert!(
        about_signed.contains("authorship: 1 record signature(s)"),
        "{about_signed}"
    );
    assert!(about_signed.contains("[0] valid"), "{about_signed}");

    // The same for a script.
    let stated = |tx_hash: &str, out: &str| {
        let mut command = with_my_seed(dir.path(), decrypt(dir.path(), &chain, tx_hash));
        let output = command.args(["--out", out, "--json"]).output().unwrap();
        assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
        json_of(&output)
    };
    let unsigned_document = stated(&unsigned_tx, "unsigned.json.txt");
    assert_eq!(unsigned_document["authorship"], "unsigned");
    assert_eq!(unsigned_document["report"].get("signatures"), None);
    let signed_document = stated(&signed_tx, "signed.json.txt");
    assert_eq!(signed_document["authorship"], "checked");
    assert_eq!(
        signed_document["report"]["signatures"][0]["verdict"],
        "valid"
    );
}

/// A quiet run is silent about authorship in one case: every signature was
/// checked and holds. A record nobody signed is said all the same, so that
/// silence cannot be read as a signature that held.
#[test]
fn a_quiet_run_is_silent_about_authorship_only_when_every_signature_holds() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let sealed = seal_to_keys(b"who wrote this", &[me()], &[ar('a')]);
    chain.serve_ar('a', &sealed.ciphertext);
    let unsigned = record_of(vec![sealed.item]);
    let unsigned_tx = chain.add_record(&unsigned, DEEP);
    let signed_tx = chain.add_record(&signed_by(unsigned, &OTHER_SEED), DEEP);

    let stderr_of = |tx_hash: &str, out: &str, extra: &[&str]| {
        let mut command = with_my_seed(dir.path(), decrypt(dir.path(), &chain, tx_hash));
        let output = command.args(["--out", out]).args(extra).output().unwrap();
        assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
        assert_eq!(
            std::fs::read(dir.path().join(out)).unwrap(),
            b"who wrote this"
        );
        text(&output.stderr)
    };
    const PROGRESS: &str = "bytes written to";

    // Without the option the run says where the content went.
    let loud = stderr_of(&signed_tx, "loud.txt", &[]);
    assert!(loud.contains(PROGRESS), "{loud}");
    assert!(loud.contains("authorship: 1 record signature(s)"), "{loud}");

    let about_signed = stderr_of(&signed_tx, "signed.txt", &["--quiet"]);
    assert!(!about_signed.contains(PROGRESS), "{about_signed}");
    assert!(!about_signed.contains("authorship"), "{about_signed}");

    let about_unsigned = stderr_of(&unsigned_tx, "unsigned.txt", &["--quiet"]);
    assert!(!about_unsigned.contains(PROGRESS), "{about_unsigned}");
    assert!(
        about_unsigned.contains("authorship: the record is unsigned"),
        "{about_unsigned}"
    );
}

/// A record with a signature that does not hold claims an author it cannot
/// show, so nothing it carries is handed out: no file and no bytes on
/// stdout. A signature in an algorithm the verifier does not check is no
/// such finding.
#[test]
fn content_of_a_record_with_a_wrong_signature_is_not_written() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let sealed = seal_to_keys(b"passed off as signed", &[me()], &[ar('a')]);
    chain.serve_ar('a', &sealed.ciphertext);
    // The signature of another record: it does not hold for this one.
    let mut forged = signed_by(
        record_of(vec![item_of(b"another record", &[])]),
        &OTHER_SEED,
    );
    forged.items = Some(vec![sealed.item.clone()]);
    let forged_tx = chain.add_record(&forged, DEEP);

    let mut command = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &forged_tx));
    let output = command.args(["--out", "got", "--json"]).output().unwrap();
    assert_eq!(exit_of(&output), 1, "{}", text(&output.stderr));
    assert!(!dir.path().join("got").exists());
    let document = json_of(&output);
    assert_eq!(document["items"][0]["status"], "failed");
    assert_eq!(document["items"][0]["reason"], "SIGNATURE_INVALID");
    assert_eq!(document["items"][0]["bytes_written_to"], Value::Null);

    let mut command = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &forged_tx));
    let output = command.output().unwrap();
    assert_eq!(exit_of(&output), 1, "{}", text(&output.stderr));
    assert!(output.stdout.is_empty(), "{}", text(&output.stdout));
    let said = text(&output.stderr);
    assert!(said.contains("SIGNATURE_INVALID"), "{said}");
    assert!(said.contains("item 0: not written"), "{said}");

    let unchecked = signed_with_alg(record_of(vec![sealed.item]), &OTHER_SEED, -7);
    let unchecked_tx = chain.add_record(&unchecked, DEEP);
    let mut command = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &unchecked_tx));
    let output = command.args(["--out", "unchecked.txt"]).output().unwrap();
    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    assert_eq!(
        std::fs::read(dir.path().join("unchecked.txt")).unwrap(),
        b"passed off as signed"
    );
}

/// A record that failed is wrong whoever asks, so the run says every error
/// of it, also one about an item it was not asked for. The item that was
/// asked for is still written: its own digests hold.
#[test]
fn a_failed_record_is_explained_also_where_the_run_was_not_asked() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let mine = seal_to_keys(b"asked for", &[me()], &[ar('a')]);
    chain.serve_ar('a', &mine.ciphertext);
    // A second item whose envelope was altered after it was sealed.
    let mut altered = seal_to_keys(b"not asked for", &[me()], &[ar('b')]);
    chain.serve_ar('b', &altered.ciphertext);
    let Some(EncryptionEnvelope::Scheme1(envelope)) = &mut altered.item.enc else {
        panic!("a sealed item has an envelope");
    };
    envelope.slots_mac.as_mut().unwrap()[0] ^= 1;
    let tx_hash = chain.add_record(&record_of(vec![mine.item, altered.item]), DEEP);

    let mut command = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &tx_hash));
    let output = command
        .args(["--item", "0", "--out", "got"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 1, "{}", text(&output.stderr));
    assert_eq!(std::fs::read(dir.path().join("got")).unwrap(), b"asked for");
    let said = text(&output.stderr);
    assert!(
        said.contains(" at items.1"),
        "the reason for the exit code is said: {said}"
    );
}

/// `--item` names an item of the record. A sound record without items has
/// none to name.
#[test]
fn an_item_of_a_record_without_items_is_out_of_range() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let commitment = PoeRecord {
        v: 1,
        merkle: Some(vec![MerkleCommit {
            alg: MERKLE_ALG_ID.to_string(),
            root: vec![7; 32],
            leaf_count: 2,
            uris: None,
        }]),
        ..PoeRecord::default()
    };
    let tx_hash = chain.add_record(&commitment, DEEP);

    let mut command = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &tx_hash));
    let output = command
        .args(["--item", "0", "--out", "got"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 4, "{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("out of range"));
}

#[test]
fn a_run_that_never_reached_the_signatures_does_not_call_the_record_unsigned() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let sealed = seal_to_keys(b"too early to say", &[me()], &[ar('a')]);
    chain.serve_ar('a', &sealed.ciphertext);
    let signed = signed_by(record_of(vec![sealed.item]), &OTHER_SEED);
    // Three blocks deep: the verifier looks at nothing but the depth.
    let tx_hash = chain.add_record(&signed, 3);

    let mut command = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &tx_hash));
    let output = command.args(["--out", "got", "--json"]).output().unwrap();

    assert_eq!(exit_of(&output), 3, "{}", text(&output.stderr));
    assert_eq!(json_of(&output)["authorship"], "not_checked");
}

#[test]
fn the_content_of_one_item_goes_to_a_pipe_as_it_is() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let content = [0x00, 0x1b, 0xff, 0x10];
    let sealed = seal_to_keys(&content, &[me()], &[ar('a')]);
    chain.serve_ar('a', &sealed.ciphertext);
    let tx_hash = chain.add_record(&record_of(vec![sealed.item]), DEEP);

    let output = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &tx_hash))
        .output()
        .unwrap();

    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    assert_eq!(output.stdout, content);
}

#[test]
fn stdout_takes_one_item_and_two_openable_ones_are_refused_before_any_fetch() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let first = seal_to_keys(b"one", &[me()], &[ar('a')]);
    let second = seal_to_keys(b"two", &[me()], &[ar('b')]);
    chain.serve_ar('a', &first.ciphertext);
    chain.serve_ar('b', &second.ciphertext);
    let tx_hash = chain.add_record(&record_of(vec![first.item, second.item]), DEEP);

    let output = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &tx_hash))
        .output()
        .unwrap();

    assert_eq!(exit_of(&output), 4, "{}", text(&output.stderr));
    assert!(output.stdout.is_empty());
    assert!(chain.content_requests().is_empty());
}

#[test]
fn items_of_other_recipients_are_skipped_and_never_fail_the_run() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    // The first item is somebody else's and its ciphertext is nowhere to be
    // found: that is their problem.
    let theirs = seal_to_keys(b"not for me", &[somebody_else()], &[ar('a')]);
    let mine = seal_to_keys(b"for me", &[me()], &[ar('b')]);
    chain.serve_ar('b', &mine.ciphertext);
    let tx_hash = chain.add_record(&record_of(vec![theirs.item, mine.item]), DEEP);

    let mut command = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &tx_hash));
    let output = command.args(["--out", "got", "--json"]).output().unwrap();

    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    assert_eq!(
        std::fs::read(dir.path().join("got.item-1.bin")).unwrap(),
        b"for me"
    );
    assert!(!dir.path().join("got.item-0.bin").exists());
    let document = json_of(&output);
    assert_eq!(document["items"][0]["status"], "skipped");
    assert_eq!(document["items"][1]["status"], "decrypted");
}

#[test]
fn a_record_with_nothing_for_the_key_is_no_error() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let theirs = seal_to_keys(b"not for me", &[somebody_else()], &[ar('a')]);
    chain.serve_ar('a', &theirs.ciphertext);
    let tx_hash = chain.add_record(&record_of(vec![theirs.item]), DEEP);

    let mut command = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &tx_hash));
    let output = command.args(["--out", "got"]).output().unwrap();

    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    assert!(!dir.path().join("got").exists());
}

#[test]
fn an_item_named_with_item_that_the_key_does_not_open_is_settled_before_any_fetch() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let theirs = seal_to_keys(b"not for me", &[somebody_else()], &[ar('a')]);
    chain.serve_ar('a', &theirs.ciphertext);
    let tx_hash = chain.add_record(&record_of(vec![theirs.item]), DEEP);

    let mut command = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &tx_hash));
    let output = command
        .args(["--item", "0", "--out", "got"])
        .output()
        .unwrap();

    // The run could not open it with this key: nothing says the record is
    // wrong.
    assert_eq!(exit_of(&output), 2, "{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("WRONG_RECIPIENT_KEY"));
    assert!(chain.content_requests().is_empty());
    assert!(!dir.path().join("got").exists());
}

#[test]
fn options_that_do_not_fit_the_record_are_wrong_input() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let by_key = seal_to_keys(b"keyed", &[me()], &[ar('a')]);
    let plain = item_of(b"public", &[]);
    let tx_hash = chain.add_record(&record_of(vec![by_key.item, plain]), DEEP);

    // An index the record does not have, an item that is not sealed, and a
    // passphrase for an item sealed to keys.
    let out_of_range = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &tx_hash))
        .args(["--item", "7", "--out", "got"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&out_of_range), 4, "{}", text(&out_of_range.stderr));

    let not_sealed = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &tx_hash))
        .args(["--item", "1", "--out", "got"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&not_sealed), 4, "{}", text(&not_sealed.stderr));

    std::fs::write(dir.path().join("pass.txt"), "a passphrase").unwrap();
    let other_credential = decrypt(dir.path(), &chain, &tx_hash)
        .args([
            "--passphrase-file",
            "pass.txt",
            "--item",
            "0",
            "--out",
            "got",
        ])
        .output()
        .unwrap();
    assert_eq!(
        exit_of(&other_credential),
        4,
        "{}",
        text(&other_credential.stderr)
    );

    assert!(chain.content_requests().is_empty());
    assert!(!dir.path().join("got").exists());
}

#[test]
fn option_combinations_that_cannot_work_are_refused_before_the_chain_is_asked() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let tx_hash = "ab".repeat(32);

    // JSON and the content cannot share stdout.
    let json_to_stdout = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &tx_hash))
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(exit_of(&json_to_stdout), 4);
    assert!(json_to_stdout.stdout.is_empty());

    // Nothing to open the record with.
    let no_credential = decrypt(dir.path(), &chain, &tx_hash).output().unwrap();
    assert_eq!(exit_of(&no_credential), 4);

    // The service gateway plays no part in this command.
    let service_gateway = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &tx_hash))
        .args(["--base-url", "https://gateway.example/api/v1"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&service_gateway), 4);

    assert!(chain.requests().is_empty());
}

#[test]
fn a_transaction_below_the_threshold_is_not_decrypted_yet() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let sealed = seal_to_keys(b"too early", &[me()], &[ar('a')]);
    chain.serve_ar('a', &sealed.ciphertext);
    let tx_hash = chain.add_record(&record_of(vec![sealed.item]), 3);

    let mut command = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &tx_hash));
    let output = command.args(["--out", "got"]).output().unwrap();

    assert_eq!(exit_of(&output), 3, "{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("--threshold"));
    assert!(chain.content_requests().is_empty());
    assert!(!dir.path().join("got").exists());

    // The same transaction passes a threshold it has reached.
    let mut command = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &tx_hash));
    let lowered = command
        .args(["--out", "got", "--threshold", "3"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&lowered), 0, "{}", text(&lowered.stderr));
    assert_eq!(std::fs::read(dir.path().join("got")).unwrap(), b"too early");
}

#[test]
fn decrypted_content_never_replaces_a_file() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let sealed = seal_to_keys(b"new content", &[me()], &[ar('a')]);
    chain.serve_ar('a', &sealed.ciphertext);
    let tx_hash = chain.add_record(&record_of(vec![sealed.item]), DEEP);
    std::fs::write(dir.path().join("kept.bin"), b"what was there").unwrap();

    let mut command = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &tx_hash));
    let output = command.args(["--out", "kept.bin"]).output().unwrap();

    assert_eq!(exit_of(&output), 4, "{}", text(&output.stderr));
    assert_eq!(
        std::fs::read(dir.path().join("kept.bin")).unwrap(),
        b"what was there"
    );
    assert!(chain.content_requests().is_empty());
}

#[test]
fn an_item_that_fails_does_not_hide_the_one_that_was_written() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let reachable = seal_to_keys(b"reachable", &[me()], &[ar('a')]);
    let lost = seal_to_keys(b"lost", &[me()], &[ar('b')]);
    chain.serve_ar('a', &reachable.ciphertext);
    let tx_hash = chain.add_record(&record_of(vec![reachable.item, lost.item]), DEEP);

    let mut command = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &tx_hash));
    let output = command.args(["--out", "got", "--json"]).output().unwrap();

    // Content that no gateway serves is something this run could not get.
    assert_eq!(exit_of(&output), 2, "{}", text(&output.stderr));
    assert_eq!(
        std::fs::read(dir.path().join("got.item-0.bin")).unwrap(),
        b"reachable"
    );
    let document = json_of(&output);
    assert_eq!(document["items"][0]["status"], "decrypted");
    assert_eq!(document["items"][1]["status"], "failed");
    assert_eq!(document["items"][1]["reason"], "CIPHERTEXT_UNAVAILABLE");
}

#[test]
fn a_passphrase_opens_its_item_and_a_wrong_one_cannot_be_told_from_altered_data() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let sealed = seal_to_passphrase(b"under a passphrase", "the right one", &[ar('a')]);
    chain.serve_ar('a', &sealed.ciphertext);
    let tx_hash = chain.add_record(&record_of(vec![sealed.item]), DEEP);

    std::fs::write(dir.path().join("wrong.txt"), "a wrong one").unwrap();
    let wrong = decrypt(dir.path(), &chain, &tx_hash)
        .args(["--passphrase-file", "wrong.txt", "--out", "got"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&wrong), 2, "{}", text(&wrong.stderr));
    assert!(text(&wrong.stderr).contains("TAMPERED_CIPHERTEXT"));
    assert!(!dir.path().join("got").exists());

    std::fs::write(dir.path().join("right.txt"), "the right one\n").unwrap();
    let right = decrypt(dir.path(), &chain, &tx_hash)
        .args(["--passphrase-file", "right.txt", "--out", "got"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&right), 0, "{}", text(&right.stderr));
    assert_eq!(
        std::fs::read(dir.path().join("got")).unwrap(),
        b"under a passphrase"
    );
}

#[test]
fn a_passphrase_that_opens_nothing_is_not_a_success() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    // The record has nothing a passphrase could open.
    let by_key = seal_to_keys(b"keyed", &[somebody_else()], &[ar('a')]);
    let tx_hash = chain.add_record(&record_of(vec![by_key.item]), DEEP);

    std::fs::write(dir.path().join("pass.txt"), "a passphrase").unwrap();
    let output = decrypt(dir.path(), &chain, &tx_hash)
        .args(["--passphrase-file", "pass.txt", "--out", "got"])
        .output()
        .unwrap();

    assert_eq!(exit_of(&output), 2, "{}", text(&output.stderr));
}

#[test]
fn a_transaction_no_explorer_has_and_an_explorer_that_is_down_are_not_a_verdict() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let tx_hash = "cd".repeat(32);

    let mut command = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &tx_hash));
    let unknown = command.args(["--out", "got"]).output().unwrap();
    assert_eq!(exit_of(&unknown), 2, "{}", text(&unknown.stderr));
    assert!(text(&unknown.stderr).contains("TX_NOT_FOUND"));

    chain.take_explorer_down();
    let mut command = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &tx_hash));
    let down = command.args(["--out", "got"]).output().unwrap();
    assert_eq!(exit_of(&down), 2, "{}", text(&down.stderr));
    assert!(text(&down.stderr).contains("PROVIDER_UNAVAILABLE"));
}

#[test]
fn the_fetch_ceiling_and_a_supplied_ciphertext_work_as_in_verify() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let sealed = seal_to_keys(&[0x5a; 4096], &[me()], &[ar('a')]);
    chain.serve_ar('a', &sealed.ciphertext);
    let tx_hash = chain.add_record(&record_of(vec![sealed.item]), DEEP);

    // A ceiling below the size of the ciphertext: the run gives the fetch up.
    let mut command = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &tx_hash));
    let capped = command
        .args(["--out", "got", "--max-fetch-bytes", "1024"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&capped), 2, "{}", text(&capped.stderr));
    assert!(text(&capped.stderr).contains("CONTENT_FETCH_LIMIT_EXCEEDED"));
    assert!(!dir.path().join("got").exists());

    // The ciphertext from a file: nothing is fetched.
    std::fs::write(dir.path().join("held.bin"), &sealed.ciphertext).unwrap();
    let before = chain.content_requests().len();
    let mut command = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &tx_hash));
    let supplied = command
        .args(["--out", "got", "--ciphertext", "0=held.bin"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&supplied), 0, "{}", text(&supplied.stderr));
    assert_eq!(chain.content_requests().len(), before);
    assert_eq!(
        std::fs::read(dir.path().join("got")).unwrap(),
        vec![0x5a; 4096]
    );
}

#[test]
fn the_network_of_the_run_is_the_one_named() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let sealed = seal_to_keys(b"on preprod", &[me()], &[ar('a')]);
    chain.serve_ar('a', &sealed.ciphertext);
    let tx_hash = chain.add_record(&record_of(vec![sealed.item]), DEEP);

    let mut command = with_my_seed(dir.path(), decrypt(dir.path(), &chain, &tx_hash));
    let output = command
        .args(["--out", "got", "--json", "--network", "preprod"])
        .output()
        .unwrap();

    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    assert_eq!(json_of(&output)["report"]["network"], "cardano:preprod");
}

// ---------------------------------------------------------------------------
// inbox sync and inbox list
// ---------------------------------------------------------------------------

/// A transaction id made of one byte.
fn tx(byte: &str) -> String {
    byte.repeat(32)
}

/// A record with one item sealed to `recipient`. `label` is the content, so
/// that two records differ.
fn sealed_record(label: &str, recipient: Vec<u8>) -> PoeRecord {
    record_of(vec![
        seal_to_keys(label.as_bytes(), &[recipient], &[ar('a')]).item,
    ])
}

/// A row of a records feed: `record` in transaction `tx_hash` at
/// `block_height`, in a feed whose tip is `tip`.
fn feed_row(record: &PoeRecord, tx_hash: &str, block_height: u64, tip: u64) -> Value {
    json!({
        "tx_hash": tx_hash,
        "status": "confirming",
        "block_height": block_height,
        "num_confirmations": (tip + 1).saturating_sub(block_height),
        "scheme": 1,
        "item_count": 1,
        "metadata_cbor_base64": base64(&body_of(record)),
    })
}

/// One page of a records feed; `next_cursor` says that another follows.
fn feed_page(rows: Vec<Value>, tip: u64, next_cursor: Option<&str>) -> String {
    json!({
        "object": "list",
        "data": rows,
        "has_more": next_cursor.is_some(),
        "next_cursor": next_cursor,
        "url": "/api/v1/records",
        "tip_block_height": tip,
    })
    .to_string()
}

/// A service gateway whose records feed answers with `pages`, one per
/// request.
fn feed(pages: Vec<String>) -> StubGateway {
    StubGateway::start(StubConfig {
        records_pages: pages,
        ..StubConfig::default()
    })
}

fn feed_requests(stub: &StubGateway) -> Vec<CapturedRequest> {
    stub.requests()
        .into_iter()
        .filter(|request| request.path.contains("/records?"))
        .collect()
}

/// `inbox sync --json` of my identity against `stub`.
fn sync(dir: &Path, stub: &StubGateway, extra: &[&str]) -> Output {
    write_seed(dir, &MY_SEED);
    cli_in(dir)
        .args(["inbox", "sync", "--seed-file", "seed.txt", "--json"])
        .args(["--base-url", &stub.base_url()])
        .args(extra)
        .output()
        .unwrap()
}

/// `inbox list --json` of my identity.
fn list(dir: &Path, extra: &[&str]) -> Output {
    write_seed(dir, &MY_SEED);
    cli_in(dir)
        .args(["inbox", "list", "--seed-file", "seed.txt", "--json"])
        .args(extra)
        .output()
        .unwrap()
}

/// The `(feed, tx_hash)` of every row under `section`, sorted.
fn rows_of(listed: &Value, section: &str) -> Vec<(String, String)> {
    let mut rows: Vec<(String, String)> = listed[section]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["feed"].as_str().unwrap().to_string(),
                row["tx_hash"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    rows.sort();
    rows
}

fn bookmark_path(listed: &Value) -> PathBuf {
    PathBuf::from(listed["bookmark_path"].as_str().unwrap())
}

#[test]
fn a_scan_keeps_what_is_sealed_to_the_identity_and_holds_shallow_matches_as_pending() {
    let dir = tempfile::tempdir().unwrap();
    let stub = feed(vec![feed_page(
        vec![
            feed_row(&sealed_record("deep", me()), &tx("a1"), 4000, 5000),
            feed_row(&sealed_record("shallow", me()), &tx("b2"), 4995, 5000),
            feed_row(
                &sealed_record("theirs", somebody_else()),
                &tx("c3"),
                4500,
                5000,
            ),
        ],
        5000,
        None,
    )]);

    let output = sync(dir.path(), &stub, &[]);
    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    let outcome = json_of(&output);
    assert_eq!(outcome["feed"], stub.base_url());
    assert_eq!(outcome["from_block"], 0);
    assert_eq!(outcome["scanned_to_block"], 5000);
    assert_eq!(outcome["scanned"], 3);
    assert_eq!(outcome["matched"], 1);
    assert_eq!(outcome["pending"], 1);

    // A first scan asks for the sealed records of the whole feed.
    let asked = feed_requests(&stub);
    assert_eq!(asked.len(), 1);
    assert!(asked[0].path.contains("sealed=true"), "{}", asked[0].path);
    assert!(!asked[0].path.contains("from_block"), "{}", asked[0].path);

    let listed = json_of(&list(dir.path(), &[]));
    assert_eq!(rows_of(&listed, "matched"), [(stub.base_url(), tx("a1"))]);
    assert_eq!(rows_of(&listed, "pending"), [(stub.base_url(), tx("b2"))]);
    // The depth is what the feed stated at the scan; nobody was asked since.
    assert_eq!(listed["matched"][0]["num_confirmations"], Value::Null);
    assert_eq!(
        listed["matched"][0]["num_confirmations_at_first_seen"],
        1001
    );
    assert_eq!(feed_requests(&stub).len(), 1);
    #[cfg(unix)]
    assert_eq!(mode_of(&bookmark_path(&listed)), 0o600);
}

#[test]
fn the_next_scan_reads_the_window_below_the_last_tip_again() {
    let dir = tempfile::tempdir().unwrap();
    let shallow = sealed_record("shallow", me());
    let stub = feed(vec![
        feed_page(
            vec![
                feed_row(&sealed_record("old", me()), &tx("a1"), 100, 5000),
                feed_row(&sealed_record("replaced", me()), &tx("d4"), 4900, 5000),
                feed_row(&shallow, &tx("b2"), 4990, 5000),
            ],
            5000,
            None,
        ),
        // Ten blocks later: the block of d4 was replaced, b2 is deep enough
        // now, and a1 lies below the blocks that are read again.
        feed_page(vec![feed_row(&shallow, &tx("b2"), 4990, 5010)], 5010, None),
    ]);

    let first = json_of(&sync(dir.path(), &stub, &[]));
    assert_eq!(first["matched"], 2);
    assert_eq!(first["pending"], 1);

    let output = sync(dir.path(), &stub, &[]);
    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    let second = json_of(&output);
    assert_eq!(second["from_block"], 2840);
    assert_eq!(second["scanned_to_block"], 5010);
    assert_eq!(second["matched"], 1);
    assert_eq!(second["pending"], 0);
    assert_eq!(second["rolled_back"], 1);
    assert_eq!(second["matched_total"], 2);
    let asked = feed_requests(&stub);
    assert!(
        asked[1].path.contains("from_block=2840"),
        "{}",
        asked[1].path
    );

    let listed = json_of(&list(dir.path(), &[]));
    assert_eq!(
        rows_of(&listed, "matched"),
        [(stub.base_url(), tx("a1")), (stub.base_url(), tx("b2"))]
    );
    assert!(rows_of(&listed, "pending").is_empty());
}

#[test]
fn a_pending_match_is_read_again_however_far_below_the_tip_it_lies() {
    let dir = tempfile::tempdir().unwrap();
    let mine = sealed_record("mine", me());
    let stub = feed(vec![
        feed_page(vec![feed_row(&mine, &tx("a1"), 2000, 5000)], 5000, None),
        feed_page(vec![feed_row(&mine, &tx("a1"), 2000, 5000)], 5000, None),
    ]);

    // 3001 blocks deep, and the first scan asks for 4000.
    let first = json_of(&sync(dir.path(), &stub, &["--threshold", "4000"]));
    assert_eq!(first["matched"], 0);
    assert_eq!(first["pending"], 1);

    // The window of the next scan would start at block 2840, above the
    // pending match.
    let second = json_of(&sync(dir.path(), &stub, &[]));
    assert_eq!(second["from_block"], 2000);
    assert_eq!(second["matched"], 1);
    assert_eq!(second["pending"], 0);
    assert_eq!(second["rolled_back"], 0);
}

#[test]
fn bytes_that_are_no_record_and_rows_not_in_a_block_do_not_end_a_scan() {
    let dir = tempfile::tempdir().unwrap();
    let mine = sealed_record("mine", me());
    let mut no_record = feed_row(&mine, &tx("b2"), 4100, 5000);
    no_record["metadata_cbor_base64"] = json!(base64(b"anyone can put this under the label"));
    // A record its publisher sees before a transaction carries it.
    let mut not_in_a_block = feed_row(&mine, &tx("c3"), 4200, 5000);
    not_in_a_block["tx_hash"] = Value::Null;
    not_in_a_block["block_height"] = Value::Null;
    not_in_a_block["num_confirmations"] = json!(0);
    let stub = feed(vec![feed_page(
        vec![
            not_in_a_block,
            no_record,
            feed_row(&mine, &tx("a1"), 4000, 5000),
        ],
        5000,
        None,
    )]);

    let output = sync(dir.path(), &stub, &[]);
    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    let outcome = json_of(&output);
    assert_eq!(outcome["scanned"], 3);
    assert_eq!(outcome["invalid"], 1);
    assert_eq!(outcome["unanchored"], 1);
    assert_eq!(outcome["matched"], 1);
}

#[test]
fn a_feed_whose_answer_cannot_be_right_ends_the_scan_and_nothing_is_saved() {
    let mine = sealed_record("mine", me());
    let row = |byte: &str, block_height: u64| feed_row(&mine, &tx(byte), block_height, 5000);
    let mut no_transaction_id = row("a1", 4000);
    no_transaction_id["tx_hash"] = json!("not-a-transaction");
    let mut not_base64 = row("a1", 4000);
    not_base64["metadata_cbor_base64"] = json!("*not base64*");
    let no_next_page = json!({
        "object": "list",
        "data": [row("a1", 4000)],
        "has_more": true,
        "url": "/api/v1/records",
        "tip_block_height": 5000,
    })
    .to_string();

    // What the feed states, and how far the scan is said to have come.
    let broken: Vec<(Vec<String>, &str)> = vec![
        (
            vec![
                feed_page(vec![row("a1", 4000)], 5000, Some("again")),
                feed_page(vec![row("b2", 4001)], 5000, Some("again")),
            ],
            "2 page(s) and 2 record(s)",
        ),
        // More is said to follow, and not where: no page at all.
        (vec![no_next_page], "0 page(s) and 0 record(s)"),
        (
            vec![feed_page(vec![row("a1", 5001)], 5000, None)],
            "1 page(s) and 1 record(s)",
        ),
        (
            vec![feed_page(vec![no_transaction_id], 5000, None)],
            "1 page(s) and 1 record(s)",
        ),
        (
            vec![feed_page(vec![not_base64], 5000, None)],
            "1 page(s) and 1 record(s)",
        ),
    ];
    for (pages, came_to) in broken {
        let dir = tempfile::tempdir().unwrap();
        let stub = feed(pages.clone());

        let output = sync(dir.path(), &stub, &[]);

        assert_eq!(exit_of(&output), 2, "{pages:?}: {}", text(&output.stderr));
        assert!(output.stdout.is_empty(), "{pages:?}");
        let error = error_object(&output.stderr);
        let message = error["error"]["message"].as_str().unwrap();
        assert!(message.contains(came_to), "{pages:?}: {message}");
        let listed = json_of(&list(dir.path(), &[]));
        assert!(!bookmark_path(&listed).exists(), "{pages:?}");
    }
}

#[test]
fn a_scan_that_fails_leaves_the_bookmark_of_the_last_complete_one() {
    let dir = tempfile::tempdir().unwrap();
    let mine = sealed_record("mine", me());
    let stub = feed(vec![
        feed_page(vec![feed_row(&mine, &tx("a1"), 4000, 5000)], 5000, None),
        // The second scan asks from block 2840 and is told of block 100.
        feed_page(vec![feed_row(&mine, &tx("b2"), 100, 5010)], 5010, None),
    ]);
    assert_eq!(exit_of(&sync(dir.path(), &stub, &[])), 0);
    let path = bookmark_path(&json_of(&list(dir.path(), &[])));
    let saved = std::fs::read(&path).unwrap();

    let output = sync(dir.path(), &stub, &[]);

    assert_eq!(exit_of(&output), 2, "{}", text(&output.stderr));
    assert!(output.stdout.is_empty());
    assert_eq!(std::fs::read(&path).unwrap(), saved);
}

#[test]
fn a_scan_of_another_feed_that_ended_meanwhile_keeps_its_result() {
    let dir = tempfile::tempdir().unwrap();
    let listed = json_of(&list(dir.path(), &[]));
    let path = bookmark_path(&listed);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    // What a scan of another feed saves while this one is still reading.
    let other_feed = "https://other.example/api/v1";
    let saved_meanwhile = json!({
        "schema_version": 2,
        "identity_pubkey_ed25519_hex": listed["identity_pubkey_ed25519_hex"],
        "feeds": { other_feed: { "scanned_to_block": 777, "matched": [], "pending": [] } },
    });
    let stub = StubGateway::start(StubConfig {
        records_pages: vec![feed_page(
            vec![feed_row(
                &sealed_record("mine", me()),
                &tx("a1"),
                4000,
                5000,
            )],
            5000,
            None,
        )],
        written_during_scan: Some((path.clone(), saved_meanwhile.to_string())),
        ..StubConfig::default()
    });

    let output = sync(dir.path(), &stub, &[]);
    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));

    let bookmark = read_json(&path);
    assert_eq!(bookmark["feeds"][other_feed]["scanned_to_block"], 777);
    assert_eq!(
        bookmark["feeds"][stub.base_url()]["matched"][0]["tx_hash"],
        tx("a1")
    );
}

/// Two scans of one feed at once: the one that got further keeps its result,
/// also when the other ends last. The blocks below it are not read again, so
/// a match among them would be lost.
#[test]
fn a_scan_of_the_same_feed_that_got_further_meanwhile_keeps_its_result() {
    for (got_to, kept) in [(9000, true), (4990, false)] {
        let dir = tempfile::tempdir().unwrap();
        let listed = json_of(&list(dir.path(), &[]));
        let path = bookmark_path(&listed);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let saved_meanwhile = json!({
            "schema_version": 2,
            "identity_pubkey_ed25519_hex": listed["identity_pubkey_ed25519_hex"],
            "feeds": {
                STUB_BASE_URL_MARK: { "scanned_to_block": got_to, "matched": [], "pending": [] },
            },
        });
        let stub = StubGateway::start(StubConfig {
            records_pages: vec![feed_page(
                vec![feed_row(
                    &sealed_record("mine", me()),
                    &tx("a1"),
                    4000,
                    5000,
                )],
                5000,
                None,
            )],
            written_during_scan: Some((path.clone(), saved_meanwhile.to_string())),
            ..StubConfig::default()
        });

        let output = sync(dir.path(), &stub, &[]);
        let stderr = text(&output.stderr);
        assert_eq!(exit_of(&output), 0, "{stderr}");
        assert_eq!(json_of(&output)["saved"], !kept, "{got_to}");
        assert_eq!(stderr.contains("got to block 9000"), kept, "{stderr}");
        let feed = &read_json(&path)["feeds"][stub.base_url()];
        assert_eq!(
            feed["scanned_to_block"],
            if kept { 9000 } else { 5000 },
            "{got_to}"
        );
        assert_eq!(
            feed["matched"].as_array().unwrap().len(),
            usize::from(!kept)
        );
    }
}

#[test]
fn a_bookmark_of_the_first_schema_is_replaced_by_a_scan_of_the_whole_feed() {
    let dir = tempfile::tempdir().unwrap();
    // Where the bookmark of this identity lives, and how it names the
    // identity.
    let empty = json_of(&list(dir.path(), &[]));
    let path = bookmark_path(&empty);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let first_schema = json!({
        "schema_version": 1,
        "identity_pubkey_ed25519_hex": empty["identity_pubkey_ed25519_hex"],
        "last_processed_cursor": 4000,
        "last_processed_block_height": 4000,
        "matched": [{
            "tx_hash": tx("ee"),
            "item_idx": 0,
            "slot_idx": 0,
            "first_seen": "2026-01-01T00:00:00Z",
        }],
        "dismissed": [],
    });
    std::fs::write(&path, first_schema.to_string()).unwrap();
    let stub = feed(vec![feed_page(
        vec![feed_row(
            &sealed_record("mine", me()),
            &tx("a1"),
            4000,
            5000,
        )],
        5000,
        None,
    )]);

    let output = sync(dir.path(), &stub, &[]);

    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    assert_eq!(json_of(&output)["from_block"], 0);
    assert!(!feed_requests(&stub)[0].path.contains("from_block"));
    let saved = read_json(&path);
    assert_eq!(saved["schema_version"], 2);
    assert_eq!(
        saved["feeds"][stub.base_url().as_str()]["matched"][0]["tx_hash"],
        tx("a1")
    );
    assert_eq!(saved.get("dismissed"), None);
    assert_eq!(saved.get("last_processed_cursor"), None);
}

#[test]
fn the_listing_names_the_feed_of_every_match_and_can_be_narrowed_to_one() {
    let dir = tempfile::tempdir().unwrap();
    let page_of = |label: &str, byte: &str| {
        feed_page(
            vec![feed_row(&sealed_record(label, me()), &tx(byte), 4000, 5000)],
            5000,
            None,
        )
    };
    let one = feed(vec![page_of("one", "a1")]);
    let two = feed(vec![page_of("two", "b2")]);
    assert_eq!(exit_of(&sync(dir.path(), &one, &[])), 0);
    assert_eq!(exit_of(&sync(dir.path(), &two, &[])), 0);

    let mut both = vec![(one.base_url(), tx("a1")), (two.base_url(), tx("b2"))];
    both.sort();
    let all = json_of(&list(dir.path(), &[]));
    assert_eq!(rows_of(&all, "matched"), both);
    assert_eq!(all["feeds"].as_array().unwrap().len(), 2);

    let narrowed = json_of(&list(dir.path(), &["--base-url", &two.base_url()]));
    assert_eq!(rows_of(&narrowed, "matched"), [(two.base_url(), tx("b2"))]);
    assert_eq!(narrowed["feeds"].as_array().unwrap().len(), 1);

    // A saved profile names its gateway the same way.
    std::fs::write(
        dir.path().join("config.toml"),
        format!("[gateways.second]\nbase_url = \"{}\"\n", two.base_url()),
    )
    .unwrap();
    let by_profile = json_of(&list(dir.path(), &["--gateway-profile", "second"]));
    assert_eq!(
        rows_of(&by_profile, "matched"),
        rows_of(&narrowed, "matched")
    );

    // In the table every row ends with the address of its feed.
    write_seed(dir.path(), &MY_SEED);
    let table = cli_in(dir.path())
        .args(["inbox", "list", "--seed-file", "seed.txt"])
        .output()
        .unwrap();
    let table = text(&table.stdout);
    for (address, tx_hash) in both {
        let line = table.lines().find(|line| line.starts_with(&tx_hash));
        assert!(line.is_some_and(|line| line.ends_with(&address)), "{table}");
    }
}

#[test]
fn a_refresh_asks_the_chain_and_not_the_feed_how_deep_a_transaction_is() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let on_chain = sealed_record("on the chain", me());
    let on_chain_tx = chain.add_record(&on_chain, 40);
    // The feed lists a second transaction that no explorer has.
    let nowhere_tx = tx("ee");
    let stub = feed(vec![feed_page(
        vec![
            feed_row(&on_chain, &on_chain_tx, 4000, 5000),
            feed_row(&sealed_record("nowhere", me()), &nowhere_tx, 4001, 5000),
        ],
        5000,
        None,
    )]);
    assert_eq!(exit_of(&sync(dir.path(), &stub, &[])), 0);
    let asked_of_the_feed = stub.requests().len();

    // Naming an explorer asks nothing by itself, and neither does any other
    // option about how the chain is read.
    for idle in [
        &["--cardano-gateway", &chain.url()][..],
        &["--network", "preprod"],
        &["--deny-host", "example.org"],
        &["--deny-hosts-replace"],
        &["--timeout", "5"],
    ] {
        let not_asked = list(dir.path(), idle);
        let stderr = text(&not_asked.stderr);
        assert_eq!(exit_of(&not_asked), 4, "{stderr}");
        assert!(
            stderr.contains(&format!("{} has no effect here", idle[0])),
            "{stderr}"
        );
    }
    assert!(chain.requests().is_empty());

    let output = list(
        dir.path(),
        &[
            "--refresh",
            "--cardano-gateway",
            &chain.url(),
            "--deny-hosts-replace",
        ],
    );

    // The listing is whole; the exit status says that one depth is not
    // known.
    assert_eq!(exit_of(&output), 2, "{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("TX_NOT_FOUND"));
    let listed = json_of(&output);
    let row = |tx_hash: &str| {
        listed["matched"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["tx_hash"] == tx_hash)
            .unwrap_or_else(|| panic!("{tx_hash} is not listed"))
            .clone()
    };
    assert_eq!(row(&on_chain_tx)["num_confirmations"], 40);
    assert_eq!(row(&on_chain_tx)["num_confirmations_at_first_seen"], 1001);
    assert_eq!(row(&nowhere_tx)["num_confirmations"], Value::Null);
    assert_eq!(stub.requests().len(), asked_of_the_feed);
    assert!(!chain.explorer_requests("tx_cbor").is_empty());
}
