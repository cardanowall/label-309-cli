//! `cardanowall certificate` through the real binary and arg parser.
//!
//! The SDK already pins the inclusion-certificate root and COSE proof against
//! the shared conformance vector. The first test drives the same canonical
//! inputs through `certificate build` and confirms that the artifact it emits
//! (the certificate's root and the per-item COSE proof) matches the shared
//! vector byte-for-byte, so the CLI and SDK agree on the wire format. The
//! others run the binary against a stub of an explorer and a storage gateway:
//! where the anchor of a certificate comes from, what bounds the run, and
//! what `certificate verify` answers about a file once it has asked the
//! blockchain, and when it has not.

mod common;

use std::path::Path;
use std::process::{Command, Output};

use cardanowall::merkle::{encode_leaves_list, merkle_root, MERKLE_ALG_ID};
use cardanowall::poe_standard::{MerkleCommit, PoeRecord};
use common::chain::{ar, StubChain, BLOCK_SLOT, BLOCK_TIME};
use common::read_json;
use common::stub_gateway::isolated_cli;

/// Drive the CLI through its real arg parser, returning the process exit code.
fn run_cli(args: &[&str]) -> i32 {
    cardanowall_cli::run(args.iter().map(|s| s.to_string()))
}

#[test]
fn certificate_build_root_and_cose_match_shared_vector() {
    // The inclusion-certificate vector is vendored into the SDK fixture trees
    // (byte-identical to the conformance corpus); read the TypeScript mirror,
    // which the standalone export repoints to a package-local copy.
    let corpus = common::read_fixture_json(
        &common::sdk_ts_fixtures().join("certificate/inclusion-certificate-kat.json"),
    );
    let vector = &corpus["vectors"].as_array().expect("vectors")[0];
    let input = &vector["input"];
    let expected = &vector["expected"];

    // The leaves are the canonical content hashes; build the leaves-list CBOR
    // file the CLI consumes with `--leaves-list`.
    let leaves: Vec<[u8; 32]> = input["leaves"]
        .as_array()
        .expect("input.leaves")
        .iter()
        .map(|v| {
            let bytes = hex::decode(v.as_str().expect("leaf hex")).expect("leaf hex decodes");
            let mut out = [0u8; 32];
            out.copy_from_slice(&bytes);
            out
        })
        .collect();
    let root = merkle_root(&leaves).unwrap();
    let leaves_cbor = encode_leaves_list(&leaves, &root, Some("sha2-256")).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let leaves_path = dir.path().join("leaves.cbor");
    std::fs::write(&leaves_path, &leaves_cbor).unwrap();
    let cert_path = dir.path().join("cert.json");
    let cbor_dir = dir.path().join("cbor");

    let target_index = input["target"]["index"].as_u64().expect("target.index") as usize;
    let target_leaf_hex = hex::encode(leaves[target_index]);
    let tx_hash = input["anchor"]["tx_hash"].as_str().expect("tx_hash");
    let block_time = input["anchor"]["block_time"]
        .as_i64()
        .expect("block_time")
        .to_string();

    // A fully-offline build: explicit leaves-list + block-time, default mainnet
    // network (matching the vector's anchor), and the COSE proof written out.
    let code = run_cli(&[
        "cardanowall",
        "certificate",
        "build",
        "--leaves-list",
        leaves_path.to_str().unwrap(),
        "--leaf",
        &target_leaf_hex,
        "--tx",
        tx_hash,
        "--network",
        "mainnet",
        "--block-time",
        &block_time,
        "--out",
        cert_path.to_str().unwrap(),
        "--cbor-dir",
        cbor_dir.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "build of an all-present target exits 0");

    // The emitted certificate's root matches the shared vector.
    let cert_text = std::fs::read_to_string(&cert_path).unwrap();
    let cert: serde_json::Value = serde_json::from_str(&cert_text).unwrap();
    assert_eq!(
        cert["merkle"]["root"].as_str().unwrap(),
        expected["root"].as_str().unwrap(),
        "certificate root matches the shared vector"
    );

    // The per-item COSE proof the CLI wrote matches the vector byte-for-byte.
    // The single target is item 0, so its proof is `0.cbor`.
    let cose = std::fs::read(cbor_dir.join("0.cbor")).unwrap();
    assert_eq!(
        hex::encode(&cose),
        expected["cose_inclusion_proof_cbor_hex"].as_str().unwrap(),
        "CLI-emitted COSE proof matches the shared vector"
    );
}

// ---------------------------------------------------------------------------
// certificate build against a stub of the network
// ---------------------------------------------------------------------------

const DEEP: u64 = 20;

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn exit_of(output: &Output) -> i32 {
    output.status.code().expect("an exit status")
}

fn json_of(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", text(&output.stdout)))
}

/// Four leaves, their leaves-list, and the record that commits to them and
/// says where the list is stored.
struct Tree {
    leaves: Vec<[u8; 32]>,
    leaves_list: Vec<u8>,
    record: PoeRecord,
}

fn tree() -> Tree {
    let leaves: Vec<[u8; 32]> = (0u8..4).map(|i| cardanowall::hash::sha256(&[i])).collect();
    let root = merkle_root(&leaves).unwrap();
    let leaves_list = encode_leaves_list(&leaves, &root, Some("sha2-256")).unwrap();
    let record = PoeRecord {
        v: 1,
        merkle: Some(vec![MerkleCommit {
            alg: MERKLE_ALG_ID.to_string(),
            root: root.to_vec(),
            leaf_count: 4,
            uris: Some(vec![ar('m')]),
        }]),
        ..PoeRecord::default()
    };
    Tree {
        leaves,
        leaves_list,
        record,
    }
}

/// `certificate build` for the second leaf of the tree, writing `cert.json`
/// and answering with the JSON outcome.
fn build(dir: &Path, tree: &Tree, tx_hash: &str) -> Command {
    let mut command = isolated_cli(dir);
    command.args(["certificate", "build", "--tx", tx_hash]);
    command.args(["--leaf", &hex::encode(tree.leaves[1])]);
    command.args(["--out", "cert.json", "--json"]);
    command
}

#[test]
fn a_build_from_a_leaves_list_and_a_block_time_asks_nobody_and_says_whose_word_the_anchor_is() {
    let dir = tempfile::tempdir().unwrap();
    let tree = tree();
    std::fs::write(dir.path().join("leaves.cbor"), &tree.leaves_list).unwrap();
    // No configuration file where the environment says one is, and an
    // explorer address that is none: a build that asked the chain would stop
    // at either.
    let output = build(dir.path(), &tree, &"ab".repeat(32))
        .args(["--leaves-list", "leaves.cbor", "--block-time", "1718539200"])
        .env("CARDANOWALL_CARDANO_GATEWAY", "not an address")
        .output()
        .unwrap();

    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    let outcome = json_of(&output);
    assert_eq!(outcome["anchor_source"], "caller");
    assert_eq!(outcome["items"][0]["verified"], true);
    let certificate = read_json(&dir.path().join("cert.json"));
    assert_eq!(certificate["anchor"]["block_time"], 1_718_539_200);
    assert_eq!(certificate["anchor"].get("slot"), None);

    // The same environment stops a build that has to read the chain.
    let output = build(dir.path(), &tree, &"ab".repeat(32))
        .args(["--leaves-list", "leaves.cbor"])
        .env("CARDANOWALL_CARDANO_GATEWAY", "not an address")
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 4, "{}", text(&output.stderr));
}

/// A build that asks nobody has no use for the options that say whom to
/// ask, what not to ask and how long to wait. Each is refused by name, and
/// nothing is written. The network stays: it is written into the anchor.
#[test]
fn a_build_that_asks_nobody_refuses_the_options_about_asking() {
    let dir = tempfile::tempdir().unwrap();
    let tree = tree();
    std::fs::write(dir.path().join("leaves.cbor"), &tree.leaves_list).unwrap();
    let offline = |extra: &[&str]| {
        build(dir.path(), &tree, &"ab".repeat(32))
            .args(["--leaves-list", "leaves.cbor", "--block-time", "1718539200"])
            .args(extra)
            .output()
            .unwrap()
    };

    for idle in [
        &["--cardano-gateway", "https://explorer.example"][..],
        &["--blockfrost", "project"],
        &["--min-explorers", "2"],
        &["--timeout", "5"],
        &["--deny-host", "example.org"],
        &["--arweave-gateway", "https://arweave.example"],
        &["--max-fetch-bytes", "1024"],
    ] {
        let output = offline(idle);
        let stderr = text(&output.stderr);
        assert_eq!(exit_of(&output), 4, "{idle:?}: {stderr}");
        assert!(
            stderr.contains(&format!("{} has no effect here", idle[0])),
            "{stderr}"
        );
        assert!(!dir.path().join("cert.json").exists(), "{idle:?}");
    }

    let output = offline(&["--network", "preprod"]);
    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    let certificate = read_json(&dir.path().join("cert.json"));
    assert_eq!(certificate["anchor"]["network"], "preprod");
}

/// The certificate and the proofs of a build are files of their own, and
/// none of them is a file the build reads.
#[test]
fn a_build_writes_no_file_onto_another_file_of_the_run() {
    let dir = tempfile::tempdir().unwrap();
    let tree = tree();
    std::fs::write(dir.path().join("leaves.cbor"), &tree.leaves_list).unwrap();
    std::fs::create_dir(dir.path().join("proofs")).unwrap();
    std::fs::write(dir.path().join("proofs/3.cbor"), &tree.leaves_list).unwrap();
    std::fs::write(dir.path().join("report.bin"), [1u8]).unwrap();
    let leaf = hex::encode(tree.leaves[1]);
    let offline = |list: &str, more: &[&str]| {
        isolated_cli(dir.path())
            .args(["certificate", "build", "--tx", &"ab".repeat(32)])
            .args(["--leaves-list", list, "--block-time", "1718539200"])
            .args(more)
            .output()
            .unwrap()
    };

    for (list, more) in [
        (
            "leaves.cbor",
            &["--leaf", &leaf, "--out", "./Leaves.cbor"][..],
        ),
        (
            "leaves.cbor",
            &["--file", "report.bin", "--out", "report.bin"],
        ),
        (
            "leaves.cbor",
            &[
                "--leaf",
                &leaf,
                "--out",
                "proofs/0.cbor",
                "--cbor-dir",
                "proofs",
            ],
        ),
        (
            "proofs/3.cbor",
            &[
                "--leaf",
                &leaf,
                "--out",
                "cert.json",
                "--cbor-dir",
                "proofs",
            ],
        ),
    ] {
        let refused = offline(list, more);
        assert_eq!(exit_of(&refused), 4, "{more:?}: {}", text(&refused.stderr));
        assert!(refused.stdout.is_empty(), "{more:?}");
    }
    assert_eq!(
        std::fs::read(dir.path().join("leaves.cbor")).unwrap(),
        tree.leaves_list
    );
    assert_eq!(
        std::fs::read(dir.path().join("proofs/3.cbor")).unwrap(),
        tree.leaves_list
    );
    assert_eq!(std::fs::read(dir.path().join("report.bin")).unwrap(), [1u8]);
    assert!(!dir.path().join("cert.json").exists());
    assert!(!dir.path().join("proofs/0.cbor").exists());

    // A proof of the run replaces the proof of an earlier build of that
    // position, and leaves every other file of the directory alone.
    std::fs::write(dir.path().join("proofs/0.cbor"), b"an earlier build").unwrap();
    let built = offline(
        "leaves.cbor",
        &[
            "--leaf",
            &leaf,
            "--out",
            "cert.json",
            "--cbor-dir",
            "proofs",
        ],
    );
    assert_eq!(exit_of(&built), 0, "{}", text(&built.stderr));
    assert_ne!(
        std::fs::read(dir.path().join("proofs/0.cbor")).unwrap(),
        b"an earlier build"
    );
    assert_eq!(
        std::fs::read(dir.path().join("proofs/3.cbor")).unwrap(),
        tree.leaves_list
    );
}

#[test]
fn a_build_that_reads_the_chain_takes_the_anchor_and_the_leaves_list_from_it() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "").unwrap();
    let chain = StubChain::start();
    let tree = tree();
    chain.serve_ar('m', &tree.leaves_list);
    let tx_hash = chain.add_record(&tree.record, DEEP);
    let on_chain = |extra: &[&str]| {
        let mut command = build(dir.path(), &tree, &tx_hash);
        command.args(["--cardano-gateway", &chain.url()]);
        command.args(["--arweave-gateway", &chain.url(), "--deny-hosts-replace"]);
        command.args(extra).output().unwrap()
    };

    let output = on_chain(&[]);
    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    let outcome = json_of(&output);
    assert_eq!(outcome["anchor_source"], "chain");
    assert_eq!(outcome["tree_size"], 4);
    let certificate = read_json(&dir.path().join("cert.json"));
    let anchor = &certificate["anchor"];
    assert_eq!(anchor["block_time"], BLOCK_TIME);
    assert_eq!(anchor["slot"], BLOCK_SLOT);
    assert_eq!(anchor["confirmations_at_generation"], DEEP);
    assert_eq!(certificate["merkle"]["leaves_list_uri"], ar('m'));
    assert_eq!(chain.explorer_requests("tx_cbor").len(), 1);
}

/// A record can commit to several trees. A build that takes the list from
/// the record uses the tree that holds the leaf it was asked about, wherever
/// it stands in the record; a leaf that no tree holds is reported against
/// the first one.
#[test]
fn a_build_takes_the_commitment_of_the_record_that_holds_the_leaf() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "").unwrap();
    let chain = StubChain::start();
    let first = tree();
    let later: Vec<[u8; 32]> = (10u8..13)
        .map(|i| cardanowall::hash::sha256(&[i]))
        .collect();
    let later_root = merkle_root(&later).unwrap();
    chain.serve_ar('m', &first.leaves_list);
    chain.serve_ar(
        'n',
        &encode_leaves_list(&later, &later_root, Some("sha2-256")).unwrap(),
    );
    let mut record = first.record.clone();
    record.merkle.as_mut().unwrap().push(MerkleCommit {
        alg: MERKLE_ALG_ID.to_string(),
        root: later_root.to_vec(),
        leaf_count: 3,
        uris: Some(vec![ar('n')]),
    });
    let tx_hash = chain.add_record(&record, DEEP);
    // The exit status of the build, and the certificate it wrote.
    let built_for = |leaf: &[u8; 32]| {
        let output = isolated_cli(dir.path())
            .args(["certificate", "build", "--tx", &tx_hash])
            .args(["--leaf", &hex::encode(leaf)])
            .args(["--out", "cert.json", "--json"])
            .args(["--cardano-gateway", &chain.url()])
            .args(["--arweave-gateway", &chain.url(), "--deny-hosts-replace"])
            .output()
            .unwrap();
        (exit_of(&output), read_json(&dir.path().join("cert.json")))
    };

    // A leaf of the second tree: the certificate is about that tree.
    let (exit, certificate) = built_for(&later[2]);
    assert_eq!(exit, 0);
    assert_eq!(certificate["merkle"]["root"], hex::encode(later_root));
    assert_eq!(certificate["merkle"]["leaves_list_uri"], ar('n'));
    assert_eq!(certificate["items"][0]["verified"], true);

    // A leaf of the first tree.
    let (exit, certificate) = built_for(&first.leaves[1]);
    assert_eq!(exit, 0);
    assert_eq!(certificate["merkle"]["leaves_list_uri"], ar('m'));
    assert_eq!(certificate["items"][0]["verified"], true);

    // A leaf of neither: said against the first tree, as for a record with
    // one commitment.
    let (exit, certificate) = built_for(&cardanowall::hash::sha256(b"in no tree"));
    assert_eq!(exit, 1);
    assert_eq!(certificate["merkle"]["leaves_list_uri"], ar('m'));
    assert_eq!(certificate["items"][0]["verified"], false);
}

/// A record without a Merkle commitment has no root a certificate could
/// name, and a leaves-list of the caller does not change that.
#[test]
fn a_record_without_a_merkle_commitment_gives_no_certificate() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "").unwrap();
    let chain = StubChain::start();
    let tree = tree();
    let tx_hash = chain.add_record(
        &PoeRecord {
            v: 1,
            items: Some(vec![common::chain::item_of(b"a document", &[])]),
            ..PoeRecord::default()
        },
        DEEP,
    );

    let output = build(dir.path(), &tree, &tx_hash)
        .args(["--cardano-gateway", &chain.url()])
        .args(["--arweave-gateway", &chain.url(), "--deny-hosts-replace"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 1, "{}", text(&output.stderr));
    let stderr = text(&output.stderr);
    assert!(stderr.contains("has no Merkle commitment"), "{stderr}");
    assert!(!stderr.contains("--leaves-list"), "{stderr}");
    assert!(!dir.path().join("cert.json").exists());
}

#[test]
fn a_build_that_reads_the_chain_writes_nothing_the_chain_contradicts() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "").unwrap();
    let chain = StubChain::start();
    let tree = tree();
    chain.serve_ar('m', &tree.leaves_list);
    let tx_hash = chain.add_record(&tree.record, DEEP);
    let on_chain = |extra: &[&str]| {
        let mut command = build(dir.path(), &tree, &tx_hash);
        command.args(["--cardano-gateway", &chain.url()]);
        command.args(["--arweave-gateway", &chain.url(), "--deny-hosts-replace"]);
        command.args(extra).output().unwrap()
    };
    let (time, slot) = (BLOCK_TIME.to_string(), BLOCK_SLOT.to_string());
    let (deeper, shallower) = ((DEEP + 1).to_string(), (DEEP - 5).to_string());

    // Another block time, another slot, or more blocks than there are above
    // the transaction: a negative answer, and no file.
    for stated in [
        ["--block-time", "1718539200"],
        ["--slot", "7"],
        ["--confirmations", deeper.as_str()],
    ] {
        let output = on_chain(&stated);
        assert_eq!(exit_of(&output), 1, "{stated:?}: {}", text(&output.stderr));
        assert!(output.stdout.is_empty(), "{stated:?}");
        assert!(!dir.path().join("cert.json").exists(), "{stated:?}");
    }

    // What agrees with the chain passes, and the anchor is still the
    // chain's. A depth is a snapshot: a smaller one stands as stated.
    let output = on_chain(&["--block-time", &time, "--slot", &slot]);
    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    assert_eq!(json_of(&output)["anchor_source"], "chain");
    let output = on_chain(&["--confirmations", &shallower]);
    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    let certificate = read_json(&dir.path().join("cert.json"));
    assert_eq!(certificate["anchor"]["block_time"], BLOCK_TIME);
    assert_eq!(certificate["anchor"]["slot"], BLOCK_SLOT);
    assert_eq!(
        certificate["anchor"]["confirmations_at_generation"],
        DEEP - 5
    );
}

#[test]
fn a_leaves_list_the_record_of_the_transaction_does_not_commit_to_gives_no_certificate() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "").unwrap();
    let chain = StubChain::start();
    let tree = tree();
    let tx_hash = chain.add_record(&tree.record, DEEP);
    std::fs::write(dir.path().join("leaves.cbor"), &tree.leaves_list).unwrap();
    // A well-formed list of another tree: this transaction does not carry
    // its root.
    let other: Vec<[u8; 32]> = (10u8..15)
        .map(|i| cardanowall::hash::sha256(&[i]))
        .collect();
    let other_list =
        encode_leaves_list(&other, &merkle_root(&other).unwrap(), Some("sha2-256")).unwrap();
    std::fs::write(dir.path().join("other.cbor"), other_list).unwrap();
    let with_list = |list: &str, leaf: &[u8; 32]| {
        isolated_cli(dir.path())
            .args(["certificate", "build", "--tx", &tx_hash])
            .args(["--leaf", &hex::encode(leaf), "--leaves-list", list])
            .args(["--out", "cert.json", "--cbor-dir", "proofs", "--json"])
            .args(["--cardano-gateway", &chain.url(), "--deny-hosts-replace"])
            .output()
            .unwrap()
    };

    // The leaves are in the file, so nothing is fetched from storage.
    let output = isolated_cli(dir.path())
        .args(["certificate", "build", "--tx", &tx_hash])
        .args(["--leaf", &hex::encode(tree.leaves[1])])
        .args(["--leaves-list", "leaves.cbor", "--out", "cert.json"])
        .args(["--cardano-gateway", &chain.url(), "--deny-hosts-replace"])
        .args(["--arweave-gateway", &chain.url()])
        .output()
        .unwrap();
    let stderr = text(&output.stderr);
    assert_eq!(exit_of(&output), 4, "{stderr}");
    assert!(
        stderr.contains("--arweave-gateway has no effect here"),
        "{stderr}"
    );
    assert!(!dir.path().join("cert.json").exists());

    let output = with_list("other.cbor", &other[1]);
    assert_eq!(exit_of(&output), 1, "{}", text(&output.stderr));
    assert!(output.stdout.is_empty());
    assert!(!dir.path().join("cert.json").exists());
    assert!(!dir.path().join("proofs").exists());

    // The list the record commits to, checked against the same record.
    let output = with_list("leaves.cbor", &tree.leaves[1]);
    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    assert_eq!(json_of(&output)["anchor_source"], "chain");
    assert!(dir.path().join("cert.json").exists());
    assert!(dir.path().join("proofs/0.cbor").exists());
}

#[test]
fn the_limits_of_a_run_hold_for_a_build_that_fetches_its_leaves_list() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "").unwrap();
    let chain = StubChain::start();
    let tree = tree();
    chain.serve_ar('m', &tree.leaves_list);
    let tx_hash = chain.add_record(&tree.record, DEEP);
    let on_chain = |extra: &[&str]| {
        let mut command = build(dir.path(), &tree, &tx_hash);
        command.args(["--cardano-gateway", &chain.url()]);
        command.args(["--arweave-gateway", &chain.url(), "--deny-hosts-replace"]);
        command.args(extra).output().unwrap()
    };

    // A leaves-list larger than one fetch may bring: the build could not be
    // done, and nothing is written.
    let output = on_chain(&["--max-fetch-bytes", "16"]);
    assert_eq!(exit_of(&output), 2, "{}", text(&output.stderr));
    assert!(output.stdout.is_empty());
    assert!(!dir.path().join("cert.json").exists());

    // A run that may bring fewer content bytes than the list has ends the
    // same way, and the reason names that limit, not the one of a single
    // fetch.
    let output = on_chain(&["--max-total-fetch-bytes", "16"]);
    assert_eq!(exit_of(&output), 2, "{}", text(&output.stderr));
    let reason = text(&output.stderr);
    assert!(reason.contains("max_total_fetch_bytes"), "{reason}");
    assert!(!reason.contains("--max-fetch-bytes"), "{reason}");
    assert!(!dir.path().join("cert.json").exists());

    // More explorers must agree than there are: nobody is asked.
    let before = chain.requests().len();
    let output = on_chain(&["--min-explorers", "2"]);
    assert_eq!(exit_of(&output), 4, "{}", text(&output.stderr));
    assert_eq!(chain.requests().len(), before);

    // A transaction the explorer does not have.
    let output = build(dir.path(), &tree, &"cd".repeat(32))
        .args(["--cardano-gateway", &chain.url(), "--deny-hosts-replace"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 2, "{}", text(&output.stderr));
}

// ---------------------------------------------------------------------------
// certificate verify
// ---------------------------------------------------------------------------

/// A tree whose record is `depth` blocks deep on `chain`, and the
/// certificate of its second leaf in `cert.json`, built from that chain.
fn anchored(dir: &Path, chain: &StubChain, depth: u64) -> (Tree, String) {
    std::fs::write(dir.join("config.toml"), "").unwrap();
    let tree = tree();
    chain.serve_ar('m', &tree.leaves_list);
    let tx_hash = chain.add_record(&tree.record, depth);
    let output = build(dir, &tree, &tx_hash)
        .args(["--cardano-gateway", &chain.url()])
        .args(["--arweave-gateway", &chain.url(), "--deny-hosts-replace"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    (tree, tx_hash)
}

/// `certificate verify <file>` asking the stub chain.
fn verify(dir: &Path, chain: &StubChain, file: &str) -> Command {
    let mut command = isolated_cli(dir);
    command.args(["certificate", "verify", file]);
    command.args(["--cardano-gateway", &chain.url(), "--deny-hosts-replace"]);
    command
}

/// Write `cert.json` as `name` with `change` applied to it.
fn changed(dir: &Path, name: &str, change: impl FnOnce(&mut serde_json::Value)) {
    let mut certificate = read_json(&dir.join("cert.json"));
    change(&mut certificate);
    std::fs::write(dir.join(name), certificate.to_string()).unwrap();
}

/// The exit status, the state and the reason of a `--json` run.
fn answer_of(mut command: Command) -> (i32, String, String) {
    let output = command.arg("--json").output().unwrap();
    let outcome = json_of(&output);
    (
        exit_of(&output),
        outcome["state"].as_str().unwrap().to_string(),
        outcome["reason"].as_str().unwrap_or_default().to_string(),
    )
}

fn answer(exit: i32, state: &str, reason: &str) -> (i32, String, String) {
    (exit, state.to_string(), reason.to_string())
}

#[test]
fn a_certificate_is_confirmed_by_the_blockchain_and_shown_with_what_the_chain_says() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let (_tree, tx_hash) = anchored(dir.path(), &chain, DEEP);
    let asked_before = chain.explorer_requests("tx_cbor").len();

    let output = verify(dir.path(), &chain, "cert.json")
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    let outcome = json_of(&output);
    assert_eq!(outcome["state"], "confirmed");
    assert_eq!(outcome.get("reason"), None);
    assert_eq!(outcome["items"][0]["verified"], true);
    assert_eq!(outcome["chain"]["tx_hash"], tx_hash);
    assert_eq!(outcome["chain"]["merkle_index"], 0);
    assert_eq!(outcome["chain"]["block_time"], BLOCK_TIME);
    assert_eq!(outcome["chain"]["block_slot"], BLOCK_SLOT);
    assert_eq!(outcome["chain"]["confirmation_depth"], DEEP);
    assert_eq!(outcome["chain"]["sources"][0]["url"], chain.url());
    assert_eq!(
        chain.explorer_requests("tx_cbor").len(),
        asked_before + 1,
        "the transaction is read from the explorer"
    );

    // A file can say anything about itself. A depth and a link it made up
    // stand under the heading that calls them its statements, the link with
    // its escape sequence made harmless, and the depth above that heading is
    // the one the explorer gave.
    changed(dir.path(), "boastful.json", |certificate| {
        certificate["anchor"]["confirmations_at_generation"] = 999_999.into();
        certificate["anchor"]["explorer_urls"] =
            serde_json::json!(["https://explorer.example/\u{1b}[2Jtx"]);
    });
    let output = verify(dir.path(), &chain, "boastful.json")
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    let shown = text(&output.stdout);
    assert!(!shown.contains('\u{1b}'), "{shown:?}");
    let facts = shown.find("From the blockchain:").expect("the facts");
    let stated = shown
        .find("Stated by the file")
        .expect("the statements of the file");
    assert!(facts < stated);
    assert!(shown[facts..stated].contains(&format!("confirmations:  {DEEP}")));
    assert!(!shown[..stated].contains("999999"));
    assert!(shown[stated..].contains("999999"));
    assert!(shown[stated..].contains("explorer.example"));
}

#[test]
fn without_the_blockchain_a_certificate_is_never_confirmed() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let (_tree, _tx_hash) = anchored(dir.path(), &chain, DEEP);
    let asked_before = chain.requests().len();

    let output = isolated_cli(dir.path())
        .args(["certificate", "verify", "cert.json", "--offline", "--json"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 3, "{}", text(&output.stderr));
    let outcome = json_of(&output);
    assert_eq!(outcome["state"], "math_only");
    assert_eq!(outcome["items"][0]["verified"], true);
    assert_eq!(outcome.get("chain"), None);
    assert_eq!(outcome["stated_by_file"]["block_time"], BLOCK_TIME);
    assert_eq!(chain.requests().len(), asked_before);

    // An option that says how the chain is read has nothing to act on.
    let output = verify(dir.path(), &chain, "cert.json")
        .arg("--offline")
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 4, "{}", text(&output.stderr));
    assert!(output.stdout.is_empty());
    // Neither has the network, nor a host that is not to be asked.
    for idle in [
        &["--network", "preprod"][..],
        &["--deny-host", "example.org"],
    ] {
        let output = isolated_cli(dir.path())
            .args(["certificate", "verify", "cert.json", "--offline"])
            .args(idle)
            .output()
            .unwrap();
        let stderr = text(&output.stderr);
        assert_eq!(exit_of(&output), 4, "{stderr}");
        assert!(
            stderr.contains(&format!("{} has no effect here", idle[0])),
            "{stderr}"
        );
    }
}

#[test]
fn a_certificate_whose_arithmetic_fails_is_rejected_without_asking_anybody() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let (tree, _tx_hash) = anchored(dir.path(), &chain, DEEP);
    // The proof of the second leaf under the name of the third.
    changed(dir.path(), "other-leaf.json", |certificate| {
        certificate["items"][0]["leaf"] = hex::encode(tree.leaves[2]).into();
    });
    // JSON that is no certificate at all.
    std::fs::write(
        dir.path().join("other.json"),
        r#"{"format":"something-else"}"#,
    )
    .unwrap();
    let asked_before = chain.requests().len();

    for offline in [false, true] {
        let on = |file: &str| {
            let mut command = if offline {
                let mut command = isolated_cli(dir.path());
                command.args(["certificate", "verify", file, "--offline"]);
                command
            } else {
                verify(dir.path(), &chain, file)
            };
            command.arg("--json").output().unwrap()
        };
        let output = on("other-leaf.json");
        assert_eq!(exit_of(&output), 1, "{}", text(&output.stderr));
        let outcome = json_of(&output);
        assert_eq!(outcome["state"], "rejected");
        assert_eq!(outcome["items"][0]["verified"], false);
        assert_eq!(outcome["items"][0]["reason"], "ROOT_MISMATCH");

        let output = on("other.json");
        assert_eq!(exit_of(&output), 1, "{}", text(&output.stderr));
        let outcome = json_of(&output);
        assert_eq!(outcome["state"], "rejected");
        assert_eq!(outcome["rejection"]["reason"], "UNSUPPORTED_FORMAT");
    }
    assert_eq!(chain.requests().len(), asked_before);

    // Bytes that are no JSON hold nothing to judge, and a file that is not
    // there could not be looked at.
    std::fs::write(dir.path().join("not.json"), "this is not json").unwrap();
    let output = verify(dir.path(), &chain, "not.json").output().unwrap();
    assert_eq!(exit_of(&output), 4, "{}", text(&output.stderr));
    assert!(output.stdout.is_empty());
    let output = verify(dir.path(), &chain, "absent.json").output().unwrap();
    assert_eq!(exit_of(&output), 2, "{}", text(&output.stderr));
    assert!(output.stdout.is_empty());
    assert_eq!(chain.requests().len(), asked_before);
}

#[test]
fn what_the_blockchain_does_not_carry_rejects_a_certificate_whose_arithmetic_holds() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let (tree, tx_hash) = anchored(dir.path(), &chain, DEEP);
    // A build that asks nobody writes whatever its caller states.
    let stated = |leaf: &[u8; 32], list: &str, block_time: u64, out: &str| {
        let output = isolated_cli(dir.path())
            .args(["certificate", "build", "--tx", &tx_hash])
            .args(["--leaf", &hex::encode(leaf), "--leaves-list", list])
            .args(["--block-time", &block_time.to_string(), "--out", out])
            .output()
            .unwrap();
        assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    };

    // Another block time than the one of the block.
    std::fs::write(dir.path().join("leaves.cbor"), &tree.leaves_list).unwrap();
    stated(
        &tree.leaves[1],
        "leaves.cbor",
        1_718_539_200,
        "other-time.json",
    );
    assert_eq!(
        answer_of(verify(dir.path(), &chain, "other-time.json")),
        answer(1, "rejected", "BLOCK_TIME_MISMATCH")
    );

    // A sound tree the record of that transaction does not commit to.
    let other: Vec<[u8; 32]> = (9u8..13).map(|i| cardanowall::hash::sha256(&[i])).collect();
    let other_list =
        encode_leaves_list(&other, &merkle_root(&other).unwrap(), Some("sha2-256")).unwrap();
    std::fs::write(dir.path().join("other.cbor"), other_list).unwrap();
    stated(&other[0], "other.cbor", BLOCK_TIME, "other-tree.json");
    assert_eq!(
        answer_of(verify(dir.path(), &chain, "other-tree.json")),
        answer(1, "rejected", "ROOT_NOT_IN_RECORD")
    );

    // The certificate of one network held against another.
    let mut on_preprod = verify(dir.path(), &chain, "cert.json");
    on_preprod.args(["--network", "preprod"]);
    assert_eq!(
        answer_of(on_preprod),
        answer(1, "rejected", "NETWORK_MISMATCH")
    );
}

#[test]
fn a_certificate_the_blockchain_cannot_confirm_now_is_not_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let chain = StubChain::start();
    let (_tree, _tx_hash) = anchored(dir.path(), &chain, 3);

    // Three blocks deep under the default threshold of fifteen: not yet.
    assert_eq!(
        answer_of(verify(dir.path(), &chain, "cert.json")),
        answer(3, "unconfirmed", "INSUFFICIENT_CONFIRMATIONS")
    );
    // The same depth is enough for a caller who asks for less.
    let mut asking_less = verify(dir.path(), &chain, "cert.json");
    asking_less.args(["--threshold", "2"]);
    assert_eq!(answer_of(asking_less), answer(0, "confirmed", ""));

    // A transaction no explorer has says nothing against the certificate.
    changed(dir.path(), "elsewhere.json", |certificate| {
        certificate["anchor"]["tx_hash"] = "cd".repeat(32).into();
    });
    let mut asking_less = verify(dir.path(), &chain, "elsewhere.json");
    asking_less.args(["--threshold", "2"]);
    assert_eq!(
        answer_of(asking_less),
        answer(2, "unconfirmed", "TX_NOT_FOUND")
    );

    // Nor does an explorer that does not answer.
    chain.take_explorer_down();
    let (exit, state, _reason) = answer_of(verify(dir.path(), &chain, "cert.json"));
    assert_eq!((exit, state.as_str()), (2, "unconfirmed"));
}
