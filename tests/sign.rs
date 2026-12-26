//! `cardanowall sign` through the real binary: the detached flow, where the
//! bytes to sign leave the machine and a signature comes back as hex.

mod common;

use std::process::Output;

use cardanowall::client::Signer;
use cardanowall::seed_derive::signer_from_seed;
use common::stub_gateway::isolated_cli;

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

#[test]
fn a_detached_signature_is_assembled_only_when_it_verifies() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "").unwrap();
    let signer = signer_from_seed(&[0x33; 32]).unwrap();
    let public_key = hex::encode(signer.signer_pubkey());

    let prepared = isolated_cli(dir.path())
        .args(["sign", "prepare", "--hash", &"5f".repeat(32)])
        .args(["--signer-pubkey", &public_key])
        .output()
        .unwrap();
    assert_eq!(exit_of(&prepared), 0, "{}", text(&prepared.stderr));
    std::fs::write(dir.path().join("prepared.json"), &prepared.stdout).unwrap();
    let to_sign = hex::decode(json_of(&prepared)["sig_structure_hex"].as_str().unwrap()).unwrap();
    let signature = signer.sign(&to_sign).unwrap();

    let assemble = |signature: &[u8]| {
        isolated_cli(dir.path())
            .args(["sign", "assemble", "--in", "prepared.json"])
            .args(["--signer-pubkey", &public_key])
            .args(["--signature", &hex::encode(signature)])
            .output()
            .unwrap()
    };

    // A signature over other bytes is a signature no verifier would accept:
    // no record comes out.
    let mut over_other_bytes = signature.clone();
    over_other_bytes[0] ^= 1;
    let refused = assemble(&over_other_bytes);
    assert_eq!(exit_of(&refused), 4, "{}", text(&refused.stderr));
    assert!(refused.stdout.is_empty());
    assert!(text(&refused.stderr).contains("SIGNATURE_INVALID"));

    let assembled = assemble(&signature);
    assert_eq!(exit_of(&assembled), 0, "{}", text(&assembled.stderr));
    std::fs::write(dir.path().join("signed.hex"), &assembled.stdout).unwrap();

    // The record that came out carries a signature the verifier accepts.
    let checked = isolated_cli(dir.path())
        .args(["verify", "--record", "signed.hex", "--no-fetch", "--json"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&checked), 3, "{}", text(&checked.stderr));
    let report = json_of(&checked);
    assert_eq!(report["disposition"], "record_only");
    assert_eq!(report["signatures"][0]["verdict"], "valid");
    assert_eq!(report["signatures"][0]["signerPub"], public_key);
}

/// `sign prepare` takes the signer from the key or from the seed. With the
/// key the seed is not read at all: a seed option beside it is refused before
/// its file is opened, and the variable is left alone.
#[test]
fn prepare_takes_its_signer_from_the_key_or_from_the_seed_never_from_both() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "").unwrap();
    let seed = "33".repeat(32);
    let of_the_seed = hex::encode(signer_from_seed(&[0x33; 32]).unwrap().signer_pubkey());
    let another = hex::encode(signer_from_seed(&[0x44; 32]).unwrap().signer_pubkey());
    let prepare = || {
        let mut command = isolated_cli(dir.path());
        command.args(["sign", "prepare", "--hash", &"5f".repeat(32)]);
        command
    };

    // The variable alone names the signer.
    let output = prepare().env("CARDANOWALL_SEED", &seed).output().unwrap();
    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    assert_eq!(json_of(&output)["signer_pubkey_hex"], of_the_seed);

    // Beside the key it is not read, so not even a broken one is in the way.
    let output = prepare()
        .args(["--signer-pubkey", &another])
        .env("CARDANOWALL_SEED", "no seed at all")
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 0, "{}", text(&output.stderr));
    assert_eq!(json_of(&output)["signer_pubkey_hex"], another);

    // A seed option beside the key: refused, and the file is never opened.
    let output = prepare()
        .args(["--signer-pubkey", &another, "--seed-file", "absent.txt"])
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 4, "{}", text(&output.stderr));
    assert!(output.stdout.is_empty());
    assert!(text(&output.stderr).contains("--signer-pubkey"));

    // Neither: said as before.
    let output = prepare().output().unwrap();
    assert_eq!(exit_of(&output), 4, "{}", text(&output.stderr));
}

/// `--hash-alg` names the algorithm of a bare `--hash` digest. A record that
/// is given whole carries its own, and the option is refused before the
/// record is read.
#[test]
fn a_hash_algorithm_for_a_record_that_carries_its_own_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "").unwrap();
    let output = isolated_cli(dir.path())
        .args(["sign", "record", "--in", "absent.cbor"])
        .args(["--hash-alg", "blake2b-256", "--seed", &"33".repeat(32)])
        .output()
        .unwrap();
    assert_eq!(exit_of(&output), 4, "{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("--hash-alg has no effect"));
}
