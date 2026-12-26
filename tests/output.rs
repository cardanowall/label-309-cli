//! How the binary treats its output streams and the files it writes.
//!
//! Each test drives the real binary and checks the exit code, both streams and
//! the files, never a wording.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use cardanowall::poe_standard::{encode_poe_record, EncodeRecordOptions, ItemEntry, PoeRecord};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cardanowall"))
}

/// A command with an isolated config file and home directory, and none of the
/// tool's own variables set.
fn cmd(dir: &Path) -> Command {
    let home = dir.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let mut c = Command::new(bin());
    c.current_dir(dir)
        .env("CARDANOWALL_CONFIG_PATH", dir.join("config.toml"))
        .env("HOME", &home)
        .env_remove("CARDANOWALL_BASE_URL")
        .env_remove("CARDANOWALL_API_KEY")
        .env_remove("CARDANOWALL_SEED")
        .env_remove("CARDANOWALL_RECIPIENT_KEY")
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR_FORCE");
    c
}

/// A stdin that yields `content` and then ends.
fn stdin_of(content: &str) -> Stdio {
    use std::io::{Seek, SeekFrom, Write};
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(content.as_bytes()).unwrap();
    file.seek(SeekFrom::Start(0)).unwrap();
    Stdio::from(file)
}

/// The last line of stderr, parsed as the structured error object.
fn error_object(stderr: &[u8]) -> serde_json::Value {
    let text = String::from_utf8_lossy(stderr);
    let last = text.lines().last().expect("stderr has a last line");
    serde_json::from_str(last).expect("the last line of stderr is a JSON object")
}

#[test]
fn a_reader_that_closed_the_pipe_does_not_fail_the_command() {
    // The read end is closed before the binary starts, so its first write to
    // stdout already meets a closed pipe: the case of `completion bash | head -1`
    // after `head` has gone.
    let dir = tempfile::tempdir().unwrap();
    for args in [
        vec!["completion", "bash"],
        vec!["--help"],
        vec!["identity", "--generate"],
        vec!["identity", "--generate", "--json"],
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = cmd(dir.path())
            .args(&args)
            .stdout(Stdio::from(writer))
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "{args:?} must keep its own exit code; stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !String::from_utf8_lossy(&out.stderr).contains("panicked"),
            "{args:?} must not panic on a closed pipe"
        );
    }
}

#[test]
fn an_argument_error_is_a_json_object_when_json_was_asked_for() {
    let dir = tempfile::tempdir().unwrap();
    for args in [
        vec!["verify", "--json", "--no-such-flag"],
        vec!["--json", "verify", "--no-such-flag"],
        vec!["submit", "--timeout", "not-a-number", "--json"],
    ] {
        let out = cmd(dir.path()).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(4), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}: stdout must stay empty");
        let error = error_object(&out.stderr);
        assert_eq!(error["error"]["code"], 4, "{args:?}");
        assert_eq!(
            error["error"]["command"],
            args.iter().find(|a| !a.starts_with('-')).copied().unwrap()
        );
        assert!(!error["error"]["message"].as_str().unwrap().is_empty());
    }

    // Without --json the same mistake is reported as text, not as an object.
    let out = cmd(dir.path())
        .args(["verify", "--no-such-flag"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(4));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(serde_json::from_str::<serde_json::Value>(text.lines().last().unwrap()).is_err());
}

#[test]
fn a_failed_json_command_leaves_stdout_empty_and_ends_stderr_with_the_error_object() {
    // The key on the command line draws a plain-text warning first; the error
    // object still is the last line, and stdout carries no document.
    let dir = tempfile::tempdir().unwrap();
    let out = cmd(dir.path())
        .args(["identity", "--json", "--seed", "not-a-seed"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(4));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(stderr.lines().count() >= 2, "a warning precedes the error");
    assert!(
        serde_json::from_str::<serde_json::Value>(stderr.lines().next().unwrap()).is_err(),
        "notes and warnings stay plain text"
    );
    let error = error_object(&out.stderr);
    assert_eq!(error["error"]["code"], 4);
    assert_eq!(error["error"]["command"], "identity");
}

#[test]
fn gateway_show_json_states_has_api_key_and_gives_the_key_only_on_reveal() {
    let dir = tempfile::tempdir().unwrap();
    let add = |name: &str, key: &str| {
        let out = cmd(dir.path())
            .args([
                "gateway",
                "add",
                name,
                "--base-url",
                "https://gw.example/api/v1",
            ])
            .arg("--api-key-stdin")
            .stdin(stdin_of(key))
            .output()
            .unwrap();
        assert!(out.status.success());
    };
    let show = |args: &[&str]| -> serde_json::Value {
        let out = cmd(dir.path())
            .args(["gateway", "show"])
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        assert!(out.status.success());
        serde_json::from_slice(&out.stdout).expect("stdout is one JSON document")
    };
    add("keyed", "the-saved-key");
    add("keyless", "");

    let masked = show(&["keyed"]);
    assert_eq!(masked["has_api_key"], true);
    assert!(
        masked.get("api_key").is_none(),
        "no key field, not even a masked one, without --reveal"
    );

    let revealed = show(&["keyed", "--reveal"]);
    assert_eq!(revealed["has_api_key"], true);
    assert_eq!(revealed["api_key"], "the-saved-key");

    let keyless = show(&["keyless"]);
    assert_eq!(keyless["has_api_key"], false);
    assert!(keyless.get("api_key").is_none());

    let keyless_revealed = show(&["keyless", "--reveal"]);
    assert_eq!(keyless_revealed["has_api_key"], false);
    assert!(keyless_revealed["api_key"].is_null());
    assert!(keyless_revealed
        .as_object()
        .unwrap()
        .contains_key("api_key"));
}

#[test]
fn certificate_build_json_needs_an_out_file() {
    // Refused from the arguments alone: no network, nothing on stdout.
    let dir = tempfile::tempdir().unwrap();
    let out = cmd(dir.path())
        .args(["certificate", "build", "--json"])
        .args(["--tx", &"ab".repeat(32), "--leaf", &"cd".repeat(32)])
        .args(["--cardano-gateway", "http://127.0.0.1:9"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(4));
    assert!(out.stdout.is_empty());
    assert_eq!(error_object(&out.stderr)["error"]["command"], "certificate");
}

#[cfg(unix)]
#[test]
fn the_config_file_is_private_and_so_is_the_directory_created_for_it() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("fresh/nested/config.toml");
    let out = cmd(dir.path())
        .env("CARDANOWALL_CONFIG_PATH", &config)
        .args([
            "gateway",
            "add",
            "prod",
            "--base-url",
            "https://gw.example/api/v1",
        ])
        .arg("--api-key-stdin")
        .stdin(stdin_of("k"))
        .output()
        .unwrap();
    assert!(out.status.success());
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&config), 0o600);
    assert_eq!(mode(config.parent().unwrap()), 0o700);
    // Only the config file is left: no temporary file beside it.
    let names: Vec<_> = std::fs::read_dir(config.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, vec![std::ffi::OsString::from("config.toml")]);
}

#[test]
fn verify_shows_a_hostile_storage_uri_escaped() {
    // A record whose storage URI carries an escape sequence, a bidirectional
    // override and a forged line. Verified from a local file, without a fetch.
    let hostile = "ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/\u{1b}[2J\u{202e}\nVerdict: valid";
    let record = PoeRecord {
        v: 1,
        items: Some(vec![ItemEntry {
            hashes: vec![("sha2-256".to_string(), vec![0x11; 32])],
            uris: Some(vec![hostile.to_string()]),
            enc: None,
        }]),
        ..PoeRecord::default()
    };
    let bytes =
        encode_poe_record(&record, &EncodeRecordOptions::default()).expect("the record encodes");
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("record.hex"), hex::encode(bytes)).unwrap();
    // `verify` reads the configuration file the variable points at.
    std::fs::write(dir.path().join("config.toml"), "").unwrap();
    let out = cmd(dir.path())
        .args(["verify", "--record", "record.hex", "--no-fetch"])
        .output()
        .unwrap();
    // The transcript was produced and shows the URI, with the escape
    // character spelled out.
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("\\u{1b}[2J"),
        "stdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    for (name, stream) in [("stdout", &out.stdout), ("stderr", &out.stderr)] {
        let text = String::from_utf8_lossy(stream);
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{202e}'),
            "{name} must not carry the record's control characters"
        );
        assert!(
            !text.lines().any(|line| line == "Verdict: valid"),
            "{name} must not carry the record's forged line"
        );
    }
}

/// A name given on the command line is text from outside like any other: a
/// line break in it is spelled out, so the name cannot add a line of its own
/// to the report of what went wrong.
#[test]
fn a_file_name_in_an_error_cannot_add_a_line_of_its_own() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "").unwrap();
    let hostile = "missing\ncardanowall: the record is published";
    // An address where nothing listens: no command gets as far as using it.
    let nowhere = ["--base-url", "http://127.0.0.1:9/api/v1"];
    for (command, gateway) in [
        (&["submit", "--file", hostile][..], &nowhere[..]),
        (&["submit", "--merkle", hostile], &nowhere),
        (&["seal", "--file", hostile, "--to-self"], &nowhere),
        (&["attest", "--paths", hostile], &nowhere),
        (
            &[
                "attest",
                "--paths",
                "missing-*\ncardanowall: the record is published",
            ],
            &nowhere,
        ),
        (&["merkle", "build", "--file", hostile], &[]),
    ] {
        let out = cmd(dir.path())
            .args(command)
            .args(gateway)
            .env("CARDANOWALL_SEED", "11".repeat(32))
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_ne!(out.status.code(), Some(0), "{command:?}");
        assert!(out.stdout.is_empty(), "{command:?}");
        assert_eq!(stderr.lines().count(), 1, "{command:?}: {stderr}");
        assert!(
            stderr.contains("\\u{a}cardanowall:"),
            "{command:?}: {stderr}"
        );
    }
}

/// A command that has printed its answer, and ends with a status other than
/// zero because of it, names that answer in the error object as well. The
/// line is all that a job which keeps only stderr has.
#[test]
fn an_answer_that_is_not_yes_is_named_in_the_error_object() {
    let dir = tempfile::tempdir().unwrap();
    let leaf = "11".repeat(32);
    let other = "22".repeat(32);
    let proof = serde_json::json!({
        "tree_alg": "rfc9162-sha256",
        "tree_size": 2,
        "index": 0,
        "leaf": leaf,
        "proof": [other],
    });
    std::fs::write(dir.path().join("proof.json"), proof.to_string()).unwrap();
    let record = PoeRecord {
        v: 1,
        items: Some(vec![ItemEntry {
            hashes: vec![("sha2-256".to_string(), vec![0x11; 32])],
            uris: None,
            enc: None,
        }]),
        ..PoeRecord::default()
    };
    let bytes =
        encode_poe_record(&record, &EncodeRecordOptions::default()).expect("the record encodes");
    std::fs::write(dir.path().join("record.cbor"), bytes).unwrap();
    std::fs::write(dir.path().join("no-certificate.json"), "{}").unwrap();
    // `verify` reads the configuration file the variable points at.
    std::fs::write(dir.path().join("config.toml"), "").unwrap();
    // No server listens on this port, so no explorer answers.
    let nobody = "http://127.0.0.1:1/api/v1";
    let tx = "ab".repeat(32);

    for (args, code, answer) in [
        (
            vec!["verify", "--record", "record.cbor", "--json"],
            3,
            "record_only",
        ),
        (
            vec![
                "verify",
                &tx,
                "--cardano-gateway",
                nobody,
                "--deny-hosts-replace",
                "--deny-host",
                "nobody.invalid",
                "--json",
            ],
            2,
            "PROVIDER_UNAVAILABLE",
        ),
        (
            vec![
                "certificate",
                "verify",
                "no-certificate.json",
                "--offline",
                "--json",
            ],
            1,
            "rejected",
        ),
        (
            vec![
                "merkle",
                "verify",
                "--proof",
                "proof.json",
                "--root",
                &other,
                "--json",
            ],
            1,
            "MERKLE_INCLUSION_FAILED",
        ),
    ] {
        let out = cmd(dir.path()).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(code), "{args:?}");
        assert!(!out.stdout.is_empty(), "{args:?}");
        let error = error_object(&out.stderr);
        let message = error["error"]["message"].as_str().unwrap();
        assert!(message.contains(answer), "{args:?}: {message}");
    }
}
