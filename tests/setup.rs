//! What a user notices about setup before any request is made: one reader of
//! standard input, a strict configuration file with private permissions, and
//! the exit codes explained in `--help`.
//!
//! Every test drives the real binary with its own configuration file and
//! home directory.

mod common;

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use common::stub_gateway::isolated_cli;

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Run `command` with `input` on its standard input.
fn run_with_stdin(command: &mut Command, input: impl AsRef<[u8]>) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The command may end without reading; a closed pipe is then no failure.
    let _ = child.stdin.take().unwrap().write_all(input.as_ref());
    child.wait_with_output().unwrap()
}

/// A file of `len` zero bytes that takes no room on the disk.
fn file_of_length(path: &Path, len: u64) {
    std::fs::File::create(path).unwrap().set_len(len).unwrap();
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn two_options_that_read_standard_input_are_refused_before_anything_is_read() {
    let tx = "ab".repeat(32);
    let digest = "aa".repeat(32);
    // Each case: the arguments, and the two readers the refusal must name.
    let cases: Vec<(Vec<&str>, [&str; 2])> = vec![
        (
            vec!["submit", "--record", "-", "--api-key-stdin"],
            ["--record -", "--api-key-stdin"],
        ),
        (
            vec![
                "submit",
                "--hash",
                &digest,
                "--seed-stdin",
                "--api-key-stdin",
            ],
            ["--seed-stdin", "--api-key-stdin"],
        ),
        (
            vec![
                "submit",
                "--hash",
                &digest,
                "--seed",
                "-",
                "--api-key-stdin",
            ],
            ["--seed -", "--api-key-stdin"],
        ),
        (
            vec![
                "attest",
                "--paths",
                "a.txt",
                "--seed-stdin",
                "--api-key-stdin",
            ],
            ["--seed-stdin", "--api-key-stdin"],
        ),
        (
            vec![
                "seal",
                "--file",
                "a.txt",
                "--passphrase-stdin",
                "--api-key-stdin",
            ],
            ["--passphrase-stdin", "--api-key-stdin"],
        ),
        (
            vec![
                "seal",
                "--file",
                "a.txt",
                "--seed-stdin",
                "--passphrase-stdin",
            ],
            ["--seed-stdin", "--passphrase-stdin"],
        ),
        (
            vec!["verify", &tx, "--secret-key-stdin", "--passphrase-stdin"],
            ["--secret-key-stdin", "--passphrase-stdin"],
        ),
        (
            vec![
                "inbox",
                "decrypt",
                &tx,
                "--seed-stdin",
                "--passphrase-stdin",
            ],
            ["--seed-stdin", "--passphrase-stdin"],
        ),
        (
            vec![
                "inbox",
                "decrypt",
                &tx,
                "--secret-key",
                "-",
                "--passphrase",
                "-",
            ],
            ["--secret-key -", "--passphrase -"],
        ),
        (
            vec!["inbox", "sync", "--seed-stdin", "--api-key-stdin"],
            ["--seed-stdin", "--api-key-stdin"],
        ),
        // A record that comes from neither --in nor --hash is read from
        // standard input, so the seed cannot come from there too.
        (
            vec!["sign", "record", "--seed-stdin"],
            ["the record", "--seed-stdin"],
        ),
        (
            vec!["sign", "prepare", "--seed-stdin"],
            ["the record", "--seed-stdin"],
        ),
    ];
    for (args, readers) in cases {
        let dir = tempfile::tempdir().unwrap();
        let out = run_with_stdin(
            isolated_cli(dir.path())
                .args(&args)
                .env("CARDANOWALL_BASE_URL", "https://gateway.example/api/v1"),
            "one-value-meant-for-one-reader\n",
        );
        assert_eq!(out.status.code(), Some(4), "{args:?}: {}", stderr(&out));
        let text = stderr(&out);
        for reader in readers {
            assert!(
                text.contains(reader),
                "{args:?} does not name {reader}: {text}"
            );
        }
        assert!(stdout(&out).is_empty(), "{args:?}");
        assert!(
            !text.contains("one-value-meant-for-one-reader"),
            "{args:?}: nothing was read, so nothing can be repeated: {text}"
        );
    }
}

#[test]
fn one_reader_of_standard_input_gets_all_of_it() {
    let dir = tempfile::tempdir().unwrap();
    let seed = "11".repeat(32);
    let from_stdin = run_with_stdin(
        isolated_cli(dir.path()).args(["identity", "--seed-stdin", "--json"]),
        format!("{seed}\n"),
    );
    let sentinel = run_with_stdin(
        isolated_cli(dir.path()).args(["identity", "--seed", "-", "--json"]),
        format!("{seed}\n"),
    );
    std::fs::write(dir.path().join("seed.txt"), &seed).unwrap();
    let from_file = isolated_cli(dir.path())
        .args(["identity", "--seed-file", "seed.txt", "--json"])
        .output()
        .unwrap();
    assert_eq!(from_file.status.code(), Some(0), "{}", stderr(&from_file));
    for out in [from_stdin, sentinel] {
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        assert_eq!(out.stdout, from_file.stdout);
    }
}

/// A seed, a key, a passphrase, an API key, a configuration, a record and a
/// signing envelope hold at most 1 MiB, a certificate at most 64 MiB, from a
/// file and from standard input alike. More is a mistake in the path, and
/// is refused where it is read.
#[test]
fn an_input_longer_than_its_kind_can_be_is_refused_where_it_is_read() {
    const SMALL: u64 = 1024 * 1024;
    const LARGE: u64 = 64 * 1024 * 1024;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "").unwrap();
    let too_long = |out: &Output, limit: u64| {
        assert_eq!(out.status.code(), Some(4), "{}", stderr(out));
        assert!(out.stdout.is_empty());
        assert!(
            stderr(out).contains(&format!("holds more than {limit} bytes")),
            "{}",
            stderr(out)
        );
    };
    let small = "1".repeat(usize::try_from(SMALL).unwrap() + 1);
    file_of_length(&dir.path().join("small.bin"), SMALL + 1);
    file_of_length(&dir.path().join("large.bin"), LARGE + 1);

    // A seed, from standard input and from a file.
    too_long(
        &run_with_stdin(
            isolated_cli(dir.path()).args(["identity", "--seed-stdin"]),
            &small,
        ),
        SMALL,
    );
    for command in [
        // A seed and an API key.
        &["identity", "--seed-file", "small.bin"][..],
        &[
            "submit",
            "--hash",
            &"ab".repeat(32),
            "--base-url",
            "http://127.0.0.1:9/api/v1",
            "--api-key-file",
            "small.bin",
        ],
        // A record, to check and to sign.
        &["verify", "--record", "small.bin"],
        &[
            "sign",
            "prepare",
            "--in",
            "small.bin",
            "--seed",
            &"11".repeat(32),
        ],
    ] {
        let out = isolated_cli(dir.path()).args(command).output().unwrap();
        too_long(&out, SMALL);
    }
    // A record on standard input.
    too_long(
        &run_with_stdin(
            isolated_cli(dir.path()).args(["sign", "prepare", "--seed", &"11".repeat(32)]),
            &small,
        ),
        SMALL,
    );
    // The configuration.
    let out = isolated_cli(dir.path())
        .env("CARDANOWALL_CONFIG_PATH", dir.path().join("small.bin"))
        .args(["gateway", "list"])
        .output()
        .unwrap();
    too_long(&out, SMALL);
    // A certificate.
    let out = isolated_cli(dir.path())
        .args(["certificate", "verify", "large.bin", "--offline"])
        .output()
        .unwrap();
    too_long(&out, LARGE);

    // The digests a tree is built from are as many as they are.
    let leaves: String = (0u32..17_000)
        .map(|i| {
            format!(
                "{}\n",
                hex::encode(cardanowall::hash::sha256(&i.to_be_bytes()))
            )
        })
        .collect();
    assert!(leaves.len() as u64 > SMALL);
    let out = run_with_stdin(isolated_cli(dir.path()).args(["merkle", "build"]), &leaves);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
}

/// Bytes that are no text are the wrong input wherever text is read: on
/// standard input as in a file.
#[test]
fn bytes_that_are_no_text_are_wrong_input_on_standard_input_as_in_a_file() {
    let dir = tempfile::tempdir().unwrap();
    let no_text = [0xff_u8, 0xfe, 0x00, 0x80];
    std::fs::write(dir.path().join("no-text.bin"), no_text).unwrap();

    for (on_stdin, in_a_file) in [
        (
            &["identity", "--seed-stdin"][..],
            &["identity", "--seed-file", "no-text.bin"][..],
        ),
        (
            &["certificate", "verify", "-", "--offline"],
            &["certificate", "verify", "no-text.bin", "--offline"],
        ),
        (
            &["merkle", "build"],
            &["merkle", "build", "--in", "no-text.bin"],
        ),
    ] {
        let piped = run_with_stdin(isolated_cli(dir.path()).args(on_stdin), no_text);
        let read = isolated_cli(dir.path()).args(in_a_file).output().unwrap();
        for out in [piped, read] {
            assert_eq!(out.status.code(), Some(4), "{}", stderr(&out));
            assert!(stderr(&out).contains("not valid UTF-8"), "{}", stderr(&out));
        }
    }
}

#[test]
fn a_secret_file_that_cannot_be_read_is_not_wrong_input() {
    let dir = tempfile::tempdir().unwrap();
    let out = isolated_cli(dir.path())
        .args(["identity", "--seed-file", "absent.txt"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
}

#[test]
fn an_unknown_key_in_the_configuration_stops_every_command_with_its_path() {
    let cases = [
        (
            "cardano_gatewya = \"https://x.example\"\n",
            "cardano_gatewya",
        ),
        (
            "[gateways.prod]\nbase_url = \"https://x.example/api/v1\"\ntoken = \"t-0-p\"\n",
            "gateways.prod.token",
        ),
        // The mistake of writing a top-level key below a table header.
        (
            "[gateways.prod]\nbase_url = \"https://x.example/api/v1\"\n\
             arweave_gateway = \"https://arweave.example\"\n",
            "gateways.prod.arweave_gateway",
        ),
    ];
    let tx = "ab".repeat(32);
    let digest = "aa".repeat(32);
    for (contents, key_path) in cases {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config.toml"), contents).unwrap();
        let commands: [&[&str]; 3] = [
            &["gateway", "list"],
            &["verify", &tx],
            &["submit", "--hash", &digest],
        ];
        for args in commands {
            let out = isolated_cli(dir.path()).args(args).output().unwrap();
            assert_eq!(out.status.code(), Some(4), "{args:?}: {}", stderr(&out));
            assert!(
                stderr(&out).contains(&format!("\"{key_path}\"")),
                "{args:?}: {}",
                stderr(&out)
            );
            assert!(!stderr(&out).contains("t-0-p"), "a value is never repeated");
        }
    }
}

#[cfg(unix)]
#[test]
fn a_configuration_with_a_key_that_others_can_read_is_warned_about() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    let with_key = "[gateways.prod]\nbase_url = \"https://x.example/api/v1\"\napi_key = \"k-1\"\n";
    let without_key = "[gateways.prod]\nbase_url = \"https://x.example/api/v1\"\n";

    let warned = |contents: &str, file_mode: u32| {
        std::fs::write(&config, contents).unwrap();
        set_mode(&config, file_mode);
        let out = isolated_cli(dir.path())
            .args(["gateway", "list"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        assert!(!stderr(&out).contains("k-1"));
        stderr(&out).contains("chmod 600")
    };
    assert!(warned(with_key, 0o644));
    assert!(warned(with_key, 0o640));
    assert!(!warned(with_key, 0o600));
    assert!(
        !warned(without_key, 0o644),
        "no secret, nothing to warn about"
    );
}

#[cfg(unix)]
#[test]
fn a_new_configuration_is_private_from_its_first_byte() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("fresh").join("config.toml");
    let out = run_with_stdin(
        isolated_cli(dir.path())
            .env("CARDANOWALL_CONFIG_PATH", &config)
            .args(["gateway", "add", "prod", "--api-key-stdin"])
            .args(["--base-url", "https://gateway.example/api/v1/"]),
        "k-1\n",
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(mode(config.parent().unwrap()), 0o700);
    assert_eq!(mode(&config), 0o600);

    // The address is saved as the commands will compare it.
    let saved = std::fs::read_to_string(&config).unwrap();
    let saved: toml::Table = saved.parse().unwrap();
    assert_eq!(
        saved["gateways"]["prod"]["base_url"].as_str(),
        Some("https://gateway.example/api/v1")
    );
}

#[test]
fn a_key_that_no_request_could_carry_is_not_saved() {
    let dir = tempfile::tempdir().unwrap();
    let out = run_with_stdin(
        isolated_cli(dir.path())
            .args(["gateway", "add", "prod", "--api-key-stdin"])
            .args(["--base-url", "https://gateway.example/api/v1"]),
        "two words\n",
    );
    assert_eq!(out.status.code(), Some(4), "{}", stderr(&out));
    assert!(!stderr(&out).contains("two words"));
    assert!(!dir.path().join("config.toml").exists());
}

#[test]
fn help_explains_the_exit_codes_on_every_command() {
    let dir = tempfile::tempdir().unwrap();
    let commands: [&[&str]; 5] = [
        &[],
        &["verify"],
        &["submit"],
        &["inbox", "sync"],
        &["gateway", "add"],
    ];
    for command in commands {
        let out = isolated_cli(dir.path())
            .args(command)
            .arg("--help")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
        assert!(
            stdout(&out).contains(cardanowall_cli::util::error::EXIT_CODES),
            "`cardanowall {} --help` does not explain the exit codes",
            command.join(" ")
        );
    }
}
