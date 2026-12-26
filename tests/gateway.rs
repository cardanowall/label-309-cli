//! The service gateway as a user meets it: which address a command talks to,
//! which API key travels with the request, and what the gateway's answer
//! means for the exit code.
//!
//! Every test drives the real binary against the in-process stub gateway and
//! reads the requests the stub received.

mod common;

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use common::stub_gateway::{
    cli, isolated_cli, Refusal, StubConfig, StubGateway, STUB_POE_ID, STUB_REQUEST_ID,
};

/// The key the saved profile holds. No test may ever see it leave for an
/// address other than the profile's.
const SAVED_KEY: &str = "saved-profile-key";

/// Save a configuration whose default profile `prod` is the gateway at
/// `base_url`, with [`SAVED_KEY`].
fn save_profile(workdir: &Path, base_url: &str) {
    let path = workdir.join("config.toml");
    std::fs::write(
        &path,
        format!(
            "default_gateway = \"prod\"\n\n[gateways.prod]\nbase_url = \"{base_url}\"\n\
             api_key = \"{SAVED_KEY}\"\n"
        ),
    )
    .unwrap();
    owner_only(&path);
}

fn owner_only(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Run the smallest command that spends at the gateway: a quote, then a
/// publish.
fn submit(command: &mut Command, extra: &[&str]) -> Output {
    command
        .args(["submit", "--hash", &"aa".repeat(32)])
        .args(extra)
        .output()
        .unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The `Authorization` header of every request the stub received.
fn authorizations(stub: &StubGateway) -> Vec<Option<String>> {
    stub.requests()
        .iter()
        .map(|request| request.header("authorization").map(str::to_string))
        .collect()
}

/// The lines of stderr that warn about a saved key that stays home.
fn key_warnings(out: &Output) -> Vec<String> {
    stderr(out)
        .lines()
        .filter(|line| line.contains("warning: the saved API key"))
        .map(str::to_string)
        .collect()
}

/// An address on this machine where nothing listens.
fn dead_address() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    format!("http://127.0.0.1:{port}/api/v1")
}

#[test]
fn a_saved_key_never_leaves_for_an_address_that_is_not_its_profiles() {
    for through_flag in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let stub = StubGateway::start(StubConfig::default());
        save_profile(dir.path(), "https://gateway.example/api/v1");

        let mut command = isolated_cli(dir.path());
        let out = if through_flag {
            submit(&mut command, &["--base-url", &stub.base_url()])
        } else {
            submit(command.env("CARDANOWALL_BASE_URL", stub.base_url()), &[])
        };

        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        let seen = authorizations(&stub);
        assert_eq!(seen.len(), 2, "a quote and a publish reached the stub");
        assert!(
            seen.iter().all(Option::is_none),
            "the saved key was sent to another address: {seen:?}"
        );

        let notes = key_warnings(&out);
        assert_eq!(
            notes.len(),
            1,
            "one warning, not one per request: {notes:?}"
        );
        assert!(notes[0].contains("\"prod\""));
        assert!(notes[0].contains("https://gateway.example/api/v1"));
        assert!(notes[0].contains(&stub.base_url()));
        assert!(!stderr(&out).contains(SAVED_KEY));
        assert!(!stdout(&out).contains(SAVED_KEY));
    }
}

#[test]
fn the_saved_key_goes_to_its_own_address_however_that_is_spelled() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let port = stub.port();
    save_profile(dir.path(), &format!("http://localhost:{port}/api/v1"));

    let spellings = [
        format!("http://localhost:{port}/api/v1/"),
        format!("http://LOCALHOST:{port}/api/v1"),
        format!("HTTP://LocalHost:{port}/api/v1//"),
    ];
    let mut runs = 0;
    // The profile alone, then each spelling through the flag and the variable.
    let mut check = |out: Output| {
        runs += 1;
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        assert!(key_warnings(&out).is_empty(), "{}", stderr(&out));
        let seen = authorizations(&stub);
        assert_eq!(seen.len(), 2 * runs);
        assert!(
            seen.iter()
                .all(|header| header.as_deref() == Some("Bearer saved-profile-key")),
            "{seen:?}"
        );
    };
    check(submit(&mut isolated_cli(dir.path()), &[]));
    for spelling in &spellings {
        check(submit(
            &mut isolated_cli(dir.path()),
            &["--base-url", spelling],
        ));
        check(submit(
            isolated_cli(dir.path()).env("CARDANOWALL_BASE_URL", spelling),
            &[],
        ));
    }
}

#[test]
fn a_named_profile_and_another_address_stop_the_command() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig::default());
    save_profile(dir.path(), "https://gateway.example/api/v1");

    let by_flag = submit(
        &mut isolated_cli(dir.path()),
        &["--gateway-profile", "prod", "--base-url", &stub.base_url()],
    );
    let by_variable = submit(
        isolated_cli(dir.path()).env("CARDANOWALL_BASE_URL", stub.base_url()),
        &["--gateway-profile", "prod"],
    );
    for (out, source) in [
        (by_flag, "--base-url"),
        (by_variable, "CARDANOWALL_BASE_URL"),
    ] {
        assert_eq!(out.status.code(), Some(4), "{}", stderr(&out));
        let text = stderr(&out);
        assert!(text.contains("--gateway-profile \"prod\""), "{text}");
        assert!(text.contains(source), "{text}");
        assert!(!text.contains(SAVED_KEY));
        assert!(stdout(&out).is_empty());
    }
    assert!(stub.requests().is_empty(), "nothing was sent");
}

#[test]
fn a_key_given_for_this_run_goes_with_any_address() {
    // Each source of a key for one run: its name, its arguments and what is
    // on standard input. The variable is set in every case: an option wins
    // over it.
    let file: &[&str] = &["--api-key-file", "key.txt"];
    let stdin: &[&str] = &["--api-key-stdin"];
    let flag: &[&str] = &["--api-key", "run-key-from-flag"];
    let cases = [
        ("file", file, ""),
        ("stdin", stdin, "run-key-from-stdin\n"),
        ("flag", flag, ""),
        ("variable", &[][..], ""),
    ];
    for (source, extra, piped) in cases {
        let dir = tempfile::tempdir().unwrap();
        let stub = StubGateway::start(StubConfig::default());
        // A profile for another gateway sits in the file. Its key stays there.
        save_profile(dir.path(), "https://gateway.example/api/v1");
        std::fs::write(dir.path().join("key.txt"), "run-key-from-file\n").unwrap();

        let mut command = isolated_cli(dir.path());
        command
            .args(["submit", "--hash", &"aa".repeat(32)])
            .args(["--base-url", &stub.base_url()])
            .args(extra)
            .env("CARDANOWALL_API_KEY", "run-key-from-variable")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(piped.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();

        assert_eq!(out.status.code(), Some(0), "{source}: {}", stderr(&out));
        let expected = format!("Bearer run-key-from-{source}");
        let seen = authorizations(&stub);
        assert_eq!(seen.len(), 2);
        assert!(
            seen.iter()
                .all(|header| header.as_deref() == Some(expected.as_str())),
            "{source}: {seen:?}"
        );
        assert!(key_warnings(&out).is_empty(), "{source}: {}", stderr(&out));

        // On the command line the key is visible to other programs, so the
        // user is told once, without the key being repeated.
        let warned = stderr(&out).contains("--api-key on the command line");
        assert_eq!(warned, source == "flag", "{source}: {}", stderr(&out));
        assert!(!stderr(&out).contains("run-key-from-"));
    }
}

#[test]
fn the_option_names_the_gateway_before_the_variable_and_the_variable_before_the_profile() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig::default());
    save_profile(dir.path(), &dead_address());

    // The profile alone leads to an address where nothing listens.
    let out = submit(&mut isolated_cli(dir.path()), &[]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));

    let out = submit(
        isolated_cli(dir.path()).env("CARDANOWALL_BASE_URL", stub.base_url()),
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(stub.requests().len(), 2);

    let out = submit(
        isolated_cli(dir.path()).env("CARDANOWALL_BASE_URL", dead_address()),
        &["--base-url", &stub.base_url()],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(stub.requests().len(), 4);
}

#[test]
fn a_command_runs_without_any_key() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(StubConfig::default());
    let out = submit(
        &mut isolated_cli(dir.path()),
        &["--base-url", &stub.base_url()],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(authorizations(&stub), vec![None, None]);
    assert!(stderr(&out).is_empty(), "{}", stderr(&out));
}

#[test]
fn a_command_without_an_address_asks_for_one() {
    let dir = tempfile::tempdir().unwrap();
    let out = submit(&mut isolated_cli(dir.path()), &[]);
    assert_eq!(out.status.code(), Some(4));
    assert!(stderr(&out).contains("--base-url"));
    assert!(stderr(&out).contains("CARDANOWALL_BASE_URL"));
}

#[test]
fn the_answer_of_the_gateway_decides_the_exit_code() {
    let cases = [
        (400, 1),
        (402, 1),
        (404, 1),
        (409, 1),
        (413, 1),
        (422, 1),
        (408, 2),
        (425, 2),
        (429, 2),
        (500, 2),
        (502, 2),
        (503, 2),
        (504, 2),
        (401, 4),
        (403, 4),
    ];
    for (status, exit_code) in cases {
        let dir = tempfile::tempdir().unwrap();
        let stub = StubGateway::start(StubConfig {
            refusals: vec![Refusal {
                path_suffix: "/poe/quote",
                status,
                code: "stub-refusal",
                detail: "the stub refuses this request",
                retry_after: (status == 429).then_some(7),
            }],
            ..StubConfig::default()
        });
        let out = submit(&mut cli(&stub, dir.path()), &["--json"]);

        assert_eq!(out.status.code(), Some(exit_code), "HTTP {status}");
        assert!(stdout(&out).is_empty(), "HTTP {status}: no result, no JSON");
        assert_eq!(
            stub.requests().len(),
            1,
            "HTTP {status}: no publish follows"
        );

        // With --json the last line of stderr is the error object.
        let last = stderr(&out).lines().last().unwrap_or_default().to_string();
        let error: serde_json::Value = serde_json::from_str(&last)
            .unwrap_or_else(|e| panic!("HTTP {status}: stderr does not end in JSON ({e}): {last}"));
        assert_eq!(error["error"]["code"], exit_code);
        let message = error["error"]["message"].as_str().unwrap();
        let status_text = status.to_string();
        for part in [status_text.as_str(), "stub-refusal", STUB_REQUEST_ID] {
            assert!(message.contains(part), "HTTP {status}: {message}");
        }
        assert_eq!(
            message.contains("7 s"),
            status == 429,
            "the wait the gateway asks for is passed on: {message}"
        );
        assert!(!message.contains("stub-test-key"));
    }
}

#[test]
fn a_refused_key_is_reported_with_where_it_came_from_and_never_with_the_key() {
    let refuse = |status| StubConfig {
        refusals: vec![Refusal {
            path_suffix: "/poe/quote",
            status,
            code: "invalid-api-key",
            detail: "the stub knows no such key",
            retry_after: None,
        }],
        ..StubConfig::default()
    };

    // From the variable.
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(refuse(401));
    let out = submit(&mut cli(&stub, dir.path()), &[]);
    assert_eq!(out.status.code(), Some(4));
    assert!(
        stderr(&out).contains("CARDANOWALL_API_KEY"),
        "{}",
        stderr(&out)
    );
    assert!(!stderr(&out).contains("stub-test-key"));

    // From a file.
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(refuse(403));
    std::fs::write(dir.path().join("key.txt"), "key-in-a-file\n").unwrap();
    let out = submit(
        &mut isolated_cli(dir.path()),
        &["--base-url", &stub.base_url(), "--api-key-file", "key.txt"],
    );
    assert_eq!(out.status.code(), Some(4));
    assert!(stderr(&out).contains("--api-key-file"), "{}", stderr(&out));
    assert!(!stderr(&out).contains("key-in-a-file"));

    // From the profile.
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(refuse(401));
    save_profile(dir.path(), &stub.base_url());
    let out = submit(&mut isolated_cli(dir.path()), &[]);
    assert_eq!(out.status.code(), Some(4));
    assert!(stderr(&out).contains("\"prod\""), "{}", stderr(&out));
    assert!(!stderr(&out).contains(SAVED_KEY));

    // No key at all: the gateway wants one.
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(refuse(401));
    let out = submit(
        &mut isolated_cli(dir.path()),
        &["--base-url", &stub.base_url()],
    );
    assert_eq!(out.status.code(), Some(4));
    assert!(stderr(&out).contains("none was sent"), "{}", stderr(&out));
}

/// A gateway may repeat the request in its answer, the key included. The
/// key is taken out of whatever a command says about the failure: the error
/// on stderr, as text and as JSON, and a failure that is part of a result.
#[test]
fn a_key_the_gateway_repeats_in_its_answer_is_not_printed() {
    let repeating = |path_suffix, status| StubConfig {
        refusals: vec![Refusal {
            path_suffix,
            status,
            code: "stub-refusal",
            detail: "the stub repeats the request",
            retry_after: None,
        }],
        refusals_repeat_authorization: true,
        ..StubConfig::default()
    };

    for mode in [&[][..], &["--json"]] {
        let dir = tempfile::tempdir().unwrap();
        let stub = StubGateway::start(repeating("/poe/quote", 400));
        let out = submit(&mut cli(&stub, dir.path()), mode);
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        assert!(stdout(&out).is_empty());
        assert!(!stderr(&out).contains("stub-test-key"), "{}", stderr(&out));
        // Both places the gateway put it in are shown, without the key.
        assert_eq!(
            stderr(&out).matches("Bearer [the API key]").count(),
            2,
            "{}",
            stderr(&out)
        );
    }

    // The wait of a published record is refused: the reason is part of the
    // outcome on stdout and of the receipt.
    let dir = tempfile::tempdir().unwrap();
    let stub = StubGateway::start(repeating(STUB_POE_ID, 403));
    let out = cli(&stub, dir.path())
        .args(["attest", "--leaf", &"b1".repeat(32), "--json"])
        .args(["--receipt-out", "receipt.json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    let receipt = std::fs::read_to_string(dir.path().join("receipt.json")).unwrap();
    for text in [stdout(&out), stderr(&out), receipt] {
        assert!(!text.contains("stub-test-key"), "{text}");
    }
    assert!(stdout(&out).contains("[the API key]"), "{}", stdout(&out));
}

#[test]
fn a_gateway_that_cannot_be_reached_is_not_a_negative_answer() {
    let dir = tempfile::tempdir().unwrap();
    let out = submit(
        &mut isolated_cli(dir.path()),
        &["--base-url", &dead_address()],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stdout(&out).is_empty());
}

/// Addresses no command may talk to, with a word of the reason.
const REFUSED_ADDRESSES: &[&str] = &[
    // Plain http to another machine: the key would cross the network in clear.
    "http://gateway.example/api/v1",
    "http://192.0.2.7/api/v1",
    // A name below .localhost can be answered by an ordinary DNS server.
    "http://gateway.localhost/api/v1",
    "http://localhost.example/api/v1",
    // Anything in the address besides scheme, host, port and path.
    "https://user:password-in-url@gateway.example/api/v1",
    "https://gateway.example/api/v1?tenant=a",
    "https://gateway.example/api/v1#top",
    // Not an http address at all.
    "ftp://gateway.example/api/v1",
    "gateway.example/api/v1",
    "",
];

#[test]
fn a_forbidden_address_is_refused_wherever_it_is_given() {
    for address in REFUSED_ADDRESSES {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("seed.txt"), "11".repeat(32)).unwrap();

        let through_flag = submit(&mut isolated_cli(dir.path()), &["--base-url", address]);
        let through_variable = submit(
            isolated_cli(dir.path()).env("CARDANOWALL_BASE_URL", address),
            &[],
        );
        let inbox = isolated_cli(dir.path())
            .args(["inbox", "sync", "--seed-file", "seed.txt"])
            .args(["--base-url", address])
            .output()
            .unwrap();
        let saving = isolated_cli(dir.path())
            .args(["gateway", "add", "prod", "--base-url", address])
            .stdin(Stdio::null())
            .output()
            .unwrap();

        for (what, out) in [
            ("--base-url", &through_flag),
            ("variable", &through_variable),
            ("inbox sync", &inbox),
            ("gateway add", &saving),
        ] {
            // An empty variable is no address at all, so the command asks
            // for one; that is exit 4 too.
            assert_eq!(
                out.status.code(),
                Some(4),
                "{what} {address:?}: {}",
                stderr(out)
            );
            assert!(stdout(out).is_empty(), "{what} {address:?}");
            assert!(
                !stderr(out).contains("password-in-url"),
                "{what}: the refusal repeats what was typed: {}",
                stderr(out)
            );
        }
        assert!(
            !dir.path().join("config.toml").exists(),
            "{address:?}: a refused address was saved"
        );
    }
}

#[test]
fn plain_http_is_accepted_for_this_machine_only() {
    let dir = tempfile::tempdir().unwrap();
    for (name, address) in [
        ("a", "http://localhost:8080/api/v1"),
        ("b", "http://127.0.0.1:8080/api/v1"),
        ("c", "http://127.8.9.10/api/v1"),
        ("d", "http://[::1]:8080/api/v1"),
        ("e", "https://gateway.example/api/v1"),
    ] {
        let out = isolated_cli(dir.path())
            .args(["gateway", "add", name, "--base-url", address])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{address}: {}", stderr(&out));
    }
    let listed = isolated_cli(dir.path())
        .args(["gateway", "list", "--json"])
        .output()
        .unwrap();
    assert_eq!(listed.status.code(), Some(0));
    let listed: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert_eq!(listed["gateways"].as_array().unwrap().len(), 5);
}

#[test]
fn a_profile_that_holds_a_forbidden_address_is_refused_when_it_is_used() {
    let dir = tempfile::tempdir().unwrap();
    // As a file written by hand, or by an older version, could hold it.
    save_profile(dir.path(), "http://gateway.example/api/v1");

    let by_default = submit(&mut isolated_cli(dir.path()), &[]);
    let by_name = submit(
        &mut isolated_cli(dir.path()),
        &["--gateway-profile", "prod"],
    );
    for out in [by_default, by_name] {
        assert_eq!(out.status.code(), Some(4), "{}", stderr(&out));
        assert!(stderr(&out).contains("\"prod\""), "{}", stderr(&out));
        assert!(!stderr(&out).contains(SAVED_KEY));
    }

    // Next to an address given for this run, the profile only loses its key.
    let stub = StubGateway::start(StubConfig::default());
    let out = submit(
        &mut isolated_cli(dir.path()),
        &["--base-url", &stub.base_url()],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(authorizations(&stub), vec![None, None]);
    assert_eq!(key_warnings(&out).len(), 1);
}

#[test]
fn a_gateway_on_this_machine_is_reached_directly_whatever_proxy_the_environment_names() {
    let dir = tempfile::tempdir().unwrap();
    // Plain http is accepted for this machine because nothing leaves it. A
    // proxy would receive the API key in clear text.
    let proxy = StubGateway::start(StubConfig::default());
    let gateway = StubGateway::start(StubConfig::default());
    let proxy_address = format!("http://127.0.0.1:{}", proxy.port());

    let out = submit(
        isolated_cli(dir.path())
            .env("HTTP_PROXY", &proxy_address)
            .env("http_proxy", &proxy_address)
            .env("ALL_PROXY", &proxy_address)
            .env("CARDANOWALL_API_KEY", "key-of-this-run"),
        &["--base-url", &gateway.base_url()],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(gateway.requests().len(), 2);
    assert!(proxy.requests().is_empty(), "nothing went to the proxy");
}
