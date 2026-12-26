//! Shared test helpers: resolve the cross-implementation fixture trees by path.
//!
//! These fixtures are the canonical cross-implementation conformance vectors,
//! vendored under `tests/fixtures/` so this repository verifies the CLI's
//! verify-report exit-code contract entirely on its own. They are byte-identical
//! to the vectors the TypeScript and Python SDKs load.
#![allow(dead_code)]

pub mod chain;
pub mod stub_gateway;

use std::path::{Path, PathBuf};

use cardanowall::poe_standard::{validate_poe_record, PoeRecord, ValidateResult, ValidatorOptions};

use stub_gateway::StubGateway;

/// Absolute path to the TypeScript SDK fixture tree (the verify-report goldens).
pub fn sdk_ts_fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sdk-ts")
}

/// Absolute path to the Python SDK fixture tree (the mainnet corpus).
pub fn sdk_py_fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sdk-py")
}

/// Read and parse a JSON fixture file, panicking with a path-tagged message.
pub fn read_fixture_json(path: &Path) -> serde_json::Value {
    let bytes = std::fs::read(path)
        .unwrap_or_else(|e| panic!("failed to read fixture {}: {e}", path.display()));
    serde_json::from_slice(&bytes)
        .unwrap_or_else(|e| panic!("failed to parse fixture {}: {e}", path.display()))
}

/// Decode the record the stub captured on `POST /poe/publish`.
pub fn captured_record(stub: &StubGateway) -> (Vec<u8>, PoeRecord) {
    let publishes = stub.requests_to("/poe/publish");
    assert_eq!(publishes.len(), 1, "expected exactly one publish");
    let record_hex = publishes[0].body_json()["record"]
        .as_str()
        .expect("publish body carries the record hex")
        .to_string();
    let bytes = hex::decode(&record_hex).unwrap();
    match validate_poe_record(&bytes, &ValidatorOptions::default()) {
        ValidateResult::Ok { record, .. } => (bytes, *record),
        ValidateResult::Fail { issues } => panic!("published record is invalid: {issues:?}"),
    }
}

pub fn read_json(path: &Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// The record files in a directory: the bytes of a record whose publish
/// request is under way or got no answer.
pub fn record_files(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(".l309-record.cbor"))
        })
        .collect()
}

/// The error object a `--json` run leaves as the last line of stderr.
pub fn error_object(stderr: &[u8]) -> serde_json::Value {
    let text = String::from_utf8_lossy(stderr);
    let last = text.lines().last().expect("stderr carries the error");
    serde_json::from_str(last).unwrap_or_else(|e| panic!("{e}: {text}"))
}
