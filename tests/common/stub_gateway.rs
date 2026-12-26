//! A minimal in-process Label 309 gateway stub for driving the real binary.
//!
//! Serves the surfaces the anchoring commands touch (`GET /records`,
//! `POST /poe/quote`, `POST /poe/uploads`, the upload sessions below it,
//! `POST /poe/publish`, and the SSE `GET /poe/events/{id}`) over a plain
//! `TcpListener`, recording every request (method, path, headers, body) so
//! tests can assert on the exact bytes the CLI sent. Each connection serves
//! one request and closes, so no keep-alive state machine is needed.
//!
//! The list of records is public data: it answers whatever the key may do.
//! The event stream of a record is not. It asks for the permission to read
//! ([`StubConfig::key_may_read`]) before it looks at the record, and then
//! knows the one record the stub hands out and no other.
#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Every environment variable the binary reads, apart from the two the
/// isolated command sets itself. Removed so that a test sees only what it
/// sets, whatever the developer's shell exports.
const INHERITED_VARIABLES: &[&str] = &[
    "CARDANOWALL_BASE_URL",
    "CARDANOWALL_API_KEY",
    "CARDANOWALL_SEED",
    "CARDANOWALL_RECIPIENT_KEY",
    "CARDANOWALL_PASSPHRASE",
    "CARDANOWALL_CARDANO_GATEWAY",
    "CARDANOWALL_ARWEAVE_GATEWAY",
    "CARDANOWALL_IPFS_GATEWAY",
    "CARDANOWALL_BLOCKFROST_PROJECT_ID",
    "CARDANOWALL_CONFIRMATION_DEPTH_THRESHOLD",
    "CARDANOWALL_DENY_HOST",
    "CARDANOWALL_DENY_HOSTS_REPLACE",
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
    "NO_COLOR",
    "CLICOLOR_FORCE",
];

/// A `cardanowall` binary invocation with its own configuration file
/// (`<workdir>/config.toml`) and home directory, and no gateway, key or proxy
/// from the environment.
pub fn isolated_cli(workdir: &Path) -> Command {
    let home = workdir.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let mut c = Command::new(env!("CARGO_BIN_EXE_cardanowall"));
    c.current_dir(workdir)
        .env("CARDANOWALL_CONFIG_PATH", workdir.join("config.toml"))
        .env("HOME", &home);
    for name in INHERITED_VARIABLES {
        c.env_remove(name);
    }
    c
}

/// An [`isolated_cli`] pointed at the stub gateway, with a key.
pub fn cli(stub: &StubGateway, workdir: &Path) -> Command {
    let mut c = isolated_cli(workdir);
    c.env("CARDANOWALL_BASE_URL", stub.base_url())
        .env("CARDANOWALL_API_KEY", "stub-test-key");
    c
}

/// Decode and structurally validate the record the stub captured on
/// `POST /poe/publish`, returning its exact bytes and the decoded form.
pub fn captured_publish_record(
    stub: &StubGateway,
) -> (Vec<u8>, cardanowall::poe_standard::PoeRecord) {
    use cardanowall::poe_standard::{validate_poe_record, ValidateResult, ValidatorOptions};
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

/// Extract the first uploaded file's raw bytes from a captured multipart
/// `POST /poe/uploads` body (the single-shot storage upload the stub serves).
pub fn multipart_file_bytes(upload: &CapturedRequest) -> Vec<u8> {
    let content_type = upload
        .header("content-type")
        .expect("multipart content-type");
    let boundary = content_type
        .split("boundary=")
        .nth(1)
        .expect("multipart boundary")
        .trim()
        .to_string();
    let delimiter = format!("--{boundary}");
    let body = &upload.body;
    // Split on the boundary delimiter and find the part carrying a filename.
    let text_probe = |window: &[u8], needle: &str| -> Option<usize> {
        window
            .windows(needle.len())
            .position(|w| w == needle.as_bytes())
    };
    let mut cursor = 0usize;
    loop {
        let start = text_probe(&body[cursor..], &delimiter).map(|p| cursor + p + delimiter.len());
        let Some(part_start) = start else {
            panic!("no file part found in the multipart body")
        };
        // The part's headers end at the first blank line.
        let Some(headers_end) = text_probe(&body[part_start..], "\r\n\r\n") else {
            panic!("malformed multipart part")
        };
        let headers = &body[part_start..part_start + headers_end];
        let content_start = part_start + headers_end + 4;
        let Some(next_delim) = text_probe(&body[content_start..], &delimiter) else {
            panic!("unterminated multipart part")
        };
        // The content runs up to the CRLF that precedes the next delimiter.
        let content_end = content_start + next_delim - 2;
        if text_probe(headers, "filename=").is_some() {
            return body[content_start..content_end].to_vec();
        }
        cursor = content_start;
    }
}

/// The fixed record id / tx hash / storage URI the stub hands out.
pub const STUB_POE_ID: &str = "poe_0123456789abcdefghijklmn";
pub fn stub_tx_hash() -> String {
    "ab".repeat(32)
}
pub fn stub_ar_uri() -> String {
    stub_upload_uri(1)
}

/// Stands for the address of the stub in a text that is written before the
/// stub runs.
pub const STUB_BASE_URL_MARK: &str = "<address of the stub>";

/// The URI the stub mints for the Nth (1-based) storage upload of a run: each
/// upload gets a distinct 43-character transaction id, so multi-item flows
/// can assert which upload landed in which record slot.
pub fn stub_upload_uri(seq: usize) -> String {
    assert!((1..=9).contains(&seq), "stub supports 9 uploads per run");
    if seq == 1 {
        format!("ar://{}", "T".repeat(43))
    } else {
        format!("ar://{}{seq}", "T".repeat(42))
    }
}

/// The session the stub opens for an upload in chunks. There is one per stub,
/// opened by the latest `POST /poe/uploads/sessions`; what it holds is read
/// off the requests the stub has answered.
pub const STUB_SESSION: &str = "sess_stub";

/// How many bytes the stub asks for in one chunk.
pub const STUB_CHUNK_BYTES: usize = 32 * 1024 * 1024;

/// How `POST /poe/publish` responds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishBehavior {
    /// `202 Accepted`, a fresh record: `status: submitting`, no tx yet.
    Fresh,
    /// `200 OK`, the dedup hit: the RAW engine `submitted` status plus the tx —
    /// exactly what the gateway echoes for a byte-identical re-POST.
    DedupRawSubmitted,
    /// `400 Bad Request` with a typed problem body: the publish is rejected
    /// after any uploads already succeeded (scripts the paid-upload error
    /// path).
    Reject,
    /// Reject the FIRST publish (like [`Reject`](Self::Reject)) then accept every
    /// later one as a fresh publish. Lets one gateway serve both a failed run and
    /// its resume, so the resume can target the same URL the resume consistency
    /// check requires.
    RejectFirstThenAccept,
    /// `200 OK` with `status: failed`: the gateway has these bytes already,
    /// and their record failed for good.
    FailedBefore,
    /// `502` on every publish: the request arrived, and no answer that says
    /// yes or no came back.
    Unanswered,
    /// The first publish gets a `502`, yet the gateway took the record: every
    /// later publish is the dedup hit of [`DedupRawSubmitted`](Self::DedupRawSubmitted).
    UnansweredFirstThenReplay,
    /// `202 Accepted` with a body that cannot be read.
    Garbled,
    /// `202 Accepted` with a body longer than a client reads.
    TooLarge,
    /// `307 Temporary Redirect` to another address, which a client does not
    /// follow.
    Redirect,
}

/// How the event stream of a record the stub does not know is answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownRecord {
    /// `404 Not Found`, as a gateway answers.
    NotFound,
    /// `400 Bad Request`: a gateway that takes the id for malformed.
    BadRequest,
}

/// The id of a record that cannot exist, which a command asks the event
/// stream for to learn whether its key may follow a record.
pub const NO_SUCH_RECORD: &str = "poe_00000000000000000000000000";

/// One scripted SSE frame.
#[derive(Debug, Clone)]
pub struct SseFrame {
    pub event: &'static str,
    pub data: String,
}

/// Build the standard snapshot JSON an SSE frame carries.
pub fn snapshot_json(status: &str, with_anchor: bool) -> String {
    if with_anchor {
        format!(
            "{{\"id\":\"{STUB_POE_ID}\",\"status\":\"{status}\",\"tx_hash\":\"{}\",\
             \"block_height\":123456,\"block_time\":\"2026-07-03T10:15:30Z\",\
             \"num_confirmations\":6}}",
            stub_tx_hash()
        )
    } else {
        format!("{{\"id\":\"{STUB_POE_ID}\",\"status\":\"{status}\"}}")
    }
}

/// The canonical happy-path script: submitting → confirming → confirmed.
pub fn confirmed_script() -> Vec<SseFrame> {
    vec![
        SseFrame {
            event: "state",
            data: snapshot_json("submitting", false),
        },
        SseFrame {
            event: "poe_status_changed",
            data: snapshot_json("confirming", true),
        },
        SseFrame {
            event: "poe_status_changed",
            data: snapshot_json("confirmed", true),
        },
    ]
}

/// A scripted refusal: every request whose path ends with `path_suffix` is
/// answered with this status and a problem body, whatever the route would
/// have done.
#[derive(Debug, Clone)]
pub struct Refusal {
    pub path_suffix: &'static str,
    pub status: u16,
    pub code: &'static str,
    pub detail: &'static str,
    /// The `Retry-After` header, in seconds.
    pub retry_after: Option<u32>,
}

/// A request the stub takes and never answers: the `nth` (1-based) request
/// whose path ends with `path_suffix`. The connection stays open until the
/// client goes away, which is how a test stops a run between two steps.
#[derive(Debug, Clone, Copy)]
pub struct Held {
    pub path_suffix: &'static str,
    pub nth: usize,
}

/// The `x-request-id` every scripted refusal carries.
pub const STUB_REQUEST_ID: &str = "req_stub_refusal";

/// The stub's scripted behaviour.
#[derive(Debug, Clone)]
pub struct StubConfig {
    /// Per-quote totals (USD micro-cents, decimal strings): the Nth quote
    /// answers with `quote_amounts[min(N-1, last)]`.
    pub quote_amounts: Vec<String>,
    /// The currency each quote names, picked like `quote_amounts`.
    pub quote_currencies: Vec<&'static str>,
    /// The first N quotes carry an already-expired `expires_at`, so a client
    /// that checks the TTL must re-quote before publishing.
    pub expired_quotes: usize,
    /// Whether each quote mints a fresh id (`q_1`, `q_2`, …) like a real
    /// gateway. `false` reuses the constant `q_1`, scripting the contrived
    /// same-price-lock scenario a byte-identical publish replay needs.
    pub sequential_quote_ids: bool,
    pub publish: PublishBehavior,
    /// Whether the key may read records. Without it every `GET
    /// /poe/events/{id}` is refused with a 403, while the public list of
    /// records still answers.
    pub key_may_read: bool,
    /// What the stream of a record the stub does not know is answered with.
    pub unknown_record: UnknownRecord,
    /// The frames every `GET /poe/events/{id}` connection replays for the
    /// record the stub hands out.
    pub sse_frames: Vec<SseFrame>,
    /// After the frames, keep the connection alive with `ping` frames (so a
    /// wait deadline expires on a live stream instead of racing reconnects).
    pub sse_pings_after: bool,
    /// Paths the stub refuses.
    pub refusals: Vec<Refusal>,
    /// Whether a refusal repeats the `Authorization` header of the request,
    /// in its detail and in its request id, as a gateway that logs requests
    /// into its answers would.
    pub refusals_repeat_authorization: bool,
    /// What every storage upload says it charged, in USD micro-cents. `None`
    /// names no charge, like an upload of bytes that were stored before.
    pub upload_charge_usd_micros: Option<u64>,
    /// The request that is never answered, when there is one.
    pub held: Option<Held>,
    /// The bodies of the records feed, one per request: the Nth `GET
    /// /records` is answered with `records_pages[min(N-1, last)]`. Empty
    /// serves a feed without records.
    pub records_pages: Vec<String>,
    /// A file the stub writes before it answers the first `GET /records`:
    /// what another process does to the user's files while a scan runs. The
    /// address of the stub stands in the text as [`STUB_BASE_URL_MARK`].
    pub written_during_scan: Option<(PathBuf, String)>,
}

impl Default for StubConfig {
    fn default() -> Self {
        Self {
            quote_amounts: vec!["1500000".to_string()],
            quote_currencies: vec!["USD"],
            expired_quotes: 0,
            sequential_quote_ids: true,
            publish: PublishBehavior::Fresh,
            key_may_read: true,
            unknown_record: UnknownRecord::NotFound,
            sse_frames: confirmed_script(),
            sse_pings_after: false,
            refusals: Vec::new(),
            refusals_repeat_authorization: false,
            upload_charge_usd_micros: None,
            held: None,
            records_pages: Vec::new(),
            written_during_scan: None,
        }
    }
}

/// One captured request.
#[derive(Debug, Clone)]
pub struct CapturedRequest {
    pub method: String,
    pub path: String,
    /// Header names lowercased.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Whether this is the request the stub holds back.
    pub unanswered: bool,
}

impl CapturedRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_lowercase();
        self.headers
            .iter()
            .find(|(n, _)| *n == lower)
            .map(|(_, v)| v.as_str())
    }

    pub fn body_json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).expect("captured body is JSON")
    }
}

/// The running stub: its base URL and the captured request log.
pub struct StubGateway {
    port: u16,
    requests: Arc<Mutex<Vec<CapturedRequest>>>,
    held: Option<Held>,
}

impl StubGateway {
    /// Start the stub on an ephemeral port.
    pub fn start(config: StubConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind stub gateway");
        let port = listener.local_addr().unwrap().port();
        let requests: Arc<Mutex<Vec<CapturedRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        let held = config.held;
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let config = config.clone();
                let log = Arc::clone(&log);
                std::thread::spawn(move || handle_connection(stream, &config, &log));
            }
        });
        Self {
            port,
            requests,
            held,
        }
    }

    /// The request this stub never answers, when it holds one back.
    pub fn held(&self) -> Option<Held> {
        self.held
    }

    /// The data-plane base URL to hand the CLI (includes the version segment).
    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}/api/v1", self.port)
    }

    /// The port the stub listens on, for a test that spells the address
    /// itself.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// A snapshot of the captured requests.
    pub fn requests(&self) -> Vec<CapturedRequest> {
        self.requests.lock().unwrap().clone()
    }

    /// The captured requests whose path ends with `suffix`.
    pub fn requests_to(&self, suffix: &str) -> Vec<CapturedRequest> {
        self.requests()
            .into_iter()
            .filter(|r| r.path.ends_with(suffix))
            .collect()
    }

    /// Wait until `count` requests to `suffix` have arrived.
    pub fn wait_for_requests(&self, suffix: &str, count: usize) {
        for _ in 0..6000 {
            if self.requests_to(suffix).len() >= count {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("the stub never saw request {count} to {suffix}");
    }
}

/// Build the configured publish response (status, body). `attempt` is the
/// 1-based sequence number of this publish, so a reject-then-accept script can
/// fail the first and accept the rest.
fn publish_response(config: &StubConfig, attempt: usize) -> (u16, String) {
    let behavior = match config.publish {
        PublishBehavior::RejectFirstThenAccept if attempt <= 1 => PublishBehavior::Reject,
        PublishBehavior::RejectFirstThenAccept => PublishBehavior::Fresh,
        PublishBehavior::UnansweredFirstThenReplay if attempt <= 1 => PublishBehavior::Unanswered,
        PublishBehavior::UnansweredFirstThenReplay => PublishBehavior::DedupRawSubmitted,
        other => other,
    };
    match behavior {
        PublishBehavior::RejectFirstThenAccept | PublishBehavior::UnansweredFirstThenReplay => {
            unreachable!("resolved above")
        }
        PublishBehavior::TooLarge | PublishBehavior::Redirect => {
            unreachable!("answered by the route")
        }
        PublishBehavior::FailedBefore => (
            200,
            format!(
                "{{\"id\":\"{STUB_POE_ID}\",\"tx_hash\":null,\"status\":\"failed\",\
                 \"items_count\":1,\"signed\":false,\"sealed\":false,\"items\":[],\
                 \"conformance_profile\":\"core\"}}"
            ),
        ),
        PublishBehavior::Unanswered => (
            502,
            "{\"type\":\"about:blank\",\"title\":\"Bad Gateway\",\"status\":502,\
             \"code\":\"upstream-unavailable\",\"detail\":\"stub: no answer from the engine\"}"
                .to_string(),
        ),
        PublishBehavior::Garbled => (202, "{\"id\":".to_string()),
        PublishBehavior::Fresh => (
            202,
            format!(
                "{{\"id\":\"{STUB_POE_ID}\",\"tx_hash\":null,\"status\":\"submitting\",\
                 \"items_count\":1,\"signed\":false,\"sealed\":false,\
                 \"items\":[{{\"item_idx\":0,\"hashes\":{{}},\"uris\":[\"{}\"],\"enc\":null}}],\
                 \"conformance_profile\":\"core\",\"balance_after_usd_micros\":\"8500000\"}}",
                stub_ar_uri()
            ),
        ),
        PublishBehavior::DedupRawSubmitted => (
            200,
            format!(
                "{{\"id\":\"{STUB_POE_ID}\",\"tx_hash\":\"{}\",\"status\":\"submitted\",\
                 \"items_count\":1,\"signed\":false,\"sealed\":false,\"items\":[],\
                 \"conformance_profile\":\"core\",\"balance_after_usd_micros\":\"8500000\"}}",
                stub_tx_hash()
            ),
        ),
        PublishBehavior::Reject => (
            400,
            "{\"type\":\"about:blank\",\"title\":\"Bad Request\",\"status\":400,\
             \"code\":\"record-rejected\",\"detail\":\"stub: publish rejected by script\"}"
                .to_string(),
        ),
    }
}

fn handle_connection(
    stream: TcpStream,
    config: &StubConfig,
    log: &Arc<Mutex<Vec<CapturedRequest>>>,
) {
    let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
    let Some(request) = read_request(&mut reader) else {
        return;
    };
    let held = {
        let mut log = log.lock().unwrap();
        log.push(request.clone());
        let held = config.held.is_some_and(|held| {
            request.path.ends_with(held.path_suffix)
                && log
                    .iter()
                    .filter(|r| r.path.ends_with(held.path_suffix))
                    .count()
                    == held.nth
        });
        log.last_mut().expect("just added").unanswered = held;
        held
    };
    if held {
        // Say nothing, and wait for the client to go away.
        let mut sink = [0u8; 64];
        while matches!(reader.read(&mut sink), Ok(read) if read > 0) {}
        return;
    }
    let mut stream = stream;

    if let Some(refusal) = config
        .refusals
        .iter()
        .find(|refusal| request.path.ends_with(refusal.path_suffix))
    {
        let repeated = config
            .refusals_repeat_authorization
            .then(|| request.header("authorization").unwrap_or_default());
        let detail = match repeated {
            Some(authorization) => format!("{} (sent with: {authorization})", refusal.detail),
            None => refusal.detail.to_string(),
        };
        let body = serde_json::json!({
            "type": "about:blank",
            "title": "Refused",
            "status": refusal.status,
            "code": refusal.code,
            "detail": detail,
        })
        .to_string();
        let retry_after = refusal.retry_after.map(|seconds| seconds.to_string());
        let mut headers = vec![("x-request-id", repeated.unwrap_or(STUB_REQUEST_ID))];
        if let Some(seconds) = &retry_after {
            headers.push(("Retry-After", seconds));
        }
        write_response(&mut stream, refusal.status, &headers, &body);
        return;
    }

    if request.method == "GET" && request.path.contains("/records?") {
        // The records feed: scripted pages for a scan, and without a script
        // the empty list a command reads before it spends, to learn that its
        // key may follow the record afterwards.
        let seq = log
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.method == "GET" && r.path.contains("/records?"))
            .count();
        if let Some((path, text)) = config.written_during_scan.as_ref().filter(|_| seq == 1) {
            let own_address = format!("http://{}/api/v1", stream.local_addr().unwrap());
            std::fs::write(path, text.replace(STUB_BASE_URL_MARK, &own_address))
                .expect("the file written during the scan");
        }
        let body = config
            .records_pages
            .get(seq.saturating_sub(1))
            .or_else(|| config.records_pages.last())
            .cloned()
            .unwrap_or_else(|| {
                "{\"object\":\"list\",\"data\":[],\"has_more\":false,\"url\":\"/api/v1/records\"}"
                    .to_string()
            });
        write_json(&mut stream, 200, &body);
    } else if request.method == "POST" && request.path.ends_with("/poe/quote") {
        // The 1-based sequence number of THIS quote (the log already holds it).
        let seq = log
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.path.ends_with("/poe/quote"))
            .count();
        let amount = config
            .quote_amounts
            .get(seq.saturating_sub(1))
            .or_else(|| config.quote_amounts.last())
            .cloned()
            .unwrap_or_else(|| "1500000".to_string());
        let expires_at = if seq <= config.expired_quotes {
            "2000-01-01T00:00:00Z"
        } else {
            "2100-01-01T00:00:00Z"
        };
        let quote_id = if config.sequential_quote_ids { seq } else { 1 };
        let currency = config
            .quote_currencies
            .get(seq.saturating_sub(1))
            .or_else(|| config.quote_currencies.last())
            .copied()
            .unwrap_or("USD");
        // The parts add up to the amount: $0.50 for the network and $0.20
        // for storage, as far as it goes, and the rest for the service.
        let whole: u64 = amount.parse().unwrap_or(1_500_000);
        let network = whole.min(500_000);
        let storage = (whole - network).min(200_000);
        let service = whole - network - storage;
        let body = format!(
            "{{\"quote_id\":\"q_{quote_id}\",\"amount\":\"{amount}\",\"currency\":\"{currency}\",\
             \"expires_at\":\"{expires_at}\",\"usd_micros\":\"{amount}\",\
             \"breakdown\":{{\"network_usd_micros\":\"{network}\",\
             \"storage_usd_micros\":\"{storage}\",\"service_usd_micros\":\"{service}\"}}}}"
        );
        write_json(&mut stream, 200, &body);
    } else if request.method == "POST" && request.path.ends_with("/poe/uploads") {
        // The 1-based sequence number of THIS upload: each one mints a
        // distinct URI, like a real gateway minting distinct transactions.
        let seq = log
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.path.ends_with("/poe/uploads"))
            .count();
        // Like a real gateway, the receipt states the digest and the size of
        // the bytes that were stored; the client checks both against what it
        // sent.
        let stored = multipart_file_bytes(&request);
        let charged = config
            .upload_charge_usd_micros
            .map(|micros| format!(",\"charged_usd_micros\":{micros}"))
            .unwrap_or_default();
        let body = format!(
            "{{\"uploads\":[{{\"idx\":0,\"ok\":true,\"uri\":\"{}\",\"sha256\":\"{}\",\
             \"bytes\":{}{charged}}}]}}",
            stub_upload_uri(seq),
            hex::encode(cardanowall::hash::sha256(&stored)),
            stored.len()
        );
        write_json(&mut stream, 200, &body);
    } else if request.path.contains("/poe/uploads/sessions") {
        serve_upload_session(&mut stream, &request, &log.lock().unwrap());
    } else if request.method == "POST" && request.path.ends_with("/poe/publish") {
        // The 1-based sequence number of THIS publish (the log already holds it),
        // so a reject-then-accept script can fail the first and accept the rest.
        let attempt = log
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.path.ends_with("/poe/publish"))
            .count();
        match config.publish {
            PublishBehavior::TooLarge => write_oversized(&mut stream),
            PublishBehavior::Redirect => write_response(
                &mut stream,
                307,
                &[("Location", "/api/v1/poe/elsewhere")],
                "{}",
            ),
            _ => {
                let (status, body) = publish_response(config, attempt);
                write_json(&mut stream, status, &body);
            }
        }
    } else if request.method == "GET" && request.path.contains("/poe/events/") {
        if !config.key_may_read {
            write_response(
                &mut stream,
                403,
                &[("x-request-id", STUB_REQUEST_ID)],
                "{\"type\":\"about:blank\",\"title\":\"Forbidden\",\"status\":403,\
                 \"code\":\"insufficient-scope\",\
                 \"detail\":\"stub: this key lacks poe:read\"}",
            );
        } else if request
            .path
            .ends_with(&format!("/poe/events/{STUB_POE_ID}"))
        {
            serve_sse(&mut stream, config);
        } else {
            match config.unknown_record {
                UnknownRecord::NotFound => write_json(
                    &mut stream,
                    404,
                    "{\"type\":\"about:blank\",\"title\":\"Not Found\",\"status\":404,\
                     \"code\":\"not-found\",\
                     \"detail\":\"stub: no PoE record exists with that id\"}",
                ),
                UnknownRecord::BadRequest => write_json(
                    &mut stream,
                    400,
                    "{\"type\":\"about:blank\",\"title\":\"Bad Request\",\"status\":400,\
                     \"code\":\"invalid-poe-id\",\"detail\":\"stub: not a record id\"}",
                ),
            }
        }
    } else {
        no_route(&mut stream);
    }
}

/// The upload of one content in chunks: open a session, send the chunks, ask
/// what is there, complete. The stub keeps no state of its own: `log` holds
/// every request so far, this one last, and a chunk counts once it was
/// answered, so the one the stub holds back does not.
fn serve_upload_session(
    stream: &mut TcpStream,
    request: &CapturedRequest,
    log: &[CapturedRequest],
) {
    let sessions = "/poe/uploads/sessions";
    let Some(opened) = log
        .iter()
        .rev()
        .find(|r| r.method == "POST" && r.path.ends_with(sessions))
        .map(CapturedRequest::body_json)
    else {
        return no_route(stream);
    };
    let total_bytes = opened["total_bytes"].as_u64().unwrap() as usize;
    let chunk_count = total_bytes.div_ceil(STUB_CHUNK_BYTES);
    let session = format!("{sessions}/{STUB_SESSION}");
    let mut received: Vec<usize> = log
        .iter()
        .filter(|r| r.method == "PUT" && !r.unanswered)
        .filter_map(|r| r.path.split_once(&format!("{session}/chunks/")))
        .map(|(_, index)| index.parse().unwrap())
        .collect();
    received.sort_unstable();
    received.dedup();
    let missing: Vec<usize> = (0..chunk_count).filter(|i| !received.contains(i)).collect();

    let answer = if request.method == "POST" && request.path.ends_with(sessions) {
        serde_json::json!({
            "session_id": STUB_SESSION,
            "chunk_bytes": STUB_CHUNK_BYTES,
            "chunk_count": chunk_count,
            "received": [],
        })
    } else if request.method == "GET" && request.path.ends_with(&session) {
        serde_json::json!({
            "session_id": STUB_SESSION,
            "state": "open",
            "sha256": opened["sha256"],
            "total_bytes": total_bytes,
            "chunk_bytes": STUB_CHUNK_BYTES,
            "chunk_count": chunk_count,
            "received": received,
            "missing": missing,
        })
    } else if let Some((_, index)) = request.path.split_once(&format!("{session}/chunks/")) {
        serde_json::json!({
            "index": index.parse::<usize>().unwrap(),
            "received": received,
            "remaining": missing.len(),
            "complete": missing.is_empty(),
        })
    } else if request.path.ends_with(&format!("{session}/complete")) && missing.is_empty() {
        serde_json::json!({
            "ok": true,
            "uri": stub_upload_uri(1),
            "sha256": opened["sha256"],
            "bytes": total_bytes,
            "charged_usd_micros": 200_000,
        })
    } else {
        return no_route(stream);
    };
    write_json(stream, 200, &answer.to_string());
}

fn no_route(stream: &mut TcpStream) {
    write_json(
        stream,
        404,
        "{\"type\":\"about:blank\",\"code\":\"not-found\",\"detail\":\"stub: no route\"}",
    );
}

pub fn read_request(reader: &mut BufReader<TcpStream>) -> Option<CapturedRequest> {
    let mut request_line = String::new();
    reader.read_line(&mut request_line).ok()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut headers = Vec::new();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).ok()?;
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            let name = name.trim().to_lowercase();
            let value = value.trim().to_string();
            if name == "content-length" {
                content_length = value.parse().unwrap_or(0);
            }
            headers.push((name, value));
        }
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).ok()?;
    }
    Some(CapturedRequest {
        method,
        path,
        headers,
        body,
        unanswered: false,
    })
}

fn write_json(stream: &mut TcpStream, status: u16, body: &str) {
    write_response(stream, status, &[], body);
}

fn write_response(stream: &mut TcpStream, status: u16, extra_headers: &[(&str, &str)], body: &str) {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        307 => "Temporary Redirect",
        403 => "Forbidden",
        404 => "Not Found",
        502 => "Bad Gateway",
        _ => "Scripted",
    };
    let extras: String = extra_headers
        .iter()
        .map(|(name, value)| format!("{name}: {value}\r\n"))
        .collect();
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n{extras}Connection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

/// A `202 Accepted` whose body is longer than the 64 MiB a client reads of
/// one answer. The client goes away once it has read that much, which ends
/// the writing.
fn write_oversized(stream: &mut TcpStream) {
    const CHUNK_BYTES: usize = 1024 * 1024;
    const CHUNKS: usize = 65;
    let head = format!(
        "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        CHUNK_BYTES * CHUNKS
    );
    if stream.write_all(head.as_bytes()).is_err() {
        return;
    }
    let chunk = vec![b' '; CHUNK_BYTES];
    for _ in 0..CHUNKS {
        if stream.write_all(&chunk).is_err() {
            return;
        }
    }
    let _ = stream.flush();
}

fn serve_sse(stream: &mut TcpStream, config: &StubConfig) {
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
    if stream.write_all(head.as_bytes()).is_err() {
        return;
    }
    for (i, frame) in config.sse_frames.iter().enumerate() {
        let chunk = format!(
            "id: {}\nevent: {}\ndata: {}\n\n",
            i + 1,
            frame.event,
            frame.data
        );
        if stream.write_all(chunk.as_bytes()).is_err() {
            return;
        }
        let _ = stream.flush();
    }
    if config.sse_pings_after {
        // Keep the stream alive well past any test deadline; stop as soon as
        // the client hangs up (the write fails).
        for i in 0..300 {
            std::thread::sleep(Duration::from_millis(100));
            let chunk = format!(
                "id: {}\nevent: ping\ndata: {{}}\n\n",
                config.sse_frames.len() + i + 1
            );
            if stream.write_all(chunk.as_bytes()).is_err() {
                return;
            }
            let _ = stream.flush();
        }
    }
}
