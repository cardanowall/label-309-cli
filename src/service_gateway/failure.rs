//! What a failed request to the service gateway means: one exit code and one
//! text for every error the SDK client can return, the same in every command.
//!
//! | failure | exit |
//! | --- | --- |
//! | HTTP 401, 403; a redirect; a request that cannot be set up | 4 |
//! | HTTP 408, 425, 429, 5xx; network; time limit; an unusable answer | 2 |
//! | any other HTTP 4xx; a record that failed for good; price above the limit; an upload answered with another file | 1 |
//! | a wait that ended before its target | 3 |
//!
//! Everything the gateway wrote (codes, details, request ids) is shown
//! escaped. A text about a refused key names where the key came from, never
//! the key, and a key that the gateway itself repeats in its answer is taken
//! out of the text before it leaves this module.

use cardanowall::client::{
    ClientError, HttpErrorKind, Label309HttpError, PoeEventsError, PoeWaitError, PublishError,
    PublishHelperError, ResumableUploadError, ResumableUploadErrorKind, SealPrepareError,
    UploadEntry, UploadError,
};
use cardanowall::verifier::fetch::OutboundError;

use super::ServiceGateway;
use crate::output::Foreign;
use crate::util::{format_usd_micros, CliError};

/// Every error a call into the SDK client can end with.
#[derive(Debug)]
pub enum ClientFailure {
    /// A single request.
    Client(ClientError),
    /// A publish helper.
    Publish(PublishHelperError),
    /// A storage upload.
    Upload(ResumableUploadError),
    /// Following a record until it reaches a target.
    Wait(PoeWaitError),
}

impl From<ClientError> for ClientFailure {
    fn from(error: ClientError) -> Self {
        Self::Client(error)
    }
}

impl From<PublishHelperError> for ClientFailure {
    fn from(error: PublishHelperError) -> Self {
        Self::Publish(error)
    }
}

impl From<ResumableUploadError> for ClientFailure {
    fn from(error: ResumableUploadError) -> Self {
        Self::Upload(error)
    }
}

impl From<Box<ResumableUploadError>> for ClientFailure {
    fn from(error: Box<ResumableUploadError>) -> Self {
        Self::Upload(*error)
    }
}

impl From<PoeWaitError> for ClientFailure {
    fn from(error: PoeWaitError) -> Self {
        Self::Wait(error)
    }
}

impl From<PoeEventsError> for ClientFailure {
    fn from(error: PoeEventsError) -> Self {
        Self::Wait(PoeWaitError::Events(error))
    }
}

/// An exit code and the text after the command name.
type Verdict = (i32, String);

const NEGATIVE: i32 = 1;
const NOT_NOW: i32 = 2;
const PENDING: i32 = 3;
const SETUP: i32 = 4;

/// The per-file upload codes with which a gateway says "not now" rather than
/// "no": its own fault or its storage backend's. Every other code is a
/// refusal of this upload.
const UPLOAD_NOT_NOW_CODES: [&str; 3] = ["internal-error", "service-unavailable", "upload-failed"];

impl ServiceGateway {
    /// The error a command ends with when a call into the SDK client failed.
    /// This is the only place that turns such a failure into an exit code.
    #[must_use]
    pub fn error(&self, failure: impl Into<ClientFailure>) -> CliError {
        let (code, text) = self.verdict(failure.into());
        CliError::new(code, format!("{}: {text}", self.command))
    }

    /// The text of a failure alone, for one that is reported inside a result
    /// instead of ending the command.
    #[must_use]
    pub fn failure_text(&self, failure: impl Into<ClientFailure>) -> String {
        self.verdict(failure.into()).1
    }

    /// The exit code and the text of a failure. Every text this module makes
    /// leaves through here, so this is where the key of the run is taken out
    /// of what the gateway wrote.
    fn verdict(&self, failure: ClientFailure) -> Verdict {
        let (code, text) = match failure {
            ClientFailure::Client(error) => self.of_client(error),
            ClientFailure::Publish(error) => self.of_publish(error),
            ClientFailure::Upload(error) => self.of_upload(error.kind),
            ClientFailure::Wait(error) => self.of_wait(error),
        };
        (code, self.without_key(text))
    }

    fn of_client(&self, error: ClientError) -> Verdict {
        match error {
            ClientError::Http(http) => self.of_http(&http),
            ClientError::Outbound(outbound) => self.of_outbound(&outbound),
            malformed @ ClientError::Malformed(_) => {
                (NOT_NOW, Foreign::display(&malformed).to_string())
            }
            // The gateway answered, and the answer is that the record will
            // never reach the chain.
            failed @ ClientError::PoeFailed(_) => (NEGATIVE, Foreign::display(&failed).to_string()),
        }
    }

    fn of_http(&self, http: &Label309HttpError) -> Verdict {
        let status = http.http_status();
        let request_id = if http.request_id().is_empty() {
            String::new()
        } else {
            format!(" (x-request-id: {})", Foreign::from(http.request_id()))
        };
        let answer = format!(
            "HTTP {status} {}: {}{request_id}",
            Foreign::from(http.code()),
            Foreign::from(&http.problem().message())
        );
        match status {
            401 => (SETUP, format!("{}: {answer}", self.key_not_accepted())),
            403 => (
                SETUP,
                format!("{}: {answer}", self.key_not_allowed(http.kind())),
            ),
            408 | 425 | 429 | 500..=599 => {
                let retry = http
                    .retry_after_seconds()
                    .map(|seconds| format!("; the gateway asks to wait {seconds} s before a retry"))
                    .unwrap_or_default();
                (NOT_NOW, format!("{answer}{retry}"))
            }
            400..=499 => (NEGATIVE, answer),
            // A redirect is never followed: the key would travel with it.
            300..=399 => (
                SETUP,
                format!(
                    "{} answered with a redirect, which is never followed; use the address \
                     it points to: {answer}",
                    self.address
                ),
            ),
            _ => (NOT_NOW, answer),
        }
    }

    /// The sentence for a 401: which key the gateway turned down.
    fn key_not_accepted(&self) -> String {
        match self.key_source.label() {
            Some(source) => format!("the gateway did not accept the API key from {source}"),
            None => "the gateway asks for an API key and none was sent (pass --api-key-file or \
                     --api-key-stdin, set CARDANOWALL_API_KEY, or save one with 'cardanowall \
                     gateway add')"
                .to_string(),
        }
    }

    /// The sentence for a 403: which key lacks the permission.
    fn key_not_allowed(&self, kind: &HttpErrorKind) -> String {
        let Some(source) = self.key_source.label() else {
            return "the gateway does not allow this and no API key was sent".to_string();
        };
        match kind {
            HttpErrorKind::InsufficientScope {
                required_scopes,
                granted_scopes,
            } if !required_scopes.is_empty() => format!(
                "the API key from {source} lacks a permission (needed: {}; granted: {})",
                scopes(required_scopes),
                scopes(granted_scopes)
            ),
            _ => format!("the API key from {source} is not allowed to do this"),
        }
    }

    fn of_outbound(&self, outbound: &OutboundError) -> Verdict {
        let code = match outbound {
            // Refused before anything was sent, or refused in a way that a
            // retry cannot change: the setup has to change.
            OutboundError::DenyHost { .. }
            | OutboundError::UnsupportedProtocol { .. }
            | OutboundError::RedirectRefused { .. }
            | OutboundError::Configuration { .. } => SETUP,
            OutboundError::BodyTooLarge { .. }
            | OutboundError::RunLimit { .. }
            | OutboundError::Transport { .. }
            | OutboundError::Timeout { .. }
            | OutboundError::Idle { .. }
            | OutboundError::Cancelled => NOT_NOW,
        };
        let text = match outbound {
            OutboundError::Transport { message, .. } => format!(
                "cannot reach the gateway at {}: {}",
                self.address(),
                Foreign::from(message)
            ),
            OutboundError::Timeout { timeout_ms, .. } | OutboundError::Idle { timeout_ms, .. } => {
                format!(
                    "the gateway at {} did not answer within {} s",
                    self.address(),
                    timeout_ms.div_ceil(1000)
                )
            }
            other => Foreign::display(other).to_string(),
        };
        (code, text)
    }

    fn of_publish(&self, error: PublishHelperError) -> Verdict {
        match error {
            // A price of the gateway that cannot be held against the limit of
            // the run is refused like one that is above it.
            PublishHelperError::Validation(e @ PublishError::InvalidQuoteAmount) => {
                (NEGATIVE, e.to_string())
            }
            PublishHelperError::Validation(e) => (SETUP, e.to_string()),
            PublishHelperError::InvalidRecord(e) => (SETUP, e.to_string()),
            PublishHelperError::Signer(e) => (SETUP, format!("signer: {e}")),
            PublishHelperError::PartialUpload(e) => {
                let mut code = NOT_NOW;
                let mut refusals = Vec::new();
                for entry in &e.failed {
                    if let UploadEntry::Failure { idx, error, .. } = entry {
                        let (entry_code, text) = upload_refusal(error);
                        // One refusal makes the whole upload a refusal.
                        code = code.min(entry_code);
                        refusals.push(format!("item {idx}: {text}"));
                    }
                }
                (
                    code,
                    format!("storage upload failed ({})", refusals.join("; ")),
                )
            }
            PublishHelperError::Http(client) => self.of_client(client),
            PublishHelperError::Crypto(text) => (NOT_NOW, format!("crypto failure: {text}")),
            // A fault of the cipher is not the user's doing; every other
            // preparation error is wrong input.
            PublishHelperError::Prepare(e @ SealPrepareError::Crypto(_)) => {
                (NOT_NOW, e.to_string())
            }
            PublishHelperError::Prepare(e) => (SETUP, Foreign::display(&e).to_string()),
            PublishHelperError::MaxUsdExceeded {
                quoted_usd_micros,
                max_usd_micros,
            } => (
                NEGATIVE,
                price_above_limit(&quoted_usd_micros, max_usd_micros),
            ),
            PublishHelperError::InvalidUploadReceipt { detail } => (
                SETUP,
                format!("INVALID_UPLOAD_RECEIPT: {}", Foreign::from(&detail)),
            ),
            PublishHelperError::Upload(upload) => self.of_upload(upload.kind),
            // The caller's own bookkeeping after a stored upload failed;
            // nothing the gateway said.
            failed @ PublishHelperError::UploadedCallback(_) => {
                (NOT_NOW, Foreign::display(&failed).to_string())
            }
        }
    }

    fn of_upload(&self, kind: ResumableUploadErrorKind) -> Verdict {
        match kind {
            ResumableUploadErrorKind::Http(client) => self.of_client(client),
            ResumableUploadErrorKind::InsufficientFunds(http) => self.of_http(&http),
            ResumableUploadErrorKind::UploadRejected(rejection) => {
                let (code, text) = upload_refusal(&rejection);
                (code, format!("storage upload failed ({text})"))
            }
            // The cause decides. What becomes of the session is for the
            // caller to say: it may continue it or close it.
            ResumableUploadErrorKind::Interrupted(cause) => {
                let (code, text) = self.of_upload(*cause);
                (
                    code,
                    format!("the storage upload stopped before its end: {text}"),
                )
            }
            mismatch @ ResumableUploadErrorKind::SourceMismatch(_) => {
                (SETUP, format!("storage upload: {mismatch}"))
            }
            // The file may be stored and paid for, and what the gateway names
            // is not it: no record may point there.
            other_file @ ResumableUploadErrorKind::InvalidReceipt(_) => (
                NEGATIVE,
                format!(
                    "storage upload: {}. No record was signed or published for it",
                    Foreign::display(&other_file)
                ),
            ),
            // The caller's own bookkeeping before the first chunk; nothing
            // the gateway said.
            ResumableUploadErrorKind::SessionCallback(cause) => (
                NOT_NOW,
                format!(
                    "the upload session could not be put on record: {}",
                    Foreign::display(&cause)
                ),
            ),
            other @ (ResumableUploadErrorKind::Source(_)
            | ResumableUploadErrorKind::Failed(_)
            | ResumableUploadErrorKind::Cancelled
            | ResumableUploadErrorKind::AttemptPollTimeout) => (
                NOT_NOW,
                format!("storage upload: {}", Foreign::display(&other)),
            ),
        }
    }

    fn of_wait(&self, error: PoeWaitError) -> Verdict {
        match error {
            PoeWaitError::Failed(snapshot) => {
                let status = snapshot.status.as_ref().map_or("failed", |s| s.as_str());
                let tx = snapshot
                    .tx_hash
                    .as_deref()
                    .map(|tx| format!(" (tx {})", Foreign::from(tx)))
                    .unwrap_or_default();
                (
                    NEGATIVE,
                    format!(
                        "publish {} failed terminally (status: {status}){tx}",
                        Foreign::from(&snapshot.id)
                    ),
                )
            }
            timed_out @ (PoeWaitError::TimedOut { .. }
            | PoeWaitError::Events(PoeEventsError::TimedOut)) => (PENDING, timed_out.to_string()),
            PoeWaitError::Events(PoeEventsError::Http(http)) => self.of_http(&http),
            PoeWaitError::Events(PoeEventsError::Outbound(outbound)) => self.of_outbound(&outbound),
            other @ (PoeWaitError::Events(PoeEventsError::StreamingUnsupported)
            | PoeWaitError::Malformed(_)) => (NOT_NOW, Foreign::display(&other).to_string()),
        }
    }
}

/// The refusal of a publish whose price is above what the run may spend.
///
/// Once content is stored, the price is no longer the total of a quote:
/// storage was charged when the bytes arrived, and the publish charges its
/// network and service parts on top. The limit is `--max-usd`, or else the
/// price that was shown before anything was stored.
#[must_use]
pub fn price_above_limit(price_usd_micros: &str, limit_usd_micros: u64) -> String {
    format!(
        "the price is {} (what storage was charged plus what the publish would charge), \
         which is more than {}, the most this run may spend (--max-usd, or else the price \
         shown before the upload); refusing to publish",
        format_usd_micros(price_usd_micros),
        format_usd_micros(&limit_usd_micros.to_string())
    )
}

/// The exit code and text of one refused file of an upload.
fn upload_refusal(error: &UploadError) -> Verdict {
    let code = if UPLOAD_NOT_NOW_CODES.contains(&error.code.as_str()) {
        NOT_NOW
    } else {
        NEGATIVE
    };
    (
        code,
        format!(
            "{}: {}",
            Foreign::from(&error.code),
            Foreign::from(&error.detail)
        ),
    )
}

/// A list of permission names as the gateway wrote them, escaped.
fn scopes(names: &[String]) -> String {
    if names.is_empty() {
        return "none".to_string();
    }
    names
        .iter()
        .map(|name| Foreign::from(name).to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// A `KeySource` is part of every 401 and 403 text, so the texts are checked
/// here against each source.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::service_gateway::KeySource;
    use cardanowall::client::{parse_http_error, ParseHttpErrorArgs};

    fn gateway(key_source: KeySource) -> ServiceGateway {
        ServiceGateway::for_test("attest", key_source)
    }

    fn http(status: u16, body: &str) -> ClientError {
        ClientError::Http(Box::new(parse_http_error(ParseHttpErrorArgs {
            http_status: status,
            body: Some(serde_json::from_str(body).unwrap()),
            request_id: Some("req-1".to_string()),
            retry_after_seconds: None,
        })))
    }

    fn problem(status: u16, code: &str) -> ClientError {
        http(
            status,
            &format!(
                "{{\"type\":\"about:blank\",\"title\":\"t\",\"status\":{status},\
                 \"detail\":\"the detail\",\"code\":\"{code}\"}}"
            ),
        )
    }

    #[test]
    fn every_http_status_class_has_its_exit_code() {
        let gateway = gateway(KeySource::Variable);
        for (status, code) in [
            (400, 1),
            (402, 1),
            (404, 1),
            (409, 1),
            (413, 1),
            (422, 1),
            (401, 4),
            (403, 4),
            (301, 4),
            (308, 4),
            (408, 2),
            (425, 2),
            (429, 2),
            (500, 2),
            (502, 2),
            (503, 2),
            (504, 2),
        ] {
            let error = gateway.error(problem(status, "some-code"));
            assert_eq!(error.code, code, "HTTP {status}");
            assert!(error.message.starts_with("attest: "));
        }
    }

    #[test]
    fn a_refused_key_is_named_by_its_source_and_never_shown() {
        for (source, expected) in [
            (KeySource::Flag, "--api-key"),
            (KeySource::File, "--api-key-file"),
            (KeySource::Stdin, "--api-key-stdin"),
            (KeySource::Variable, "CARDANOWALL_API_KEY"),
            (
                KeySource::Profile("prod".to_string()),
                "gateway profile \"prod\"",
            ),
        ] {
            for status in [401, 403] {
                let error = gateway(source.clone()).error(problem(status, "denied"));
                assert_eq!(error.code, 4);
                assert!(
                    error.message.contains(expected),
                    "HTTP {status} from {source:?}: {}",
                    error.message
                );
                assert!(!error.message.contains(ServiceGateway::TEST_KEY));
            }
        }
        let no_key = gateway(KeySource::None).error(problem(401, "unauthorized"));
        assert_eq!(no_key.code, 4);
        assert!(no_key.message.contains("none was sent"));
    }

    #[test]
    fn a_missing_permission_is_listed() {
        let error = gateway(KeySource::File).error(http(
            403,
            "{\"type\":\"about:blank\",\"title\":\"t\",\"status\":403,\"detail\":\"d\",\
             \"code\":\"insufficient-scope\",\"required\":[\"poe:read\"],\
             \"granted\":[\"poe:create\"]}",
        ));
        assert_eq!(error.code, 4);
        assert!(error.message.contains("poe:read"));
        assert!(error.message.contains("poe:create"));
    }

    #[test]
    fn what_the_gateway_wrote_is_shown_escaped() {
        let error = gateway(KeySource::None).error(http(
            400,
            "{\"type\":\"about:blank\",\"title\":\"t\",\"status\":400,\
             \"detail\":\"bad\\u001b[2Jthing\",\"code\":\"invalid-body\"}",
        ));
        assert_eq!(error.code, 1);
        assert!(!error.message.contains('\u{1b}'));
        assert!(error.message.contains("invalid-body"));
    }

    #[test]
    fn network_faults_are_not_now_and_a_request_that_cannot_be_set_up_is_setup() {
        let gateway = gateway(KeySource::None);
        let url = "https://gw.example/api/v1/poe/quote".to_string();
        for (outbound, code) in [
            (
                OutboundError::Transport {
                    url: url.clone(),
                    message: "connection refused".to_string(),
                },
                2,
            ),
            (
                OutboundError::Timeout {
                    url: url.clone(),
                    timeout_ms: 30_000,
                },
                2,
            ),
            (
                OutboundError::Configuration {
                    url: url.clone(),
                    message: "invalid header value".to_string(),
                },
                4,
            ),
        ] {
            assert_eq!(gateway.error(ClientError::Outbound(outbound)).code, code);
        }
    }

    #[test]
    fn publish_helper_failures_keep_the_code_of_their_cause() {
        let gateway = gateway(KeySource::Variable);
        for (failure, code) in [
            (
                PublishHelperError::Http(problem(503, "service-unavailable")),
                2,
            ),
            (
                PublishHelperError::Http(problem(402, "insufficient-funds")),
                1,
            ),
            (PublishHelperError::Http(problem(401, "unauthorized")), 4),
            (
                PublishHelperError::Validation(PublishError::InvalidLeaves),
                4,
            ),
            (
                PublishHelperError::Validation(PublishError::InvalidQuoteAmount),
                1,
            ),
            (
                PublishHelperError::MaxUsdExceeded {
                    quoted_usd_micros: "2000000".to_string(),
                    max_usd_micros: 1_000_000,
                },
                1,
            ),
        ] {
            let shown = format!("{failure:?}");
            assert_eq!(gateway.error(failure).code, code, "{shown}");
        }
    }

    #[test]
    fn an_upload_failure_is_a_refusal_unless_its_code_says_not_now() {
        let gateway = gateway(KeySource::Variable);
        let rejected = |code: &str| {
            ResumableUploadError::from(ResumableUploadErrorKind::UploadRejected(UploadError {
                code: code.to_string(),
                detail: "the detail".to_string(),
            }))
        };
        assert_eq!(gateway.error(rejected("no-funding-grant")).code, 1);
        assert_eq!(gateway.error(rejected("service-unavailable")).code, 2);
        assert_eq!(gateway.error(rejected("internal-error")).code, 2);
        // Through the publish helper the same refusal arrives per item.
        assert_eq!(
            gateway
                .error(PublishHelperError::from(rejected("no-funding-grant")))
                .code,
            1
        );
        assert_eq!(
            gateway
                .error(PublishHelperError::from(rejected("service-unavailable")))
                .code,
            2
        );

        // An interrupted upload keeps the code of what interrupted it.
        let interrupted =
            ResumableUploadError::from(ResumableUploadErrorKind::Interrupted(Box::new(
                ResumableUploadErrorKind::Http(problem(503, "service-unavailable")),
            )));
        assert_eq!(gateway.error(interrupted).code, 2);
        let mismatch = ResumableUploadError::from(ResumableUploadErrorKind::SourceMismatch(
            "the session holds 10 bytes, the source 11".to_string(),
        ));
        assert_eq!(gateway.error(mismatch).code, 4);
    }

    #[test]
    fn a_wait_that_ran_out_is_pending_and_a_refused_stream_follows_its_status() {
        let gateway = gateway(KeySource::Variable);
        assert_eq!(gateway.error(PoeEventsError::TimedOut).code, 3);
        assert_eq!(gateway.error(PoeEventsError::StreamingUnsupported).code, 2);
        for (status, code) in [(403, 4), (404, 1), (503, 2)] {
            let ClientError::Http(http) = problem(status, "c") else {
                unreachable!()
            };
            assert_eq!(gateway.error(PoeEventsError::Http(http)).code, code);
        }
    }
}
