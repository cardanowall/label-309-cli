//! One reading of every address the CLI sends requests to.
//!
//! The service gateway, the Cardano explorers and the Arweave and IPFS
//! gateways are all named by the user, on the command line, in a variable or
//! in the configuration file. Each such address goes through
//! [`Endpoint::parse`], which uses the URL parser of the HTTP stack that later
//! connects, so the host that is checked here is the host that is dialled.
//!
//! The rules, with no switch to turn them off:
//!
//! - `https://` always; `http://` only on the host `localhost` itself or a
//!   loopback IP address (`127.0.0.0/8`, `::1`), where nothing leaves the
//!   machine. A name that merely ends in `.localhost` does not count: many
//!   systems hand such a name to an ordinary DNS server, and whatever it
//!   answers would then receive the API key in clear text.
//! - No user name or password, no query and no fragment. The CLI appends
//!   resource paths to the address, and a credential belongs in its own
//!   option, not in a URL that ends up in logs and receipts.
//!
//! Code that needs an address takes an [`Endpoint`], which only
//! [`Endpoint::parse`] can make, so an unchecked address does not compile.

use std::fmt;

use url::{Host, Url};

use crate::output::Foreign;

/// An address that passed the checks, in one spelling.
///
/// The spelling is the parser's own (scheme and host in lower case, a default
/// port left out) without trailing slashes, so two ways of writing one
/// address compare equal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint(String);

/// Why an address was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reason {
    NotAUrl,
    NotHttps,
    Credentials,
    Query,
    Fragment,
}

/// A refused address. Its text never repeats the address as it was typed,
/// which may hold a password or a token; it names at most the scheme, host
/// and port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointError {
    reason: Reason,
    /// `scheme://host[:port]` of the refused address, when it parsed.
    origin: Option<String>,
}

impl fmt::Display for EndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.reason {
            Reason::NotAUrl => "is not a URL (write it in full, like https://host/api/v1)",
            Reason::NotHttps => {
                "must be an https:// address (http:// is accepted only for localhost and \
                 for a loopback IP address such as 127.0.0.1)"
            }
            Reason::Credentials => "must not contain a user name or a password",
            Reason::Query => "must not contain a query (the part after '?')",
            Reason::Fragment => "must not contain a fragment (the part after '#')",
        })?;
        if let Some(origin) = &self.origin {
            write!(f, "; got {}", Foreign::from(origin))?;
        }
        Ok(())
    }
}

impl std::error::Error for EndpointError {}

/// Whether requests to `host` are certain to stay on this machine.
fn is_loopback(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(name) => *name == "localhost",
        Host::Ipv4(address) => address.is_loopback(),
        Host::Ipv6(address) => address.is_loopback(),
    }
}

impl Endpoint {
    /// Check an address and bring it into its one spelling.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError`] when the text is not an absolute URL, is not
    /// `https://` (or `http://` on `localhost` or a loopback IP address), or
    /// carries credentials, a query or a fragment.
    pub fn parse(text: &str) -> Result<Self, EndpointError> {
        let refuse = |reason, origin| Err(EndpointError { reason, origin });
        let Ok(url) = Url::parse(text.trim()) else {
            return refuse(Reason::NotAUrl, None);
        };
        let Some(host) = url.host() else {
            return refuse(Reason::NotAUrl, None);
        };
        let origin = Some(match url.port() {
            Some(port) => format!("{}://{host}:{port}", url.scheme()),
            None => format!("{}://{host}", url.scheme()),
        });
        let allowed = match url.scheme() {
            "https" => true,
            "http" => is_loopback(&host),
            _ => false,
        };
        if !allowed {
            return refuse(Reason::NotHttps, origin);
        }
        if !url.username().is_empty() || url.password().is_some() {
            return refuse(Reason::Credentials, origin);
        }
        if url.query().is_some() {
            return refuse(Reason::Query, origin);
        }
        if url.fragment().is_some() {
            return refuse(Reason::Fragment, origin);
        }
        Ok(Self(url.as_str().trim_end_matches('/').to_string()))
    }

    /// The address in its one spelling, without a trailing slash.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spelling(text: &str) -> String {
        Endpoint::parse(text).unwrap().as_str().to_string()
    }

    #[test]
    fn https_is_accepted_and_http_only_on_localhost_and_loopback_addresses() {
        for accepted in [
            "https://gw.example/api/v1",
            "https://gateway.localhost/api/v1",
            "http://localhost:8080/api/v1",
            "http://LOCALHOST/api/v1",
            "http://127.0.0.1:3000",
            "http://127.8.9.10/api",
            "http://[::1]:3000/api/v1",
        ] {
            assert!(Endpoint::parse(accepted).is_ok(), "{accepted} must pass");
        }
        for refused in [
            "http://gw.example/api/v1",
            // A name under .localhost may be answered by a DNS server.
            "http://gateway.localhost/api/v1",
            "http://localhost./api/v1",
            "http://localhost.gw.example/api/v1",
            "http://127.0.0.1.gw.example/",
            "http://0.0.0.0:3000/",
            "http://[::ffff:127.0.0.1]/",
            "http://192.168.1.10/api/v1",
            "ftp://gw.example/api/v1",
            "ws://localhost/api/v1",
        ] {
            let error = Endpoint::parse(refused).unwrap_err();
            assert_eq!(error.reason, Reason::NotHttps, "{refused}");
        }
    }

    #[test]
    fn the_host_is_the_one_the_url_parser_reads_not_the_one_a_reader_sees() {
        // A backslash ends the authority for the parser the HTTP stack uses,
        // so this address goes to gw.example, not to localhost.
        let error = Endpoint::parse("http://gw.example\\@localhost/api/v1").unwrap_err();
        assert_eq!(error.reason, Reason::NotHttps);
        assert_eq!(error.origin.as_deref(), Some("http://gw.example"));
    }

    #[test]
    fn credentials_a_query_and_a_fragment_are_refused() {
        for (text, reason) in [
            ("https://user@gw.example/api/v1", Reason::Credentials),
            ("https://user:secret@gw.example/api/v1", Reason::Credentials),
            ("https://:secret@gw.example/api/v1", Reason::Credentials),
            ("https://gw.example/api/v1?token=secret", Reason::Query),
            ("https://gw.example/api/v1?", Reason::Query),
            ("https://gw.example/api/v1#top", Reason::Fragment),
        ] {
            let error = Endpoint::parse(text).unwrap_err();
            assert_eq!(error.reason, reason, "{text}");
            assert!(
                !error.to_string().contains("secret"),
                "the refusal of {text} repeats a secret: {error}"
            );
        }
    }

    #[test]
    fn text_that_is_not_an_absolute_url_is_refused() {
        for text in [
            "",
            "gw.example/api/v1",
            "localhost:8080",
            "/api/v1",
            "https://",
            "mailto:someone@gw.example",
        ] {
            let error = Endpoint::parse(text).unwrap_err();
            assert_eq!(error.reason, Reason::NotAUrl, "{text:?}");
        }
    }

    #[test]
    fn letter_case_of_the_host_a_default_port_and_trailing_slashes_do_not_make_another_address() {
        let plain = spelling("https://gw.example/api/v1");
        assert_eq!(plain, "https://gw.example/api/v1");
        for same in [
            "https://gw.example/api/v1/",
            "https://gw.example/api/v1//",
            "https://GW.Example/api/v1",
            "HTTPS://gw.example:443/api/v1",
            "  https://gw.example/api/v1\n",
        ] {
            assert_eq!(spelling(same), plain, "{same:?}");
        }
        assert_eq!(spelling("https://gw.example/"), "https://gw.example");
        // The path is case-sensitive and a port that is not the default counts.
        assert_ne!(spelling("https://gw.example/API/v1"), plain);
        assert_ne!(spelling("https://gw.example:8443/api/v1"), plain);
    }
}
