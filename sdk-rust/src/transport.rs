//! Which URLs the client sends a request to (#830): https to a host, or
//! plain http to this machine. One rule for the requests, which carry the API
//! key, and for the attestation key fetch (#735).

use crate::Error;
use reqwest::{Client, StatusCode, Url};
use std::time::Duration;

/// Whether what is sent to `url` cannot be read or changed on the way: https
/// to a host, or plain http to this machine. `allow_plain_http` also takes
/// plain http to any host.
fn is_protected(url: &Url, allow_plain_http: bool) -> bool {
    let has_host = url.host_str().is_some_and(|host| !host.is_empty());
    match url.scheme() {
        "https" => has_host,
        "http" => has_host && (allow_plain_http || is_this_machine(url)),
        _ => false,
    }
}

/// Whether the URL's host is `localhost` or a loopback address.
fn is_this_machine(url: &Url) -> bool {
    let host = url.host_str().unwrap_or_default();
    let bare = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    bare == "localhost"
        || bare
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

/// Whether attestation keys may be fetched from `base_url` (#735).
pub(crate) fn keys_may_be_fetched(base_url: &str) -> bool {
    Url::parse(base_url).is_ok_and(|url| is_protected(&url, false))
}

/// The HTTP client for a server at `base_url`.
///
/// It follows no redirect: reqwest would send the API key, and a request's
/// body, on to wherever one points. Plain http to this machine goes there
/// directly: reqwest would hand it to the proxy `HTTP_PROXY` or `ALL_PROXY`
/// names, for that proxy and the network to it to read.
pub(crate) fn http_client(base_url: &str, timeout: Duration) -> Client {
    let mut builder = Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none());
    if Url::parse(base_url).is_ok_and(|url| url.scheme() == "http" && is_this_machine(&url)) {
        builder = builder.no_proxy();
    }
    builder.build().expect("Failed to create HTTP client")
}

/// The URL of `path` on the server, or [`Error::InsecureTransport`] when what
/// is sent there would not be protected. The URL checked is the one asked.
pub(crate) fn request_url(
    base_url: &str,
    path: &str,
    allow_plain_http: bool,
) -> Result<Url, Error> {
    // The parser's error is not passed on, and neither is the URL: it may
    // hold a password, and the error is likely to be logged.
    let unreadable = |_| {
        Error::InsecureTransport(
            "the base URL must be an https:// URL, or http:// to this machine, with a host; got one that cannot be read".into(),
        )
    };
    // The base URL is read on its own first: "https:/" has no host and is
    // refused, though with a path it would be "https://verify/math", a request
    // to the host "verify".
    Url::parse(base_url).map_err(unreadable)?;
    let url = Url::parse(&format!("{base_url}{path}")).map_err(unreadable)?;
    if is_protected(&url, allow_plain_http) {
        return Ok(url);
    }
    Err(Error::InsecureTransport(if is_protected(&url, true) {
        // Only the scheme, host and port, for the reason above.
        format!(
            "{:?} would get the API key and every query in clear text: plain http is used only to this machine \
             (localhost, a loopback address). Use https, or with_allow_insecure_http() if the network to the \
             server is trusted",
            url.origin().ascii_serialization()
        )
    } else {
        // Not plain http either: the option would not help, so it is not named.
        "the base URL must be an https:// URL, or http:// to this machine, with a host".into()
    }))
}

/// The error for a redirect, which the client does not follow, or `None`.
pub(crate) fn redirect_error(status: StatusCode) -> Option<Error> {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308).then(|| Error::Api {
        code: "QWED-TRANSPORT-002".into(),
        message: format!(
            "the server answered with a redirect (HTTP {}), which the client does not follow: the API key would go \
             wherever it points. Set the base URL to the server itself",
            status.as_u16()
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hosts, and whether each is this machine.
    const HOSTS: [(&str, bool); 26] = [
        ("localhost", true),
        ("LocalHost", true),
        ("127.0.0.1", true),
        ("127.5.5.5", true),
        ("[::1]", true),
        ("[0:0:0:0:0:0:0:1]", true),
        // Forms the URL parser reads as one of those, and asks as such.
        ("127.1", true),
        ("2130706433", true),
        ("0x7f.0.0.1", true),
        ("0177.0.0.1", true),
        ("\u{ff4c}ocalhost", true),
        ("local\thost", true),
        ("localho\u{17f}t", true),
        ("localhost\u{200b}", true),
        ("qwed.example.com", false),
        ("qwed", false),
        ("10.0.0.5", false),
        // Read as the address of every interface.
        ("0", false),
        ("[::]", false),
        ("[fe80::1]", false),
        ("[::ffff:10.0.0.5]", false),
        ("localhost.", false),
        ("localhost.evil.example", false),
        ("localhosts", false),
        ("127.0.0.1.evil.example", false),
        ("l\u{43e}calhost", false),
    ];

    /// Every way to put a URL together from these parts, each checked both
    /// ways: nothing that must not be sent is, and nothing safe is refused.
    #[test]
    fn a_url_is_taken_only_when_it_is_protected_and_its_host_is_kept() {
        for (scheme, plain) in [
            ("http", true),
            ("HTTP", true),
            ("https", false),
            ("HTTPS", false),
        ] {
            for slashes in ["://", ":", ":/", ":///", ":\\\\"] {
                for user in ["", "localhost@", "u:p@", "localhost:80@"] {
                    for (host, here) in HOSTS {
                        for port in ["", ":", ":8000"] {
                            for rest in ["", "/v1", "?a=localhost", "#localhost", "/@localhost"] {
                                let base = format!("{scheme}{slashes}{user}{host}{port}{rest}");
                                let expected = Url::parse(&base).unwrap();
                                for allow in [false, true] {
                                    let got = request_url(&base, "/verify/math", allow);
                                    if !plain || here || allow {
                                        let url =
                                            got.unwrap_or_else(|e| panic!("{base:?} {allow}: {e}"));
                                        assert_eq!(url.origin(), expected.origin(), "{base:?}");
                                    } else {
                                        assert!(
                                            matches!(got, Err(Error::InsecureTransport(_))),
                                            "{base:?}"
                                        );
                                    }
                                }
                                // The option never opens the key fetch.
                                assert_eq!(keys_may_be_fetched(&base), !plain || here, "{base:?}");
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_url_with_no_host_or_of_another_scheme_is_refused_whatever_the_option() {
        for base in [
            "",
            " ",
            "http:",
            "https:",
            "http:/",
            "https:/",
            "http://",
            "https://",
            "https:///",
            "https:\\\\",
            "https://?",
            "https://#",
            "https://:443",
            "https://u@",
            "http://u@:80",
            "localhost:8000",
            "//localhost:8000",
            "/qwed",
            "qwed.example.com",
            "ftp://localhost",
            "ws://localhost:8000",
            "wss://qwed.example.com",
            "file:///etc/passwd",
            "file://localhost",
            "httpss://localhost",
            "data:,x",
            "https://local host",
            "https://localhost:port",
            "https://localhost:99999",
            "https://localhost%00",
            "https://[::1",
            "\u{200b}https://localhost",
        ] {
            for allow in [false, true] {
                for path in ["/verify/math", "/health", "/localhost"] {
                    let got = request_url(base, path, allow);
                    assert!(
                        matches!(got, Err(Error::InsecureTransport(_))),
                        "{base:?} {allow}: {got:?}"
                    );
                }
            }
            assert!(!keys_may_be_fetched(base), "{base:?}");
        }
    }

    #[test]
    fn the_refusal_names_only_scheme_host_and_port() {
        let rest = "/s3cret?token=s3cret#s3cret";
        for (start, host, expected, helps) in [
            (
                "http://s3cret:s3cret",
                "@qwed.example.com:8000",
                "\"http://qwed.example.com:8000\"",
                true,
            ),
            (
                "ftp://s3cret:s3cret",
                "@qwed.example.com",
                "with a host",
                false,
            ),
            ("http://s3cret:s3cret", "@bad host", "cannot be read", false),
        ] {
            let error = request_url(&format!("{start}{host}{rest}"), "/health", false).unwrap_err();
            for text in [error.to_string(), format!("{error:?}")] {
                assert!(!text.contains("s3cret"), "{text}");
            }
            let text = error.to_string();
            assert!(text.contains(expected), "{text}");
            assert_eq!(text.contains("with_allow_insecure_http"), helps, "{text}");
        }
    }
}
