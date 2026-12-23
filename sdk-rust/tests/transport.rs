//! What the client puts on the network (#830), seen from real servers. Every
//! test runs with a proxy set for http and https, so a request to any other
//! machine is seen there, and nothing leaves this one.

use qwed::{AttestationError, Error, QWEDClient};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::{Mutex as AsyncMutex, MutexGuard};

type Log = Arc<Mutex<Vec<String>>>;

/// The first request on `stream`, headers and body.
fn read_request(stream: &mut TcpStream) -> String {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut read = Vec::new();
    let mut part = [0u8; 4096];
    loop {
        let text = String::from_utf8_lossy(&read).to_lowercase();
        if let Some(end) = text.find("\r\n\r\n") {
            let length: usize = text
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .map_or(0, |value| value.trim().parse().unwrap());
            if read.len() >= end + 4 + length {
                break;
            }
        }
        match stream.read(&mut part) {
            Ok(n) if n > 0 => read.extend_from_slice(&part[..n]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&read).into_owned()
}

/// A server that gives every request `answer` and keeps what it was sent.
fn server(ip: IpAddr, answer: String) -> Option<(SocketAddr, Log)> {
    let listener = TcpListener::bind((ip, 0)).ok()?;
    let address = listener.local_addr().unwrap();
    let log = Log::default();
    let kept = log.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let request = read_request(&mut stream);
            kept.lock().unwrap().push(request);
            let _ = stream.write_all(answer.as_bytes());
        }
    });
    Some((address, log))
}

fn ok() -> String {
    let body = r#"{"status":"VERIFIED","keys":[]}"#;
    format!(
        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
}

const HERE: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// The proxy's log, emptied, and the lock that lets one test use it at a time.
async fn proxy() -> (Log, MutexGuard<'static, ()>) {
    static ONE_AT_A_TIME: AsyncMutex<()> = AsyncMutex::const_new(());
    static PROXY: OnceLock<Log> = OnceLock::new();
    let guard = ONE_AT_A_TIME.lock().await;
    let log = PROXY.get_or_init(|| {
        let (address, log) = server(HERE, ok()).unwrap();
        for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
            std::env::set_var(name, format!("http://{address}"));
            std::env::set_var(name.to_lowercase(), format!("http://{address}"));
        }
        for name in ["NO_PROXY", "no_proxy", "REQUEST_METHOD"] {
            std::env::remove_var(name);
        }
        log
    });
    log.lock().unwrap().clear();
    (log.clone(), guard)
}

fn client(base_url: &str) -> QWEDClient {
    QWEDClient::with_options("the-key", base_url, Duration::from_secs(5))
}

/// The error of every method that sends the API key.
async fn every_request(client: &QWEDClient) -> Vec<(&'static str, Option<Error>)> {
    vec![
        ("health", client.health().await.err()),
        ("verify", client.verify("q").await.err()),
        ("verify_math", client.verify_math("1").await.err()),
        ("verify_logic", client.verify_logic("q").await.err()),
        ("verify_code", client.verify_code("c", "python").await.err()),
        ("verify_fact", client.verify_fact("c", "d").await.err()),
        ("verify_sql", client.verify_sql("q", "s", "d").await.err()),
        ("verify_batch", client.verify_batch(vec![]).await.err()),
    ]
}

const ELSEWHERE: [&str; 6] = [
    "http://qwed.example.com",
    "http://10.0.0.5:8000",
    concat!("http://localhost", "@qwed.example.com"),
    "http:qwed.example.com",
    "http://localhost.evil.example",
    " HTTP://QWED.example.com/",
];

#[tokio::test]
async fn nothing_is_sent_in_the_clear_to_another_machine() {
    let (proxied, _guard) = proxy().await;
    for base in ELSEWHERE
        .into_iter()
        .chain(["http:/", "http://", "https:/", "https://", "https:", ""])
    {
        for (name, error) in every_request(&client(base)).await {
            assert!(
                matches!(error, Some(Error::InsecureTransport(_))),
                "{base:?} {name}: {error:?}"
            );
        }
    }
    assert_eq!(*proxied.lock().unwrap(), Vec::<String>::new());
}

#[tokio::test]
async fn the_option_opens_plain_http_for_requests_and_not_for_the_keys() {
    let (proxied, _guard) = proxy().await;
    for base in ELSEWHERE {
        let client = client(base).with_allow_insecure_http();
        for (name, error) in every_request(&client).await {
            // Only what the answer is: the proxy gives every route the same.
            assert!(
                !matches!(error, Some(Error::InsecureTransport(_) | Error::Http(_))),
                "{base:?} {name}: {error:?}"
            );
        }
        let sent = std::mem::take(&mut *proxied.lock().unwrap());
        assert_eq!(sent.len(), 8, "{base:?}");
        assert!(
            sent.iter().all(|request| request.contains("the-key")),
            "{base:?}"
        );

        let keys = client.get_jwks(true).await;
        assert!(
            matches!(keys, Err(AttestationError::KeysUnavailable(_))),
            "{base:?}"
        );
        assert!(
            proxied.lock().unwrap().is_empty(),
            "{base:?}: the keys were asked for"
        );
    }
    for base in ["http:/", "https:/", "https://", "ftp://localhost", ""] {
        for (name, error) in every_request(&client(base).with_allow_insecure_http()).await {
            assert!(
                matches!(error, Some(Error::InsecureTransport(_))),
                "{base:?} {name}: {error:?}"
            );
        }
    }
    assert!(proxied.lock().unwrap().is_empty());
}

#[tokio::test]
async fn requests_to_this_machine_do_not_go_to_the_proxy() {
    let (proxied, _guard) = proxy().await;
    let (address, sent) = server(HERE, ok()).unwrap();
    let port = address.port();
    let mut here = vec![];
    for host in ["localhost", "LOCALHOST", "127.0.0.1", "127.1", "2130706433"] {
        here.push((format!("http://{host}:{port}"), sent.clone()));
    }
    here.push((format!("http:localhost:{port}/"), sent.clone()));
    if let Some((address, sent)) = server(IpAddr::V6(Ipv6Addr::LOCALHOST), ok()) {
        here.push((format!("http://{address}"), sent));
    }
    for (base, sent) in here {
        for client in [client(&base), client(&base).with_allow_insecure_http()] {
            let _ = every_request(&client).await;
            client.get_jwks(true).await.unwrap();
            let sent = std::mem::take(&mut *sent.lock().unwrap());
            assert_eq!(sent.len(), 9, "{base}");
            assert_eq!(
                sent.iter()
                    .filter(|request| request.contains("the-key"))
                    .count(),
                8,
                "{base}"
            );
        }
    }
    assert_eq!(*proxied.lock().unwrap(), Vec::<String>::new());
}

#[tokio::test]
async fn https_goes_to_the_host_given_and_still_uses_the_proxy() {
    let (proxied, _guard) = proxy().await;
    for (base, host) in [
        ("https://qwed.example.com", "qwed.example.com:443"),
        ("https://qwed.example.com:/v1/", "qwed.example.com:443"),
        ("HTTPS://10.0.0.5:8443", "10.0.0.5:8443"),
        ("https://localhost:8443", "localhost:8443"),
    ] {
        let error = client(base).health().await.unwrap_err();
        assert!(matches!(error, Error::Http(_)), "{base}: {error:?}");
        let sent = std::mem::take(&mut *proxied.lock().unwrap());
        // The proxy is asked for a tunnel, and sees no key.
        assert!(!sent.is_empty(), "{base}");
        for request in sent {
            assert!(
                request.starts_with(&format!("CONNECT {host} ")) && !request.contains("the-key"),
                "{base}: {request}"
            );
        }
    }
}

#[tokio::test]
async fn a_redirect_is_an_error_and_nothing_is_sent_on() {
    let (proxied, _guard) = proxy().await;
    let (elsewhere, sent_on) = server(HERE, ok()).unwrap();
    for status in [301, 302, 303, 307, 308] {
        for location in [
            format!("\r\nlocation: http://localhost:{}/x", elsewhere.port()),
            "\r\nlocation: http://qwed.example.com/x".into(),
            "\r\nlocation: https://qwed.example.com/x".into(),
            "\r\nlocation: /x".into(),
            // Not a URL, empty, and none at all.
            "\r\nlocation: http://[::1".into(),
            "\r\nlocation: ".into(),
            String::new(),
        ] {
            let answer = format!(
                "HTTP/1.1 {status} X{location}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
            );
            let (address, sent) = server(HERE, answer).unwrap();
            for client in [
                client(&format!("http://{address}")),
                client(&format!("http://{address}")).with_allow_insecure_http(),
            ] {
                for (name, error) in every_request(&client).await {
                    match error {
                        Some(Error::Api { code, message }) => {
                            assert_eq!(code, "QWED-TRANSPORT-002", "{status}{location:?} {name}");
                            assert!(message.contains(&status.to_string()), "{message}");
                        }
                        other => panic!("{status}{location:?} {name}: {other:?}"),
                    }
                }
                let keys = client.get_jwks(true).await;
                assert!(
                    matches!(keys, Err(AttestationError::KeysUnavailable(_))),
                    "{status}{location:?}"
                );
                assert_eq!(
                    std::mem::take(&mut *sent.lock().unwrap()).len(),
                    9,
                    "{status}{location:?}"
                );
            }
        }
    }
    assert!(sent_on.lock().unwrap().is_empty());
    assert!(proxied.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_timeout_still_ends_a_request() {
    let (_proxied, _guard) = proxy().await;
    // Accepts connections, and never answers.
    let silent = TcpListener::bind((HERE, 0)).unwrap();
    let base = format!("http://{}", silent.local_addr().unwrap());
    let client = QWEDClient::with_options("the-key", base, Duration::from_millis(50));
    match client.health().await {
        Err(Error::Http(error)) => assert!(error.is_timeout(), "{error:?}"),
        other => panic!("{other:?}"),
    }
}
