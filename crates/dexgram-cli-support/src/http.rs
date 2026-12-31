//! Blocking HTTP transport for the shared `DexGram` API.

use std::env;
use std::error::Error;
use std::fmt;
use std::io::Read;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use dexgram_core::{Request, Transport, check_health};
use reqwest::{Proxy, Url, blocking::Client, redirect::Policy};
use ring::digest::{SHA256, digest};

pub const DEFAULT_ORIGIN: &str = "https://prod-internalapi.dexgram.app";

/// Bind stored accounts to the canonical API origin without storing its URL.
/// A missing ID always means the built-in API, even with environment overrides.
#[must_use]
pub fn api_id(origin: &str) -> Option<String> {
    use std::fmt::Write;
    (origin != DEFAULT_ORIGIN).then(|| {
        let mut id = String::with_capacity(64);
        for byte in digest(&SHA256, origin.as_bytes()).as_ref() {
            write!(id, "{byte:02x}").expect("writing to a String is infallible");
        }
        id
    })
}

#[derive(Clone)]
pub struct HttpTransport {
    origin: Url,
    client: Client,
    via_proxy: bool,
}

fn parse_origin(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).context("Invalid DexGram API origin.")?;
    // Url normalizes dot segments and missing or extra slashes during parsing.
    let origin_only = raw
        .split_once("://")
        .is_some_and(|(_, rest)| !rest.strip_suffix('/').unwrap_or(rest).contains('/'));
    let secure =
        url.scheme() == "https" || (url.scheme() == "http" && url.host_str() == Some("127.0.0.1"));
    ensure!(
        secure
            && origin_only
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && url.path() == "/"
            && !raw.contains(['@', '\\'])
            && !raw.chars().any(|c| c.is_whitespace() || c.is_control()),
        "DEXGRAM_BACKEND_URL must be an HTTPS origin without a path. HTTP is only allowed on 127.0.0.1."
    );
    Ok(url)
}

pub fn http_builder() -> reqwest::blocking::ClientBuilder {
    Client::builder()
        .user_agent(concat!("dexgram-vpn/", env!("CARGO_PKG_VERSION")))
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(20))
        .no_proxy()
}

fn http_client(proxy_port: Option<u16>) -> Result<Client> {
    let mut builder = http_builder();
    if let Some(port) = proxy_port {
        // This client has no session or direct route, even when NO_PROXY is set.
        builder = builder.proxy(Proxy::all(format!("socks5h://127.0.0.1:{port}"))?);
    }
    builder.build().context("Cannot create the HTTP client.")
}

impl HttpTransport {
    /// Validate the configured API before any account prompts.
    ///
    /// # Errors
    /// Rejects legacy pin settings and malformed or insecure origins.
    pub fn configured_origin() -> Result<Url> {
        for key in ["DEXGRAM_PIN_PRIMARY", "DEXGRAM_PIN_BACKUP"] {
            ensure!(
                env::var_os(key).is_none_or(|s| s.is_empty()),
                "{key} is set. The Python client's TLS pinning is unsupported."
            );
        }
        match env::var("DEXGRAM_BACKEND_URL") {
            Ok(value) => parse_origin(&value),
            Err(env::VarError::NotPresent) => parse_origin(DEFAULT_ORIGIN),
            Err(_) => bail!("Invalid DEXGRAM_BACKEND_URL encoding."),
        }
    }

    /// Use `DEXGRAM_BACKEND_URL` if set. Only the loopback address `127.0.0.1`
    /// may use HTTP.
    ///
    /// # Errors
    /// Fails on legacy pin settings, an invalid origin or HTTP client
    /// initialization failure.
    pub fn from_env() -> Result<Self> {
        Self::new(Self::configured_origin()?)
    }

    fn new(origin: Url) -> Result<Self> {
        Ok(Self {
            origin,
            client: http_client(None)?,
            via_proxy: false,
        })
    }

    /// Use the built-in origin regardless of the interactive environment.
    ///
    /// # Errors
    /// Returns an error if HTTP initialization fails.
    pub fn built_in() -> Result<Self> {
        Self::new(parse_origin(DEFAULT_ORIGIN)?)
    }

    /// The validated origin for clients that pin DNS resolution.
    pub fn url(&self) -> &Url {
        &self.origin
    }

    /// Pin DNS resolution while retaining the original TLS hostname.
    ///
    /// # Errors
    /// Rejects a missing hostname, an empty address list or a client build failure.
    pub fn pinned(&self, peers: &[std::net::SocketAddr]) -> Result<Self> {
        let host = self.origin.host_str().context("Missing API hostname.")?;
        ensure!(!peers.is_empty(), "Missing API addresses.");
        Ok(Self {
            origin: self.origin.clone(),
            client: http_builder().resolve_to_addrs(host, peers).build()?,
            via_proxy: false,
        })
    }

    pub fn origin(&self) -> String {
        self.origin.origin().ascii_serialization()
    }

    pub fn is_default_origin(&self) -> bool {
        self.origin() == DEFAULT_ORIGIN
    }

    // Never reuse a TLS connection established for provisioning on the
    // physical interface. This request is anonymous and has no direct retry.
    #[cfg(feature = "foreground")]
    pub(crate) fn check_tun(&self, source: std::net::Ipv4Addr, interface: &str) -> Result<()> {
        let builder = http_builder().local_address(std::net::IpAddr::V4(source));
        #[cfg(target_os = "macos")]
        let builder = builder.interface(interface);
        #[cfg(not(target_os = "macos"))]
        let _ = interface;
        let probe = Self {
            origin: self.origin.clone(),
            client: builder
                .build()
                .context("Cannot create the system tunnel probe.")?,
            via_proxy: false,
        };
        check_health(&probe)
    }

    /// Verify the anonymous health endpoint through the local SOCKS5 listener.
    ///
    /// # Errors
    /// Reports client, proxy, transport and health check failures.
    pub fn check_proxy(&self, port: u16) -> Result<()> {
        let probe = Self {
            origin: self.origin.clone(),
            client: http_client(Some(port))?,
            via_proxy: true,
        };
        probe_health(|| check_health(&probe))
    }
}

// VPN confirmation and local listener startup are asynchronous.
// Only retry the GET when the local port is still unavailable.
// Never replay authentication or device registration.
fn probe_health<T>(mut get: impl FnMut() -> Result<T>) -> Result<T> {
    for delay_ms in [100, 200, 400, 800] {
        match get() {
            Err(error)
                if matches!(
                    error.downcast_ref::<NetworkIssue>(),
                    Some(NetworkIssue::LocalPort)
                ) =>
            {
                std::thread::sleep(Duration::from_millis(delay_ms));
            }
            other => return other,
        }
    }
    get()
}

#[derive(Debug, PartialEq, Eq)]
enum NetworkIssue {
    LocalPort,
    Message(&'static str),
}

impl fmt::Display for NetworkIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::LocalPort => "cannot reach the local SOCKS5 proxy port",
            Self::Message(msg) => msg,
        })
    }
}

impl Error for NetworkIssue {}

fn socks_issue(reason: &str) -> NetworkIssue {
    use NetworkIssue::{LocalPort, Message};
    match reason {
        "failed to create underlying connection" => LocalPort,
        "general server failure" => Message("SOCKS5 proxy reported a general failure (01)"),
        "connection not allowed" => Message("connection blocked by the SOCKS5 proxy (02)"),
        "network unreachable" => Message("network unreachable through SOCKS5 (03)"),
        "host unreachable" => Message("DexGram host unreachable through SOCKS5 (04)"),
        "connection refused" => Message("connection to DexGram refused through SOCKS5 (05)"),
        "ttl expired" => Message("SOCKS5 TTL expired (06)"),
        "command not supported" => Message("SOCKS5 proxy does not support CONNECT (07)"),
        "address type not supported" => Message("address type rejected by the SOCKS5 proxy (08)"),
        "io error during socks handshake" => Message("SOCKS5 handshake interrupted"),
        "failed parsing server response" => Message("invalid SOCKS5 response"),
        _ => Message("SOCKS5 handshake failed"),
    }
}

// reqwest reports both SOCKS and TLS failures as is_connect().
// Keep recognized causes only. Never display raw network messages.
fn connection_issue(error: &(dyn Error + 'static), proxy: bool) -> NetworkIssue {
    use NetworkIssue::Message;

    let mut cause = Some(error);
    while let Some(current) = cause {
        let mut text = current.to_string();
        text.make_ascii_lowercase();
        if proxy {
            if let Some(reason) = text.strip_prefix("socks error: ") {
                return socks_issue(reason);
            }
        }
        if text.contains("invalid peer certificate") || text.contains("certificate verify failed") {
            return Message("DexGram API TLS certificate rejected");
        }
        if text.contains("tls handshake") || text.contains("received fatal alert") {
            return Message("TLS handshake with the DexGram API interrupted");
        }
        if !proxy
            && (text.contains("dns error")
                || text.contains("failed to lookup address")
                || text.contains("temporary failure in name resolution")
                || text.contains("name or service not known"))
        {
            return Message(
                "cannot resolve the DexGram API hostname. Check the system DNS settings",
            );
        }
        if let Some(io) = current.downcast_ref::<std::io::Error>() {
            use std::io::ErrorKind;
            match io.kind() {
                ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable if !proxy => {
                    return Message("no network route to the DexGram API");
                }
                ErrorKind::PermissionDenied => {
                    return Message("connection blocked by the system");
                }
                ErrorKind::ConnectionReset => {
                    return Message("connection reset by peer");
                }
                ErrorKind::UnexpectedEof => return Message("connection closed prematurely"),
                ErrorKind::ConnectionRefused if !proxy => {
                    return Message("connection to the DexGram API refused");
                }
                _ => {}
            }
        }
        cause = current.source();
    }
    if proxy {
        Message("cannot reach the DexGram API through SOCKS5")
    } else {
        Message("cannot reach the DexGram API")
    }
}

impl HttpTransport {
    fn request(&self, request: &Request<'_>) -> Result<reqwest::blocking::Request> {
        let path = request.path();
        let url = self.origin.join(path)?;
        let mut req = match request.body() {
            Some(body) => self.client.post(url).json(&body),
            None => self.client.get(url),
        };
        if let Some(token) = request.bearer() {
            req = req.bearer_auth(token);
        }
        req.build()
            .map_err(|_| anyhow::anyhow!("{path} — invalid request."))
    }
}

impl Transport for HttpTransport {
    fn send(&self, request: &Request<'_>) -> Result<(u16, impl Read)> {
        let req = self.request(request)?;
        let response = self
            .client
            .execute(req)
            .map_err(|error| {
                if error.is_timeout() {
                    NetworkIssue::Message("request timed out")
                } else if error.is_connect() {
                    connection_issue(&error, self.via_proxy)
                } else {
                    NetworkIssue::Message("HTTP request failed")
                }
            })
            .with_context(|| format!("Request to {}", request.path()))?;
        Ok((response.status().as_u16(), response))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dexgram_core::{Account, DeviceFingerprint};
    use serde_json::{Value, json};

    const ACCOUNT: &str = "0123456789012345";
    const JWT: &str = "demo.fake.signature";

    #[test]
    fn real_http_requests_keep_the_account_and_jwt_out_of_the_url() {
        let api = HttpTransport {
            origin: parse_origin("https://api.test").unwrap(),
            client: http_client(None).unwrap(),
            via_proxy: false,
        };
        let login = api
            .request(&Request::Login(&Account::parse(ACCOUNT).unwrap()))
            .unwrap();
        assert_eq!(login.method(), reqwest::Method::POST);
        assert_eq!(login.url().as_str(), "https://api.test/v1/auth/account-id");
        assert_eq!(login.headers()["content-type"], "application/json");
        assert!(!login.headers().contains_key("authorization"));
        let body = login.body().unwrap().as_bytes().unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(body).unwrap(),
            json!({"accountId":ACCOUNT})
        );
        let list = api.request(&Request::Servers { bearer: JWT }).unwrap();
        assert_eq!(list.method(), reqwest::Method::GET);
        assert_eq!(list.headers()["authorization"], format!("Bearer {JWT}"));
        assert!(list.headers()["authorization"].is_sensitive());
        assert!(list.url().query().is_none());
        let health = api.request(&Request::Health).unwrap();
        assert!(health.body().is_none());
        assert!(!health.headers().contains_key("authorization"));
        assert!(
            api.request(&Request::Token {
                bearer: "bad\nvalue",
                device: &DeviceFingerprint::parse("ffa81a79-4059-4a56-a4bc-1a66e9bd73fd").unwrap(),
            })
            .is_err()
        );
    }

    #[test]
    fn connector_errors_distinguish_dns_and_routes_without_printing_private_data() {
        use std::io::{Error, ErrorKind};
        for reason in [
            "dns error: private-hostname",
            "failed to lookup address information: private-hostname",
            "temporary failure in name resolution",
        ] {
            let message = connection_issue(&Error::other(reason), false).to_string();
            assert!(message.contains("DNS"));
            assert!(!message.contains("private-hostname"));
        }
        for kind in [ErrorKind::NetworkUnreachable, ErrorKind::HostUnreachable] {
            let message = connection_issue(&Error::from(kind), false).to_string();
            assert!(message.contains("network route"));
        }
        assert!(
            !connection_issue(&Error::other("dns error"), true)
                .to_string()
                .contains("system DNS")
        );
    }

    #[test]
    fn socks_replies_are_distinct_from_tls_and_never_echo_unknown_errors() {
        let classify = |description: &'static str| {
            connection_issue(&std::io::Error::other(description), true).to_string()
        };
        assert!(
            classify("SOCKS error: failed to create underlying connection").contains("proxy port")
        );
        for (reason, code) in [
            ("general server failure", "(01)"),
            ("connection not allowed", "(02)"),
            ("network unreachable", "(03)"),
            ("ttl expired", "(06)"),
            ("command not supported", "(07)"),
            ("address type not supported", "(08)"),
        ] {
            let issue = std::io::Error::other(format!("SOCKS error: {reason}"));
            assert!(connection_issue(&issue, true).to_string().contains(code));
            assert!(!connection_issue(&issue, false).to_string().contains(code));
        }
        assert!(classify("SOCKS error: host unreachable").contains("(04)"));
        assert!(classify("SOCKS error: connection refused").contains("(05)"));
        assert!(classify("SOCKS error: io error during SOCKS handshake").contains("handshake"));
        assert!(classify("invalid peer certificate: UnknownIssuer").contains("TLS certificate"));
        assert!(!classify("connection failed").contains("certificate"));
        for raw in ["SOCKS error: private-data", "private-data"] {
            assert!(!classify(raw).contains("private-data"));
        }
    }

    #[test]
    fn health_retries_only_the_local_listener_race() {
        let mut attempts = 0;
        let reply = probe_health(|| {
            attempts += 1;
            if attempts == 1 {
                Err(NetworkIssue::LocalPort).context("Request to /health")
            } else {
                Ok("ok")
            }
        });
        assert_eq!(reply.unwrap(), "ok");
        assert_eq!(attempts, 2);

        attempts = 0;
        let reply: Result<()> = probe_health(|| {
            attempts += 1;
            Err(NetworkIssue::Message("certificate rejected")).context("Request to /health")
        });
        assert!(reply.is_err());
        assert_eq!(attempts, 1);
    }

    #[test]
    #[cfg(feature = "foreground")]
    #[ignore = "requires a TCP socket on 127.0.0.1"]
    fn tun_probe_is_anonymous_and_never_retries_with_an_unbound_source() -> Result<()> {
        use std::io::{BufRead, BufReader, Write};
        use std::net::{Ipv4Addr, TcpListener};

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let api = HttpTransport::new(parse_origin(&format!("http://{}", listener.local_addr()?))?)?;
        // A nonlocal source cannot reach the listener. A direct retry would
        // leave a connection queued even if the request eventually timed out.
        listener.set_nonblocking(true)?;
        let error = api
            .check_tun(Ipv4Addr::new(192, 0, 2, 1), "lo0")
            .unwrap_err();
        assert!(!format!("{error:#}").contains("SOCKS"));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        listener.set_nonblocking(false)?;
        let peer = std::thread::spawn(move || -> Result<()> {
            let (mut stream, source) = listener.accept()?;
            assert_eq!(source.ip(), Ipv4Addr::LOCALHOST);
            stream.set_read_timeout(Some(Duration::from_secs(3)))?;
            let mut lines = BufReader::new(&stream).lines();
            assert_eq!(lines.next().unwrap()?, "GET /health HTTP/1.1");
            for line in lines {
                let line = line?;
                if line.is_empty() {
                    break;
                }
                assert!(!line.to_ascii_lowercase().contains("authorization:"));
            }
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"status\":\"ok\"}")?;
            Ok(())
        });
        api.check_tun(Ipv4Addr::LOCALHOST, "lo0")?;
        peer.join().unwrap()
    }

    #[test]
    #[ignore = "requires a TCP socket on 127.0.0.1"]
    fn health_reaches_socks_with_remote_dns_and_no_authorization() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        // Use an intentionally unresolvable name. The SOCKS server responds locally.
        let api = HttpTransport {
            origin: Url::parse("http://api.example.invalid/").unwrap(),
            client: http_client(None).unwrap(),
            via_proxy: false,
        };
        let proxy = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut hello = [0; 3];
            stream.read_exact(&mut hello).unwrap();
            assert_eq!(hello, [5, 1, 0]);
            stream.write_all(&[5, 0]).unwrap();
            let mut connect = [0; 5];
            stream.read_exact(&mut connect).unwrap();
            assert_eq!(&connect[..4], &[5, 1, 0, 3]);
            let mut host = vec![0; connect[4] as usize];
            stream.read_exact(&mut host).unwrap();
            assert_eq!(host, b"api.example.invalid");
            let mut destination = [0; 2];
            stream.read_exact(&mut destination).unwrap();
            assert_eq!(u16::from_be_bytes(destination), 80);
            stream
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
                .unwrap();
            let mut lines = BufReader::new(&stream).lines();
            assert_eq!(lines.next().unwrap().unwrap(), "GET /health HTTP/1.1");
            for line in lines {
                let line = line.unwrap();
                if line.is_empty() {
                    break;
                }
                assert!(!line.to_ascii_lowercase().contains("authorization:"));
            }
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"status\":\"ok\"}").unwrap();
        });
        api.check_proxy(port).unwrap();
        proxy.join().unwrap();
    }

    #[test]
    fn backend_must_be_an_origin() {
        for good in [
            DEFAULT_ORIGIN,
            "https://vpn.test:8443/",
            "http://127.0.0.1:8000",
        ] {
            assert!(parse_origin(good).is_ok());
        }
        for bad in [
            "http://vpn.test",
            "https://user:pass@vpn.test",
            "https://vpn.test/a",
            "https://vpn.test/a/..",
            "https://vpn.test/.",
            "https://vpn.test/\u{1b}",
            "https:///vpn.test",
            "https://vpn.test?data",
            "https://vpn.test/#bad",
            "file:///etc/hosts",
            "http://127.0.0.1.example.org",
        ] {
            assert!(parse_origin(bad).is_err(), "{bad:?}");
        }
    }
}
