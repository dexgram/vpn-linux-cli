use std::env;
use std::error::Error;
use std::fmt;
use std::io::Read;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use reqwest::{Proxy, Url, blocking::Client, redirect::Policy};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::catalog::{Catalog, Credentials, Server};
use crate::dns::bootstrap;
use crate::firewall::Protection;
use crate::{DeviceFingerprint, Selection};

pub(crate) const DEFAULT_ORIGIN: &str = "https://prod-internalapi.dexgram.app";
const MAX_RESPONSE: u64 = 4 * 1024 * 1024;
const LOGIN: &str = "/v1/auth/account-id";
const SERVERS: &str = "/v1/vpn/servers";
const TOKEN: &str = "/v1/vpn/token";
const LOGOUT: &str = "/v1/auth/logout";
const HEALTH: &str = "/health";

#[derive(Clone)]
pub struct Backend {
    origin: Url,
    client: Client,
}

pub struct Access {
    pub server: Server,
    pub alternate: Option<Server>,
    pub credentials: Credentials,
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

pub(crate) fn http_builder() -> reqwest::blocking::ClientBuilder {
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

impl Backend {
    /// Only the root-owned, protected TUN path needs a pinned resolution.
    /// Reuse it for login, provisioning and logout, keeping TLS verification.
    pub(crate) fn protected(&self, guard: &mut Protection, ipv4_only: bool) -> Result<Self> {
        let host = self.origin.host_str().context("Missing API hostname.")?;
        let port = self
            .origin
            .port_or_known_default()
            .context("Missing API port.")?;
        let peers = bootstrap::resolve(guard, host, port, ipv4_only)?;
        let builder = http_builder().resolve_to_addrs(host, &peers);
        guard.api(peers)?;
        let client = builder.build()?;
        Ok(Self {
            origin: self.origin.clone(),
            client,
        })
    }

    fn configured_origin() -> Result<Url> {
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

    fn service_origin() -> Result<Url> {
        let origin = Self::configured_origin()?;
        ensure!(
            origin.origin().ascii_serialization() == DEFAULT_ORIGIN,
            "The service only uses the built-in API. Unset DEXGRAM_BACKEND_URL."
        );
        Ok(origin)
    }

    /// Validate the service environment without creating an HTTP client.
    ///
    /// # Errors
    /// Rejects a custom service origin, malformed configuration or legacy pin
    /// settings.
    pub fn check_service_env() -> Result<()> {
        Self::service_origin().map(drop)
    }

    /// Use the built-in origin for the system service.
    ///
    /// # Errors
    /// Propagates [`Self::check_service_env`] and HTTP client initialization
    /// errors.
    pub fn for_service() -> Result<Self> {
        Self::new(Self::service_origin()?)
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
        })
    }

    pub fn origin(&self) -> String {
        self.origin.origin().ascii_serialization()
    }

    pub fn is_default_origin(&self) -> bool {
        self.origin() == DEFAULT_ORIGIN
    }

    pub(crate) fn check_proxy(&self, port: u16) -> Result<()> {
        let probe = Self {
            origin: self.origin.clone(),
            client: http_client(Some(port))?,
        };
        let body = probe_health(|| probe.send(HEALTH, None, None))?;
        let health: Health = decode(&body, HEALTH)?;
        ensure!(
            health.status == "ok",
            "DexGram /health returned an unexpected status."
        );
        Ok(())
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

// A body indicates POST. Only the catalog and /health use GET.
pub trait Transport {
    fn send(
        &self,
        path: &str,
        bearer: Option<&str>,
        body: Option<Value>,
    ) -> Result<Zeroizing<Vec<u8>>>;
}

impl Backend {
    fn request(
        &self,
        path: &str,
        bearer: Option<&str>,
        body: Option<Value>,
    ) -> Result<reqwest::blocking::Request> {
        let url = self.origin.join(path)?;
        let mut req = match body {
            Some(body) => self.client.post(url).json(&body),
            None => self.client.get(url),
        };
        if let Some(token) = bearer {
            req = req.bearer_auth(token);
        }
        req.build()
            .map_err(|_| anyhow::anyhow!("{path} — invalid request."))
    }
}

impl Transport for Backend {
    fn send(
        &self,
        path: &str,
        bearer: Option<&str>,
        body: Option<Value>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let req = self.request(path, bearer, body)?;
        let response = self
            .client
            .execute(req)
            .map_err(|error| {
                if error.is_timeout() {
                    NetworkIssue::Message("request timed out")
                } else if error.is_connect() {
                    connection_issue(&error, path == HEALTH)
                } else {
                    NetworkIssue::Message("HTTP request failed")
                }
            })
            .with_context(|| format!("Request to {path}"))?;
        read_response(path, response.status().as_u16(), response)
    }
}

/// A persistent account or device problem. Retrying in a loop can trigger
/// rate limits and cannot correct the supplied credentials.
#[derive(Debug)]
pub struct AccountRejected(String);

impl fmt::Display for AccountRejected {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(&self.0)
    }
}

impl Error for AccountRejected {}

fn read_response(path: &str, status: u16, response: impl Read) -> Result<Zeroizing<Vec<u8>>> {
    if status != 200 {
        let reason = match status {
            300..=399 => "redirect rejected",
            401 => "account rejected or session expired",
            402 => "an active DexGram subscription is required",
            403 => "access denied",
            404 => "endpoint not found",
            409 => "device registration conflict",
            422 => "request format rejected",
            429 => "too many requests, try again later",
            502 => "VPN provider unavailable",
            503 => "service unavailable",
            _ => "unexpected response",
        };
        let message = format!("{path} — HTTP {status} — {reason}.");
        if (status == 401 && path == LOGIN) || matches!(status, 402 | 403 | 409 | 422) {
            return Err(AccountRejected(message).into());
        }
        bail!(message);
    }
    let mut data = Zeroizing::new(Vec::new());
    response
        .take(MAX_RESPONSE + 1)
        .read_to_end(&mut data)
        .map_err(|_| anyhow::anyhow!("{path} — incomplete response."))?;
    ensure!(
        (data.len() as u64) <= MAX_RESPONSE,
        "{path} — response too large."
    );
    Ok(data)
}

fn decode<T: DeserializeOwned>(bytes: &[u8], route: &str) -> Result<T> {
    // Deserialization errors can contain values supplied by the server.
    serde_json::from_slice(bytes).map_err(|_| anyhow::anyhow!("{route} — invalid JSON response."))
}

#[derive(Deserialize)]
struct Login {
    token: String,
}

#[derive(Deserialize)]
struct Servers {
    servers: Vec<Value>,
}

#[derive(Deserialize)]
struct VpnToken {
    status: String,
    plan: Option<String>,
    credentials: Credentials,
}

#[derive(Deserialize)]
struct Health {
    status: String,
}

pub struct Session<'a, T: Transport> {
    api: &'a T,
    bearer: Zeroizing<String>,
}

impl<'a, T: Transport> Session<'a, T> {
    pub fn login(api: &'a T, account: &str) -> Result<Self> {
        let body = json!({"accountId": account});
        let login: Login = decode(&api.send(LOGIN, None, Some(body))?, LOGIN)?;
        let bearer = Zeroizing::new(login.token);
        ensure!(
            !bearer.is_empty()
                && bearer
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-._~".contains(&c)),
            "Invalid DexGram session token."
        );
        Ok(Self { api, bearer })
    }

    pub fn catalog(&self, selection: &Selection) -> Result<Catalog> {
        let data = self.api.send(SERVERS, Some(&self.bearer), None)?;
        let response: Servers = decode(&data, SERVERS)?;
        Catalog::parse(response.servers, selection)
    }

    pub fn provision<'s>(
        &self,
        candidates: impl Iterator<Item = &'s Server>,
        load_device: impl FnOnce() -> Result<DeviceFingerprint>,
    ) -> Result<Access> {
        // /token registers or updates the device in a single request.
        let device = load_device()?;
        let body = json!({"deviceFingerprint": device.as_str()});
        let data = self.api.send(TOKEN, Some(&self.bearer), Some(body))?;
        let vpn: VpnToken = decode(&data, TOKEN)?;
        ensure!(
            vpn.status.eq_ignore_ascii_case("active"),
            AccountRejected("Inactive VPN credentials.".into())
        );
        vpn.credentials.validate()?;
        let full = vpn.plan.is_some_and(|p| p.eq_ignore_ascii_case("full"));
        let (server, alternate) = Catalog::choose(candidates, full)?;
        Ok(Access {
            server,
            alternate,
            credentials: vpn.credentials,
        })
    }
}

impl<T: Transport> Drop for Session<'_, T> {
    fn drop(&mut self) {
        // Only close this API session. VPN credentials are shared.
        if self
            .api
            .send(LOGOUT, Some(&self.bearer), Some(json!({})))
            .is_err()
        {
            crate::warn("API logout was not confirmed.");
        }
    }
}

#[cfg(test)]
pub fn test_access() -> Access {
    let server = serde_json::from_value(json!({
        "country": "FR", "city": "Paris", "domain": "paris.test",
        "ipv4": "192.0.2.1", "ipv6": "2001:db8::1"
    }))
    .unwrap();
    Access {
        server,
        alternate: None,
        credentials: Credentials {
            username: "user-example".into(),
            password: "p@ss\"word\\#_test".into(),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;
    use crate::device::tests::StateDir;

    const ACCOUNT: &str = "0123456789012345";
    const JWT: &str = "demo.fake.signature";

    struct Mock {
        history: RefCell<Vec<String>>,
        devices: RefCell<Vec<String>>,
        token: Value,
    }

    impl Default for Mock {
        fn default() -> Self {
            Self {
                history: RefCell::default(),
                devices: RefCell::default(),
                token: json!({
                    "status": "active", "plan": "full", "tokenId": 1,
                    "credentials": {"username":"test-user","password":"test-pass","hash":"sdk-only"}
                }),
            }
        }
    }

    impl Transport for Mock {
        fn send(
            &self,
            path: &str,
            bearer: Option<&str>,
            body: Option<Value>,
        ) -> Result<Zeroizing<Vec<u8>>> {
            self.history.borrow_mut().push(path.into());
            assert_eq!(bearer, (path != LOGIN).then_some(JWT));
            let reply = match path {
                LOGIN => {
                    assert_eq!(body, Some(json!({"accountId": ACCOUNT})));
                    json!({"token":JWT, "expiresInSeconds":86400,"tokenType":"Bearer"})
                }
                SERVERS => {
                    assert!(body.is_none());
                    json!({"servers":[{"country":"FR","city":"Paris","domain":"paris.test",
                        "ipv4":"192.0.2.1","ipv6":null,"loadRate":7,"premiumOnly":true}]})
                }
                TOKEN => {
                    let body = body.unwrap();
                    let device = body["deviceFingerprint"].as_str().unwrap();
                    assert_eq!(body.as_object().unwrap().len(), 1);
                    assert_eq!(device.len(), 36);
                    self.devices.borrow_mut().push(device.to_owned());
                    self.token.clone()
                }
                LOGOUT => {
                    assert_eq!(body, Some(json!({})));
                    json!({"success":true})
                }
                _ => panic!("Unexpected route {path}"),
            };
            Ok(Zeroizing::new(serde_json::to_vec(&reply)?))
        }
    }

    fn provision(api: &Mock, state: &StateDir) -> Result<Access> {
        let session = Session::login(api, ACCOUNT)?;
        let all = Selection::default();
        let catalog = session.catalog(&all)?;
        session.provision(catalog.candidates(&all)?, || state.load())
    }

    #[test]
    fn list_and_empty_selection_never_issue_credentials() {
        for country in ["FR", "DE"] {
            let api = Mock::default();
            let session = Session::login(&api, ACCOUNT).unwrap();
            let selection = Selection {
                country: Some(country.into()),
                ..Default::default()
            };
            assert_eq!(session.catalog(&selection).is_ok(), country == "FR");
            drop(session);
            assert_eq!(*api.history.borrow(), [LOGIN, SERVERS, LOGOUT]);
            assert!(api.devices.borrow().is_empty());
        }
    }

    #[test]
    fn vpn_reuses_the_installation_across_two_api_sessions() {
        let api = Mock::default();
        let state = StateDir::new();
        let access = provision(&api, &state).unwrap();
        assert_eq!(access.server.domain, "paris.test");
        assert_eq!(access.credentials.username, "test-user");
        assert_eq!(access.credentials.password, "test-pass");
        assert_eq!(*api.history.borrow(), [LOGIN, SERVERS, TOKEN, LOGOUT]);
        provision(&api, &state).unwrap();
        assert_eq!(
            *api.history.borrow(),
            [LOGIN, SERVERS, TOKEN, LOGOUT, LOGIN, SERVERS, TOKEN, LOGOUT]
        );
        let ids = api.devices.borrow();
        assert_eq!(ids.len(), 2);
        assert_eq!(ids[0], ids[1]);
        assert_eq!(ids[0], state.load().unwrap().as_str());
    }

    #[test]
    fn no_device_lookup_or_token_request_for_a_missing_destination() {
        let api = Mock::default();
        let session = Session::login(&api, ACCOUNT).unwrap();
        let catalog = session.catalog(&Selection::default()).unwrap();
        let absent = Selection {
            country: Some("DE".into()),
            ..Default::default()
        };
        let result = catalog
            .candidates(&absent)
            .and_then(|matches| session.provision(matches, || panic!("unexpected device lookup")));
        assert!(
            result
                .err()
                .unwrap()
                .to_string()
                .contains("No matching servers")
        );
        drop(session);
        assert_eq!(*api.history.borrow(), [LOGIN, SERVERS, LOGOUT]);
    }

    #[test]
    fn damaged_state_never_registers_a_replacement_device() {
        let api = Mock::default();
        let state = StateDir::new();
        state.load().unwrap();
        std::fs::write(state.file(), "private-bad-id").unwrap();
        let err = provision(&api, &state).err().unwrap();
        assert!(!format!("{err:#}").contains("private-bad-id"));
        assert_eq!(*api.history.borrow(), [LOGIN, SERVERS, LOGOUT]);
        assert!(api.devices.borrow().is_empty());
    }

    #[test]
    fn bad_vpn_reply_still_logs_out_and_does_not_disclose_values() {
        for (field, value) in [
            ("status", json!("revoked")),
            ("plan", json!(null)),
            ("plan", json!("limited")),
            (
                "credentials",
                json!({"username":"secret","password":"\nsecret"}),
            ),
            ("credentials", json!("secret")),
        ] {
            let mut api = Mock::default();
            api.token[field] = value;
            let err = provision(&api, &StateDir::new()).err().unwrap();
            assert!(!format!("{err:#}").contains("secret"));
            assert_eq!(*api.history.borrow(), [LOGIN, SERVERS, TOKEN, LOGOUT]);
        }
    }

    #[test]
    fn real_http_requests_keep_the_account_and_jwt_out_of_the_url() {
        let api = Backend {
            origin: parse_origin("https://api.test").unwrap(),
            client: http_client(None).unwrap(),
        };
        let login = api
            .request(LOGIN, None, Some(json!({"accountId":ACCOUNT})))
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
        let list = api.request(SERVERS, Some(JWT), None).unwrap();
        assert_eq!(list.method(), reqwest::Method::GET);
        assert_eq!(list.headers()["authorization"], format!("Bearer {JWT}"));
        assert!(list.headers()["authorization"].is_sensitive());
        assert!(list.url().query().is_none());
        let health = api.request(HEALTH, None, None).unwrap();
        assert!(health.body().is_none());
        assert!(!health.headers().contains_key("authorization"));
        assert!(
            api.request(TOKEN, Some("bad\nvalue"), Some(json!({})))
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
    fn service_retries_network_errors_but_not_account_rejections() {
        for (path, status, permanent) in [
            (LOGIN, 401, true),
            (TOKEN, 401, false),
            (TOKEN, 402, true),
            (LOGIN, 429, false),
            (SERVERS, 503, false),
        ] {
            let err = read_response(path, status, b"private".as_slice())
                .unwrap_err()
                .context("test");
            assert_eq!(err.is::<AccountRejected>(), permanent);
            assert!(!format!("{err:#}").contains("private"));
        }
    }

    #[test]
    fn invalid_or_oversized_replies_are_not_echoed() {
        for code in [301, 401, 402, 403, 429, 502, 503] {
            let err = read_response(TOKEN, code, b"secret".as_slice())
                .unwrap_err()
                .to_string();
            assert!(err.contains(&code.to_string()));
            assert!(!err.contains("secret"));
        }
        let big = std::io::repeat(0).take(MAX_RESPONSE + 1);
        assert!(read_response(SERVERS, 200, big).is_err());
        assert!(read_response(SERVERS, 200, std::io::repeat(0).take(MAX_RESPONSE)).is_ok());
    }

    #[test]
    #[ignore = "requires a TCP socket on 127.0.0.1"]
    fn health_reaches_socks_with_remote_dns_and_no_authorization() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        // Use an intentionally unresolvable name. The SOCKS server responds locally.
        let api = Backend {
            origin: Url::parse("http://api.example.invalid/").unwrap(),
            client: http_client(None).unwrap(),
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
