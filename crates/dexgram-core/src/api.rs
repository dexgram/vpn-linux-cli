//! `DexGram` API contract. A transport performs one request at a time.
//! Secrets are never included in the catalog or in error messages.

use std::error::Error;
use std::fmt;
use std::io::Read;

use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use crate::{Account, Catalog, DeviceFingerprint, Selection, Server, ServerFilter};

const MAX_RESPONSE: u64 = 4 * 1024 * 1024;
const LOGIN: &str = "/v1/auth/account-id";
const SERVERS: &str = "/v1/vpn/servers";
const TOKEN: &str = "/v1/vpn/token";
const LOGOUT: &str = "/v1/auth/logout";
const HEALTH: &str = "/health";

/// The selected gateway, optional fallback and their shared VPN credentials.
pub struct Access {
    server: Server,
    alternate: Option<Server>,
    credentials: Credentials,
}

impl Access {
    #[must_use]
    pub const fn server(&self) -> &Server {
        &self.server
    }

    /// Switch at most once to a distinct gateway allowed by the same
    /// selection and subscription. Leave the current server in place if
    /// there is no alternate.
    #[must_use]
    pub fn switch_to_alternate(&mut self) -> bool {
        let Some(next) = self.alternate.take() else {
            return false;
        };
        self.server = next;
        true
    }

    /// Borrow the VPN username for the tunnel configuration.
    #[must_use]
    pub fn username(&self) -> &str {
        &self.credentials.username
    }

    /// Borrow the VPN password for the tunnel configuration.
    #[must_use]
    pub fn password(&self) -> &str {
        &self.credentials.password
    }
}

// Only the VPN username and password are used for TrustTunnel authentication.
#[derive(Deserialize)]
struct Credentials {
    username: String,
    password: String,
}

impl Credentials {
    fn validate(&self) -> Result<()> {
        ensure!(
            [&self.username, &self.password]
                .iter()
                .all(|s| !s.is_empty() && !s.chars().any(char::is_control)),
            "Missing or invalid VPN credentials."
        );
        Ok(())
    }
}

impl Drop for Credentials {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
    }
}

/// The API uses a JSON body for POST and no body for GET. A login has
/// no bearer token, and the health probe carries no authentication.
pub enum Request<'a> {
    Login(&'a Account),
    Servers {
        bearer: &'a str,
    },
    Token {
        bearer: &'a str,
        device: &'a DeviceFingerprint,
    },
    Logout {
        bearer: &'a str,
    },
    Health,
}

#[derive(Serialize)]
#[serde(untagged, rename_all_fields = "camelCase")]
enum Body<'a> {
    Login { account_id: &'a str },
    Token { device_fingerprint: &'a str },
    Logout {},
}

impl Request<'_> {
    #[must_use]
    pub const fn path(&self) -> &'static str {
        match self {
            Self::Login(_) => LOGIN,
            Self::Servers { .. } => SERVERS,
            Self::Token { .. } => TOKEN,
            Self::Logout { .. } => LOGOUT,
            Self::Health => HEALTH,
        }
    }

    #[must_use]
    pub const fn bearer(&self) -> Option<&str> {
        match self {
            Self::Servers { bearer } | Self::Token { bearer, .. } | Self::Logout { bearer } => {
                Some(bearer)
            }
            Self::Login(_) | Self::Health => None,
        }
    }

    /// Serialize only at the HTTP boundary, without copying the account into
    /// an intermediate JSON value.
    #[must_use]
    pub fn body(&self) -> Option<impl Serialize> {
        match self {
            Self::Login(account) => Some(Body::Login {
                account_id: account.expose_number(),
            }),
            Self::Token { device, .. } => Some(Body::Token {
                device_fingerprint: device.as_str(),
            }),
            Self::Logout { .. } => Some(Body::Logout {}),
            Self::Servers { .. } | Self::Health => None,
        }
    }

    fn execute(&self, api: &impl Transport) -> Result<Zeroizing<Vec<u8>>> {
        let (status, body) = api.send(self)?;
        read_response(self.path(), status, body)
    }

    fn decode<T: DeserializeOwned>(&self, api: &impl Transport) -> Result<T> {
        // Deserialization errors can contain values supplied by the server.
        serde_json::from_slice(&self.execute(api)?)
            .map_err(|_| anyhow::anyhow!("{} — invalid JSON response.", self.path()))
    }
}

/// HTTP and network policy belong to the host application.
pub trait Transport {
    /// Send one request without redirects. Return the HTTP status code and
    /// the unread response body. The core limits reads and classifies errors.
    ///
    /// # Errors
    /// Report transport failures without disclosing credentials.
    fn send(&self, request: &Request<'_>) -> Result<(u16, impl Read)>;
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
            401 | 402 | 409 if path == HEALTH => "health check rejected",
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
        // The anonymous health probe cannot establish an account problem.
        // An expired session after login can be replaced on the next attempt.
        if matches!(
            (path, status),
            (LOGIN, 401) | (LOGIN | SERVERS | TOKEN, 402 | 403 | 409 | 422)
        ) {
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

/// Check the unauthenticated health endpoint through the supplied transport.
///
/// # Errors
/// Returns an error if the request fails or the response does not confirm health.
pub fn check_health(api: &impl Transport) -> Result<()> {
    let health: Health = Request::Health.decode(api)?;
    ensure!(
        health.status == "ok",
        "DexGram /health returned an unexpected status."
    );
    Ok(())
}

/// A short-lived login. Dropping it requests logout even on an early return.
pub struct Session<'a, T: Transport> {
    api: &'a T,
    bearer: Zeroizing<String>,
    warn: &'a dyn Fn(&str),
}

impl<'a, T: Transport> Session<'a, T> {
    /// Authenticate without registering a device. The caller may discard the
    /// account immediately. The warning handler runs if logout fails and must
    /// be safe to call during unwinding.
    ///
    /// # Errors
    /// Fails on authentication or malformed session tokens.
    pub fn login(api: &'a T, account: &Account, warn: &'a dyn Fn(&str)) -> Result<Self> {
        let login: Login = Request::Login(account).decode(api)?;
        let bearer = Zeroizing::new(login.token);
        ensure!(
            !bearer.is_empty()
                && bearer
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-._~".contains(&c)),
            "Invalid DexGram session token."
        );
        Ok(Self { api, bearer, warn })
    }

    /// Fetch matching servers without requesting VPN credentials.
    ///
    /// # Errors
    /// Fails on invalid filters, a failed request or no usable match.
    pub fn catalog(&self, selection: &Selection) -> Result<Catalog> {
        self.catalog_for(&selection.filter()?)
    }

    /// Fetch servers with a filter prepared before login.
    ///
    /// # Errors
    /// Fails if the request fails or there is no usable match.
    pub fn catalog_for(&self, filter: &ServerFilter<'_>) -> Result<Catalog> {
        let response: Servers = Request::Servers {
            bearer: &self.bearer,
        }
        .decode(self.api)?;
        Catalog::parse(response.servers, filter)
    }

    /// Keep a full catalog for switches. Only load the device after confirming
    /// a match. Consume the session so logout precedes tunnel startup.
    ///
    /// # Errors
    /// Returns catalog, device, registration and entitlement errors. A token
    /// request can register the device even if the plan excludes the server.
    pub fn provision(
        self,
        selection: &Selection,
        load_device: impl FnOnce() -> Result<DeviceFingerprint>,
    ) -> Result<(Catalog, Access)> {
        self.provision_for(&selection.filter()?, load_device)
    }

    /// Provision a gateway with a filter prepared before login.
    ///
    /// # Errors
    /// Same errors and device registration effects as [`Self::provision`].
    pub fn provision_for(
        self,
        filter: &ServerFilter<'_>,
        load_device: impl FnOnce() -> Result<DeviceFingerprint>,
    ) -> Result<(Catalog, Access)> {
        let catalog = self.catalog_for(&ServerFilter::default())?;
        let candidates = catalog.candidates(filter)?;
        let device = load_device()?;
        let vpn: VpnToken = Request::Token {
            bearer: &self.bearer,
            device: &device,
        }
        .decode(self.api)?;
        ensure!(
            vpn.status.eq_ignore_ascii_case("active"),
            AccountRejected("Inactive VPN credentials.".into())
        );
        vpn.credentials.validate()?;
        let full = vpn.plan.is_some_and(|p| p.eq_ignore_ascii_case("full"));
        let (server, alternate) = Catalog::choose(candidates, full)?;
        let access = Access {
            server,
            alternate,
            credentials: vpn.credentials,
        };
        Ok((catalog, access))
    }
}

impl<T: Transport> Drop for Session<'_, T> {
    fn drop(&mut self) {
        // Only close this API session. VPN credentials are shared.
        let logout = Request::Logout {
            bearer: &self.bearer,
        };
        if logout.execute(self.api).is_err() {
            (self.warn)("API logout was not confirmed.");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_rejections_never_blame_the_account_or_disable_service_retries() {
        struct Probe(u16);
        impl Transport for Probe {
            fn send(&self, request: &Request<'_>) -> Result<(u16, impl Read)> {
                assert!(matches!(request, Request::Health));
                assert!(request.bearer().is_none() && request.body().is_none());
                Ok((self.0, b"private".as_slice()))
            }
        }
        for status in [401, 402, 403, 409, 422, 429, 503] {
            let error = check_health(&Probe(status)).unwrap_err().context("SOCKS");
            let message = format!("{error:#}");
            assert!(!error.is::<AccountRejected>(), "{message}");
            assert!(message.contains(&format!("/health — HTTP {status}")));
            for detail in ["private", "account", "subscription", "device"] {
                assert!(!message.contains(detail), "{message}");
            }
        }
    }

    #[test]
    fn service_retries_network_errors_but_not_account_rejections() {
        for (path, status, permanent) in [
            (LOGIN, 401, true),
            (TOKEN, 401, false),
            (TOKEN, 402, true),
            (TOKEN, 409, true),
            (TOKEN, 422, true),
            (SERVERS, 403, true),
            (SERVERS, 401, false),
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
}
